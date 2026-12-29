import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from wall_trace import summarize


HEADER = b'ZWWALL01["Idle","A","B","C"]\n'


def packet(thread, *events):
    return struct.pack('<QQ', thread, len(events)) + b''.join(
        struct.pack('<Q', (stamp << 8) | stage) for stamp, stage in events)


class TraceTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'trace.bin'

    def read(self, body):
        self.path.write_bytes(HEADER + body)
        result = summarize(self.path)
        stages = list(result['stages'].values())
        covered = result['elapsed_ns'] - result['unattributed_ns']
        self.assertEqual(sum(row['wall_ns'] for row in stages), covered)
        self.assertEqual(sum(row['solo_ns'] for row in stages) + result['overlapped_ns'], covered)
        return result

    def test_packets_nested_switches_and_overlap(self):
        # A -> B -> A on thread 9. Thread 2 reports between its packets.
        result = self.read(packet(9, (1, 1), (4, 2))
                           + packet(2, (2, 1), (5, 3), (10, 0))
                           + packet(9, (7, 1), (12, 0)) + packet(0, (15, 0)))
        self.assertEqual((result['threads'], result['transitions']), (2, 7))
        self.assertEqual(result['unattributed_ns'], 4)
        self.assertEqual(result['overlapped_ns'], 6)
        # B and C each have a half-nanosecond remainder. B has the lower ID.
        self.assertEqual(result['stages'], {
            'A': dict(worker_ns=11, wall_ns=7, solo_ns=5),
            'B': dict(worker_ns=3, wall_ns=2, solo_ns=0),
            'C': dict(worker_ns=5, wall_ns=2, solo_ns=0),
        })

    def test_weight_by_threads_and_round_only_once(self):
        body = (packet(9, (0, 1), (5, 0)) + packet(3, (0, 1), (5, 0))
                + packet(1, (0, 2), (5, 0)) + packet(0, (5, 0)))
        r = self.read(body)
        self.assertEqual(r['overlapped_ns'], 5)
        self.assertEqual(r['stages']['A'], dict(worker_ns=10, wall_ns=3, solo_ns=0))
        self.assertEqual(r['stages']['B'], dict(worker_ns=5, wall_ns=2, solo_ns=0))
        # Three 1 ns episodes of three-way overlap give each stage 1 ns.
        body = b''.join(packet(i, (s, i), (s + 1, 0))
                        for s in range(3) for i in (1, 2, 3))
        r = self.read(body + packet(0, (3, 0)))
        self.assertEqual([v['wall_ns'] for v in r['stages'].values()], [1, 1, 1])

    def test_empty_single_stage_and_timestamp_ties(self):
        self.assertEqual(self.read(packet(0, (7, 0)))['unattributed_ns'], 7)
        limit = (1 << 56) - 1
        r = self.read(packet(1, (0, 3), (2, 2), (2, 1), (2, 3), (limit, 0))
                      + packet(2, (0, 3), (limit, 0)) + packet(0, (limit, 0)))
        self.assertEqual(r['overlapped_ns'], 0)
        self.assertEqual(r['stages']['C'], dict(worker_ns=2*limit, wall_ns=limit, solo_ns=limit))

    def test_invalid_traces(self):
        end = packet(0, (5, 0))
        row = packet(1, (1, 1), (3, 0))
        bad = [b'', b'bad' + HEADER, HEADER, HEADER[:-1], HEADER + row,
               HEADER + end + b'x', HEADER + end + end, HEADER + row + end[:-1],
               HEADER + row[:12], HEADER + row[:-3], HEADER + packet(1) + end,
               HEADER + packet(0, (2, 0), (5, 0)), HEADER + packet(0, (5, 2)),
               HEADER + struct.pack('<QQ', 42, 2**64 - 1) + end,
               HEADER + packet(1, (2, 4), (3, 0)) + end,
               HEADER + packet(1, (3, 1), (2, 0)) + end,
               HEADER + row + packet(1, (2, 1), (3, 0)) + end,
               HEADER + packet(1, (2, 1), (6, 0)) + end,
               HEADER + packet(1, (1, 1)) + end]
        bad.extend(b'ZWWALL01' + json.dumps(h).encode() + b'\n' + end
                   for h in [{}, [], ['A'], ['Idle', ''], ['Idle', 'A', 'A'],
                             ['Idle', 1], ['Idle'] + list(map(str, range(256)))])
        for i, data in enumerate(bad):
            with self.subTest(i=i), self.assertRaises(ValueError):
                self.path.write_bytes(data)
                summarize(self.path)

    def test_cli(self):
        result = self.read(packet(7, (0, 1), (5, 0)) + packet(0, (5, 0)))
        output = self.path.with_suffix('.json')
        subprocess.run([sys.executable, '-B', Path(__file__).with_name('wall_trace.py'),
                        self.path, output], check=True)
        self.assertEqual(json.loads(output.read_text()), result)


if __name__ == '__main__':
    unittest.main()
