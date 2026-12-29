"""Read a ZWWALL01 transition trace and partition elapsed time in nanoseconds.

Each thread reports just its current innermost stage. A stage's worker_ns
includes waits inside its scopes. Its wall_ns is a share of elapsed time,
divided equally among the active instrumented threads. solo_ns counts the
intervals when that stage was the only active stage on any thread. Only
solo_ns is unambiguous attribution among the recorded stages. Instrumentation
does not measure a critical path or predict the speedup from removing work.
"""
import argparse
from array import array
from collections import defaultdict
from fractions import Fraction
from heapq import heapify, heappop, heapreplace
import json
from pathlib import Path
from struct import Struct
import sys


MAGIC = b'ZWWALL01'
PACKET = Struct('<QQ')
WORD = Struct('<Q')


def _read(path):
    # Keep one compact stream per thread. Packet order between threads is
    # arbitrary. Within a thread, the writer appends in timestamp order.
    streams = {}
    with Path(path).open('rb') as f:
        if f.read(len(MAGIC)) != MAGIC:
            raise ValueError('invalid wall trace magic')
        header = f.readline(65536)
        if not header.endswith(b'\n'):
            raise ValueError('missing or excessive stage header')
        names = json.loads(header.decode('utf-8'))
        if (not isinstance(names, list) or not names or names[0] != 'Idle'
                or len(names) > 256
                or any(not isinstance(n, str) or not n.strip() for n in names)
                or len(set(names)) != len(names)):
            raise ValueError('invalid stage names')
        while True:
            head = f.read(PACKET.size)
            if len(head) != PACKET.size:
                raise ValueError('missing terminal packet or truncated packet header')
            thread, count = PACKET.unpack(head)
            if thread == 0:
                data = f.read(WORD.size)
                if count != 1 or len(data) != WORD.size or f.read(1):
                    raise ValueError('invalid terminal packet or trailing data')
                end, stage = divmod(WORD.unpack(data)[0], 256)
                if stage:
                    raise ValueError('terminal packet must be idle')
                return names, streams, end
            if not count:
                raise ValueError('empty thread packet')
            if thread not in streams:
                streams[thread] = array('Q')
            words = streams[thread]
            # Bound temporary allocations even with a malformed count.
            while count:
                take = min(count, 65536)
                try:
                    if sys.byteorder == 'little':
                        words.fromfile(f, take)
                    else:
                        block = array('Q')
                        block.fromfile(f, take)
                        block.byteswap()
                        words.extend(block)
                except (EOFError, ValueError) as error:
                    raise ValueError('truncated transition packet') from error
                count -= take


def summarize(path):
    names, streams, end = _read(path)
    # Ties between threads have zero duration. Never reorder transitions
    # from a single thread, even with identical timestamps.
    heap = [(words[0] >> 8, thread, 0, 0, words) for thread, words in streams.items()]
    heapify(heap)
    active = {}
    total = previous = idle = overlap = 0
    solo = [0] * len(names)
    # Stage -> concurrency -> exclusive worker nanoseconds. Divide once per
    # bucket at the end to avoid accumulating floating point rounding errors.
    buckets = [defaultdict(int) for _ in names]
    while heap:
        stamp, thread, i, old, words = heap[0]
        stage = words[i] & 255
        if stage >= len(names):
            raise ValueError(f'unknown stage {stage} on thread {thread}')
        if stamp < previous or stamp > end:
            raise ValueError(f'invalid timestamp on thread {thread}')
        dt = stamp - previous
        if dt:
            if not total:
                idle += dt
            elif len(active) == 1:
                only = next(iter(active))
                solo[only] += dt
                buckets[only][total] += dt * total
            else:
                overlap += dt
                for current, n in active.items():
                    buckets[current][total] += dt * n
            previous = stamp
        if old:
            total -= 1
            active[old] -= 1
            if not active[old]:
                del active[old]
        if stage:
            total += 1
            active[stage] = active.get(stage, 0) + 1
        i += 1
        if i == len(words):
            if stage:
                raise ValueError(f'thread {thread} ended in an active stage')
            heappop(heap)
        else:
            heapreplace(heap, (words[i] >> 8, thread, i, stage, words))

    idle += end - previous
    shares = [sum((Fraction(t, n) for n, t in bucket.items()), Fraction())
              for bucket in buckets]
    rounded = [int(s) for s in shares]
    # Largest fractional remainder, breaking ties in stage ID order.
    remaining = end - idle - sum(rounded)
    rank = sorted(range(1, len(names)), key=lambda i: rounded[i] - shares[i])
    for i in rank[:remaining]:
        rounded[i] += 1
    if (idle + sum(rounded) != end or idle + overlap + sum(solo) != end
            or idle + sum(shares) != end):
        raise ValueError('inconsistent wall trace accounting')
    stages = {names[i]: dict(worker_ns=sum(buckets[i].values()),
                             wall_ns=rounded[i], solo_ns=solo[i])
              for i in range(1, len(names))}
    return dict(format=MAGIC.decode('ascii'), elapsed_ns=end,
                unattributed_ns=idle, overlapped_ns=overlap,
                threads=len(streams), transitions=sum(map(len, streams.values())),
                stages=stages)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    if args.output.exists() and args.output.samefile(args.trace):
        parser.error('output would overwrite the input trace')
    try:
        report = summarize(args.trace)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
