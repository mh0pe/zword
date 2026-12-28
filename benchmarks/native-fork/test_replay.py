import tempfile
import unittest
from pathlib import Path
from trace_native import counters


class CounterTests(unittest.TestCase):
    def test_time_and_event_columns(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "counts"
            self.assertIsNone(counters(path))
            path.write_text('{"pid":1,"units":20,"segment_hit":8,"file_sync":[2,700]}\n'
                            '{"pid":2,"units":9,"segment_hit":7,"file_sync":[3,40]}\n')
            self.assertEqual(counters(path), {
                "segment_hit": 15, "file_sync_count": 5, "file_sync_ns": 740})


class ReplayChecks(unittest.TestCase):
    def test_recomputation_rejected(self):
        from replay import check_replay
        for pending, published, sweep in ((0, 0, "b"), (0, 1, "a"), (1, 0, "a")):
            with self.assertRaises(ValueError):
                check_replay(dict(sweep_id=sweep, prepared_pending=pending,
                                  sweep=dict(published=published)), "a")

    def test_output_and_provenance_equality(self):
        import json
        from paired_replay import summarize
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            engines = dict(baseline='before', candidate='after')
            stats = dict(workers=4, prepared_pending=0, published=0, wall_s=1, cpu_s=2, rss_kib=3, prepare_ms=4, sweep_ms=5, export_ms=6)
            report = dict(label='case', sha256='abc', base=None,
                          output=dict(rows=1, counts={'complete': 1}, bytes_sha256='same'),
                          measurements=dict(first=stats, repeat=stats))
            for name, ident in engines.items():
                folder = root / ('1-' + name)
                folder.mkdir()
                (folder / 'environment.json').write_text(json.dumps(dict(build=ident, cpus=[int(name == "candidate")], workers=4, harness="test", control=False)))
                (folder / 'observations.jsonl').write_text(json.dumps(report))
            result = summarize(root, ['case'], engines, 1)
            self.assertEqual(result['counts']['complete'], 1)
            report['output']['bytes_sha256'] = 'other'
            path = root / '1-candidate' / 'observations.jsonl'
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, 'mismatch'):
                summarize(root, ['case'], engines, 1)
            path.write_text('')
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                summarize(root, ['case'], engines, 1)
