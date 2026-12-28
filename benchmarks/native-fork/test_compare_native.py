"""Run with python3 -m unittest discover -s <directory>."""
import base64
import tempfile
import unittest
from pathlib import Path

from compare_native import export_digest, match, summary, timed


class BenchTest(unittest.TestCase):
    def test_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "export"
            def row(addr="0x1", status="complete", text=b"foo\n", metadata="{}"):
                path.write_text(f"{addr}\t{status}\t{base64.b64encode(text).decode()}\t{metadata}\n")
                return export_digest(path)
            ref = row()
            self.assertTrue(match(ref, row())["exact_semantics"])
            self.assertFalse(match(ref, row(addr="0x2"))["exact_semantics"])
            self.assertFalse(match(ref, row(text=b"foo"))["exact_semantics"])
            self.assertFalse(match(ref, row(status="partial"))["exact_semantics"])
            other = row(metadata='{"graph_artifact_id":"new","decompilation_artifact_id":"new"}')
            detail = row(metadata='{"line_count":2}')
            self.assertFalse(match(ref, detail)["exact_non_pin_details"])
            self.assertTrue(match(ref, other)["exact_non_pin_details"])
            self.assertTrue(match(ref, other)["exact_semantics"])
            self.assertFalse(match(ref, other)["exact_metadata"])
            path.write_text("")
            with self.assertRaises(ValueError):
                export_digest(path)

    def test_aggregation(self):
        ref = dict(semantic="same", details="same", pins_and_metadata="first", rows=1, counts={"complete": 1})
        runs = []
        for build, values in [("stock", [1., 3., 5.]), ("candidate", [1., 2., 1.])]:
            for i, elapsed in enumerate(values):
                metrics = dict(wall_s=elapsed, cpu_s=elapsed, rss_kib=1)
                runs.append(dict(label="test", round=i, build=build, metrics={"cold": metrics},
                                 exports={"cold": ref, "warm": ref}))
        info = summary(runs)["test"]
        self.assertEqual(info["median"]["cold"]["wall_s"]["median_paired_stock_over_candidate"], 1.5)
        self.assertTrue(info["exact_metadata"])
        runs[-1]["exports"]["cold"] = dict(ref, semantic="different")
        self.assertFalse(summary(runs)["test"]["exact_semantics"])

    def test_process(self):
        import sys
        with tempfile.TemporaryDirectory() as tmp:
            result, stats = timed([sys.executable, "-c", "print('{}')"], Path(tmp), "ok")
            self.assertEqual(result, {})
            self.assertGreater(stats["wall_s"], 0)
            self.assertGreater(stats["rss_kib"], 0)
            with self.assertRaises(RuntimeError):
                timed([sys.executable, "-c", "raise SystemExit(1)"], Path(tmp), "fail")


if __name__ == "__main__":
    unittest.main()
