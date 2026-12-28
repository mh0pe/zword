import tempfile
import unittest
from pathlib import Path
from collections import Counter
from unittest.mock import patch
from types import SimpleNamespace
import json
import scan
import measure


class AuditTests(unittest.TestCase):
    def test_only_supported_subset(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "test.ll")
            path.write_text("""define i32 @foo(i32 %x) {
  %a = mul nuw i32 %x, 8
  %b = udiv exact i32 %x, 8
  %c = udiv i32 %x, 0
  %d = shl i32 %x, 32
  %e = sdiv i32 %x, 2
  %f = and i32 %x, -1
  %g = udiv i32 %x, 8, !dbg !1
  %h = mul <2 x i32> %x, 8
  %i = shl i32 %x, %n
  ret i32 %x
}
""")
            self.assertEqual([x[:3] for x in scan.llvm([path])], [("and", 32, 4294967295), ("udiv", 32, 8)])

    def test_ir_grouping(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "test.ll")
            path.write_text("""; zword::foo
; Function Attrs: nounwind
define i32 @foo(i32 %x) {
  %g = udiv i32 %x, 8
  call void @llvm.memcpy.p0.p0.i64(ptr %a, ptr %b, i64 8, i1 false)
  ret i32 %g
}
""")
            counts = Counter()
            self.assertEqual(scan.llvm([path], counts)[0][-1], "zword::foo")
            self.assertEqual(counts, {("copy", "zword::foo"): 1})

    def test_measurement_boundaries(self):
        with tempfile.TemporaryDirectory() as d:
            sandbox = Path(d)
            fixture = sandbox / "fixture"
            fixture.write_bytes(b"fixture")
            reply = {"status": "partial", "sweep": {"progress": {"pending": 0}},
                     "exported": 1, "candidate_count": 1, "binary_id": measure.sha(fixture)}
            (sandbox / "fresh.tsv").write_bytes(b"1000\tpartial\ta\t{}\n")
            (sandbox / "fresh.jsonl").write_text(
                '{"file_sync":[1,100],"summary_miss":1}\n{"file_sync":[2,35],"summary_miss":0}\n')
            with patch.object(measure.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout=json.dumps(reply))):
                row = measure.once("engine", fixture, sandbox, 2, "fresh")
                self.assertEqual(row["io_stats"], {"file_sync_count": 3, "file_sync_ns": 135, "summary_miss": 1})
                (sandbox / "fresh.tsv").write_bytes(b"1000\tfailed\ta\t{}\n")
                with self.assertRaises(RuntimeError):
                    measure.once("engine", fixture, sandbox, 2, "fresh")

    def test_array_range(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d, "src")
            src.mkdir()
            (src / "lib.rs").write_text('fn test_range() -> Option<()> {\n'
                    'for _ in 0..[1, 2].get(1).copied()? { foo.clone(); } Some(()) }')
            meta, sites, _ = scan.source(Path(d))
            self.assertFalse(meta["parse_errors"])
            self.assertEqual([(s[1], s[3]) for s in sites], [(2, 1)])

    def test_source_scope(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d, "src")
            src.mkdir()
            (src / "lib.rs").write_text("""#[cfg(test)]
mod tests { fn bar(x: u32) -> u32 { x / 8u32 } }
fn foo(x: u32) -> u32 {
    for _ in 0..3 { let _ = x.clone(); }
    x / 3u32 + (x as u32) % 4
}""")
            meta, sites, words = scan.source(Path(d))
            self.assertEqual(meta["functions"], 1)
            self.assertEqual([s[3:] for s in sites], [(1, "copy", "clone")])
            self.assertEqual([s[:3] for s in words], [("udiv", 32, 3), ("urem", 32, 4)])


if __name__ == "__main__":
    unittest.main()
