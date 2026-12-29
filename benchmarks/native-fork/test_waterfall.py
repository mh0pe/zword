import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

import waterfall


STUB = """#!/usr/bin/env python3
import hashlib, json, os, sys
from pathlib import Path
args = sys.argv[1:]
state = Path(os.environ["ZWORD_STATE_DIR"])
assert state == Path.cwd() / "state" and state.stat().st_mode & 0o777 == 0o700
assert Path(args[-1]) == state.parent / "store"
identity = state / "pin"
if args[0] == "sweep-export":
    bid = identity.read_text()
    assert args[1:4] == [bid, "--workers", "4"]
    Path(args[5]).write_bytes(b"1000\\tcomplete\\tYQ==\\t{}\\n")
    print(json.dumps(dict(status="complete", binary_id=bid, prepared_pending=1,
        exported=1, candidate_count=1, sweep=dict(workers=4, published=1, progress=dict(pending=0)))))
else:
    assert not identity.exists()
    if args[0] == "firmware":
        assert args[1] == "select" and args[3:7] == ["--arch","cortex-m","--base","0x8000"]
        bid = "b"*64
    else:
        assert args[0] == "import"
        bid = hashlib.sha256(Path(args[1]).read_bytes()).hexdigest()
    identity.write_text(bid)
    print(json.dumps(dict(binary_id=bid)))
"""


class Waterfall(unittest.TestCase):
    def test_overlap_and_backpressure(self):
        ahead, behind, middle, done = [threading.Event() for _ in range(4)]
        order = []

        def prepare(i):
            if i == 1:
                ahead.set()
            if i == 3:
                self.assertTrue(done.is_set())
            return i

        def sweep(i):
            if i == 0:
                self.assertTrue(ahead.wait(3))
            if i == 1:
                self.assertTrue(behind.wait(3))
                middle.set()
            if i >= 2:
                self.assertTrue(done.is_set())
            return i

        def verify(i):
            if i == 0:
                behind.set()
                self.assertTrue(middle.wait(3))
                done.set()
            order.append(i)
            return i

        expected = list(range(6))
        self.assertEqual(waterfall.schedule(expected, prepare, sweep, verify, False), expected)
        self.assertEqual(order, expected)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binary = self.root / "stub"
        self.binary.write_text(STUB)
        self.binary.chmod(0o700)
        source = self.root / "source"
        source.write_bytes(b"example")
        self.manifest = self.root / "inputs.json"
        row = dict(path="source", sha256=waterfall.digest(source))
        self.manifest.write_text(json.dumps([dict(row, label="one"),
                                            dict(row, label="two", base="0x8000"),
                                            dict(row, label="three")]))
        self.dest = self.root / "new"

    def test_serial_and_reverse_have_identical_verified_outputs(self):
        env = os.environ.copy()
        serial = waterfall.run(self.binary, self.manifest, self.dest, serial=True)
        ref = self.root / "ref.jsonl"
        ref.write_text("".join(json.dumps(item) + "\n" for item in serial["items"]))
        other = self.root / "overlap"
        result = waterfall.run(self.binary, self.manifest, other, reference=ref, reverse=True)
        self.assertEqual(env, os.environ.copy())
        self.assertEqual(json.loads((other / "summary.json").read_text()), result)
        self.assertEqual([r["label"] for r in result["items"]], ["three", "two", "one"])
        self.assertEqual(result["items"][1]["binary_id"], "b" * 64)
        for a, b in zip(serial["items"], reversed(result["items"])):
            self.assertEqual(a["output"], b["output"])
            self.assertEqual(waterfall.digest(other / b["file"]), a["output"]["bytes_sha256"])
            end = 0
            for phase in ("prepare", "sweep", "verify"):
                t = b["stages"][phase]
                self.assertLessEqual(end, t["start_s"])
                end = t["end_s"]
                self.assertEqual(t["elapsed_s"], end - t["start_s"])
            self.assertLessEqual(end, result["wall_s"])
        with self.assertRaises(FileExistsError):
            waterfall.run(self.binary, self.manifest, self.dest)

    def test_rejected_batch_leaves_no_outputs_or_state(self):
        ref = self.root / "ref.jsonl"
        rows = json.loads(self.manifest.read_text())
        ref.write_text("".join(json.dumps(dict(r, base=r.get("base"), output={})) + "\n"
                               for r in rows))
        before = set(self.root.iterdir())
        with self.assertRaisesRegex(ValueError, "export mismatch"):
            waterfall.run(self.binary, self.manifest, self.dest, reference=ref)
        self.assertEqual(before, set(self.root.iterdir()))
        self.binary.write_text("#!/bin/sh\nexit 2\n")
        with self.assertRaises(subprocess.CalledProcessError):
            waterfall.run(self.binary, self.manifest, self.dest)
        self.assertEqual(before, set(self.root.iterdir()))


if __name__ == "__main__":
    unittest.main()
