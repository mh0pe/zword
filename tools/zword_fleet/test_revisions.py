import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import revisions


STUB = """#!/usr/bin/env python3
import hashlib, json, os, sys
from pathlib import Path
argv = sys.argv[1:]
if argv[0] == 'sweep-export':
    count = int(argv[3])
    Path(argv[5]).write_bytes(b'1000\\tpartial\\tYQ==\\t{}\\n')
    print(json.dumps(dict(status='partial',binary_id=argv[1],prepared_pending=1,
        exported=1,candidate_count=1,sweep=dict(workers=count,published=1,progress=dict(pending=0)))))
else:
    data = Path(argv[1] if argv[0]=='import' else argv[2]).read_bytes()
    print(json.dumps(dict(binary_id=hashlib.sha256(data).hexdigest())))
"""


class Revisions(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.binary = self.root / "engine"
        self.binary.write_text(STUB)
        self.binary.chmod(0o700)
        self.a = self.root / "a"
        self.a.write_bytes(b"alpha")
        self.b = self.root / "b"
        self.b.write_bytes(b"beta")
        self.cache = self.root / "cache"
        self.manifest = self.root / "releases.json"

    def row(self, source, label=None, **kwargs):
        return dict(label=label or source.name, path=source.name,
                    sha256=revisions.fleet.file_hash(source), **kwargs)

    def run_batch(self, dest, rows, **kwargs):
        self.manifest.write_text(json.dumps(rows))
        return revisions.run(self.binary, self.manifest, self.root / dest, cache=self.cache,
                             **kwargs)

    def test_changed_one_component_renamed_and_duplicated_another(self):
        r = self.run_batch("one", [self.row(self.a), self.row(self.b), self.row(self.a, "copy")])
        self.assertEqual(r["counts"], {"computed": 2, "duplicate": 1})
        (self.root / "one/a.tsv").write_bytes(b"edited by user")
        self.b.write_bytes(b"change")
        s = self.run_batch("two", [self.row(self.b), self.row(self.a, "renamed")])
        self.assertEqual(s["counts"], {"computed": 1, "exact": 1})
        self.assertEqual(s["items"][1]["output"], r["items"][0]["output"])
        self.assertEqual(s["items"][1]["output"]["counts"], {"partial": 1})
        self.assertEqual((self.root / "one/copy.tsv").read_bytes(),
                         (self.root / "two/renamed.tsv").read_bytes())
        with patch.object(revisions.waterfall, "run", side_effect=AssertionError):
            self.assertEqual(self.run_batch("three", [self.row(self.b)])["counts"], {"exact": 1})

    def test_build_base_and_worker_isolation(self):
        self.run_batch("one", [self.row(self.a)])
        r = self.run_batch("two", [self.row(self.a, base="0x8000")])
        self.assertEqual(r["counts"], {"computed": 1})
        r = self.run_batch("three", [self.row(self.a)], workers=2)
        self.assertEqual(r["counts"], {"computed": 1})
        self.binary.write_text(STUB + "# other engine\n")
        self.assertEqual(self.run_batch("four", [self.row(self.a)])["counts"], {"computed": 1})

    def test_reject_bad_digest_and_changed_reference_on_hit(self):
        row = self.row(self.a)
        a = self.run_batch("one", [row])
        ref = self.root / "ref"
        a["items"][0]["output"]["details"] = "0" * 64
        ref.write_text(json.dumps(a["items"][0]))
        with self.assertRaisesRegex(ValueError, "export mismatch"):
            self.run_batch("two", [row], reference=ref)
        self.assertFalse((self.root / "two").exists())
        self.a.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "input hash mismatch"):
            self.run_batch("three", [row])
        self.assertFalse((self.root / "three").exists())

    def test_bound_and_corruption(self):
        self.run_batch("one", [self.row(self.a)])
        files = list(self.cache.rglob("data.tsv"))
        files[0].write_bytes(b"damaged")
        with self.assertRaisesRegex(ValueError, "damaged TSV"):
            self.run_batch("two", [self.row(self.a)])
        self.assertFalse((self.root / "two").exists())
        r = self.run_batch("three", [self.row(self.b)], max_cache_bytes=10)
        self.assertEqual(r["counts"], {"computed": 1})
        self.assertFalse(list(self.cache.rglob("data.tsv")))

    def test_trust_policy_isolation_and_byte_bound(self):
        row = self.row(self.a)
        r = self.run_batch("original", [row])
        ref = self.root / "ref"
        ref.write_text(json.dumps(r["items"][0]))
        a = self.run_batch("trusted", [row], verify="trusted", reference=ref)
        self.assertEqual(a["counts"], {"computed": 1})
        b = self.run_batch("cached", [row], verify="trusted", reference=ref)
        self.assertEqual(b["counts"], {"exact": 1})
        bound = max(sum(f.stat().st_size for f in d.parent.iterdir())
                    for d in self.cache.rglob("data.tsv"))
        self.run_batch("trimmed", [self.row(self.b)], max_cache_bytes=bound)
        self.assertLessEqual(sum(f.stat().st_size for f in self.cache.rglob("*")
                                 if f.is_file()), bound)
        self.assertEqual(self.run_batch("rerun", [row])["counts"], {"computed": 1})

    def test_corrupt_receipt_never_publishes(self):
        row = self.row(self.a)
        self.run_batch("first", [row])
        receipt, = self.cache.rglob("receipt.json")
        doc = json.loads(receipt.read_bytes())
        doc["binary_id"] = "f" * 64
        receipt.write_bytes(json.dumps(doc).encode())
        with self.assertRaisesRegex(ValueError, "damaged cache binding"):
            self.run_batch("second", [row])
        self.assertFalse((self.root / "second").exists())

    def test_unchanged_native_member_in_a_repacked_app(self):
        elf = b"\x7fELFdata"
        row = dict(label="app", members=["lib.a"], path="apk",
                   sha256=hashlib.sha256(elf).hexdigest())
        for n, result in enumerate(("computed", "exact")):
            with zipfile.ZipFile(self.root / "apk", "w") as z:
                z.writestr("lib.a", elf)
                z.writestr("version", str(n))
            self.assertEqual(self.run_batch(str(n), [row])["counts"], {result: 1})

    @unittest.skipUnless(os.environ.get("ZWORD") and platform.machine() == "x86_64"
                         and sys.platform.startswith("linux") and shutil.which("gcc"),
                         "set ZWORD to run the native fixture")
    def test_identical_to_fresh_after_body_change(self):
        self.binary = Path(os.environ["ZWORD"])
        for path, number in [(self.a, 7), (self.b, 9)]:
            code = f".globl _start\n.type _start,@function\n_start: mov ${number},%eax\nret\n"
            subprocess.run(["gcc", "-nostdlib", "-no-pie", "-Wl,--build-id=none",
                            "-x", "assembler", "-", "-o", path], input=code, text=True, check=True)
        self.run_batch("one", [self.row(self.a), self.row(self.b)])
        body = self.b.read_bytes().replace(b"\xb8\x09\0\0\0\xc3", b"\xb8\x08\0\0\0\xc3")
        self.assertNotEqual(body, self.b.read_bytes())
        self.b.write_bytes(body)
        r = self.run_batch("two", [self.row(self.a), self.row(self.b)])
        self.assertEqual(r["counts"], {"computed": 1, "exact": 1})
        revisions.waterfall.run(self.binary, self.manifest, self.root / "fresh")
        for name in ("a.tsv", "b.tsv"):
            self.assertEqual((self.root / "two" / name).read_bytes(),
                             (self.root / "fresh" / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
