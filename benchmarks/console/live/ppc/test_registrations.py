"""Unit and receipt checks that require no game files."""
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from registrations import SHA, address, audit, branch, scan


class Producers(unittest.TestCase):
    def test_form_signed_and_unsigned(self):
        self.assertEqual(address(0x3c608000, 0x6063a430, 3), 0x8000a430)
        self.assertEqual(address(0x3c608001, 0x3863a430, 3), 0x8000a430)
        with self.assertRaises(ValueError):
            address(0x3c608000, 0x6064a430, 3)

    def test_branches(self):
        self.assertEqual(branch(0x8000a804, 0x4bfffc15), 0x8000a418)
        self.assertEqual(branch(0x8000a804, 0x4182ffec), 0x8000a7f0)
        self.assertEqual(branch(0x8000a804, 0x48000012), 0x10)
        self.assertIsNone(branch(0x8000a804, 0x4e800421))

    def test_overlapping_writes(self):
        # Byte, halfword, unaligned word and stmw at the preceding word.
        w = {0:0x980d016b, 4:0xb00d016a, 8:0x900d0167, 12:0xbfcd0164,
             16:0x800d0168, 20:0x900c0168}
        _, stores, reads, _ = scan(w)
        self.assertEqual(stores[13,0x168], [0,4,8,12])
        self.assertEqual(stores[13,0x16c], [])
        self.assertEqual(stores[12,0x168], [20])
        self.assertEqual(reads[13,0x168], [16])

    def test_reject_other_image(self):
        with self.assertRaisesRegex(ValueError, "input image"):
            audit("wii", b"wrong", {}, {})

    def test_receipts(self):
        for platform, count in (("gamecube",31), ("wii",39)):
            folder = HERE.parent/platform
            if not folder.exists():
                continue
            def read(filename):
                return json.loads((folder/filename).read_bytes())
            data = read("registrations.json")
            self.assertEqual(data["sha256"], SHA[platform])
            self.assertEqual(len(data["sites"]), count)
            self.assertEqual(len({row["site"] for row in data["sites"]}), count)
            def kinds(doc):
                return {r["site"]:r["kind"] for r in doc["sites"]}
            self.assertEqual(kinds(data), kinds(read("checks.json")))
            for r in data["sites"]:
                if r["kind"] == "conditional":
                    self.assertIn("scope", r)
                    self.assertNotIn("target", r)
                if r["kind"] == "external":
                    self.assertEqual(r["target"], "0x80001800")
                if r["kind"] == "physical":
                    self.assertLess(int(r["target"],16), 0x80000000)


if __name__ == "__main__":
    unittest.main()
