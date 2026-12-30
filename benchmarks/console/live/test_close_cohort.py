"""Scope, provenance and stale-output tests for the combined exclusion ledger."""
from copy import deepcopy
import csv
from io import StringIO
from unittest.mock import patch
import unittest

import close_cohort as ledger


class Exclusions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all((ledger.LIVE/p).is_dir() for p in ledger.IMAGES):
            raise unittest.SkipTest("requires combined platform branches")
        cls.index, cls.old, cls.docs = ledger.inputs(ledger.LIVE)

    def test_rows(self):
        text = ledger.render(self.index, self.old, self.docs)
        rows = list(csv.DictReader(StringIO(text)))
        self.assertEqual(len(rows), 177)
        self.assertEqual({(r["platform"], r["site"]) for r in rows}, set(self.index))
        self.assertEqual({r["site"] for r in rows if "0x1cc64c" in r["caveats"]}, ledger.JUMP)
        self.assertEqual({r["site"] for r in rows if "Also absent" in r["caveats"]}, ledger.WIDE_ABSENT)
        self.assertEqual([r["site"] for r in rows if "0x80028160" in r["caveats"]], ["0x80027cf8"])
        self.assertTrue(all(all(r.values()) for r in rows))

    def test_changed_sites(self):
        changes = [
            ("gamecube/flow", "0x800185f4", {"bypass": "0x800185f4"}, "bypass"),
            ("wii/flow", "0x80027cf8", {"bypass": None}, "bypass"),
            ("wii/flow", "0x800263d4", {"wide": True}, "reachability"),
            ("wii/flow", "0x800263d4", {"sync": True}, "synchronous"),
            ("gamecube/extended", "0x800185f4", {"executions": 1}, "0x800185f4"),
            ("xbox/sdl_paths", "0xf5403", {"blocked": []}, "SDL path"),
            ("xbox/sdl_paths", "0xf9c3d", {"invariant": "zero"}, "SDL invariant"),
            ("xbox/sdl_paths", "0x101e76", {"transitions": []}, "mouse transitions"),
            ("xbox/sdl_paths", "0x147b76", {"writers": {}}, "timer first call"),
            ("xbox/codec_proof", "0x127faf", {"removed": [["0x1", "0x2"]]}, "predecessor"),
            ("xbox/codec_proof", "0x127fe6", {"alternate_entries": ["0x1278e9"]}, "predecessor"),
            ("xbox/codec_proof", "0x11bc12", {"target": "0x1"}, "new target"),
            ("xbox/sdl_paths", "0xf5403", {"reverse_nodes": 1}, "unreviewed"),
        ]
        for name, pc, change, reason in changes:
            with self.subTest(name=name, pc=pc, reason=reason):
                docs = deepcopy(self.docs)
                docs[name+".json"]["sites"][pc].update(change)
                with self.assertRaisesRegex(ValueError, reason):
                    ledger.render(self.index, self.old, docs)

    def test_missing_scope(self):
        docs = deepcopy(self.docs)
        docs["xbox/codec_proof.json"]["relative_branches"] = []
        with self.assertRaisesRegex(ValueError, "JPEG jump"):
            ledger.render(self.index, self.old, docs)
        del docs["xbox/sdl_paths.json"]["sites"]["0xf5403"]
        with self.assertRaisesRegex(ValueError, "SDL path set"):
            ledger.render(self.index, self.old, docs)

    def test_stale(self):
        with patch.object(ledger, "inputs", return_value=(self.index, self.old, self.docs)), \
                patch.object(ledger.Path, "read_bytes", return_value=b"old"):
            with self.assertRaisesRegex(ValueError, "stale exclusions"):
                ledger.verify()


if __name__ == "__main__":
    unittest.main()
