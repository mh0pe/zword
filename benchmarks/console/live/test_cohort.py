"""Regression tests for the conditional site join."""
import csv
import json
import unittest

from check_cohort import LIVE, IMAGES, XBOX, check, pending, reconcile, unique


class Cohort(unittest.TestCase):
    def setUp(self):
        with (LIVE/"resolution.csv").open(newline="") as stream:
            self.rows = list(csv.DictReader(stream))
        self.items = pending(self.rows)
        self.docs = {}
        for (platform, pc), row in self.items.items():
            if platform == "xbox":
                names = [XBOX[row["receipt"]]]
                data = {"via": row["evidence type"]}
            else:
                names = ["flow.json", "extended.json"]
                data = {"guards": {"0x123": 0}}
            for name in names:
                r = self.docs.setdefault(f"{platform}/{name}", {"sha256": IMAGES[platform], "sites": {}})
                r["sites"][pc] = data.copy()
                r["count"] = len(r["sites"])

    def run_join(self):
        return reconcile(self.items, self.docs.__getitem__)

    def test_join_size(self):
        index = self.run_join()
        self.assertEqual(len(index), 177)
        self.assertEqual(sum(map(len, index.values())), 235)

    def test_real_receipts(self):
        if not all((LIVE/platform).is_dir() for platform in IMAGES):
            self.skipTest("requires combined platform branches")
        self.assertEqual(check(), self.run_join())

    def test_duplicate(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            pending(self.rows + [self.rows[0]])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads('{"sites":{"0x1": {}, "0x1": {}}}', object_pairs_hook=unique)

    def test_same_size_replacement(self):
        next(iter(self.items.values()))["site"] = "0x1"
        with self.assertRaisesRegex(ValueError, "changed conditional"):
            pending(self.rows)

    def test_overlapping_owners(self):
        source = self.docs["xbox/codec_proof.json"]["sites"]
        dest = self.docs["xbox/release_sdl.json"]["sites"]
        dest.popitem()
        dest.update([next(iter(source.items()))])
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.run_join()

    def test_missing_site(self):
        self.docs["xbox/codec_proof.json"]["sites"].popitem()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.run_join()

    def test_different_release(self):
        self.docs["gamecube/flow.json"]["sha256"] = IMAGES["wii"]
        with self.assertRaisesRegex(ValueError, "wrong release"):
            self.run_join()

    def test_different_guard(self):
        next(iter(self.docs["wii/extended.json"]["sites"].values()))["guards"] = {"0x321": 0}
        with self.assertRaisesRegex(ValueError, "guard mismatch"):
            self.run_join()


if __name__ == "__main__":
    unittest.main()
