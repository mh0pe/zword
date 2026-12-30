"""Negative controls for the offline branch review checker."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import join


class ReviewTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "live"
        self.finish = self.root.parent / "finish"
        self.finish.mkdir()
        self.pins = {p: {"image": str(i) * 64, "all_missing_pcs": ["0x10"]}
                     for i, p in enumerate(join.PLATFORMS)}
        (self.finish / "checks.json").write_text(json.dumps(self.pins))
        (self.finish / "remaining.csv").write_text("platform,site\n" + "".join(
            f"{p},0x10\n" for p in self.pins))
        self.site = {"site": "0x10", "result": "in_image", "target": "0x20",
                     "evidence": "xbox/check.json"}
        self.manifest = {"platform": "xbox", "sha256": self.pins["xbox"]["image"],
                         "edges": [{"site": 16, "target": 32, "kind": "call"}]}
        self.write("xbox/xbox.json", self.manifest)
        self.write("xbox/check.json", {"observed": True})
        self.review("xbox", [self.site])

    def write(self, name, data):
        file = self.root / name
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_text(json.dumps(data))

    def review(self, platform, rows):
        self.write(f"{platform}/review.json",
                   {"platform": platform, "sha256": self.pins[platform]["image"], "sites": rows})

    def test_additional(self):
        extra = dict(self.site,site="0x50",target="0x30")
        self.write("xbox/review.json",{"platform":"xbox","sha256":self.pins["xbox"]["image"],
                  "sites":[self.site],"additional":[extra]})
        with self.assertRaises(ValueError):
            join.verify("xbox", self.root)
        self.manifest["edges"].append({"site":80,"target":48,"kind":"call"})
        self.write("xbox/xbox.json",self.manifest)
        totals = join.verify("xbox",self.root)["totals"]
        self.assertEqual((totals["sites"],totals["additional_sites"]),(1,1))

    def test_alternate_target(self):
        second = dict(self.site, target="0x30")
        page = {"platform":"xbox", "sha256":self.pins["xbox"]["image"],
                "sites":[self.site], "additional":[second]}
        self.write("xbox/review.json", page)
        with self.assertRaises(ValueError):
            join.verify("xbox", self.root)
        self.manifest["edges"].append({"site":16,"target":48,"kind":"call"})
        self.write("xbox/xbox.json", self.manifest)
        totals = join.verify("xbox", self.root)["totals"]
        self.assertEqual((totals["sites"], totals["in_image"], totals["additional_sites"]), (1, 1, 0))
        page["additional"].append(second)
        self.write("xbox/review.json", page)
        with self.assertRaises(ValueError):
            join.verify("xbox", self.root)
        page["additional"].pop()
        page["sites"] = [dict(site="0x10", result="conditional", evidence="xbox/check.json")]
        self.write("xbox/review.json", page)
        with self.assertRaises(ValueError):
            join.verify("xbox", self.root)

    def test_independent_and_combined(self):
        self.assertEqual(join.verify("xbox", self.root)["totals"]["in_image"], 1)
        with self.assertRaises(FileNotFoundError):
            join.verify("all", self.root)
        for p in ("gamecube", "wii", "ps2"):
            self.write(f"{p}/check.json", {"skipped": True})
            self.review(p, [{"site": "0x10", "result": "conditional", "evidence": f"{p}/check.json"}])
        total = join.verify("all", self.root)["totals"]
        self.assertEqual((total["sites"], total["in_image"], total["conditional"]), (4, 1, 3))

    def test_bad_rows(self):
        no_target = {k: v for k, v in self.site.items() if k != "target"}
        rows = [[], [self.site, dict(self.site, site="0x0010")], [dict(self.site, site="0x11")],
                [dict(self.site, site=16)], [dict(self.site, result="unknown")],
                [dict(self.site, target="0x21")], [dict(self.site, target="0x100000000")]]
        rows += [[dict(no_target, result=k)] for k in join.TARGETED]
        rows += [[dict(self.site, result=k)] for k in ("conditional", "scratch", "caller")]
        for case in rows:
            with self.subTest(rows=case), self.assertRaises(ValueError):
                self.review("xbox", case)
                join.verify("xbox", self.root)

    def test_missing_or_external_evidence(self):
        (self.root / "link").symlink_to(self.finish / "checks.json")
        for name in ("xbox/missing", "../finish/checks.json", str(self.root / "xbox/check.json"),
                     "link", "xbox", ""):
            with self.subTest(name=name), self.assertRaises((ValueError, FileNotFoundError)):
                self.review("xbox", [dict(self.site, evidence=name)])
                join.verify("xbox", self.root)

    def test_inconsistent_identity(self):
        for path, payload in (("xbox/xbox.json", self.manifest),
                              ("xbox/review.json", {"sites": [self.site], "platform": "xbox",
                                                    "sha256": self.pins["xbox"]["image"]})):
            for patch in ({"platform": "ps2"}, {"sha256": "a" * 64}):
                with self.subTest(path=path, patch=patch), self.assertRaises(ValueError):
                    self.write(path, {**payload, **patch})
                    join.verify("xbox", self.root)
                self.write(path, payload)


if __name__ == "__main__":
    unittest.main()
