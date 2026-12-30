"""Check each remaining site against the corresponding release or profile trial."""
import csv
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
import join


def read(name):
    return json.loads((HERE/name).read_bytes())


class Review(unittest.TestCase):
    def test_partition(self):
        counts = join.verify("xbox")["totals"]
        self.assertEqual(counts["sites"], 163)
        self.assertEqual(counts["additional_sites"], 4)
        self.assertEqual(counts["in_image"], 4)
        original = {r["site"]:r for r in csv.DictReader(
            (BENCH/"finish/remaining.csv").read_text().splitlines()) if r["platform"]=="xbox"}
        rows = {r["site"]:r for r in read("review.json")["sites"]}
        self.assertEqual(set(rows), set(original))
        for pc,row in rows.items():
            name = row["evidence"]
            self.assertTrue(name.startswith("xbox/"))
            proof = read(Path(name).name)
            if row["result"] == "kernel":
                self.assertEqual(original[pc]["detail"], proof["sites"][pc]["service"])
                self.assertEqual(row["target"], proof["sites"][pc]["target"])
            elif row["result"] == "conditional":
                self.assertIn(pc, proof)
            else:
                self.assertIn((pc,row["target"]), [(r["pc"],r["target"]) for r in proof])
        self.assertEqual(len(read("providers.json")),128)
        self.assertEqual(set(read("guards.json")), {"0x1dd211","0x11bc12"})
        for site,guard in read("guards.json").items():
            self.assertNotIn(site,guard["path"])
            self.assertTrue(guard["path"])
            self.assertNotIn(guard["stop"],guard["path"])

    def test_release_paths(self):
        events = read("observations.json")
        expected = {(int(r["pc"],0),int(r["target"],0),r["kind"]) for r in events}
        actual = {(r["site"],r["target"],r["kind"]) for r in read("xbox.json")["edges"]}
        self.assertEqual(actual,expected)
        self.assertEqual(len(expected),13)
        self.assertEqual(len({s for s,t,k in actual}),8)
        self.assertEqual(read("trials.json")["xid"]["queue_after"],0)
        self.assertEqual([r["backing"] for r in read("trials.json")["jpeg"]],[False]*4)
        graph = read("graph.json")
        self.assertEqual(graph["gaps"],{})
        self.assertEqual((graph["sites"],graph["bound"],graph["remaining"]),(1510,1351,159))
        self.assertEqual(graph["differential"]["recorded_pairs"],2850)
        self.assertEqual(graph["differential"]["controlled_sites"],1510)
        self.assertEqual(graph["sha256"],read("imports.json")["sha256"])
        self.assertEqual(graph["sha256"],read("xbox.json")["sha256"])

    def test_provider_lifetimes(self):
        providers = read("providers.json")
        vacant = read("vacant.json")
        life = read("lifetime.json")
        self.assertEqual(life["sha256"], read("xbox.json")["sha256"])
        self.assertEqual(len(life["sites"]), 38)
        self.assertFalse(life["sites"].keys() & vacant["sites"].keys())
        self.assertEqual(life["sites"].keys() | vacant["sites"].keys(),
                         providers.keys() | read("guards.json").keys())
        self.assertEqual(life["tests"]["jpeg"], read("trials.json")["jpeg"])
        self.assertEqual(life["sites"]["0x11bc12"]["checks"], 35)
        self.assertEqual(life["sites"]["0x1837c7"]["checks"], 4)
        for pc, trial in life["sites"].items():
            if pc in providers:
                self.assertEqual(trial["via"], providers[pc]["via"])
            self.assertNotIn("target", trial)
            if "path" in trial:
                self.assertGreater(len(trial["path"]), 2)
                self.assertNotIn(pc, trial["path"])
            else:
                self.assertEqual(trial["via"], "JPEG backing store")
                self.assertEqual(trial["outcomes"], ["resident", "error unwind"])
        writer = read("flush.json")
        self.assertEqual(writer, [r for r in read("observations.json") if r["pc"]=="0xeb88e"])
        self.assertEqual({(r["target"], r["kind"]) for r in writer},
                         {(p, "jump") for p in ("0x399d0", "0xe23e0", "0xeb8a0")})
        self.assertEqual(life["sites"]["0xeb88e"]["path"][-1], "0xeb890")

    def test_combined_reachability(self):
        walks = read("roots.json")
        self.assertEqual(walks["sha256"], read("graph.json")["sha256"])
        self.assertEqual(walks["modules"]["xbox"]["nodes"], read("graph.json")["nodes"])
        self.assertEqual(walks["executed"], 64899)
        self.assertEqual(walks["stops"]["unbound"], 129)
        before = set(r["site"] for r in read("review.json")["sites"] if r["result"]=="conditional")
        count = 0
        for scenario in ("entry","linked","widened"):
            report = walks[scenario]
            self.assertGreater(report["reached"], count)
            count = report["reached"]
            self.assertTrue(set(report["absent"]) <= before)
            before = set(report["absent"])
        self.assertEqual(len(before), 10)
        self.assertEqual(set(read("lifetime.json")["tests"]["font_modules"]),
                         {"autofitter","truetype","raster1","sfnt","smooth","smooth-lcd","smooth-lcdv"})

    def test_paths(self):
        data = read("paths.json")
        self.assertEqual(len(data["audio"]),5)
        self.assertEqual({r["output_bytes"] for r in data["audio"]},{8,16,32})
        self.assertEqual(set(data["drives"]),{"0x0","0x10","0x2000019"})
        for mask,info in data["drives"].items():
            self.assertEqual(info["queries"],int(mask,0).bit_count()+1)

    def test_services(self):
        data = read("imports.json")
        self.assertEqual((data["profile_calls"],data["exports"]),(30,13))
        self.assertEqual((data["fallbacks"],data["rejected"]),(90,120))
        self.assertEqual(len(data["sites"]),30)


if __name__=="__main__":
    unittest.main()
