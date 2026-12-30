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
        self.assertEqual(counts["in_image"], 3)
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
        self.assertEqual(len(expected),10)
        self.assertEqual(len({s for s,t,k in actual}),7)
        self.assertEqual(read("trials.json")["xid"]["queue_after"],0)
        self.assertEqual([r["backing"] for r in read("trials.json")["jpeg"]],[False]*4)
        graph = read("graph.json")
        self.assertEqual(graph["gaps"],{})
        self.assertEqual((graph["sites"],graph["bound"],graph["remaining"]),(1510,1350,160))
        self.assertEqual(graph["differential"]["recorded_pairs"],2847)
        self.assertEqual(graph["differential"]["controlled_sites"],1510)
        self.assertEqual(graph["sha256"],read("imports.json")["sha256"])
        self.assertEqual(graph["sha256"],read("xbox.json")["sha256"])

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
