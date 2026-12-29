"""Check published counts and receipts offline, without any game files."""
from pathlib import Path
import csv
import json
import unittest


HERE = Path(__file__).resolve().parent


def read(path):
    return json.loads((HERE/path).read_text())


class Results(unittest.TestCase):
    def test_census(self):
        with (HERE/"sites.csv").open() as fp:
            rows = list(csv.DictReader(fp))
        checks = read("checks.json")
        old = read("../gaps/checks.json")
        self.assertEqual(len(rows), len({(r["platform"],r["site"]) for r in rows}))
        self.assertEqual(len(rows), 2086)
        for k,check in checks.items():
            cohort = [r for r in rows if r["platform"]==k]
            targets = {r["site"] for r in cohort if r["recorded_targets"]}
            old_open = set(old[k]["all_missing_pcs"])
            self.assertEqual(len(cohort), check["sites"])
            self.assertEqual(len(targets), check["covered_sites"])
            self.assertEqual(len(targets & old_open), check["prior_open_recovered"])
            self.assertEqual(old_open-targets, set(check["all_missing_pcs"]))
            self.assertEqual(check["added_open"], 0)
            self.assertEqual(sum(len(r["recorded_targets"].split()) for r in cohort), check["pairs"])
            self.assertEqual(check["paired_operand_checks"], check["pairs"])
            self.assertEqual(check["differential"]["controlled_sites"], check["sites"])
            self.assertEqual(check["differential"]["recorded_pairs"], check["pairs"])
            self.assertEqual(check["service_log_sha256"], old[k]["service_log_sha256"])
        for key,value in dict(pairs=3533, nodes=712007, prior_open_recovered=209, added_sites=10,
                              prior_still_open=549, roots=6376, prior_open_remaining=525).items():
            self.assertEqual(sum(r[key] for r in checks.values()),value)
        self.assertEqual(sum(r["service_exits"]["0"] for r in checks.values()),4295)
        self.assertEqual(sum(r["passed"] for r in read("source-checks.json").values()),326328)

    def test_play(self):
        for k in ("wii","gamecube"):
            r = read(f"nintendo/{k}-checks.json")
            self.assertEqual(r["states_verified"],38)
            self.assertEqual(r["xfb_verified"],38)
        for mode in ("idle","attack"):
            r = read("ps2/evidence.json")[mode]
            self.assertEqual(r["player_samples"],104)
            self.assertEqual(r["play_sha256"],r["generated_sha256"])
            self.assertEqual(len(r["frames"]),4)
            for frame in r["frames"].values():
                self.assertEqual(frame["play"]["sha256"],frame["generated"]["sha256"])
        base, tuned = (read("xbox/"+name+".json") for name in ("play","tuned"))
        self.assertEqual([r["axis"] for r in base["results"]],[0,24575,-24576])
        for left,right in zip(base["results"],tuned["results"],strict=True):
            for key in ("loop_seconds","run_seconds"):
                del left[key],right[key]
            self.assertEqual(left,right)
            self.assertEqual(left["bit_exact_samples"],31)
            self.assertEqual(left["dma"]["dma_verified"],31)
        renderer=read("xbox/render.json")
        self.assertEqual(renderer["checked_stages"],246)
        self.assertEqual(len(renderer["frames"]),15)


if __name__ == "__main__":
    unittest.main()
