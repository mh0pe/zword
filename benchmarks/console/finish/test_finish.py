"""Cross-check release identity, transfer sets, trace receipts and timed replay."""
import io
import json
from pathlib import Path
from statistics import median
import os
import sys
import unittest

import inventory

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "bindings"
sys.path.insert(0,str(PRIOR))
from verify_results import ledger, pairs, CALLS


def read(path):
    return json.loads((HERE/path).read_bytes())


LIVE = Path(os.environ["ZWORD_FINISH_RUN"]) if "ZWORD_FINISH_RUN" in os.environ else None


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old = ledger(PRIOR)
        cls.sites = ledger(HERE)
        cls.checks = read("counts.json")
        cls.before = read(PRIOR/"checks.json")

    def test_unions(self):
        for k, rows in self.sites.items():
            before = self.old[k]
            self.assertLessEqual(before.keys(), rows.keys())
            old = self.before[k]
            report = self.checks[k]
            self.assertEqual(report["image"],old["image"])
            added = set()
            groups = {"gamecube":["ppc"], "wii":["ppc"], "ps2":[],
                      "xbox":["low","high","driver","audio"]}
            for group in groups[k]:
                manifest = read(f"{group}/{k}.json")
                self.assertEqual(manifest["sha256"],old["image"])
                self.assertEqual((manifest["version"],manifest["platform"]),(1,k))
                edges = {(e["site"],e["target"],e["kind"]) for e in manifest["edges"]}
                self.assertEqual(len(edges),len(manifest["edges"]))
                if k=="xbox":
                    obs = read(f"{group}/observations.json")
                    self.assertEqual(edges,{(int(r["pc"],0),int(r["target"],0),r["kind"]) for r in obs})
                else:
                    self.assertEqual(edges,set())
                for a,b,kind in edges:
                    self.assertEqual(kind,"call" if rows[a]["instruction"] in CALLS else "jump")
                    self.assertIn(group+"_finish",rows[a]["sources"])
                    added.add((a,b))
            self.assertEqual(pairs(rows), pairs(before)|added)
            self.assertEqual(len(pairs(rows)),report["pairs"])
            self.assertEqual(len(rows),report["sites"])
            missing = {a for a,r in rows.items() if not r["targets"]}
            self.assertEqual(len(rows)-len(missing),report["covered_sites"])
            self.assertEqual(len(pairs(rows)-pairs(before)),report["added_pairs"])
            self.assertEqual(report["prior_open_recovered"],sum(
                not r["targets"] and a not in missing for a,r in before.items()))
            self.assertEqual(len(rows.keys()-before.keys()),report["added_sites"])

    def test_live_profile(self):
        reports = read(LIVE/"report/checks.json" if LIVE else "checks.json")
        for k, rows in self.sites.items():
            report, old = reports[k], self.before[k]
            for key in ("image","covered_sites","sites","pairs","added_pairs","added_sites","prior_open_recovered"):
                self.assertEqual(report[key],self.checks[k][key])
            missing = sorted(a for a,r in rows.items() if not r["targets"])
            self.assertEqual(report["all_missing_pcs"],list(map(hex,missing)))
            self.assertEqual(report["retracted_pairs"],0)
            self.assertEqual(report["service_log_sha256"],old["service_log_sha256"])
            self.assertEqual(report["service_exits"],old["service_exits"])
            diff = report["differential"]
            self.assertEqual(diff["controlled_sites"],len(rows))
            self.assertEqual(diff["recorded_pairs"],len(pairs(rows)))
            late = read(LIVE/"late.json" if LIVE else "late.json")[k]
            self.assertEqual((late["failures"],late["all_sites_tested"]),(0,len(rows)))

    def test_remaining(self):
        generated = io.StringIO()
        inventory.write(generated)
        self.assertEqual((HERE/"remaining.csv").read_text(),generated.getvalue())
        rows = list(inventory.rows(HERE/"remaining.csv"))
        self.assertEqual(sum(v["sites"]-v["covered_sites"] for v in self.checks.values()),len(rows))
        self.assertFalse([r for r in rows if r["disposition"]=="unverified"])
        self.assertEqual(sum(r["disposition"]=="scratch_only" for r in rows),9)
        self.assertEqual({r["site"] for r in rows if r["disposition"]=="kernel"},
                         set(read(PRIOR/"imports/receipt.json")["imports"]))

    def test_replay(self):
        old = read(PRIOR/"replay/play.json")
        def normalized(data):
            return [{k:v for k,v in row.items() if k not in ("loop_seconds","run_seconds")}
                    for row in data["results"]]
        paths = (LIVE/"play.json",LIVE/"tuning/tuned.json") if LIVE else ("play.json","tuned.json")
        for path in paths:
            result = read(path)
            for k in ("image","device","level","pre_enumerated"):
                self.assertEqual(old[k],result[k])
            self.assertEqual(normalized(result),normalized(old))
            for row in result["results"]:
                self.assertEqual((row["bit_exact_samples"],row["dma"]["dma_verified"]),(31,31))
        stats = read(LIVE/"tuning/performance.json" if LIVE else "performance.json")
        for k, cols in stats["medians"].items():
            for mode in ("base","tuned"):
                samples = stats["samples"][mode]
                self.assertEqual(len(samples),3)
                self.assertEqual(cols[mode],median(r[k] for r in samples))

    def test_dolphin_play(self):
        for k in ("gamecube","wii"):
            result = read(f"ppc/{k}-play.json")
            archive = read(HERE.parent/f"next/nintendo/{k}-checks.json")
            self.assertEqual(result["original_sha256"],self.checks[k]["image"])
            for key in ("platform","unmodified_text_sha256","level",
                        "branch_histogram","branch_order_sha256"):
                self.assertEqual(result[key],archive[key],key)
            for key in ("presentations","states_verified","xfb_verified"):
                self.assertEqual(result[key],38,key)
            self.assertGreater(result["unique_xfb_images"],2)
            self.assertEqual(result["branch_order_verified"],87)
            end = result["changes"][-1]
            self.assertGreater(end["filled"],0)
            self.assertGreater(end["errors"],0)
            for row in result["branch_histogram"]:
                self.assertIn(row["target"],self.sites[k][row["site"]]["targets"])

            evidence = read(f"ppc/{k}-fields.json")
            self.assertEqual(evidence["checkpoint_sha256"],result["checkpoint_sha256"])
            checked = {row["site"] for row in evidence["fields"]}
            self.assertEqual(len(checked),evidence["distinct_sites"])
            self.assertEqual(len(checked),12 if k=="gamecube" else 11)
            self.assertTrue(all(row["value"]=="0x0" for row in evidence["fields"]))
            indexed = inventory.index()
            self.assertTrue(all(indexed[k,a][0]=="guard_skipped" for a in checked))

    def test_play_ee(self):
        latest = read("receipt.json")
        prior = read(PRIOR/"ps2/play.json")
        self.assertEqual(latest["elf_sha256"],self.checks["ps2"]["image"])
        self.assertEqual(latest["guest_so_sha256"],prior["guest_so_sha256"])
        self.assertEqual(latest["gap_sites"],dict(checked=48,hit=[]))
        for mode in ("idle","attack"):
            case = latest[mode]
            self.assertEqual(case["player_samples"],104)
            self.assertFalse(case["player_differing_updates"])
            self.assertEqual(case["play_sha256"],case["generated_sha256"])
            self.assertEqual(case["frames"],prior[mode]["frames"])
            self.assertEqual(len(case["frames"]),4)
            for row in case["frames"].values():
                self.assertEqual(row["play"]["sha256"],row["generated"]["sha256"])
            self.assertEqual(case["generated_pairs"],prior[mode]["generated_pairs"])
            for _,_,generated,reference in case["generated_pairs"]:
                self.assertEqual(generated,reference)
            self.assertEqual(case["differing_counts"],[] if mode=="idle" else
                             [["0012abb4","0012adac",5124,5131]])

    def test_console_results(self):
        drive = read("drive-result.json")
        self.assertEqual(drive["sha256"],self.checks["xbox"]["image"])
        self.assertEqual(drive["mount"]+drive["unmount"],drive["identical_guest_pcs"])
        self.assertEqual(drive["identical_guest_pcs"],966)
        self.assertEqual([n for _,n in drive["imports"]],[289,289,67,289,69])
        for k, expected in (("gamecube",2063),("wii",6098)):
            item = read("dolphin-steps.json")[k]
            self.assertEqual(item["sha256"],self.checks[k]["image"])
            self.assertEqual(item["single_steps"],item["historical_visits"]+item["checkpoint_visits"])
            self.assertEqual(item["single_steps"],expected)
        self.assertEqual(read("source-checks.json"),read(PRIOR/"source-checks.json"))


if __name__ == "__main__":
    unittest.main()
