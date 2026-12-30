"""Regress the pinned PS2 receipts without the private game or emulator."""
from collections import Counter
import csv
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
CONSOLE = HERE.parents[1]


def get(path):
    return json.loads(path.read_bytes())


class Guards(unittest.TestCase):
    def test_source(self):
        evidence = get(HERE/"source_mode.json")
        self.assertEqual((evidence["files"], evidence["application_units"]), (48, 18))
        self.assertEqual(evidence["references"],
                         [["source/framework/texture.cpp",494,"stbi_load_from_memory"]])
        self.assertFalse(evidence["stdio_callbacks_linked"])

    def test_sites(self):
        prior = get(CONSOLE/"next/checks.json")["ps2"]
        proof = get(HERE/"audit.json")
        self.assertEqual(set(proof["sites"]),set(prior["all_missing_pcs"]))
        self.assertEqual(proof["added_edges"],0)
        self.assertEqual(proof["references"]["incoming"],[])
        self.assertEqual(proof["references"]["gp_references"],[])
        self.assertEqual(proof["counts"],dict(memory_reader_disabled=43, caller_supplied=2,
                                              initially_unregistered=2, empty_exit_list=1))
        self.assertEqual(Counter(r["classification"] for r in proof["sites"].values()),proof["counts"])
        with (CONSOLE/"gaps/ps2/sites.csv").open() as fp:
            base = {row["site"]:row for row in csv.DictReader(fp)}
        self.assertEqual(set(base),set(proof["sites"]))
        for pc,old in base.items():
            current = proof["sites"][pc]
            self.assertEqual(old["classification"],current["classification"])
            self.assertEqual(old["callback"],current["operand"])
            if old["classification"]=="caller_supplied":
                self.assertEqual((current["argument"],current["slot"]),("a0[0:12]","sp+16"))
            else:
                self.assertEqual(current["bypass"],old["observed_successor"])
                self.assertEqual(current["guard"],old["guard"])
                self.assertGreater(current["generated_steps"],0)
                on,off = current["cfg_counts"]
                self.assertGreater(on,off)

    def test_gameplay(self):
        evidence = get(HERE/"play.json")
        prior = get(CONSOLE/"next/ps2/evidence.json")
        self.assertEqual(evidence["elf_sha256"],get(HERE/"audit.json")["sha256"])
        self.assertEqual(evidence["guest_so_sha256"],prior["guest_so_sha256"])
        self.assertEqual(evidence["gap_sites"],dict(checked=48,hit=[]))
        for mode in ("idle","attack"):
            result = evidence[mode]
            self.assertEqual(result["observations"], {
                "0x102610":29,"0x1063e8":88,"0x109548":89,"0x122b50":779,"0x125140":1})
            self.assertEqual(result["player_samples"],104)
            self.assertEqual(result["play_sha256"],result["generated_sha256"])
            self.assertEqual(result["text_checks"],{"play":780,"generated":780})
            self.assertEqual(len(result["frames"]),4)
            for f in result["frames"].values():
                self.assertEqual(f["play"]["sha256"],f["generated"]["sha256"])
            self.assertEqual(result["pair_set_sha256"],prior[mode]["pair_set_sha256"])
            self.assertEqual(result["transfers"]["generated"],
                             sum(n for _,_,n,_ in result["generated_pairs"]))
            self.assertEqual(len(result["generated_pairs"]),len(prior[mode]["generated_pairs"])+14)
            for a,b,n,target in result["generated_pairs"]:
                self.assertEqual(n,target,(a,b))


if __name__=="__main__":
    unittest.main()
