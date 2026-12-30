"""Fast receipt and PPC branch-decoder regressions without guest assets."""
import unittest
import json
from collections import Counter
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))

from extend import LIVE, controls, digest, load
from flow import prove_input, successors


class Extended(unittest.TestCase):
    def test_branch(self):
        def succ(word):
            return tuple(successors(0x1000,word,{0x1000:{0x1400}}))
        self.assertEqual(succ(0x48000010),(0x1010,))
        self.assertEqual(succ(0x4bfffffd),(0xffc,0x1004))
        self.assertEqual(succ(0x4182fffc),(0xffc,0x1004))
        self.assertEqual(succ(0x4280000a),(8,))
        self.assertEqual(succ(0x4e800421),(0x1400,0x1004))
        self.assertEqual(succ(0x4e800420),(0x1400,))
        self.assertEqual(succ(0x4e800020),(0x1400,))
        self.assertEqual(succ(0x4c000064),(0x1400,))
        self.assertEqual(succ(0x60000000),(0x1004,))

    def test_guard(self):
        g=0x800185e0
        words = {g-12:0x813f0c18,g-8:0x93bf0c14,g-4:0x2c090000,g:0x41820020}
        def verify(w):
            return prove_input(w,"gamecube",0x800185f4,"audio-setup",g)
        self.assertEqual(verify(words)["skip"],"0x80018600")
        self.assertEqual(verify(words | {g:0x41a20020}),verify(words))
        for pc,v in ((g,0x40820020),(g-4,0x2c080000),(g-4,0x2c090001),
                     (g-12,0x813f0c14),(g-8,0x93bf0c18)):
            with self.assertRaises(ValueError):
                verify(words | {pc:v})

    def test_receipts(self):
        pair = []
        self.assertEqual(len(controls()),796)
        for k,n,m in (("gamecube",24,4),("wii",34,16)):
            f = LIVE/k
            ext,flow = load(f/"extended.json"),load(f/"flow.json")
            self.assertEqual(ext["sha256"],flow["sha256"])
            self.assertEqual(ext["controls_sha256"],digest(json.dumps(controls()).encode()))
            self.assertEqual(ext["frames"],len(controls()))
            self.assertEqual(ext["additional_edges"],[])
            self.assertEqual(ext["platform"],k)
            self.assertEqual(ext["unicorn_transfers"],57519 if k=="gamecube" else 57564)
            self.assertEqual(ext["cell_changes"],79)
            self.assertEqual(ext["positions"],170)
            categories = Counter(item["producer"] for item in flow["sites"].values() if item["sync"])
            common = {"audio-setup":1,"png-abi":11,"exit-list":3,"listener-table":2}
            self.assertEqual(categories,common | ({"sda":3} if k=="gamecube" else {"ipc-request":1}))
            self.assertGreater(ext["steps"],1_300_000_000)
            self.assertGreater(ext["positions"],15)
            self.assertGreater(ext["unique_images"],38)
            self.assertEqual(set(ext["sites"]),set(flow["sites"]))
            self.assertEqual(len(flow["sites"]),n)
            expected = (["0x80007d44","0x800098a0","0x8007d190"] if k=="gamecube"
                        else ["0x80098af4"])
            self.assertEqual(flow["other_unbound_ctr"],expected)
            for pc,r in flow["sites"].items():
                self.assertEqual(ext["sites"][pc]["executions"],0)
                self.assertEqual(set(r["guards"]),set(ext["sites"][pc]["guards"]))
                self.assertEqual(r["model"],"producer-cut" if r["sync"] else "no-sync-path")
                if r["sync"]:
                    self.assertIsNone(r["bypass"])
                    self.assertEqual(next(iter(r["guards"].values()))[0],r["operand"]["skip"])
                    self.assertIn(r["operand"]["cr"],[0,7])
            self.assertEqual(sum(not r["sync"] for r in flow["sites"].values()),m)
            pair.append(ext["cells_sha256"])
        self.assertEqual(*pair)


if __name__ == "__main__":
    unittest.main()
