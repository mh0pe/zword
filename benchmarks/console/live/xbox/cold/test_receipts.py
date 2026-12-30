"""Offline consistency checks for the paired CPU tests. No game files needed."""
import hashlib
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
IMAGE = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
BLACK = hashlib.sha256(bytes([0,0,0,255])*640*480).hexdigest()

def records():
    for name in ("receipt","vulkan","media"):
        path=HERE/(name+".json")
        if name=="media" and not path.exists():
            continue
        yield name,json.loads(path.read_text())

class Receipts(unittest.TestCase):
    def test_boundaries(self):
        for name,r in records():
            self.assertEqual(r["sha256"],IMAGE)
            self.assertIs(r["release_unchanged"],True)
            self.assertIs(r["gameplay"],False)
            self.assertEqual(r["entry"],"0x1dd010")
            self.assertGreater(r["generated_steps"],23000000)
            self.assertGreater(r["unicorn_steps"],23000000)
            if name=="receipt":
                self.assertEqual((r["stop_pc"],r["packets_submitted"],r["packets_consumed"]),
                                 ("0x10acac",316,315))
                self.assertEqual((r["interrupts"],r["deferred_callbacks"]),(23,23))
            else:
                self.assertEqual(r["stop_pc"],"0x10ab50")
                self.assertGreater(r["interrupts"],0)
                self.assertTrue(r["scanouts"])
                for index,frame in enumerate(r["scanouts"],1):
                    self.assertEqual(frame["index"],index)
                    self.assertLessEqual(frame["nonblack"],640*480)
                    self.assertGreaterEqual(frame["nonblack"],0)
                    if frame["nonblack"]==0:
                        self.assertEqual(frame["unlike_first_pixel"],0)
                        self.assertEqual(frame["rgba_sha256"],BLACK)
    def test_media(self):
        r=json.loads((HERE/"media.json").read_text())
        self.assertEqual((r["clock"],r["transfers"],r["services"]),("event",152220,31300))
        self.assertEqual(len(r["media"]),6)
        self.assertEqual([f["nonblack"] for f in r["scanouts"]],[0,1092])
        self.assertEqual(r["scanouts"][1]["rgba_sha256"],
                         "fcaa5f052f39555df06ef9d5a0d7a88dc4a0b72821ac93f4935d7ad2dbf4119f")
        t=json.loads((HERE/"timing.json").read_text())
        self.assertFalse(t["accepted"])
        for name in ("ordered_transfers","ordered_services"):
            edits=t[name]["edits"]
            self.assertTrue(all(e["full_match"] for e in edits))
            self.assertEqual([(e["action"],e["count"]//e["period"]) for e in edits],
                             [("delete",58),("insert",1)])

    def test_transfers(self):
        selector=None
        for name,r in records():
            s={tuple(pair) for pair in r["selector_pairs"]}
            if selector is None:
                selector=s
            self.assertEqual(s,selector)
            self.assertEqual(len(s),32)
            self.assertEqual(r["default_controls"],2)
            self.assertGreaterEqual(r["transfers"],len(r["cold_pairs"]))
            self.assertEqual(len(r["cold_pairs"]),len(set(map(tuple,r["cold_pairs"]))))
            for pair in r["cold_pairs"]+r["selector_pairs"]:
                self.assertTrue(all(0x11000<=int(v,16)<0x1de000 for v in pair))
            for key in ("ordered_records_sha256","ordered_transfers_sha256"):
                self.assertEqual(len(bytes.fromhex(r[key])),32)

if __name__=="__main__":
    unittest.main()
