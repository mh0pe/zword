"""Offline checks for the cold-boot evidence gates."""
from pathlib import Path
import tempfile
import json
import math
import unittest

from compare import read_log, compare
from run import host_header


class TestBoot(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        lines = ["main 68640 steps 400", r"path fffffffd 40 60 D:\Neverball\map-easy\easy.sol"]
        for i in range(1,8):
            mode = "211474" if i<3 else "211390"
            lines.extend([f"scanout {i} 148c000 10 20 {i:064x}",
                          f"frame {i} state {mode} guest {i-1} ball 8b9ed0",
                          f"sample {i} {mode} {i/60} 1 8b9ed0 {i} 0 0 0 0 0"])
            if i<=6:
                lines.extend([f"key {i} {[40,82,80][(i-1)//2]} {i%2}", f"queued {i} 1"])
        lines.extend(["DMA 0 0 0 11b1000 11b1000 0 600800",
                      "stop 10ab50 steps 10500 services 100 rc 1 depth 1 fault 0"])
        self.log = "\n".join(lines)+"\n"
        for name in ("a","b"):
            (self.work/(name+".log")).write_text(self.log)
            (self.work/(name+".edges")).write_bytes(b"4ca81 4e930\n")

    def test_gameplay(self):
        result = compare(self.work,"a","b","test","test")
        self.assertEqual(result["play_frames"],5)

    def test_visible_failure(self):
        (self.work/"b.log").write_text(self.log.replace("10 20","10 21"))
        with self.assertRaisesRegex(ValueError, "trace mismatch"):
            compare(self.work,"a","b","test","test")
        r = compare(self.work,"a","b","test","test",True)
        self.assertFalse(r["exact_channels"])
        self.assertEqual(r["differences"]["scanout"]["frames"],list(range(1,8)))

    def test_mismatch(self):
        (self.work/"b.edges").write_bytes(b"4ca81 4e934\n")
        with self.assertRaisesRegex(ValueError,"transfers"):
            compare(self.work,"a","b","test","test")

    def test_negative(self):
        for key, val in [("rc 1","rc -1"),("fault 0","fault 1"),("queued 4 1","queued 4 0"),
                         ("10 20","0 0"),("211390","211474"),("600800","0")]:
            p = self.work/"bad.log"
            p.write_text(self.log.replace(key,val))
            with self.assertRaises(ValueError):
                read_log(p)

    def test_descriptors(self):
        header = "ZXBlock blocks[128];\nstatic inline int zx_memory(){i<128 i<128 i<128 i==128\n}\nother[128]"
        out = host_header(header)
        self.assertEqual(out.count("4096"),5)
        self.assertIn("other[128]",out)
        with self.assertRaises(ValueError):
            host_header(out)


class PlayReceipt(unittest.TestCase):
    def test_evidence(self):
        here = Path(__file__).resolve().parent
        prior = json.loads((here.parent/"media.json").read_bytes())
        results = sorted(here.glob("play*.json"))
        self.assertEqual({p.name for p in results},{"play.json","play-expanded.json"})
        for path in results:
            row = json.loads(path.read_bytes())
            self.assertEqual(row["sha256"],prior["sha256"])
            self.assertEqual(row["entry"],prior["entry"])
            self.assertEqual(row["indirect_transfers"],253915 if row["expanded"] else 181753)
            self.assertFalse(row["exact_channels"])
            diff = row["differences"]
            self.assertEqual(diff["scanout"]["frames"],list(range(24,31)))
            self.assertEqual(diff["sample"]["frames"],list(range(25,31)))
            self.assertEqual(diff["sample"]["max_abs_xyz_velocity"][:3],[0,0,0])
            self.assertTrue(diff["call"]["single_reference_insertion"])
            self.assertEqual(row["reference_services"],row["services"]+1)
            self.assertEqual(len(row["additional_pairs"]),6)
            self.assertEqual(row["unbound_sites_checked"],129)
            self.assertEqual(row["unbound_sites_hit"],0)
            self.assertGreater(row["physics_calls"],0)
            self.assertEqual(row["states"][0]["state"],"0x211474")
            self.assertEqual(row["states"][-1]["state"],"0x211390")
            self.assertEqual(row["play_frames"],15)
            self.assertEqual(row["frames"]-row["states"][-1]["first_frame"]+1,15)
            self.assertGreater(row["end_seconds"],row["start_seconds"])
            self.assertGreater(row["distinct_images"],2)
            self.assertGreater(row["distinct_xz"],2)
            self.assertGreater(math.dist(row["start_xyz"][::2],row["end_xyz"][::2]),0)
            self.assertEqual(len(row["ordered_edges_sha256"]),64)
            for item in row["additional_pairs"]:
                self.assertGreater(item["visits"],0)
                for k in ("pc","destination"):
                    self.assertIn(int(item[k],0),range(0x11000,0x1de000))


if __name__ == "__main__":
    unittest.main()
