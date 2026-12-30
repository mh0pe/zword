"""Reject unrelated NVIDIA probes, missing frames, and CPU fallbacks."""
import unittest
from verify_gpu import check_frames, renderer

GOOD = ("NV2A EGL device 0 selected\n"
        "HARDWARE NVIDIA Corporation | NVIDIA L4/PCIe/SSE2 | 3.3.0 NVIDIA 580.82.07\n")


class Hardware(unittest.TestCase):
    def test_device(self):
        self.assertEqual(renderer(GOOD)["renderer"], "NVIDIA L4/PCIe/SSE2")
        for invalid in [GOOD.splitlines()[1], GOOD.splitlines()[0], GOOD * 2,
                        GOOD.replace("HARDWARE ", "wine:trace: "),
                        GOOD.replace("L4", "llvmpipe"),
                        GOOD.replace("NVIDIA Corporation", "Mesa")]:
            with self.subTest(log=invalid), self.assertRaises(ValueError):
                renderer(invalid)

    def test_contiguous(self):
        active = dict(first_frame=7, last_frame=10)
        scans = ["SCANOUT 7 1 2", "SCANOUT 8 2 3", "SCANOUT 9 3 4"]
        rows = "\n".join(scans)
        self.assertEqual(check_frames(rows, active)["count"], 3)
        for invalid in (rows.replace(scans[1], ""), rows + "\n" + scans[1],
                        rows.replace("2 3", "0 3"), rows.replace("2 3", "2 0"),
                        rows.replace("2 3", "2 307201")):
            with self.subTest(log=invalid), self.assertRaises(ValueError):
                check_frames(invalid, active)


if __name__ == "__main__":
    unittest.main()
