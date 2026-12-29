"""Check the actual patched texture parser and measurement boundary conditions."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from verify import ARCHIVE, BASE, HERE, OLD, spans, timing
from receipt import IMAGE, digest


class RenderTest(unittest.TestCase):
    def test_payloads(self):
        original = BASE.parents[1] / "closure/video/nv2a_display.c"
        adapter = subprocess.check_output(["patch", "--batch", "--silent", "--fuzz=0",
                                           "-o", "-", original, HERE / "display.patch"], text=True)
        fragment = adapter[adapter.index("  while (cursor < 65534)"):adapter.index("  if (found)")]
        program = """
#include <assert.h>
static unsigned cursor, texture_words, extra_words, texfmt[4], texaddr[4];
static int next_draw(const unsigned *buf) {
  int found = 0;
""" + fragment + """
  return found;
}
int main(void) {
    static const unsigned words[65536] = {
        (2u << 18) | 0x1bc0, 0x80010000, 0x771062a,
        (1u << 18) | 0x17fc, 4,
        (2u << 18) | 0x40001bc0, 0x80020000, 0x80030000,
        (1u << 18) | 0x17fc, 4,
        0u
    };
    assert(next_draw(words) && cursor == 5);
    assert(texaddr[3] == 0x80010000 && texfmt[3] == 0x771062a);
    assert(next_draw(words) && cursor == 10);
    assert(texaddr[3] == 0x80030000 && texfmt[3] == 0x771062a);
    assert(texture_words == 4 && extra_words == 2 && !next_draw(words));
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "parser"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Werror", "-x", "c", "-o", path, "-"],
                           input=program, text=True, check=True)
            subprocess.run([path], check=True)

    def test_separate_attempts(self):
        rows = [dict(state="0x211390", drawn="1", xid_present="True",
                     bx="1", bz="-1", frames=str(i), state_time=str(t))
                for i, t in enumerate([0, 1, 2, 0, 1, 2, 3, 4])]
        rows[5]["state"] = "0x211474"
        self.assertEqual([len(g) for g in spans(rows)], [3, 2, 2])
        with self.assertRaises(ValueError):
            timing(10, 0, 4)

    def test_receipts(self):
        for file in ("qb0.json", "qc0.json", "clock.json"):
            r = json.loads((HERE / file).read_text())
            self.assertEqual(r["xbe_sha256_before_after"], [IMAGE, IMAGE])
            self.assertEqual(r["archive_sha256"], ARCHIVE if file == "clock.json" else OLD)
            self.assertEqual(r["profile_sha256"], digest(BASE / "settings.ini"))
            self.assertEqual(len(set(t["digest"] for t in r["screen_samples"])),
                             r["distinct_play_screen_hashes"])
            if file == "clock.json":
                self.assertGreater(r["coin_counter"]["last"], r["coin_counter"]["first"])
                self.assertEqual(r["packets"]["unmatched_begin"], 0)
                self.assertGreater(r["uploads"]["unit3"], 0)
            self.assertEqual(r["timer_hz"], 733333333 if file == "clock.json" else 83333333)
            self.assertGreater(r["nonblack_pixel_range"][0], 0)
            self.assertGreaterEqual(r["distinct_play_screen_hashes"], 3)
            self.assertGreaterEqual(len({tuple(t["position"]) for t in r["screen_samples"]}), 2)


if __name__ == "__main__":
    unittest.main()
