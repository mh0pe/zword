"""Offline checks for linked-provider exclusions."""
import json
from collections import Counter
import unittest
from release_sdl import HERE, contiguous, Program


def read(name):
    return json.loads((HERE/(name+".json")).read_bytes())


class Linked(unittest.TestCase):
    def test_inventory(self):
        data, earlier, reach = read("release_sdl"), read("vacant"), read("roots")
        self.assertEqual(data["sha256"], earlier["sha256"])
        self.assertEqual(data["instructions"], 410813)
        expected = {pc:r["via"] for pc,r in earlier["sites"].items()
                    if pc not in reach["widened"]["absent"]}
        self.assertEqual(len(expected),82)
        self.assertEqual({pc:r["via"] for pc,r in data["sites"].items()},expected)
        self.assertFalse(any("target" in r for r in data["sites"].values()))

    def test_video(self):
        data = read("release_sdl")
        video = data["video"]
        fields = read("vacant")["sites"]
        self.assertEqual((video["seeds"],video["states"]),(127,1753))
        expected = {pc for pc,r in data["sites"].items() if r["via"]=="SDL video"}
        self.assertEqual(set(video["verified_loads"]), expected)
        self.assertEqual(len(expected),45)
        offsets = {fields[pc]["offset"] for pc in expected}
        self.assertEqual(len(offsets),28)
        self.assertFalse(offsets.intersection(video["methods"]))
        self.assertFalse(offsets.intersection(video["changes"].values()))
        self.assertEqual(set(video["methods"]),set(map(hex,(4,8,0x20,0x24,0x88,0x8c,0x90,0xe8,0x3e0))))
        self.assertEqual(set(video["changes"].values()), {"0x0","0x88","0x8c","0x90"})

    def test_mouse(self):
        data, fields = read("release_sdl"), read("vacant")["sites"]
        mouse = data["mouse"]
        self.assertEqual((mouse["seeds"],mouse["states"]),(13,231))
        self.assertEqual(len(mouse["changes"]),7)
        slots = [int(fields[k]["address"],0)-0x274fd4 for k,r in data["sites"].items()
                 if r["via"]=="SDL mouse"]
        self.assertEqual((len(slots),len(set(slots))),(19,6))
        self.assertTrue(min(int(v,0) for v in mouse["changes"].values())>=max(slots)+4)

    def test_overlapping_bytes(self):
        slots = contiguous(read("vacant")["sites"])
        for base, words in ((0x276660,64),(0x27565c,64),(0x276260,6)):
            self.assertTrue(all(slots[base+k]==base for k in range(words*4)))
        self.assertNotEqual(slots.get(0x276760),0x276660)
        self.assertEqual(slots[0x274fdf],0x274fdc)
        self.assertEqual(slots[0x274fe0],0x274fe0)

    def test_new_global_store(self):
        sample = object.__new__(Program)
        sample.stores = {int(k,0):[int(v,0) for v in entries]
                         for k,entries in read("release_sdl")["absolute_stores"].items()}
        sample.stores[0x274fdc] = [0x100000]
        with self.assertRaisesRegex(ValueError,"new or missing global writer"):
            sample.globals_check()


if __name__=="__main__":
    unittest.main()
