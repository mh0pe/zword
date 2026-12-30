"""Check the saved path witnesses and exercise rejection of bypasses."""
import json
import unittest
from sdl_paths import HERE, backwalk, relative_mode


def read(name):
    return json.loads((HERE/(name+".json")).read_bytes())


class Guards(unittest.TestCase):
    def test_coverage(self):
        data, release = read("sdl_paths"), read("release_sdl")
        self.assertEqual(data["sha256"],release["sha256"])
        rows = data["sites"]
        self.assertEqual(set(rows),set(release["sites"]))
        self.assertEqual(sum(r["invariant"]=="zero" for r in rows.values()),79)
        for row in rows.values():
            self.assertTrue(row["reads"])
            self.assertTrue(row["blocked"])
            self.assertGreater(row["reverse_nodes"],0)
        self.assertEqual(rows["0xfbb31"]["reads"],["0xfbaf0","0xfbb21"])
        self.assertEqual(rows["0x101f5d"]["blocked"],["0x101f52","0x101f59"])

    def test_multi_path(self):
        model = {3:{1},4:{2},5:{3,4,6},6:{5}}
        proof = backwalk(model,5,{(1,3),(2,4)})
        self.assertEqual(proof,dict(blocked=["0x1","0x2"],reverse_nodes=4))
        for cut in ({(1,3)}, {(2,4)}, {(3,1),(4,2)}):
            with self.assertRaisesRegex(ValueError,"alternate path"):
                backwalk(model,5,cut)
        model[5].add(-1)
        with self.assertRaisesRegex(ValueError,"alternate path"):
            backwalk(model,5,{(1,3),(2,4)})

    def test_first_call(self):
        rows = read("sdl_paths")["sites"]
        window = rows["0xf9c3d"]
        self.assertEqual(window["writer"]["blocked"],["0xf9c3d"])
        self.assertEqual(window["blocked"],["0xf76e1"])
        timer = rows["0x147b76"]
        self.assertEqual(timer["blocked"],["0x147aa1","0x147b27"])
        self.assertEqual(timer["writers"]["0x147bb9"]["blocked"],["0x147b76"])
        self.assertEqual(len(timer["writers"]),4)

    def test_relative_mode(self):
        row = read("sdl_paths")["sites"]["0x101e76"]
        self.assertEqual(row["blocked"],["0x101e26","0x101e60"])
        self.assertEqual(row["transitions"],json.loads(json.dumps(relative_mode())))
        self.assertEqual(len(row["transitions"]),4)
        for (old,emulated),request,(new,fallback) in row["transitions"]:
            self.assertEqual(old,emulated)
            self.assertEqual(new,request)
            self.assertEqual(new,fallback)


if __name__=="__main__":
    unittest.main()
