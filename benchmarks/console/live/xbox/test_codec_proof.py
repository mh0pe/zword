"""The offline checks intentionally distinguish a consumer cut from its producer proof."""
from collections import Counter
import json
from pathlib import Path
import unittest
from codec_proof import reverse_slice

HERE = Path(__file__).resolve().parent


class CodecTests(unittest.TestCase):
    def test_alternative_path(self):
        pred = {4:{3}, 3:{2}, 2:{1}}
        self.assertEqual(reverse_slice(pred, 4, {(2,3)}), {3,4})
        pred[4].update({5})
        pred[5] = {1,4}
        self.assertIn(1, reverse_slice(pred, 4, {(2,3)}))

    def test_nonreturn(self):
        p = {6:{5}, 5:{2,4}, 4:{3}, 3:{2}, 2:{1}}
        self.assertIn(1, reverse_slice(p, 6, {(2,5)}))
        self.assertIn(1, reverse_slice(p, 6, {(4,5)}))
        self.assertEqual(reverse_slice(p, 6, {(4,5),(2,5)}), {5,6})

    def test_coverage(self):
        load = lambda file: json.loads((HERE/(file+".json")).read_text())
        old, proof = load("lifetime"), load("codec_proof")
        self.assertEqual(old["sha256"], proof["sha256"])
        self.assertEqual(set(proof["sites"]), old["sites"].keys() - {"0xeb88e"})
        self.assertEqual(len(proof["sites"]), 37)
        self.assertEqual(Counter(len(r["removed"]) for r in proof["sites"].values()), {1:33,2:4})
        for pc, record in proof["sites"].items():
            self.assertEqual(record["via"], old["sites"][pc]["via"])
            self.assertFalse(record["alternate_entries"])
            self.assertGreater(record["predecessor_count"], 0)
            self.assertNotIn("target", record)
        self.assertEqual(len(proof["incoming"]["0xd8210"]), 4)
        self.assertEqual(proof["incoming"]["0xe6300"], [])
        self.assertEqual(proof["incoming"]["0xaa500"], ["0xaac3c"])

    def test_matrix(self):
        result = json.loads((HERE/"codec_matrix.json").read_bytes())
        self.assertEqual(result["sha256"],json.loads((HERE/"lifetime.json").read_bytes())["sha256"])
        self.assertEqual((result["png_cases"],result["jpeg"],len(result["hits"])),(70,10,20))
        self.assertEqual(sum(result["hits"].values()),3269)
        self.assertEqual((result["nonempty"],result["sites"],result["rejected"]),({},{},[]))

if __name__ == "__main__":
    unittest.main()
