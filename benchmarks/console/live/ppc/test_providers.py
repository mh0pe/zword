"""Regression tests for the explicit provider claims. No game files needed."""
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from providers import Text
from registrations import SHA, scan


class Providers(unittest.TestCase):
    def sample(self, words, raw=b""):
        sample = object.__new__(Text)
        sample.w, sample.raw = words, raw
        sample.refs, sample.writes, sample.reads, sample.forms = scan(words)
        sample.entries = {}
        return sample

    def test_direct_call_and_tail(self):
        s = self.sample({0x1000:0x48001001,0x2004:0x4bfffffc})
        with self.assertRaisesRegex(ValueError,"direct caller"):
            s.callers(0x2000,[0x1000])
        s.callers(0x2000,[0x1000,0x2004])

    def test_literal(self):
        s = self.sample({},bytes.fromhex("0080002000"))
        with self.assertRaisesRegex(ValueError,"literal"):
            s.callers(0x2000,[])

    def test_materialized_address(self):
        for hi,lo in [(0x3c608001,0x3883a430),(0x3c608000,0x6064a430)]:
            s = self.sample({0x1000:hi,0x1040:lo})
            with self.assertRaisesRegex(ValueError,"materialized"):
                s.callers(0xa430,[])

    def test_receipts(self):
        for k in SHA:
            folder = HERE.parent/k
            if not folder.exists():
                continue
            report = json.loads((folder/"providers.json").read_bytes())
            regs = json.loads((folder/"registrations.json").read_bytes())
            self.assertEqual(report["sha256"], SHA[k])
            pending = {r["site"] for r in regs["sites"] if r["kind"] == "conditional"}
            for section in report.values():
                if isinstance(section,dict) and "sites" in section:
                    self.assertTrue(set(section["sites"]) <= pending)
            png = report["png"]
            self.assertEqual(len(set(png["sites"])),11)
            self.assertEqual(sum(png["allocator_sources"].values()),4)
            self.assertEqual(sum(png["deallocator_sources"].values()),8)
            for caller in png["constructors"]:
                self.assertEqual(caller["callback_arguments"],[0]*4)


if __name__ == "__main__":
    unittest.main()
