"""Check the pinned release ledger and reject cross-platform evidence drift."""
import csv
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import unittest

from resolve_sites import LIVE, PLATFORMS, export


class Resolution(unittest.TestCase):
    def test_rows(self):
        expected = list(csv.reader((LIVE/"resolution.csv").read_text().splitlines()))
        self.assertEqual(len(expected), 279)
        self.assertEqual(len({tuple(row[:2]) for row in expected[1:]}), 278)
        for p in PLATFORMS:
            if not (LIVE/p).exists():
                continue
            with self.subTest(platform=p):
                self.assertEqual(list(csv.reader(io.StringIO(export([p]))))[1:],
                                 [r for r in expected[1:] if r[0] == p])

    def test_mutations(self):
        changes = [
            ("xbox", "flush", lambda obj: obj.pop()),
            ("xbox", "lifetime", lambda obj: obj["sites"]["0x11bc12"].update(target="0xd80b0")),
            ("xbox", "vacant", lambda obj: obj["replay"].update(observations=0)),
            ("ps2", "certify", lambda obj: obj["sites"].pop("0x1027f8")),
            ("gamecube", "registrations", lambda obj: obj["sites"].pop()),
            ("wii", "providers", lambda obj: obj["png"]["sites"].pop())]
        for platform, name, modify in changes:
            if not (LIVE/platform).exists():
                continue
            with self.subTest(platform=platform, receipt=name), TemporaryDirectory() as td:
                root = Path(td)/"live"
                for folder in ("finish","live/"+platform, "gaps/ps2"):
                    for f in (LIVE.parent/folder).rglob("*"):
                        if f.suffix in (".json", ".csv"):
                            dest = Path(td)/f.relative_to(LIVE.parent)
                            dest.parent.mkdir(exist_ok=True,parents=True)
                            shutil.copyfile(f, dest)
                export([platform],root)
                f = root/platform/(name+".json")
                data = json.loads(f.read_text())
                modify(data)
                f.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    export([platform],root)


if __name__ == "__main__":
    unittest.main()
