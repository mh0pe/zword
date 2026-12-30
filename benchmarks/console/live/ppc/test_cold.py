"""Exercise stored cold receipts and ensure the checks reject regressions."""
import copy
import unittest

from check_cold import LIVE, load, check_cold, compare


class ColdTest(unittest.TestCase):
    def test_reports(self):
        reports = []
        for platform in ("gamecube", "wii"):
            path = LIVE/platform/"cold.json"
            if not path.exists() and not path.parent.exists():
                continue
            report = load(path)
            reports.append(report)
            check_cold(platform, report)
            for field in ("branch_order_sha256", "presentations", "transfers",
                          "former_sites", "changes", "physical_steps",
                          "pixels_sha256", "cells_sha256", "sequence_sha256"):
                with self.subTest(platform=platform, field=field):
                    bad = copy.deepcopy(report)
                    value = bad[field]
                    bad[field] = value[1:] if isinstance(value, (list, str)) else value-1
                    with self.assertRaises(ValueError):
                        check_cold(platform, bad)
        self.assertTrue(reports)
        if len(reports)==2:
            compare(*reports)
            for key in ("pixels_sha256", "cells_sha256"):
                with self.subTest(field=key):
                    bad = {**reports[0], key:"0"*64}
                    with self.assertRaises(ValueError):
                        compare(bad, reports[1])


if __name__ == "__main__":
    unittest.main()
