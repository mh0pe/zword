"""Exercise counter interpretation without requiring access to a PMU."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import sys

import memory_profile as mp


class MemoryStats(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_parse(self):
        f = self.root / "events"
        f.write_text(
            "10;;cpu_core/cycles/;100;98.5\n"
            "<not supported>;;LLC-load-misses;100;99\n"
            "nan;;cache-misses;100;100\n"
            "0;;cache-references;10;0\n"
            "0;;instructions;20;100%\n"
        )
        events = mp.samples(f)
        self.assertEqual(set(events), {"cycles", "instructions"})
        self.assertEqual(events["cycles"]["running_pct"], 98.5)
        self.assertEqual(events["instructions"]["value"], 0)

    def test_require_all_controllers_and_explicit_byte_units(self):
        for controller in ("uncore_imc_1", "uncore_imc_0"):
            d = self.root / controller / "events"
            d.mkdir(parents=True)
            for name in ("data_read", "data_write", "cas_count_read", "cas_count_write"):
                (d / name).touch()
        names = mp.dram_events(self.root)
        self.assertEqual(len(names), 4)
        values = {e: dict(value=1024 if direction == "read" else 512, unit="MiB")
                  for e, direction in names.items()}
        self.assertIsNone(mp.bandwidth(values, names))
        values["duration_time"] = dict(value=2e9, unit="ns")
        rates = mp.bandwidth(values, names)
        self.assertEqual(rates["read_GiB_s"], 1)
        self.assertEqual(rates["write_GiB_s"], 0.5)
        event = next(iter(names))
        values[event]["unit"] = ""
        self.assertIsNone(mp.bandwidth(values, names))
        del values[event]
        self.assertIsNone(mp.bandwidth(values, names))

    @patch("memory_profile.shutil.which", return_value=None)
    def test_unavailable_pmu_runs_command_once_even_on_failure(self, _):
        flag = self.root / "calls"
        child = [sys.executable, "-c",
                 "import sys; open(sys.argv[1],'a').write('x'); sys.exit(7)", str(flag)]
        report = mp.profile(0, child, self.root, None)
        self.assertEqual(flag.read_text(), "x")
        self.assertEqual(report["application"]["exit_code"], 7)
        self.assertEqual(report["application"]["process_pmu"]["status"], "unsupported")
        self.assertEqual(report["host_dram"]["status"], "unsupported")


if __name__ == "__main__":
    unittest.main()
