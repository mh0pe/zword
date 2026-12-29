import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_throughput as throughput


class ThroughputTests(unittest.TestCase):
    def test_cpu_and_row_dispatch_are_consistent_between_passes(self):
        with patch.object(throughput.subprocess, "run") as spawn:
            for stage in ("instrumented", "optimized"):
                throughput.build(Path("/tmp/build"), 4, stage, native_sha256=True,
                                 cpu_target="x86-64-v3", simd_rows=True, pgo_o2=True)
                args = spawn.call_args.args[0]
                self.assertEqual(args[args.index("--features") + 1],
                                 "mimalloc,native-sha256,base64-simd")
                self.assertIn("-Ctarget-cpu=x86-64-v3",
                              spawn.call_args.kwargs["env"]["RUSTFLAGS"].split())

    def test_both_passes_use_the_same_features_and_distinct_objects(self):
        work = Path("/tmp/build")
        with patch.object(throughput.subprocess, "run") as spawn:
            for stage, option in [("instrumented", "generate=/tmp/build/raw"),
                                  ("optimized", "use=/tmp/build/models/sweep.profdata")]:
                throughput.build(work, 3, stage)
                args = spawn.call_args.args[0]
                self.assertEqual(args[args.index("--features") + 1], "mimalloc")
                self.assertEqual(args[args.index("--target-dir") + 1], work / stage)
                self.assertEqual(spawn.call_args.kwargs["env"]["RUSTFLAGS"], "-Cprofile-" + option)
                self.assertTrue(spawn.call_args.kwargs["check"])

    def test_optional_platform_hashing_is_consistent_between_passes(self):
        with patch.object(throughput.subprocess, "run") as spawn:
            for stage in ("instrumented", "optimized"):
                throughput.build(Path("/tmp/build"), 3, stage, native_sha256=True)
                args = spawn.call_args.args[0]
                self.assertEqual(args[args.index("--features") + 1], "mimalloc,native-sha256")

    def test_thin_lto_only_applies_to_the_optimized_build(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(throughput.subprocess, "run") as spawn:
            for stage in ("instrumented", "optimized"):
                throughput.build(Path("/tmp/build"), 3, stage, native_sha256=True, thin_lto=True)
                env = spawn.call_args.kwargs["env"]
                self.assertEqual(env.get("CARGO_PROFILE_RELEASE_LTO"),
                                 "thin" if stage == "optimized" else None)
                self.assertNotIn("target-cpu", env["RUSTFLAGS"])

    def test_async_export_is_available_in_both_pgo_stages(self):
        with patch.object(throughput.subprocess, "run") as spawn:
            for stage in ("instrumented", "optimized"):
                throughput.build(Path("/tmp/build"), 4, stage, True, True, True)
                args = spawn.call_args.args[0]
                self.assertEqual(args[args.index("--features") + 1],
                                 "mimalloc,native-sha256,async-export")

    def test_pgo_o2_does_not_change_instrumentation_or_standard_release(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(throughput.subprocess, "run") as spawn:
            for stage, enable in (("instrumented", True), ("optimized", False), ("optimized", True)):
                throughput.build(Path("/tmp/build"), 4, stage, native_sha256=True, thin_lto=True,
                                 pgo_o2=enable)
                env = spawn.call_args.kwargs["env"]
                limited = enable and stage == "optimized"
                self.assertEqual(env.get("CARGO_PROFILE_RELEASE_OPT_LEVEL"), "2" if limited else None)
                self.assertEqual(env.get("CARGO_PROFILE_RELEASE_CODEGEN_UNITS"), "32" if limited else None)
                flags = env["RUSTFLAGS"].split()
                self.assertEqual(flags[1:], list(throughput.PGO_O2_FLAGS) if limited else [])
                if stage == "optimized":
                    self.assertEqual(flags[0], "-Cprofile-use=/tmp/build/models/sweep.profdata")
                    self.assertEqual(env["CARGO_PROFILE_RELEASE_LTO"], "thin")
                else:
                    self.assertEqual(flags[0], "-Cprofile-generate=/tmp/build/raw")

    def test_reject_empty_training_and_restore_environment(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, LLVM_PROFILE_FILE="caller"):
            before = dict(os.environ)

            def empty(cli, row, root, workers, control):
                os.environ.update(ZWORD_STATE_DIR=str(root), ZWORD_IO_STATS="training")
                self.assertFalse(control)
                self.assertEqual(workers, 4)
                return dict(output={"rows": 0})

            with patch.object(throughput, "run", side_effect=empty):
                with self.assertRaisesRegex(ValueError, "no training rows"):
                    throughput.train(Path(temp), [Path(__file__)], 4)
            self.assertEqual(dict(os.environ), before)
            self.assertEqual(list(Path(temp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
