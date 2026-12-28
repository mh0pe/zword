"""End-to-end checks against a release CLI, using only a local system executable."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from compare_native import digest
from wall_trace import summarize


@unittest.skipUnless(os.environ.get("ZWORD"), "set ZWORD to a built CLI")
class WallSweep(unittest.TestCase):
    def test_trace_matches_untraced_replay_and_refuses_existing_destination(self):
        binary = Path(os.environ["ZWORD"]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir(mode=0o700)
            env = {k: v for k, v in os.environ.items() if not k.startswith("ZWORD_")}
            env["ZWORD_STATE_DIR"] = str(state)

            def run(*args, trace=None, success=True):
                command_env = env.copy()
                if trace is not None:
                    command_env["ZWORD_WALL_TRACE"] = str(trace)
                proc = subprocess.run(
                    [binary, *args, "--store", root / "store"], env=command_env,
                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=240, cwd=root)
                self.assertEqual(proc.returncode == 0, success, proc.stderr[-1500:])
                return json.loads(proc.stdout) if success else None

            limit = ("--max-candidates", "137")
            image = Path("/usr/bin/tar").resolve(strict=True)
            prep = run("sweep-prepare", image, *limit)
            self.assertGreater(prep["candidate_count"], 128)
            cmd = ("sweep-export", prep["binary_id"], *limit)
            outputs = []
            for name, workers in [("first", 3), ("parallel", 3), ("serial", 1), ("plain", 2)]:
                out = root / (name + ".tsv")
                path = root / (name + ".trace")
                reply = run(*cmd, "--workers", str(workers), "--output", out,
                            trace=None if name == "plain" else path)
                outputs.append(digest(out))
                self.assertEqual(reply["sweep"]["published"], prep["candidate_count"] if name == "first" else 0)
                if name == "plain":
                    self.assertFalse(path.exists())
                    continue
                self.assertEqual(path.stat().st_mode & 0o077, 0)
                info = summarize(path)
                stages = info["stages"]
                key = {"first": "Analyze", "parallel": "Replay", "serial": "Write"}[name]
                self.assertGreater(stages[key]["worker_ns"], 0)
                self.assertEqual(info["unattributed_ns"] + sum(s["wall_ns"] for s in stages.values()),
                                 info["elapsed_ns"])
                self.assertEqual(info["unattributed_ns"] + info["overlapped_ns"]
                                 + sum(s["solo_ns"] for s in stages.values()), info["elapsed_ns"])
            self.assertEqual(len(set(outputs)), 1)
            existing = root / "first.trace"
            before = digest(existing)
            run(*cmd, "--workers", "1", "--output", root / "conflict.tsv", trace=existing, success=False)
            self.assertEqual(digest(existing), before)
            self.assertFalse((root / "conflict.tsv").exists())


if __name__ == "__main__":
    unittest.main()
