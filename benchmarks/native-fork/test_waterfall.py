import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import waterfall


STUB = """#!/usr/bin/env python3
import hashlib, json, os, sys
from pathlib import Path
args = sys.argv[1:]
state = Path(os.environ["ZWORD_STATE_DIR"])
assert state == Path.cwd() / "state" and state.stat().st_mode & 0o777 == 0o700
assert Path(args[-1]) == state.parent / "store"
identity = state / "pin"
if args[0] == "sweep-export":
    bid = identity.read_text()
    assert args[1:4] == [bid, "--workers", "4"]
    Path(args[5]).write_bytes(b"1000\\tcomplete\\tYQ==\\t{}\\n")
    print(json.dumps(dict(status="complete", binary_id=bid, prepared_pending=1,
        exported=1, candidate_count=1, sweep=dict(workers=4, published=1, progress=dict(pending=0)))))
else:
    assert not identity.exists()
    if args[0] == "firmware":
        assert args[1] == "select" and args[3:7] == ["--arch","cortex-m","--base","0x8000"]
        bid = "b"*64
    else:
        assert args[0] == "import"
        bid = hashlib.sha256(Path(args[1]).read_bytes()).hexdigest()
    identity.write_text(bid)
    print(json.dumps(dict(binary_id=bid)))
"""


class Waterfall(unittest.TestCase):
    def test_overlap_and_backpressure(self):
        ahead, behind, middle, done = [threading.Event() for _ in range(4)]
        order = []

        def prepare(i):
            if i == 1:
                ahead.set()
            if i == 3:
                self.assertTrue(done.is_set())
            return i

        def sweep(i):
            if i == 0:
                self.assertTrue(ahead.wait(3))
            if i == 1:
                self.assertTrue(behind.wait(3))
                middle.set()
            if i >= 2:
                self.assertTrue(done.is_set())
            return i

        def verify(i):
            if i == 0:
                behind.set()
                self.assertTrue(middle.wait(3))
                done.set()
            order.append(i)
            return i

        expected = list(range(6))
        self.assertEqual(waterfall.schedule(expected, prepare, sweep, verify, False), expected)
        self.assertEqual(order, expected)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binary = self.root / "stub"
        self.binary.write_text(STUB)
        self.binary.chmod(0o700)
        source = self.root / "source"
        source.write_bytes(b"example")
        self.manifest = self.root / "inputs.json"
        row = dict(path="source", sha256=waterfall.digest(source))
        self.manifest.write_text(json.dumps([dict(row, label="one"),
                                            dict(row, label="two", base="0x8000"),
                                            dict(row, label="three")]))
        self.dest = self.root / "new"

    def test_serial_and_reverse_have_identical_verified_outputs(self):
        env = os.environ.copy()
        serial = waterfall.run(self.binary, self.manifest, self.dest, serial=True)
        ref = self.root / "ref.jsonl"
        ref.write_text("".join(json.dumps(item) + "\n" for item in serial["items"]))
        other = self.root / "overlap"
        result = waterfall.run(self.binary, self.manifest, other, reference=ref, reverse=True)
        self.assertEqual(env, os.environ.copy())
        self.assertEqual(json.loads((other / "summary.json").read_text()), result)
        self.assertEqual([r["label"] for r in result["items"]], ["three", "two", "one"])
        self.assertEqual(result["items"][1]["binary_id"], "b" * 64)
        for a, b in zip(serial["items"], reversed(result["items"])):
            self.assertEqual(a["output"], b["output"])
            self.assertEqual(waterfall.digest(other / b["file"]), a["output"]["bytes_sha256"])
            end = 0
            for phase in ("prepare", "sweep", "verify"):
                t = b["stages"][phase]
                self.assertLessEqual(end, t["start_s"])
                end = t["end_s"]
                self.assertEqual(t["elapsed_s"], end - t["start_s"])
            self.assertLessEqual(end, result["wall_s"])
        with self.assertRaises(FileExistsError):
            waterfall.run(self.binary, self.manifest, self.dest)

    def reference(self):
        out = waterfall.run(self.binary, self.manifest, self.root / "control", serial=True)
        ref = self.root / "ref.jsonl"
        ref.write_text("".join(json.dumps(item) + "\n" for item in out["items"]))
        return ref, out["items"]

    def test_exact_bytes_reuse_only_validated_reference(self):
        ref, expected = self.reference()
        # An exact hit performs no Python Base64/JSON pass on the rows.
        with patch.object(waterfall, "export_digest", side_effect=AssertionError):
            result = waterfall.run(self.binary, self.manifest, self.dest,
                                   reference=ref, verify="trusted")
        self.assertEqual(result["verification"], "trusted")
        self.assertEqual([x["output"] for x in result["items"]],
                         [x["output"] for x in expected])

    def test_mismatch_requires_detailed_check_and_prevents_publication(self):
        ref, _ = self.reference()
        self.binary.write_text(STUB.replace("YQ==", "Yg=="))
        before = set(self.root.iterdir())
        with patch.object(waterfall, "export_digest", wraps=waterfall.export_digest) as decode:
            with self.assertRaisesRegex(ValueError, "export mismatch"):
                waterfall.run(self.binary, self.manifest, self.dest,
                              reference=ref, verify="trusted")
            self.assertTrue(decode.called)
        self.assertEqual(before, set(self.root.iterdir()))

    def test_binding_and_count_checks(self):
        with self.assertRaisesRegex(ValueError, "requires a reference"):
            waterfall.run(self.binary, self.manifest, self.dest, verify="trusted")
        ref, items = self.reference()
        original = items[0]["sha256"]
        items[0]["sha256"] = "0" * 64
        ref.write_text("".join(json.dumps(i) + "\n" for i in items))
        with self.assertRaisesRegex(ValueError, "reference input mismatch"):
            waterfall.run(self.binary, self.manifest, self.dest, reference=ref, verify="trusted")
        items[0]["sha256"] = original
        items[0]["output"]["counts"] = {"complete": 2}
        ref.write_text("".join(json.dumps(i) + "\n" for i in items))
        with self.assertRaisesRegex(ValueError, "invalid trusted"):
            waterfall.run(self.binary, self.manifest, self.dest, reference=ref, verify="trusted")
        items[0]["output"]["rows"] = 2
        ref.write_text("".join(json.dumps(i) + "\n" for i in items))
        with self.assertRaisesRegex(ValueError, "export mismatch"):
            waterfall.run(self.binary, self.manifest, self.dest, reference=ref, verify="trusted")
        self.assertFalse(self.dest.exists())

    def test_cost_hints_are_explicit_and_only_for_sweeps(self):
        with self.assertRaisesRegex(ValueError, "either measured or estimated"):
            waterfall.run(self.binary, self.manifest, self.dest,
                          estimate_costs=True, costs=self.root)
        real = subprocess.run

        def inspect(argv, **kwargs):
            env = kwargs["env"]
            self.assertNotIn("ZWORD_FUNCTION_COSTS", env)
            self.assertNotIn("ZWORD_FUNCTION_PROFILE", env)
            self.assertEqual(env.get("ZWORD_FUNCTION_SPAN"),
                             "1" if argv[1] == "sweep-export" else None)
            return real(argv, **kwargs)

        with patch.dict(os.environ, ZWORD_FUNCTION_SPAN="1", ZWORD_FUNCTION_COSTS="other",
                        ZWORD_FUNCTION_PROFILE="other"), patch.object(subprocess, "run", inspect):
            result = waterfall.run(self.binary, self.manifest, self.dest, estimate_costs=True)
        self.assertTrue(result["estimated_costs"])
        self.assertTrue(all("cost_profile_sha256" not in row for row in result["items"]))

    def test_measured_costs_only_apply_to_matching_labels(self):
        rows = json.loads(self.manifest.read_text())
        path = self.root / (rows[0]["label"] + ".csv")
        path.write_text("sample")
        result = waterfall.run(self.binary, self.manifest, self.dest, costs=self.root)
        self.assertEqual(result["items"][0]["cost_profile_sha256"], waterfall.digest(path))
        self.assertTrue(all("cost_profile_sha256" not in r for r in result["items"][1:]))
        self.assertNotIn("estimated_costs", result)

    def test_lane_placement_and_validation(self):
        with patch.object(waterfall, "physical_cpus", return_value=[0, 4, 5, 10, 20]):
            self.assertEqual(waterfall.allocations(5, 2, None), [[0, 4, 5], [10, 20]])
            self.assertEqual(waterfall.allocations(4, 2, [1, 3]), [[0], [4, 5, 10]])
            for args in [dict(parallel_images=2, serial=True), dict(parallel_images=5),
                         dict(worker_split=[4]), dict(parallel_images=4, workers=5),
                         dict(parallel_images=2, workers=6),
                         dict(parallel_images=2, worker_split=[4, 0]),
                         dict(parallel_images=2, worker_split=[2, 1]),
                         dict(parallel_images=2, worker_split=[2, 1, 1])]:
                with self.subTest(args=args), self.assertRaises(ValueError):
                    waterfall.run(self.binary, self.manifest, self.dest, **args)
        self.assertFalse(self.dest.exists())

    def test_limit_is_per_lane_and_masks_remain_disjoint(self):
        cpus = list(range(90))
        with patch.object(waterfall, "physical_cpus", return_value=cpus):
            self.assertEqual(waterfall.allocations(90, 2, None), [cpus[:45], cpus[45:]])
            self.assertEqual(waterfall.allocations(90, 2, [64, 26]), [cpus[:64], cpus[64:]])
            for args in [dict(workers=65), dict(workers=65, serial=True),
                         dict(workers=90, parallel_images=2, worker_split=[65, 25]),
                         dict(workers=90, parallel_images=2, worker_split=[25, 65]),
                         dict(workers=91, parallel_images=2),
                         dict(workers=129, parallel_images=2)]:
                with self.subTest(args=args), self.assertRaises(ValueError):
                    waterfall.run(self.binary, self.manifest, self.dest, **args)
        self.assertFalse(self.dest.exists())

    def test_large_total_keeps_cli_limit_and_verified_order(self):
        # Simulate a large allowed mask without requiring a large test machine.
        cpus = list(range(90))
        masks = threading.local()
        ref, items = self.reference()
        code = STUB.replace('assert args[1:4] == [bid, "--workers", "4"]',
                            'assert args[1:3] == [bid, "--workers"] and int(args[3]) in (64, 26)')
        self.binary.write_text(code.replace("workers=4", "workers=int(args[3])"))
        with (patch.object(waterfall, "physical_cpus", return_value=cpus),
              patch.object(os, "sched_getaffinity", create=True,
                           side_effect=lambda _: getattr(masks, "allowed", set(cpus))),
              patch.object(os, "sched_setaffinity", create=True,
                           side_effect=lambda _, mask: setattr(masks, "allowed", set(mask)))):
            result = waterfall.run(self.binary, self.manifest, self.dest, reference=ref,
                                   workers=90, parallel_images=2, worker_split=[64, 26])
        self.assertEqual(result["lanes"], [
            dict(cpus=cpus[:64], workers=64, labels=["one", "three"]),
            dict(cpus=cpus[64:], workers=26, labels=["two"])])
        self.assertEqual([i["output"] for i in result["items"]], [i["output"] for i in items])
        self.assertEqual(result["workers"], 90)

    def test_invalid_lane_sizes_never_launch_a_child(self):
        with patch.object(waterfall.subprocess, "run", side_effect=AssertionError):
            for lanes, sizes in [(1, [3]), (2, []), (2, [3]), (2, [1, 1, 1]),
                                 (2, [0, 3]), (2, [4, -1]), (2, [1, 1]), (2, [2, 2]),
                                 (2, [True, 2]), (2, [1.0, 2])]:
                with self.subTest(lanes=lanes, sizes=sizes), self.assertRaisesRegex(
                        ValueError, "lane sizes"):
                    waterfall.run(self.binary, self.manifest, self.dest,
                                  parallel_images=lanes, lane_sizes=sizes)
        self.assertFalse(self.dest.exists())

    def test_grouped_preflight_waits_for_tool_and_input_hashes(self):
        # Force all three jobs to overlap, then fail one before any CLI starts.
        barrier = threading.Barrier(3, timeout=5)
        verify = self.root / "verifier"
        verify.write_bytes(b"unused")
        digest, validate = waterfall.digest, waterfall.validate_inputs

        def check_tool(path):
            barrier.wait()
            if path == verify.resolve():
                raise OSError("verifier read failed")
            return digest(path)

        def check_inputs(path):
            barrier.wait()
            return validate(path)

        with (patch.object(waterfall, "digest", side_effect=check_tool),
              patch.object(waterfall, "validate_inputs", side_effect=check_inputs),
              patch.object(waterfall.subprocess, "run", side_effect=AssertionError),
              self.assertRaisesRegex(OSError, "verifier read failed")):
            waterfall.run(self.binary, self.manifest, self.dest, parallel_images=2,
                          lane_sizes=[1, 2], verify="native", verifier=verify)
        self.assertFalse(self.dest.exists())

    def test_dedicated_lanes_keep_reversed_order_and_all_fingerprints(self):
        inputs = json.loads(self.manifest.read_text())
        inputs.extend(dict(inputs[0], label=label) for label in ["four", "five", "six", "seven"])
        self.manifest.write_text(json.dumps(inputs))
        ref, items = self.reference()
        cpus = list(range(12))
        masks = threading.local()
        with (patch.object(waterfall, "physical_cpus", return_value=cpus),
              patch.object(os, "sched_getaffinity", create=True,
                           side_effect=lambda _: getattr(masks, "allowed", set(cpus))),
              patch.object(os, "sched_setaffinity", create=True,
                           side_effect=lambda _, mask: setattr(masks, "allowed", set(mask)))):
            result = waterfall.run(self.binary, self.manifest, self.dest, reference=ref,
                                   workers=12, parallel_images=3, reverse=True, lane_sizes=[1, 1, 5])
        self.assertEqual([lane["labels"] for lane in result["lanes"]],
                         [["seven"], ["six"], ["five", "four", "three", "two", "one"]])
        self.assertEqual([(r["label"], r["output"]) for r in result["items"]],
                         [(r["label"], r["output"]) for r in reversed(items)])
        for item in result["items"]:
            self.assertEqual(waterfall.digest(self.dest / item["file"]), item["output"]["bytes_sha256"])

    @unittest.skipUnless(hasattr(os, "sched_setaffinity"), "requires Linux affinity")
    def test_real_lane_affinity_overlap_and_order(self):
        cpus = waterfall.physical_cpus()
        if len(cpus) < 3:
            self.skipTest("needs three allowed physical cores")
        ref, items = self.reference()
        before = os.sched_getaffinity(0)
        # Stub runs once for each import and each sweep. Assert affinity in
        # the child itself instead of just trusting the placement receipt.
        code = STUB.replace('assert args[1:4] == [bid, "--workers", "4"]',
                            'assert args[1:4] == [bid, "--workers", str(len(allowed))]')
        code = code.replace("workers=4", "workers=len(allowed)")
        code = code.replace("state = Path", f"""allowed = os.sched_getaffinity(0)
assert allowed in ({set(cpus[:2])}, {set(cpus[2:3])})
state = Path""")
        self.binary.write_text(code)
        barrier = threading.Barrier(2, timeout=5)
        native = subprocess.run

        def command(argv, **kwargs):
            if argv[1] == "sweep-export" and not barrier.broken:
                if not seen.is_set():
                    barrier.wait()
                    seen.set()
            return native(argv, **kwargs)

        seen = threading.Event()
        with patch.object(waterfall.subprocess, "run", side_effect=command):
            result = waterfall.run(self.binary, self.manifest, self.dest,
                                   workers=3, parallel_images=2, worker_split=[2, 1],
                                   reference=ref, reverse=True, verify="trusted")
        self.assertTrue(seen.is_set())
        self.assertEqual(os.sched_getaffinity(0), before)
        self.assertEqual(result["lanes"], [
            dict(cpus=cpus[:2], workers=2, labels=["three", "one"]),
            dict(cpus=cpus[2:3], workers=1, labels=["two"])])
        self.assertEqual([i["label"] for i in result["items"]], ["three", "two", "one"])
        for old, new in zip(reversed(items), result["items"]):
            self.assertEqual(old["output"], new["output"])
        a, b = [i["stages"]["sweep"] for i in result["items"][:2]]
        self.assertLess(max(a["start_s"], b["start_s"]), min(a["end_s"], b["end_s"]))
        bad = self.root / "bad"
        self.binary.write_text(code.replace("YQ==", "Yg=="))
        files = set(self.root.iterdir())
        with self.assertRaisesRegex(ValueError, "export mismatch"):
            waterfall.run(self.binary, self.manifest, bad, workers=3, parallel_images=2,
                          reference=ref, verify="trusted")
        self.assertEqual(files, set(self.root.iterdir()))

    def test_native_mode_and_explicit_python_fallback(self):
        ref, items = self.reference()
        verifier = self.root / "verifier"
        verifier.write_text("#!/usr/bin/env python3\nprint(" +
                            repr(json.dumps(items[0]["output"])) + ")\n")
        verifier.chmod(0o700)
        with patch.object(waterfall, "export_digest", side_effect=AssertionError):
            result = waterfall.run(self.binary, self.manifest, self.dest,
                                   verify="native", verifier=verifier)
        self.assertEqual(result["verifier_sha256"], waterfall.digest(verifier))
        self.assertEqual([r["verification"] for r in result["items"]], ["native"] * 3)
        verifier.write_text("#!/bin/sh\nexit 2\n")
        result = waterfall.run(self.binary, self.manifest, self.root / "delegated",
                               reference=ref, verify="native", verifier=verifier)
        self.assertEqual([r["verification"] for r in result["items"]], ["full"] * 3)
        self.assertEqual([r["output"] for r in result["items"]],
                         [r["output"] for r in items])

    def test_native_failure_or_verifier_change_never_publishes(self):
        verifier = self.root / "verifier"
        for code, error in [("exit 1", subprocess.CalledProcessError),
                            ("echo '{}'", ValueError),
                            ("echo '# changed' >> \"$0\"; exit 2", ValueError)]:
            with self.subTest(script=code):
                verifier.write_text("#!/bin/sh\n" + code + "\n")
                verifier.chmod(0o700)
                before = set(self.root.iterdir())
                with self.assertRaises(error):
                    waterfall.run(self.binary, self.manifest, self.dest,
                                  verify="native", verifier=verifier)
                self.assertEqual(before, set(self.root.iterdir()))

    def test_native_canonical_parity(self):
        verifier = Path(os.environ.get("ZWORD_TSV_VERIFIER",
                                      Path(__file__).parent / "verify-tsv/target/release/zword-verify-tsv"))
        if not verifier.is_file() and "ZWORD_TSV_VERIFIER" not in os.environ:
            self.skipTest("build the native verifier or set ZWORD_TSV_VERIFIER")
        verifier = verifier.resolve(strict=True)
        path = self.root / "rows.tsv"
        meta = {"x": [None, True, False, 0, -1, 2**64 - 1], "a": {"z": 5, "a": "ok"},
                "text": {"decompilation_artifact_id": "pin", "x": "€😀\b\f\t\n\r\x7f\x01\\\""},
                "graph_artifact_id": "graph", "decompilation_artifact_id": "other",
                "β": {"ß": "", "🚀": [-5], "graph_artifact_id": "keep"}}
        prefix = b"0xAB\tcomplete\tYQ==\t"
        for ascii_json in (True, False):
            for suffix in (b"\n", b""):
                path.write_bytes(prefix + json.dumps(meta, ensure_ascii=ascii_json).encode()
                                 + b"\n123\tpartial\tw6k=\t{}" + suffix)
                result, mode = waterfall.native_fingerprint(path, verifier, 5, {})
                self.assertEqual(mode, "native")
                self.assertEqual(result, waterfall.fingerprint(path, None, False))
        # Unusual numbers must use the reference formatter.
        path.write_bytes(prefix + b'{"a":1.2,"b":-9.87e-6}')
        result, mode = waterfall.native_fingerprint(path, verifier, 5, {})
        self.assertEqual(mode, "full")
        self.assertEqual(result, waterfall.fingerprint(path, None, False))
        for bad in [b"", b"GG\tcomplete\tYQ==\t{}", b"1\tcomplete\t!!!\t{}",
                    b"1\tcomplete\t/w==\t{}", prefix + b'{"bad":']:
            path.write_bytes(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                waterfall.native_fingerprint(path, verifier, 5, {})

    def test_rejected_batch_leaves_no_outputs_or_state(self):
        ref = self.root / "ref.jsonl"
        rows = json.loads(self.manifest.read_text())
        ref.write_text("".join(json.dumps(dict(r, base=r.get("base"), output={})) + "\n"
                               for r in rows))
        before = set(self.root.iterdir())
        with self.assertRaisesRegex(ValueError, "export mismatch"):
            waterfall.run(self.binary, self.manifest, self.dest, reference=ref)
        self.assertEqual(before, set(self.root.iterdir()))
        self.binary.write_text("#!/bin/sh\nexit 2\n")
        with self.assertRaises(subprocess.CalledProcessError):
            waterfall.run(self.binary, self.manifest, self.dest)
        self.assertEqual(before, set(self.root.iterdir()))


if __name__ == "__main__":
    unittest.main()
