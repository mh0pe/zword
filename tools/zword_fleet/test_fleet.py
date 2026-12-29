"""Run with python3 -m unittest discover -s tools/zword_fleet."""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile

import fleet

# Exercise the CLI contract in actual subprocesses, including cancellation and
# re-entry. The optional integration test below also drives a real binary.
STUB = '''#!/usr/bin/env python3
import sys, hashlib, json, pathlib, time
args = sys.argv
def opt(k):
    return args[args.index(k)+1]
src=pathlib.Path(args[2])
key=hashlib.sha256(src.read_bytes()).hexdigest() if src.exists() else args[2]
with pathlib.Path(__file__).with_suffix(".calls").open("a") as f:
    print(args[1], file=f)
if args[1] == "firmware":
    print(json.dumps({"binary_id": "c"*64}))
elif args[1] == "sweep-export":
    time.sleep(.06)
    pathlib.Path(opt("--output")).write_text("0x10\\tcomplete\\tMQ==\\t{}\\n")
    pending=int(src.exists() and src.read_bytes()==b"pending")
    print(json.dumps({"status":"complete","binary_id":key,"candidate_count":1,
                      "sweep":{"progress":{"pending":pending}},"exported":1}))
elif args[1] == "decompile":
    pos=int(opt("--offset"))
    status="partial" if src.exists() and src.read_bytes().startswith(b"?") else "complete"
    print(json.dumps({"status":status,"analysis_status":status,"binary_id":key,
        "address":args[3],"offset":pos,"next_offset":1 if not pos else None,
        "pseudocode":hex(pos),"decompilation":{"artifact_id":"z"}}))
else:
    raise SystemExit(2)
'''


class TestFleet(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.engine = self.root / "zword"
        self.engine.write_text(STUB)
        self.engine.chmod(0o700)
        self.app = self.root / "app"
        self.app.write_bytes(b"1111222233334444ZZ")
        self.config = self.root / "m.json"
        self.cache = self.root / "cache"
        self.manifest({"app": {"path": "app"}})

    def manifest(self, units):
        self.config.write_text(json.dumps({"units": units}))

    def mapped(self):
        self.manifest({"app": {"path": "app", "functions": {
            "a": {"address": 1, "offset": 0, "size": 4, "depends": ["b"]},
            "b": {"address": 2, "offset": 4, "size": 4, "depends": ["a", "c"]},
            "c": {"address": 3, "offset": 8, "size": 4},
            "d": {"address": 4, "offset": 12, "size": 4}
        }}})

    def cmd(self, *extra, mode="run"):
        return [sys.executable, fleet.__file__, mode, self.config, "--zword", self.engine,
                "--cache", self.cache, *extra]

    def call(self, *extra, mode="run", fail=False):
        p = subprocess.run(self.cmd(*extra, mode=mode), capture_output=True, text=True)
        if fail:
            self.assertNotEqual(p.returncode, 0, p.stdout)
            return p.stderr
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def test_scc_and_deep_chains(self):
        chain = {str(i): {"depends": [str(i+1)] if i < 8000 else []} for i in range(8001)}
        groups = list(fleet.components(chain))
        self.assertEqual(len(groups), 8001)
        self.assertEqual(groups[0], (["8000"], []))
        self.assertEqual(groups[-1], (["0"], ["1"]))

    def test_checkout_default_and_override(self):
        # Resolve the executable from the script, independent of the launch directory.
        script = self.root / "checkout/tools/zword_fleet/fleet.py"
        script.parent.mkdir(parents=True)
        shutil.copyfile(fleet.__file__, script)
        cmd = [sys.executable, script, "plan", self.config]
        missing = subprocess.run(cmd, cwd=self.root, capture_output=True, text=True)
        self.assertEqual(missing.returncode, 2)
        self.assertIn("cargo native-cli", missing.stderr)

        def plan(*args):
            return json.loads(subprocess.check_output([*cmd, *args], cwd=self.root))["plan"]

        override = plan("--zword", self.engine)
        native = self.root / "checkout/target/native-cli/release/zword"
        native.parent.mkdir(parents=True)
        native.write_text(STUB + "# Native build\n")
        native.chmod(0o700)
        self.assertEqual(plan(), plan("--zword", native))
        self.assertNotEqual(plan(), override)
        self.assertEqual(plan("--zword", self.engine), override)
        run = [sys.executable, script, "run", self.config, "--cache", self.cache]
        subprocess.check_output(run, cwd=self.root)
        self.assertTrue(native.with_suffix(".calls").is_file())
        self.assertFalse(self.engine.with_suffix(".calls").exists())

    def test_exact_reuse_and_dependency_invalidation(self):
        other = self.root / "other"
        other.write_bytes(b"tail")
        self.manifest({"a": {"path": "app"}, "b": {"path": "other", "depends": ["a"]},
                       "c": {"path": "other", "cortex_m_base": "0x8000000"}})
        plan = self.call(mode="plan")
        self.assertEqual(self.call("--jobs", "2", "--expect-plan", plan["plan"])["counts"],
                         {"computed": 3})
        self.assertEqual(self.call()["counts"], {"exact": 3})
        self.app.write_bytes(b"modified")
        self.assertIn("plan mismatch", self.call("--expect-plan", plan["plan"], fail=True))
        self.assertEqual(self.call("--delta")["counts"], {"computed": 2, "exact": 1})
        self.engine.write_text(STUB + "\n")
        self.assertEqual(self.call()["counts"], {"computed": 3})

    def test_regenerated_maps_keep_equivalent_ranges_and_edges(self):
        self.mapped()
        first = self.call()
        units = json.loads(self.config.read_text())["units"]
        funcs = units["app"]["functions"]
        funcs["a"].update(address="0x1", offset="0", size="0x4")
        funcs["b"]["depends"] = ["c", "a", "c"]
        funcs["d"]["depends"] = []
        self.manifest(units)
        replay = self.call("--expect-plan", first["plan"])
        self.assertEqual(replay["counts"], {"exact": 3})
        self.assertEqual([r["sha256"] for r in first["results"]],
                         [r["sha256"] for r in replay["results"]])
        self.app.write_bytes(b"11112222OPEN4444ZZ")
        self.assertEqual(self.call("--delta")["counts"], {"computed": 2, "provisional": 1})
        funcs["d"]["depends"] = ["c"]
        self.manifest(units)
        self.assertEqual(self.call("--delta")["counts"], {"computed": 3})

    def test_only_sweeps_and_their_dependents_bind_worker_count(self):
        self.mapped()
        units = json.loads(self.config.read_text())["units"]
        units["whole"] = {"path": "app"}
        units["dependent"] = {"path": "app", "depends": ["whole"], "functions": {
            "one": {"address": 1, "offset": 0, "size": 4}}}
        self.manifest(units)
        first = self.call("--workers", "2")
        self.assertEqual(first["counts"], {"computed": 5})
        self.assertIn("plan mismatch", self.call("--workers", "3", "--expect-plan",
                                                 first["plan"], fail=True))
        second = self.call("--workers", "3")
        self.assertEqual(second["counts"], {"exact": 3, "computed": 2})
        self.assertEqual({r["unit"] for r in second["results"] if r["reuse"] == "exact"},
                         {"app"})

    def test_cycles_context_and_provenance(self):
        self.mapped()
        r = self.call("--jobs", "3")
        self.assertEqual(r["groups"], 3)
        self.assertEqual(sum(len((self.cache / row["output"]).read_text().splitlines())
                             for row in r["results"]), 8)
        self.app.write_bytes(b"11112222OPEN4444ZZ")
        q = self.call("--delta")
        self.assertEqual(q["counts"], {"computed": 2, "provisional": 1})
        ref = next(x for x in q["results"] if x["reuse"] == "provisional")
        self.assertEqual(ref["functions"], {"d": 4})
        self.assertNotEqual(ref["input"], ref["requested_input"])
        self.assertEqual(self.call()["counts"], {"computed": 1, "exact": 2})
        self.assertFalse(self.call("--delta")["provisional"])
        self.app.write_bytes(b"11112222OPEN4444ZY")
        self.assertEqual(self.call("--delta")["counts"], {"computed": 3})

    def test_no_carryover_of_partial_results(self):
        self.mapped()
        self.app.write_bytes(b"?111222233334444ZZ")
        self.call()
        self.app.write_bytes(b"?11122223333xxxxZZ")
        self.assertEqual(self.call("--delta")["counts"], {"computed": 3})

    def test_fail_closed(self):
        self.app.write_bytes(b"pending")
        self.assertIn("unfinished", self.call(fail=True))
        self.assertFalse(list(self.cache.rglob("*.json")))
        self.app.write_bytes(b"ok")
        r = self.call()
        (self.cache / r["results"][0]["output"]).write_bytes(b"bad")
        self.assertIn("damaged", self.call(fail=True))

    def test_malformed_manifest(self):
        self.manifest({"a": {"path": "app", "depends": ["missing"]}})
        self.assertIn("unknown dependency", self.call(fail=True))
        self.mapped()
        self.app.write_bytes(b"too short")
        self.assertIn("out-of-bounds", self.call(fail=True))
        self.config.write_text('{"units":{}, "units":{}}')
        self.assertIn("duplicate", self.call(fail=True))

    def test_apk_and_nested_xapk(self):
        name = "lib/arm64-v8a/one.so"
        blob = b"\x7fELF" + bytes(range(250))
        def apk(variant):
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w", compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr(name, blob)
                z.writestr("metadata", variant)
            return b.getvalue()

        self.app.write_bytes(apk(b"v1"))
        self.manifest({"a": {"path": "app", "members": [name]}})
        output = self.call()["results"][0]
        self.assertEqual(output["input"], hashlib.sha256(blob).hexdigest())
        with zipfile.ZipFile(self.root / "v2.xapk", "w") as z:
            z.writestr("base.apk", apk(b"v2"))
        self.manifest({"a": {"path": "v2.xapk", "members": ["base.apk", name]}})
        self.assertEqual(self.call()["counts"], {"exact": 1})

    def test_bad_apk(self):
        name = "lib/x.so"
        self.manifest({"a": {"path": "app", "members": [name]}})
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.app, "w") as z:
                z.writestr(name, b"bad")
                z.writestr(name, b"bad")
        self.assertIn("duplicate", self.call(fail=True))
        with zipfile.ZipFile(self.app, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr(name, bytes(2 << 20))
        self.assertIn("size", self.call(fail=True))
        with zipfile.ZipFile(self.app, "w") as z:
            z.writestr(name, b"not a native library")
        self.assertIn("not ELF", self.call(fail=True))

    def test_offline_shards_and_collect(self):
        self.mapped()
        plan = self.call(mode="plan")["plan"]
        args = ("--expect-plan", plan)
        first = self.call(*args, "--shard", "0/2")
        self.assertIn("missing exact result", self.call(*args, mode="collect", fail=True))
        second = self.call(*args, "--shard", "1/2")
        self.assertEqual(first["groups"] + second["groups"], first["plan_groups"])
        self.assertEqual(first["counts"]["computed"] + second["counts"]["computed"], 3)
        self.assertEqual(self.call(*args, mode="collect")["counts"], {"exact": 3})

    def test_concurrent_processes(self):
        self.manifest({str(i): {"path": "app"} for i in range(6)})
        ps = [subprocess.Popen(self.cmd(), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True) for _ in range(3)]
        counts = 0
        results = [p.communicate(timeout=30) for p in ps]
        for proc, (out, err) in zip(ps, results):
            self.assertEqual(proc.returncode, 0, err)
            counts += json.loads(out)["counts"].get("computed", 0)
        self.assertEqual(counts, 6)
        self.assertEqual(self.engine.with_suffix(".calls").read_text().splitlines(),
                         ["sweep-export"] * 6)

    @unittest.skipUnless(os.environ.get("ZWORD") and platform.machine() == "x86_64"
                         and sys.platform.startswith("linux") and shutil.which("gcc"),
                         "set ZWORD to run the Linux x86-64 integration check")
    def test_real_cli(self):
        self.engine = Path(os.environ["ZWORD"]).resolve()
        assembly = """.text
.globl _start,constant,extra
.type _start,@function
.type constant,@function
.type extra,@function
_start: call constant
ret
.size _start,.-_start
constant: mov $7,%eax
ret
.size constant,.-constant
extra: mov $9,%eax
ret
.size extra,.-extra
"""
        subprocess.run(["gcc", "-nostdlib", "-no-pie", "-Wl,--build-id=none",
                        "-Wl,-Ttext=0x401000", "-x", "assembler", "-", "-o", self.app],
                       input=assembly, text=True, check=True)
        body = self.app.read_bytes()
        pos = body.index(b"\xb8\x07\x00\x00\x00\xc3")
        self.manifest({"whole": {"path": "app"}, "mapped": {"path": "app", "functions": {
            "main": {"address": "0x401000", "offset": pos-6, "size": 6,
                     "depends": ["constant"]},
            "constant": {"address": "0x401006", "offset": pos, "size": 6},
            "extra": {"address": "0x40100c", "offset": pos+6, "size": 6}
        }}})
        self.assertEqual(self.call("--jobs", "2")["counts"], {"computed": 4})
        self.app.write_bytes(body[:pos+1] + b"\x08" + body[pos+2:])
        self.assertEqual(self.call("--delta")["counts"], {"computed": 3, "provisional": 1})
        self.assertEqual(self.call()["counts"], {"computed": 1, "exact": 3})


if __name__ == "__main__":
    unittest.main()
