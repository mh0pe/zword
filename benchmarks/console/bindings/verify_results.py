"""Cross-check published transfers and evidence using only the standard library."""

from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import unittest
import io
import tempfile
import statistics
from hashlib import sha256

import profiles
import remaining

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "next"
GROUPS = {
    "gamecube": ("nintendo", "ppc_more"),
    "wii": ("nintendo", "wii_extra", "ppc_more"),
    "ps2": ("ps2",),
    "xbox": ("registers", "memory", "sdl", "font", "streams", "variation", "sfnt", "optional"),
}
CALLS = {"call", "bctrl", "blrl", "jalr"}
JUMPS = {"jmp", "bctr", "rfi", "jr"}


def read(path):
    return json.loads((HERE / path).read_bytes())


def ledger(base):
    sites = {platform: {} for platform in GROUPS}
    with (base / "sites.csv").open(newline="") as stream:
        for row in csv.DictReader(stream):
            platform = row["platform"]
            pc = int(row["site"], 16)
            targets = [int(t, 16) for t in row["recorded_targets"].split()]
            if pc in sites[platform] or len(targets) != len(set(targets)):
                raise ValueError(f"duplicate site or target in {base} {platform} {pc:#x}")
            if row["instruction"] not in CALLS | JUMPS:
                raise ValueError(f"unknown transfer {row['instruction']}")
            row["targets"] = set(targets)
            row["sources"] = set(row["evidence"].split())
            sites[platform][pc] = row
    return sites


def pairs(rows):
    return {(pc, target) for pc, r in rows.items() for target in r["targets"]}


def edges(group, platform="xbox"):
    return read(f"{group}/{platform}.json")["edges"]


def manifest(group, platform="xbox"):
    return {(e["site"], e["target"], e["kind"]) for e in edges(group, platform)}


class Bindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old = ledger(PRIOR)
        cls.sites = ledger(HERE)
        cls.before = read(PRIOR / "checks.json")
        cls.after = read("checks.json")

    def test_census(self):
        self.assertEqual(set(self.before), set(GROUPS))
        self.assertEqual(set(self.after), set(GROUPS))
        for platform in GROUPS:
            with self.subTest(platform=platform):
                old, current = self.old[platform], self.sites[platform]
                before, after = self.before[platform], self.after[platform]
                self.assertLessEqual(old.keys(), current.keys())
                for pc, row in old.items():
                    for key in ("initial_status", "instruction", "live_operand"):
                        self.assertEqual(row[key], current[pc][key], (hex(pc), key))
                for rows, checks in ((old, before), (current, after)):
                    missing = sorted(pc for pc, r in rows.items() if not r["targets"])
                    self.assertEqual(checks["all_missing_pcs"], list(map(hex, missing)))
                    self.assertEqual(checks["sites"], len(rows))
                    self.assertEqual(checks["covered_sites"], len(rows) - len(missing))
                    self.assertEqual(checks["pairs"], len(pairs(rows)))
                unresolved = {pc for pc, row in old.items() if not row["targets"]}
                fresh = current.keys() - old.keys()
                covered = {pc for pc, r in current.items() if r["targets"]}
                self.assertEqual(after["prior_open_recovered"], len(unresolved & covered))
                self.assertEqual(after["prior_still_open"], len(unresolved - covered))
                self.assertEqual(after["added_pcs"], list(map(hex, sorted(fresh))))
                self.assertEqual(after["added_sites"], len(fresh))
                self.assertEqual(after["added_open"], len(fresh - covered))
                self.assertEqual(after["added_pairs"], len(pairs(current) - pairs(old)))
                self.assertEqual(after["retracted_pairs"], 0)
                self.assertEqual(after["original_missing_pcs"], [
                    hex(pc) for pc in sorted(current.keys() - covered)
                    if current[pc]["initial_status"] == "open"
                ])
                self.assertEqual(after["prior_open_remaining"], len(after["original_missing_pcs"]))
                if platform == "xbox":
                    exits = before["service_exits"].copy()
                    exits["3"] -= 1
                    exits["10"] += 1
                    self.assertEqual(after["changed_root"], "0xd7d40")
                    self.assertEqual(after["service_exits"], exits)
                    self.assertEqual(after["prior_service_log_sha256"], before["service_log_sha256"])
                    self.assertEqual(after["service_log_sha256"],
                                     "b468ec488775676f8ece903240aa1661f476f9126d51b5f41fa1fd79c4961184")
                else:
                    self.assertEqual(after["service_exits"], before["service_exits"])
                    self.assertEqual(after["service_log_sha256"], before["service_log_sha256"])
                for key in ("image", "roots"):
                    self.assertEqual(before[key], after[key], key)
                self.assertEqual(sum(after["service_exits"].values()), after["roots"])
                self.assertGreaterEqual(after["nodes"], before["nodes"])

    def test_remaining(self):
        out = io.StringIO()
        remaining.write(out)
        self.assertEqual(out.getvalue(), (HERE / "remaining.csv").read_text())
        rows = list(csv.DictReader(io.StringIO(out.getvalue())))
        self.assertCountEqual(
            [(r["platform"], r["site"]) for r in rows],
            [(k, pc) for k, check in self.after.items() for pc in check["all_missing_pcs"]],
        )
        for r in rows:
            self.assertEqual(bool(r["evidence"]), r["disposition"] != "unverified")

    def test_additional_guards(self):
        usb = read("memory/empty.json")
        self.assertEqual(len(usb), 10)
        self.assertEqual(sum(v["count"] for v in usb.values()), 262)
        optional = read("optional/empty.json")
        self.assertEqual(len(optional), 24)
        self.assertEqual(sum(v["checks"] for v in optional.values()), 51)
        for pc, r in list(usb.items()) + list(optional.items()):
            self.assertFalse(self.sites["xbox"][int(pc, 16)]["targets"])
            self.assertNotEqual(int(r["next_pc"], 16), int(pc, 16))
        self.assertEqual(set(read("font/empty.json")) &
                         {hex(p) for p, r in self.sites["xbox"].items() if r["targets"]},
                         {hex(e["site"]) for e in edges("variation")})

    def test_regressions(self):
        self.assertEqual(read("source-checks.json"), read(PRIOR / "source-checks.json"))
        self.assertEqual(read("render.json"), read(PRIOR / "xbox/render.json"))

    def test_changed_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profile.log"
            path.write_bytes(profiles.AFTER)
            expected = sha256(profiles.BEFORE).hexdigest()
            self.assertEqual(profiles.original_digest("xbox", path), expected)
            for data in (profiles.BEFORE, profiles.AFTER * 2, profiles.AFTER[:-1]):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    profiles.original_digest("xbox", path)
            path.write_bytes(profiles.AFTER + b"changed")
            self.assertNotEqual(profiles.original_digest("xbox", path), expected)
        r = read("imports/receipt.json")["imports"]["0xd7d77"]
        self.assertEqual(r["service"], "xboxkrnl!289:RtlInitAnsiString:stdcall:8")
        self.assertEqual(int(r["target"], 16), 2147483937)

    def test_manifest_union(self):
        # Every new destination must be supported by the named input. A correct
        # count alone would not catch a swapped destination or a lost old pair.
        for platform, groups in GROUPS.items():
            current, old = self.sites[platform], self.old[platform]
            expected = pairs(old)
            sources = defaultdict(set, {pc: r["sources"].copy() for pc, r in old.items()})
            for group in groups:
                with self.subTest(platform=platform, group=group):
                    data = read(f"{group}/{platform}.json")
                    self.assertEqual(data["version"], 1)
                    self.assertEqual(data["platform"], platform)
                    self.assertEqual(data["sha256"], self.before[platform]["image"])
                    label = group + "_bindings"
                    seen = set()
                    for edge in data["edges"]:
                        pc, target = edge["site"], edge["target"]
                        self.assertNotIn((pc, target), seen)
                        self.assertIn(pc, current)
                        self.assertGreater(target, 0)
                        self.assertLess(target, 1 << 32)
                        if platform != "xbox":
                            self.assertEqual((pc | target) & 3, 0)
                        else:
                            self.assertTrue(0x11000 <= target < 0x1dd800)
                        kind = "call" if current[pc]["instruction"] in CALLS else "jump"
                        self.assertEqual(edge["kind"], kind, hex(pc))
                        seen.add((pc, target))
                        sources[pc].add(label)
                    self.assertEqual(self.after[platform]["feeds"][label], {
                        "sites": len({pc for pc, _ in seen}), "pairs": len(seen)
                    })
                    expected.update(seen)
            self.assertEqual(pairs(current), expected, platform)
            for pc, row in current.items():
                self.assertEqual(row["sources"], sources[pc], hex(pc))
                self.assertEqual(bool(row["targets"]), bool(row["sources"]), hex(pc))

    def test_cpu_comparisons(self):
        for platform, rows in self.sites.items():
            with self.subTest(platform=platform):
                check = self.after[platform]
                differential = check["differential"]
                self.assertEqual(check["paired_operand_checks"], len(pairs(rows)))
                self.assertEqual(check["dispatch_checks"], 2 * len(rows))
                self.assertEqual(differential["controlled_sites"], len(rows))
                self.assertEqual(differential["recorded_pairs"], len(pairs(rows)))
                # One controlled trial plus one per observed destination.
                linked = sum(1 + len(r["targets"]) for r in rows.values()
                             if r["instruction"] in CALLS)
                self.assertEqual(differential["link_changes"], linked)
                delayed = len(rows) + len(pairs(rows)) if platform == "ps2" else 0
                self.assertEqual(differential["delay_slots"], delayed)
                trial = read("late.json")[platform]
                self.assertEqual(trial["all_sites_tested"], len(rows))
                self.assertEqual(trial["failures"], 0)
                self.assertTrue(trial["compiled_on_first_use"])
                self.assertEqual(trial["synthetic_return_address"],
                                 differential["controlled_target"])

    def test_nintendo(self):
        for platform in ("gamecube", "wii"):
            with self.subTest(platform=platform):
                proof = read(f"nintendo/{platform}-checks.json")
                prior = read(PRIOR / f"nintendo/{platform}-checks.json")
                self.assertEqual(proof["checkpoint_sha256"], prior["checkpoint_sha256"])
                self.assertEqual(prior["original_sha256"], self.after[platform]["image"])
                observations = set()
                for row in proof["observations"]:
                    self.assertTrue(row["source"])
                    self.assertGreater(row["steps"], 0)
                    self.assertTrue(0x80000000 <= row["target"] < 0x81800000)
                    observations.add((row["site"], row["target"], row["kind"]))
                self.assertEqual(observations, manifest("nintendo", platform))

        for group, platform in (("wii_extra", "wii"), ("ppc_more", "wii"), ("ppc_more", "gamecube")):
            extra = read(f"{group}/{platform}-checks.json")
            self.assertEqual(extra["sha256"], self.after[platform]["image"])
            for row in extra["observations"]:
                self.assertTrue(row["source"])
                self.assertGreater(row["steps"], 0)
            self.assertEqual({(r["site"], r["target"], r["kind"])
                              for r in extra["observations"]}, manifest(group, platform))

    def test_wii_guards(self):
        skips = read("wii_extra/wii-checks.json")["skips"]
        self.assertCountEqual([r["site"] for r in skips],
                              ["0x8001ce84", "0x80023330", "0x80023330", "0x8001d80c"])
        for r in skips:
            self.assertFalse(self.sites["wii"][int(r["site"], 16)]["targets"])
            self.assertGreater(r["steps"], 0)
            self.assertNotEqual(r["site"], r["next_pc"])
            self.assertNotEqual(r["guard"], r["site"])

    def test_xbox_replay(self):
        prior = read(PRIOR / "xbox/play.json")

        def strip_times(results):
            return [{key: val for key, val in row.items()
                     if key not in ("loop_seconds", "run_seconds")} for row in results]

        for name in ("play", "tuned"):
            observed = read(f"replay/{name}.json")
            for key in ("image", "level", "device", "pre_enumerated"):
                self.assertEqual(observed[key], prior[key])
            self.assertEqual(strip_times(observed["results"]), strip_times(prior["results"]))
            for case in observed["results"]:
                self.assertEqual(case["bit_exact_samples"], 31)
                self.assertEqual(case["dma"]["dma_verified"], 31)
        timing = read("replay/timing.json")
        self.assertEqual(timing["image"], prior["image"])
        self.assertEqual(timing["steps_per_triplet"], sum(r["guest_steps"] for r in prior["results"]))
        for field, values in timing["medians"].items():
            for mode in ("binary", "index"):
                rows = timing["samples"][mode]
                self.assertEqual(len(rows), 4)
                self.assertEqual(values[mode+"_seconds"], statistics.median(r[field] for r in rows))
            self.assertAlmostEqual(values["ratio"], values["binary_seconds"]/values["index_seconds"])
        perf = read("replay/performance.json")
        self.assertLessEqual(perf["selected_hits"], perf["total_hits"])
        self.assertGreaterEqual(perf["selected_hits"], .98*perf["total_hits"])
        for field, values in perf["medians"].items():
            for mode in ("base", "tuned"):
                rows = perf["samples"][mode]
                self.assertEqual(len(rows), 3)
                self.assertEqual(values[mode], statistics.median(r[field] for r in rows))

    def test_xbox_objects(self):
        for group, filename in (
            ("registers", "observations.json"), ("memory", "proof.json"),
            ("font", "observations.json"), ("streams", "observations.json"),
            ("variation", "observations.json"), ("sfnt", "observations.json"),
            ("optional", "observations.json"),
        ):
            with self.subTest(group=group):
                proof = read(f"{group}/{filename}")
                if group == "memory":
                    self.assertEqual(proof["sha256"], self.before["xbox"]["image"])
                    proof = proof["conditional"]
                observed = set()
                for row in proof:
                    pc = int(row["pc"], 16)
                    self.assertTrue(row["source"])
                    if "operand" in row:
                        self.assertEqual(row["operand"], self.sites["xbox"][pc]["live_operand"])
                    observed.add((pc, int(row["target"], 16), row.get("kind", "call")))
                self.assertEqual(observed, manifest(group))

    def test_sdl(self):
        proof = read("sdl/video.json")
        snapshots = [r for r in read(PRIOR / "xbox/registrations.json") if r["state"]]
        self.assertTrue(snapshots)
        self.assertEqual({r["image"] for r in snapshots}, {proof["image"]})
        self.assertEqual(proof["image"], self.before["xbox"]["image"])
        self.assertEqual(set(proof["sites"]), {
            hex(pc) for pc, r in self.old["xbox"].items()
            if 0xf5000 <= pc < 0xfd000 and not r["targets"]
        })
        observed = set()
        for addr, row in proof["sites"].items():
            pc, target = int(addr, 16), int(row["value"], 16)
            if row["object"] == "video" and int(row["slot"], 16) < 0x120:
                self.assertEqual(row["cxbx_states"], len(snapshots))
                for snap in snapshots:
                    self.assertEqual(snap["video_slots"].get(row["slot"], 0), target, addr)
            if row["result"] == "call":
                observed.add((pc, target, "call"))
            elif row["result"] == "other-probe":
                self.assertIn((pc, target, "call"), manifest("memory"))
            else:
                self.assertEqual(target, 0, addr)
                if row["result"] == "skipped":
                    self.assertNotEqual(int(row["next_pc"], 16), pc)
                else:
                    self.assertEqual(row["result"], "empty-slot")
                    self.assertNotEqual(row["window_check"], row["window_rejected"])
        self.assertEqual(observed, manifest("sdl"))

    def test_imports(self):
        proof = read("imports/receipt.json")
        rows = self.sites["xbox"]
        imports = proof["imports"]
        count = len(imports)
        self.assertEqual(proof["sha256"], self.before["xbox"]["image"])
        self.assertEqual({hex(pc) for pc, r in rows.items() if r["guarded_service"]}, set(imports))
        self.assertEqual(self.after["xbox"]["separate_import_sites"], count)
        for key in ("sites", "unicorn_calls", "generated_calls"):
            self.assertEqual(proof[key], count)
        self.assertEqual(proof["ordinals"], len({v["target"] for v in imports.values()}))
        self.assertEqual(proof["fallbacks"], 3 * count)
        self.assertEqual(proof["rejected_frames_or_services"], 4 * count)
        for pc, record in read(PRIOR / "xbox/tables/imports.json").items():
            for key, value in record.items():
                self.assertEqual(imports[pc][key], value, (pc, key))
        for addr, r in imports.items():
            pc = int(addr, 16)
            row = rows[pc]
            self.assertFalse(row["targets"], addr)
            self.assertEqual(row["instruction"], "call")
            self.assertEqual(row["live_operand"], r["reg"])
            self.assertEqual(row["guarded_service"], r["service"])
            self.assertLess(int(r["load"], 16), pc)
            self.assertGreater(int(r["resume"], 16), pc)
            self.assertLessEqual(r["skipped_calls"], r["skipped_instructions"])
            if r["skipped_calls"]:
                self.assertIn(r["reg"], ("ebp", "ebx", "esi", "edi"))
            ordinal, symbol, abi, size = r["service"].split(":")
            self.assertTrue(symbol)
            self.assertTrue(ordinal.startswith("xboxkrnl!"))
            self.assertEqual(int(r["target"], 16), 0x80000000 | int(ordinal.split("!")[1]))
            self.assertIn(abi, ("cdecl", "stdcall", "fastcall"))
            cleanup = 0 if abi == "cdecl" else int(size)
            if abi == "fastcall":
                cleanup = max(0, cleanup - 8)
            self.assertEqual(r["stack_cleanup"], cleanup, addr)

    def test_ps2(self):
        proof, play = read("ps2/audit.json"), read("ps2/play.json")
        self.assertEqual(proof["sha256"], self.before["ps2"]["image"])
        self.assertEqual(play["elf_sha256"], proof["sha256"])
        self.assertEqual(set(proof["sites"]), set(self.before["ps2"]["all_missing_pcs"]))
        self.assertEqual(proof["counts"], Counter(
            r["classification"] for r in proof["sites"].values()
        ))
        self.assertEqual(play["gap_sites"], {"checked": len(proof["sites"]), "hit": []})
        self.assertFalse(proof["added_edges"])
        self.assertFalse(edges("ps2", "ps2"))
        for addr, r in proof["sites"].items():
            row = self.sites["ps2"][int(addr, 16)]
            self.assertFalse(row["targets"], addr)
            self.assertEqual(row["instruction"], "jalr")
            if "transfer_register" in r:
                self.assertEqual(row["live_operand"], f"r{r['transfer_register']} before delay slot")
            if r["classification"] == "caller_supplied":
                self.assertEqual((r["argument"], r["slot"]), ("a0[0:12]", "sp+16"))
            else:
                self.assertGreater(r["generated_steps"], 0)
                self.assertGreater(*r["cfg_counts"])
        for mode in ("idle", "attack"):
            record = play[mode]
            self.assertEqual(record["play_sha256"], record["generated_sha256"])
            self.assertGreater(record["player_samples"], 0)
            self.assertTrue(record["frames"])
            for f in record["frames"].values():
                self.assertEqual(f["play"]["sha256"], f["generated"]["sha256"])
            transfers = 0
            for pc, dst, play_count, c_count in record["generated_pairs"]:
                self.assertEqual(play_count, c_count, (pc, dst))
                self.assertIn(int(dst, 16), self.sites["ps2"][int(pc, 16)]["targets"])
                transfers += c_count
            self.assertEqual(transfers, record["transfers"]["generated"])


if __name__ == "__main__":
    unittest.main()
