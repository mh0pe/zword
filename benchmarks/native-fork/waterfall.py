#!/usr/bin/env python3
"""Overlap imports and TSV checks with one or more native sweeps on Linux.

Each parallel lane receives its own physical core set, one active sweep,
one pending import and one verifier. Items are striped in manifest order
after optional reversal. Use --lane-sizes 1,1,5 with three lanes to give
the first two images dedicated lanes and the remaining five a third.
Specify the respective worker counts with --worker-split.
Each lane runs a separate CLI and can use up to 64 physical cores.
The total can exceed 64 if enough distinct physical cores are available.
Verification defaults to a full decode. Use --verify trusted only with a
trusted, previously validated reference containing whole-file hashes.
For new inputs, --verify native uses the standalone Rust verifier. Build
with cargo build --release --manifest-path verify-tsv/Cargo.toml from this
directory. Unusual JSON encodings and numbers use full Python validation.

The destination must be new. All stores and unverified output stay private.
The completion receipt and verified exports are published together.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from compare_native import digest, export_digest, validate_inputs

# Each lane owns its own native worker pool and occupancy bitset.
MAX_WORKERS_PER_LANE = 64


def schedule(items, prepare, sweep, verify, serial):
    if serial:
        return [verify(sweep(prepare(item))) for item in items]
    results = []
    with ThreadPoolExecutor(1) as ahead, ThreadPoolExecutor(1) as behind:
        current = prepare(items[0])
        previous = None
        for i in range(len(items)):
            following = ahead.submit(prepare, items[i + 1]) if i + 1 < len(items) else None
            swept = sweep(current)
            # A slow verifier blocks advancement. Never queue a second
            # completed export behind one that is still being verified.
            if previous is not None:
                results.append(previous.result())
            previous = behind.submit(verify, swept)
            if following is not None:
                current = following.result()
        results.append(previous.result())
    return results


def physical_cpus():
    """Pick one allowed hardware thread per physical core exposed by the guest."""
    allowed = sorted(os.sched_getaffinity(0))
    cores = {}
    for block in Path("/proc/cpuinfo").read_text().split("\n\n"):
        fields = dict(tuple(part.strip() for part in line.split(":", 1))
                      for line in block.splitlines() if ":" in line)
        if all(key in fields for key in ("processor", "physical id", "core id")):
            cores[int(fields["processor"])] = (int(fields["physical id"]), int(fields["core id"]))
    first = {}
    for cpu in allowed:
        if cpu not in cores:
            path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
            cores[cpu] = (int((path / "physical_package_id").read_text()),
                          int((path / "core_id").read_text()))
        first.setdefault(cores[cpu], cpu)
    return list(first.values())


def allocations(workers, parallel_images, worker_split):
    if worker_split is None:
        base, extra = divmod(workers, parallel_images)
        worker_split = [base + (i < extra) for i in range(parallel_images)]
    if (len(worker_split) != parallel_images
            or not all(type(n) is int and 1 <= n <= MAX_WORKERS_PER_LANE for n in worker_split)
            or sum(worker_split) != workers):
        raise ValueError("worker split must assign all workers, with 1 to 64 per lane")
    cpus = physical_cpus()
    if len(cpus) < workers:
        raise ValueError(f"requested {workers} workers but only {len(cpus)} physical cores available")
    lanes = []
    for width in worker_split:
        lanes.append(cpus[:width])
        cpus = cpus[width:]
    return lanes


def lane_groups(items, lanes, sizes):
    if sizes is None:
        return [items[i::lanes] for i in range(lanes)]
    if (len(sizes) != lanes or not all(type(n) is int and n > 0 for n in sizes)
            or sum(sizes) != len(items)):
        raise ValueError("lane sizes must assign each image once, with at least one per lane")
    groups = []
    start = 0
    for size in sizes:
        groups.append(items[start:start + size])
        start += size
    return groups


def parallel(items, cpus, prepare, sweep, verify, groups):
    """Each submitting thread pins its own lane. Child threads and processes inherit it."""
    def lane(group, placement):
        before = os.sched_getaffinity(0)
        try:
            os.sched_setaffinity(0, placement)
            if os.sched_getaffinity(0) != set(placement):
                raise RuntimeError("incomplete lane placement")
            return schedule(group, prepare, lambda r: sweep(r, len(placement)), verify, False)
        finally:
            os.sched_setaffinity(0, before)

    with ThreadPoolExecutor(len(cpus)) as pool:
        futures = [pool.submit(lane, group, placement)
                   for group, placement in zip(groups, cpus, strict=True)]
        rows = {}
        for f in as_completed(futures):
            for row in f.result():
                rows[row["label"]] = row
    return [rows[item["label"]] for item in items]


def trusted_output(out):
    """Only allow complete receipts containing the four validated fingerprints."""
    keys = {"bytes_sha256", "semantic", "pins_and_metadata", "details"}
    if (not isinstance(out, dict) or set(out) != keys | {"rows", "counts"}
            or not all(isinstance(out[k], str) and re.fullmatch("[0-9a-f]{64}", out[k])
                       for k in keys)
            or type(out["rows"]) is not int or out["rows"] <= 0
            or not isinstance(out["counts"], dict)
            or set(out["counts"]) - {"complete", "partial"}
            or not all(type(n) is int and n >= 0 for n in out["counts"].values())
            or sum(out["counts"].values()) != out["rows"]):
        raise ValueError("invalid trusted reference output")


def fingerprint(path, expected, trusted):
    # SHA-256 binds every byte, including row order, text and metadata. Only
    # an exact match may reuse the trusted reference's parsed fingerprints.
    if trusted:
        actual = digest(path)
        if actual == expected["bytes_sha256"]:
            return expected.copy()
    out = export_digest(path)
    out["bytes_sha256"] = actual if trusted else digest(path)
    return out


def native_fingerprint(path, verifier, timeout, env):
    """Stream new output once. Only status 2 requests the full reference parser."""
    proc = subprocess.run([verifier, path], timeout=timeout, env=env,
                          stdin=subprocess.DEVNULL, capture_output=True)
    if proc.returncode == 2:
        return fingerprint(path, None, False), "full"
    proc.check_returncode()
    result = json.loads(proc.stdout)
    trusted_output(result)
    return result, "native"


def run(binary, manifest, output, *, workers=4, reference=None, serial=False, reverse=False,
        timeout=1800, parallel_images=1, worker_split=None, verify="full", verifier=None,
        costs=None, estimate_costs=False, lane_sizes=None):
    start = time.perf_counter()
    if (not 1 <= workers <= MAX_WORKERS_PER_LANE * parallel_images
            or not math.isfinite(timeout) or timeout <= 0):
        raise ValueError("invalid worker count or timeout")
    if not 1 <= parallel_images <= workers or serial and parallel_images > 1:
        raise ValueError("parallel images require a worker per image and non-serial execution")
    if costs is not None and estimate_costs:
        raise ValueError("choose either measured or estimated costs")
    if parallel_images == 1 and worker_split is not None:
        raise ValueError("worker split requires multiple images in parallel")
    if parallel_images == 1 and lane_sizes is not None:
        raise ValueError("lane sizes require multiple images in parallel")
    if verify not in ("full", "trusted", "native"):
        raise ValueError("unknown verification mode")
    if verify == "trusted" and reference is None:
        raise ValueError("trusted verification requires a reference")
    if verify == "native":
        if verifier is None:
            verifier = Path(__file__).parent / "verify-tsv/target/release/zword-verify-tsv"
        verifier = verifier.resolve(strict=True)
        if lane_sizes is None:
            verifier_sha = digest(verifier)
    elif verifier is not None:
        raise ValueError("--verifier requires --verify native")
    binary = binary.resolve(strict=True)
    output = output.absolute()
    if os.path.lexists(output):
        raise FileExistsError(output)
    if lane_sizes is None:
        items = validate_inputs(manifest)
    else:
        # Hash the tools alongside the manifest's input checks. Resolve
        # all futures before any importer, sweep or verifier can start.
        with ThreadPoolExecutor(max_workers=2) as hashes:
            executable = hashes.submit(digest, binary)
            if verify == "native":
                validator = hashes.submit(digest, verifier)
            items = validate_inputs(manifest)
            binary_sha = executable.result()
            if verify == "native":
                verifier_sha = validator.result()
    if reverse:
        items.reverse()
    if parallel_images > len(items):
        raise ValueError("more parallel lanes than images")
    groups = lane_groups(items, parallel_images, lane_sizes) if parallel_images > 1 else None
    cpus = allocations(workers, parallel_images, worker_split) if parallel_images > 1 else None
    expected = {}
    if reference is not None:
        for line in reference.read_text().splitlines():
            ref = json.loads(line)
            if ref["label"] in expected:
                raise ValueError("duplicate reference label")
            expected[ref["label"]] = ref
        for item in items:
            if item["label"] not in expected:
                raise ValueError("missing reference label")
            ref = expected[item["label"]]
            if (ref["sha256"], ref["base"]) != (item["sha256"], item.get("base")):
                raise ValueError("reference input mismatch")
            if verify == "trusted":
                trusted_output(ref.get("output"))
    if lane_sizes is None:
        binary_sha = digest(binary)
    env = {key: value for key, value in os.environ.items() if not key.startswith("ZWORD_")}

    def now():
        return time.perf_counter() - start

    def stage(row, name, began):
        end = now()
        row["stages"][name] = dict(start_s=began, end_s=end, elapsed_s=end - began)

    def command(folder, *args, profile=None):
        child = dict(env, ZWORD_STATE_DIR=str(folder / "state"))
        if profile is not None:
            child["ZWORD_FUNCTION_COSTS"] = str(profile)
        elif estimate_costs and args[0] == "sweep-export":
            child["ZWORD_FUNCTION_SPAN"] = "1"

        proc = subprocess.run(
            [binary, *args, "--store", folder / "store"], cwd=folder,
            env=child, timeout=timeout,
            stdin=subprocess.DEVNULL, capture_output=True, check=True)
        record = json.loads(proc.stdout)
        if record.get("status") in ("failed", "unsupported", "error"):
            raise ValueError(f"{args[0]} failed")
        return record

    def prepare(item):
        began = now()
        folder = Path(tempfile.mkdtemp(dir=scratch))
        (folder / "state").mkdir(mode=0o700)
        (folder / "store").mkdir(mode=0o700)
        if "base" in item:
            identity = command(folder, "firmware", "select", item["path"], "--arch",
                               "cortex-m", "--base", str(item["base"]))
        else:
            identity = command(folder, "import", item["path"])
        bid = identity["binary_id"]
        if not re.fullmatch("[0-9a-f]{64}", bid) or ("base" not in item and bid != item["sha256"]):
            raise ValueError("unexpected input identity")
        row = dict(label=item["label"], sha256=item["sha256"], base=item.get("base"),
                   binary_id=bid, file=item["label"] + ".tsv", stages={})
        stage(row, "prepare", began)
        return folder, row

    def sweep(prepared, width=workers):
        folder, row = prepared
        began = now()
        path = folder / "fresh.tsv"
        profile = None
        if costs is not None:
            path_hint = costs / (row["label"] + ".csv")
            if path_hint.is_file():
                profile = path_hint.resolve(strict=True)
                row["cost_profile_sha256"] = digest(profile)
        r = command(folder, "sweep-export", row["binary_id"], "--workers", str(width),
                    "--output", path, profile=profile)
        count = r["candidate_count"]
        if (r["binary_id"] != row["binary_id"] or r["status"] not in ("complete", "partial")
                or r["sweep"]["workers"] != width or r["sweep"]["progress"]["pending"] != 0
                or not count == r["exported"] == r["prepared_pending"] == r["sweep"]["published"]
                or path.is_symlink() or not path.is_file()):
            raise ValueError(f"incomplete or reused sweep for {row['label']}")
        stage(row, "sweep", began)
        return folder, row, path, count

    def check(swept):
        folder, row, path, count = swept
        began = now()
        ref = expected[row["label"]]["output"] if reference is not None else None
        if verify == "native":
            out, row["verification"] = native_fingerprint(path, verifier, timeout, env)
        else:
            out = fingerprint(path, ref, verify == "trusted")
        if (out["rows"] != count or set(out["counts"]) - {"complete", "partial"}
                or reference is not None and out != ref):
            raise ValueError(f"export mismatch for {row['label']}")
        path.chmod(0o600)
        os.link(path, ready / row["file"])
        shutil.rmtree(folder)
        row["output"] = out
        stage(row, "verify", began)
        return row

    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        ready = Path(scratch) / "verified"
        ready.mkdir(mode=0o700)
        if cpus is None:
            rows = schedule(items, prepare, sweep, check, serial)
        else:
            rows = parallel(items, cpus, prepare, sweep, check, groups)
        if digest(binary) != binary_sha:
            raise ValueError("executable changed during run")
        summary = dict(binary_sha256=binary_sha, workers=workers, serial=serial, reverse=reverse,
                       items=rows, wall_s=now(), verification=verify, parallel_images=parallel_images)
        if verify == "native":
            if digest(verifier) != verifier_sha:
                raise ValueError("verifier changed during run")
            summary["verifier_sha256"] = verifier_sha
        if estimate_costs:
            summary["estimated_costs"] = True
        if cpus is not None:
            summary["lanes"] = [dict(cpus=placement, workers=len(placement),
                                     labels=[r["label"] for r in group])
                                for group, placement in zip(groups, cpus, strict=True)]
        (ready / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        # Exclusively claim the new name, then atomically replace the empty
        # directory on the same filesystem. No earlier file can be overwritten.
        output.mkdir(mode=0o700)
        try:
            ready.rename(output)
        except BaseException:
            output.rmdir()
            raise
        return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("binary", "manifest", "output"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--workers", type=int, default=4,
                        help="total analysis workers across images, up to 64 per lane")
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--verify", choices=("full", "trusted", "native"), default="full",
                        help="decode in Python, compare known hashes or validate fresh TSVs in Rust")
    parser.add_argument("--verifier", type=Path,
                        help="native verifier binary (default verify-tsv/target/release/zword-verify-tsv)")
    parser.add_argument("--parallel-images", type=int, default=1,
                        help="number of independently pinned lanes sharing the worker budget")
    parser.add_argument("--worker-split", type=lambda s: [int(x) for x in s.split(",")],
                        help="workers per lane, e.g. 22,10 with --workers 32 --parallel-images 2")
    parser.add_argument("--lane-sizes", type=lambda s: [int(x) for x in s.split(",")],
                        help="contiguous image counts after reversal, e.g. 1,1,5 for three lanes")
    parser.add_argument("--serial", action="store_true")
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument("--timeout", type=float, default=1800, help="seconds per native command")
    parser.add_argument("--costs", type=Path, help="directory of optional LABEL.csv timing profiles")
    parser.add_argument("--estimate-costs", action="store_true",
                        help="prioritize long call chains using capped gaps between function entries")
    result = run(**vars(parser.parse_args()))
    print(f"Verified {len(result['items'])} exports in {result['wall_s']:.6f} s")


if __name__ == "__main__":
    main()
