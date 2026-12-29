#!/usr/bin/env python3
"""Overlap one import and one TSV check with a single native sweep on Linux.

The destination must be new. All stores and unverified output stay private.
The completion receipt and verified exports are published together.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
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


def run(binary, manifest, output, *, workers=4, reference=None, serial=False, reverse=False,
        timeout=1800):
    start = time.perf_counter()
    if not 1 <= workers <= 64 or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("invalid worker count or timeout")
    binary = binary.resolve(strict=True)
    output = output.absolute()
    if os.path.lexists(output):
        raise FileExistsError(output)
    items = validate_inputs(manifest)
    if reverse:
        items.reverse()
    expected = {}
    if reference is not None:
        for line in reference.read_text().splitlines():
            ref = json.loads(line)
            if ref["label"] in expected:
                raise ValueError("duplicate reference label")
            expected[ref["label"]] = ref
        for item in items:
            ref = expected[item["label"]]
            if (ref["sha256"], ref["base"]) != (item["sha256"], item.get("base")):
                raise ValueError("reference input mismatch")
    binary_sha = digest(binary)
    env = {key: value for key, value in os.environ.items() if not key.startswith("ZWORD_")}

    def now():
        return time.perf_counter() - start

    def stage(row, name, began):
        end = now()
        row["stages"][name] = dict(start_s=began, end_s=end, elapsed_s=end - began)

    def command(folder, *args):
        proc = subprocess.run(
            [binary, *args, "--store", folder / "store"], cwd=folder,
            env=dict(env, ZWORD_STATE_DIR=str(folder / "state")), timeout=timeout,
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

    def sweep(prepared):
        folder, row = prepared
        began = now()
        path = folder / "fresh.tsv"
        r = command(folder, "sweep-export", row["binary_id"], "--workers", str(workers),
                    "--output", path)
        count = r["candidate_count"]
        if (r["binary_id"] != row["binary_id"] or r["status"] not in ("complete", "partial")
                or r["sweep"]["workers"] != workers or r["sweep"]["progress"]["pending"] != 0
                or not count == r["exported"] == r["prepared_pending"] == r["sweep"]["published"]
                or path.is_symlink() or not path.is_file()):
            raise ValueError(f"incomplete or reused sweep for {row['label']}")
        stage(row, "sweep", began)
        return folder, row, path, count

    def verify(swept):
        folder, row, path, count = swept
        began = now()
        out = export_digest(path)
        out["bytes_sha256"] = digest(path)
        if (out["rows"] != count or set(out["counts"]) - {"complete", "partial"}
                or reference is not None and out != expected[row["label"]]["output"]):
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
        rows = schedule(items, prepare, sweep, verify, serial)
        if digest(binary) != binary_sha:
            raise ValueError("executable changed during run")
        summary = dict(binary_sha256=binary_sha, workers=workers, serial=serial, reverse=reverse,
                       items=rows, wall_s=now())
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
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--serial", action="store_true")
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument("--timeout", type=float, default=1800, help="seconds per native command")
    result = run(**vars(parser.parse_args()))
    print(f"Verified {len(result['items'])} exports in {result['wall_s']:.6f} s")


if __name__ == "__main__":
    main()
