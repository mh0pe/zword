#!/usr/bin/env python3
"""Verify a release, recomputing only changed, independently analyzed native images."""

import argparse
from collections import Counter
from contextlib import contextmanager
import fcntl
import json
import math
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time

import fleet

HARNESS = Path(__file__).resolve().parents[2] / "benchmarks/native-fork"
sys.path.insert(0, str(HARNESS))
import waterfall
sys.path.pop(0)


def copy_verified(source, target, checksum):
    # No writable hard links back to the cache, even on the same volume.
    fleet.require(source.is_file() and not source.is_symlink(), "invalid TSV")
    shutil.copyfile(source, target)
    target.chmod(0o600)
    fleet.require(fleet.file_hash(target) == checksum, "damaged TSV")


class Cache:
    """Private local cache. Lock only during cache I/O, never a sweep."""

    def __init__(self, root, limit):
        self.dir = root / "revision-images-v1"
        self.limit = limit
        fleet.check_dir(root)
        fleet.check_dir(self.dir)
        with self.locked():
            self.trim(limit)

    @contextmanager
    def locked(self):
        fd = os.open(self.dir / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "r+b") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            yield

    def trim(self, budget):
        entries = []
        for d in self.dir.iterdir():
            if not fleet.is_digest(d.name):
                continue
            fleet.check_dir(d)
            payload, receipt = d / "data.tsv", d / "receipt.json"
            size = payload.lstat().st_size + receipt.lstat().st_size
            entries.append((d.stat().st_mtime_ns, d, size))
        used = sum(e[2] for e in entries)
        for _, d, size in sorted(entries):
            if used <= budget:
                break
            # Detach the complete entry before deleting either file. An
            # interrupted trim must never expose half of a valid record.
            fleet.require({f.name for f in d.iterdir()} == {"receipt.json", "data.tsv"},
                          "unexpected cache files")
            with tempfile.TemporaryDirectory(dir=self.dir, prefix=".drop-") as tmp:
                d.rename(Path(tmp) / "old")
            used -= size

    def restore(self, key, target):
        with self.locked():
            d = self.dir / key
            if not os.path.lexists(d):
                return None
            fleet.check_dir(d)
            receipt = d / "receipt.json"
            fleet.require(not receipt.is_symlink(), "invalid receipt")
            row = json.loads(receipt.read_bytes(), object_pairs_hook=fleet.unique)
            seal = row.pop("seal")
            fleet.require(row["key"] == key and seal == fleet.digest(row),
                          "damaged cache binding")
            waterfall.trusted_output(row["output"])
            copy_verified(d / "data.tsv", target, row["output"]["bytes_sha256"])
            os.utime(d)
            return row

    def store(self, key, source, row):
        receipt = fleet.encode(dict(row, seal=fleet.digest(row)))
        size = len(receipt) + source.stat().st_size
        if size > self.limit:
            return
        with self.locked():
            dest = self.dir / key
            if os.path.lexists(dest):
                return  # A peer filled this slot while we were computing.
            self.trim(self.limit - size)
            with tempfile.TemporaryDirectory(dir=self.dir, prefix=".new-") as work:
                d = Path(work)
                copy_verified(source, d / "data.tsv", row["output"]["bytes_sha256"])
                fleet.atomic(d / "receipt.json", receipt)
                d.rename(dest)


def capture(manifest, private):
    items = json.loads(manifest.read_text(), object_pairs_hook=fleet.unique)
    fleet.require(isinstance(items, list) and items, "expected a nonempty manifest")
    labels = set()
    for i, item in enumerate(items):
        keys = {"label", "path", "sha256"}
        fleet.fields(item, keys | {"base", "members"}, keys)
        label = item["label"]
        fleet.require(re.fullmatch("[a-zA-Z0-9_-]+", label) and label not in labels,
                      "invalid or duplicate label")
        labels.add(label)
        if "members" in item:
            fleet.require(isinstance(item["members"], list), "invalid member list")
        if "base" in item:
            fleet.require("members" not in item, "raw firmware cannot be an APK member")
            fleet.number(item["base"])
        src = (manifest.parent / item["path"]).resolve(strict=True)
        target = private / str(i)
        checksum = fleet.snapshot(src, target, item.pop("members", None))
        fleet.require(checksum == item["sha256"], "input hash mismatch for " + label)
        item["path"] = str(target)
    return items


def run(binary, manifest, output, *, cache, max_cache_bytes=2 << 30, workers=4,
        parallel_images=1, worker_split=None, reference=None, verify="full", verifier=None,
        timeout=1800):
    start = time.perf_counter()
    output = output.absolute()
    binary = binary.resolve(strict=True)
    if os.path.lexists(output):
        raise FileExistsError(output)
    fleet.require(1 <= parallel_images <= workers <= 64 and math.isfinite(timeout)
                  and timeout > 0 and max_cache_bytes > 0, "invalid resource limit")
    if worker_split is not None:
        fleet.require(parallel_images > 1 and len(worker_split) == parallel_images
                      and all(type(n) is int and n > 0 for n in worker_split)
                      and sum(worker_split) == workers, "invalid worker split")
    fleet.require(verify in ("full", "native", "trusted"), "invalid verification mode")
    if verify == "native":
        verifier = (verifier or HARNESS / "verify-tsv/target/release/zword-verify-tsv").resolve(strict=True)
    else:
        fleet.require(verifier is None, "unexpected verifier")
    fleet.require(verify != "trusted" or reference is not None, "trusted mode requires a reference")
    pins = [binary, Path(__file__), Path(fleet.__file__), Path(waterfall.__file__),
            HARNESS / "compare_native.py"]
    if verifier:
        pins.append(verifier)
    hashes = [fleet.file_hash(path) for path in pins]
    build = fleet.digest("revision-images-v1", hashes, verify, workers, parallel_images, worker_split)
    refs = {}
    if reference is not None:
        for line in reference.read_text().splitlines():
            ref = json.loads(line, object_pairs_hook=fleet.unique)
            fleet.require(ref["label"] not in refs, "duplicate reference label")
            waterfall.trusted_output(ref["output"])
            refs[ref["label"]] = ref
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        private = Path(work)
        ready = private / "ready"
        ready.mkdir(mode=0o700)
        items = capture(manifest, private)
        store = Cache(cache, max_cache_bytes)
        keys, owners, source, missing = {}, {}, {}, []
        for item in items:
            label, base = item["label"], item.get("base")
            ref = refs.get(label)
            if reference is not None:
                fleet.require(ref and (ref["sha256"], ref["base"]) == (item["sha256"], base),
                              "reference input mismatch for " + label)
            key = fleet.digest(build, item["sha256"], base,
                               ref["output"] if verify == "trusted" else None)
            keys[label] = key
            if key in owners:
                continue
            owners[key] = label
            cached = store.restore(key, ready / (label + ".tsv"))
            if cached is None:
                missing.append(item)
            else:
                source[key] = (cached, "exact")
        if missing:
            selected = private / "manifest.json"
            selected.write_bytes(fleet.encode(missing))
            lanes = min(parallel_images, len(missing))
            batch = waterfall.run(binary, selected, private / "batch", workers=workers,
                                  parallel_images=lanes, reference=reference, verify=verify,
                                  verifier=verifier, timeout=timeout,
                                  worker_split=worker_split if lanes == parallel_images else None)
            for row in batch["items"]:
                key = keys[row["label"]]
                waterfall.trusted_output(row["output"])
                (private / "batch" / row["file"]).rename(ready / row["file"])
                source[key] = (dict(key=key, output=row["output"], binary_id=row["binary_id"]),
                               "computed")
        results = []
        for item in items:
            name = item["label"]
            key = keys[name]
            row, kind = source[key]
            if reference is not None:
                fleet.require(row["output"] == refs[name]["output"], "export mismatch for " + name)
            fleet.require(fleet.is_digest(row["binary_id"]) and
                          ("base" in item or row["binary_id"] == item["sha256"]), "bad image ID")
            if owners[key] != name:
                copy_verified(ready / (owners[key] + ".tsv"), ready / (name + ".tsv"),
                              row["output"]["bytes_sha256"])
                kind = "duplicate"
            results.append(dict(row, label=name, sha256=item["sha256"], base=item.get("base"),
                                file=name + ".tsv", reuse=kind))
        fleet.require(hashes == [fleet.file_hash(path) for path in pins], "build changed")
        for item in missing:
            label = item["label"]
            key = keys[label]
            store.store(key, ready / (label + ".tsv"), source[key][0])
        summary = dict(binary_sha256=hashes[0], build=build, workers=workers, verification=verify,
                       counts=dict(Counter(r["reuse"] for r in results)), items=results,
                       wall_s=time.perf_counter() - start)
        (ready / "summary.json").write_bytes(fleet.encode(summary) + b"\n")
        output.mkdir(mode=0o700)
        try:
            ready.rename(output)
        except BaseException:
            output.rmdir()
            raise
        return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "manifest", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--max-cache-bytes", type=int, default=2 << 30)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--parallel-images", type=int, default=1)
    parser.add_argument("--worker-split", type=lambda s: [int(x) for x in s.split(",")])
    parser.add_argument("--timeout", type=float, default=1800)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--verify", choices=("full", "native", "trusted"), default="full")
    parser.add_argument("--verifier", type=Path)
    os.umask(0o077)
    summary = run(**vars(parser.parse_args()))
    print(fleet.encode(summary).decode())


if __name__ == "__main__":
    main()
