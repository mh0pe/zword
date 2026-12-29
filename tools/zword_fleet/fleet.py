#!/usr/bin/env python3
"""Private, process-safe incremental scheduler for the Zword native CLI."""

import argparse
import collections
import concurrent.futures
import fcntl
import hashlib
import heapq
import json
import mmap
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def digest(*parts):
    return hashlib.sha256(encode(parts)).hexdigest()


def file_hash(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def number(value):
    if isinstance(value, str):
        value = int(value, 0)
    require(type(value) is int and 0 <= value < 2**64, "expected unsigned integer")
    return value


def fields(obj, allowed, required):
    require(isinstance(obj, dict) and required <= obj.keys() <= allowed, "invalid manifest fields")


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def dependencies(spec, nodes):
    ds = spec.get("depends", [])
    require(isinstance(ds, list) and all(isinstance(d, str) and d in nodes for d in ds),
            "unknown dependency or invalid depends list")
    return sorted(set(ds))


def components(nodes):
    """Yield strongly connected groups dependencies-first, without recursion."""
    edges = {}
    inverse = {n: [] for n in nodes}
    for n, spec in nodes.items():
        edges[n] = dependencies(spec, nodes)
        for d in edges[n]:
            inverse[d].append(n)

    def visit(graph, start, seen):
        finished = []
        stack = [(start, False)]
        while stack:
            node, returning = stack.pop()
            if returning:
                finished.append(node)
            elif node not in seen:
                seen.add(node)
                stack.append((node, True))
                stack.extend((d, False) for d in graph[node])
        return finished

    order, seen = [], set()
    for n in sorted(nodes):
        order.extend(visit(inverse, n, seen))
    seen.clear()
    for n in reversed(order):
        if n not in seen:
            group = sorted(visit(edges, n, seen))
            yield group, sorted({d for v in group for d in edges[v]} - set(group))


def extract(src, names, dst):
    """Read one explicit ELF from an APK or an APK inside an XAPK."""
    # Bound central directory parsing before zipfile constructs its member list.
    length = src.seek(0, 2)
    src.seek(max(0, length - 65535 - 22 - 20))
    tail = src.read()
    pos = tail.rfind(b"PK\x05\x06")
    require(0 <= pos <= len(tail) - 22, "missing ZIP directory")
    _, disk, index_disk, entries, total, size, start, comment = struct.unpack_from(
        "<4s4H2IH", tail, pos)
    require(not disk and not index_disk and entries == total < 65535
            and size <= (8 << 20) and len(tail) - pos == 22 + comment
            and start + size <= length - 22 - comment
            and (pos < 20 or tail[pos - 20:pos - 16] != b"PK\x06\x07"),
            "unsupported ZIP directory")
    with zipfile.ZipFile(src) as archive:
        hits = [z for z in archive.infolist() if z.orig_filename == names[0]]
        require(len(hits) == 1, "missing or duplicate ZIP member")
        member = hits[0]
        require(member.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                and not member.flag_bits & 1 and not member.is_dir()
                and 0 < member.file_size <= min(1 << 30, 512 * member.compress_size)
                and member.compress_size <= (2 << 30), "unsupported ZIP member or size")
        with archive.open(member) as payload:
            if len(names) == 1:
                return copy_body(payload, dst, member.file_size, elf=True)
            with tempfile.TemporaryFile() as inner:
                copy_body(payload, inner, member.file_size)
                return extract(inner, names[1:], dst)


def copy_body(src, dst, length, elf=False):
    h = hashlib.sha256()
    left = length
    while chunk := src.read(1024 * 1024):
        if elf and left == length:
            require(chunk.startswith(b"\x7fELF"), "APK member is not ELF")
        left -= len(chunk)
        require(left >= 0, "input grew during capture")
        h.update(chunk)
        dst.write(chunk)
    require(left == 0 and length > 0, "empty or truncated input")
    return h.hexdigest()


def snapshot(path, target, members):
    """Private copy prevents later input edits from changing a running job."""
    require(path.is_file(), "input must be a regular file")
    with path.open("rb") as src, target.open("xb") as dst:
        before = os.fstat(src.fileno())
        if members is not None:
            require(isinstance(members, list) and len(members) in (1, 2)
                    and all(isinstance(m, str) and m and "\x00" not in m for m in members),
                    "expected one or two literal ZIP member names")
            checksum = extract(src, members, dst)
        else:
            checksum = copy_body(src, dst, before.st_size)
        after = os.fstat(src.fileno())
        require((before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns),
                "input changed during capture")
    target.chmod(0o400)
    return checksum


def ranges(path, funcs):
    """Anything not covered by a declared body invalidates all groups."""
    intervals, addresses = [], set()
    for n, spec in funcs.items():
        start, size, addr = spec["offset"], spec["size"], spec["address"]
        require(size and addr not in addresses, "empty function or duplicate address")
        addresses.add(addr)
        intervals.append((start, start + size, n))
    context = hashlib.sha256()
    bodies, cursor = {}, 0
    with path.open("rb") as src, mmap.mmap(src.fileno(), 0, access=mmap.ACCESS_READ) as image:
        with memoryview(image) as view:
            for start, end, n in sorted(intervals):
                require(cursor <= start and end <= len(view), "overlapping or out-of-bounds functions")
                context.update(view[cursor:start])
                bodies[n] = hashlib.sha256(view[start:end]).hexdigest()
                cursor = end
            context.update(view[cursor:])
    return digest(context.hexdigest(), funcs), bodies


def plan(manifest, scratch, engine, workers):
    doc = json.loads(manifest.read_text(), object_pairs_hook=unique)
    fields(doc, {"units"}, {"units"})
    units = doc["units"]
    require(isinstance(units, dict) and units, "empty units")
    images, inputs, jobs = {}, {}, []
    base = manifest.resolve().parent
    for i, (n, unit) in enumerate(sorted(units.items())):
        fields(unit, {"path", "members", "depends", "cortex_m_base", "functions"}, {"path"})
        require(isinstance(unit["path"], str), "expected input path")
        source = (base / unit["path"]).resolve(strict=True)
        require(source.is_relative_to(base), "path escapes manifest directory")
        if "cortex_m_base" in unit:
            require("members" not in unit, "raw firmware and APK members are distinct inputs")
            number(unit["cortex_m_base"])
        # Hash the same integer ranges and dependency sets used for execution.
        # Manifest generators may change number bases and edge ordering.
        unit["depends"] = dependencies(unit, units)
        if "functions" in unit:
            funcs = unit["functions"]
            require(isinstance(funcs, dict) and funcs, "empty function map")
            for spec in funcs.values():
                required = {"address", "offset", "size"}
                fields(spec, required | {"depends"}, required)
                for field in required:
                    spec[field] = number(spec[field])
                spec["depends"] = dependencies(spec, funcs)
        target = scratch / str(i) / "input"
        target.parent.mkdir(mode=0o700)
        if "members" in unit:
            require(isinstance(unit["members"], list), "invalid member list")
        inputs[n] = snapshot(source, target, unit.get("members"))
        images[n] = target
    build = digest("fleet-1", file_hash(Path(__file__)), file_hash(engine))
    namespace = digest(build, workers)
    unit_keys = {}
    for group, deps in components(units):
        external = [(d, unit_keys[d]) for d in deps]
        # Selecting byte-identical native members in a repacked app is an exact hit.
        specs = [(n, inputs[n], {k: v for k, v in units[n].items()
                  if k not in {"path", "members"}}) for n in group]
        # Only whole sweeps receive --workers. Keep it in the pinned plan,
        # sweep keys and every group that depends on a sweep.
        scope = build if all("functions" in units[n] for n in group) else namespace
        group_key = digest(scope, specs, external)
        for n in group:
            unit_keys[n] = group_key
            unit = units[n]
            common = {"unit": n, "input": inputs[n], "base": unit.get("cortex_m_base")}
            if "functions" not in unit:
                jobs.append(dict(common, key=digest("sweep", n, group_key), functions={},
                                 weight=images[n].stat().st_size))
                continue
            funcs = unit["functions"]
            context, bodies = ranges(images[n], funcs)
            # A cycle across whole images conservatively binds every image in it.
            prefix = digest(scope, context, n, common["base"], external,
                            group_key if len(group) > 1 else None)
            keys = {}
            for members, dep in components(funcs):
                fingerprint = digest(prefix, [(m, bodies[m]) for m in members],
                                     [(m, keys[m]) for m in dep])
                keys.update(dict.fromkeys(members, fingerprint))
                addresses = {m: funcs[m]["address"] for m in members}
                jobs.append(dict(common, key=digest(fingerprint, inputs[n]), hint=fingerprint,
                                 functions=addresses,
                                 weight=sum(funcs[m]["size"] for m in members)))
    return images, jobs, digest(namespace, jobs)


def shard_jobs(jobs, partition):
    """Assign the largest remaining group to the lightest host."""
    index, count = map(int, partition.split("/"))
    require(0 <= index < count <= 65536, "expected zero-based I/N shard")
    heap = [(0, i) for i in range(count)]
    chosen = set()
    for task in sorted(jobs, key=lambda j: (-j["weight"], j["key"])):
        cost, host = heap[0]
        if host == index:
            chosen.add(task["key"])
        heapq.heapreplace(heap, (cost + task["weight"], host))
    return [j for j in jobs if j["key"] in chosen]


def invoke(engine, store, timeout, *args):
    # The manifest is data, never a command or a list of arbitrary CLI flags.
    proc = subprocess.run([engine, *args, "--store", store], capture_output=True,
                          timeout=timeout, stdin=subprocess.DEVNULL, cwd=store.parent)
    require(proc.returncode == 0, f"zword {args[0]} exited {proc.returncode}")
    return json.loads(proc.stdout)


def run_group(args, job, image, out):
    store = image.parent / "store"

    def call(*params):
        return invoke(args.zword, store, args.timeout, *params)

    target = image
    if job["base"] is not None:
        view = call("firmware", "select", image, "--arch", "cortex-m",
                    "--base", hex(number(job["base"])))
        target = view["binary_id"]
        require(is_digest(target), "bad firmware view ID")
    statuses = collections.Counter()
    if not job["functions"]:
        reply = call("sweep-export", target, "--workers", str(args.workers), "--output", out)
        count = reply["candidate_count"]
        require(reply.get("status") in {"complete", "partial"} and count > 0
                and count == reply["exported"] and reply["sweep"]["progress"]["pending"] == 0,
                "unfinished sweep")
        require(reply["binary_id"] == (job["input"] if target == image else target),
                "sweep returned for a different input, use a thin binary")
        with out.open("rb") as f:
            for row in f:
                _, status, _, _ = row.rstrip(b"\n").split(b"\t", 3)
                statuses[status.decode()] += 1
        require(sum(statuses.values()) == count and set(statuses) <= {"complete", "partial"},
                "missing or failed export rows")
        return {"status": reply["status"], "rows": statuses, "binary_id": reply["binary_id"]}
    # Retain original pins and all pages. Never relabel a previous image as current.
    with out.open("xb") as stream:
        for name, address in job["functions"].items():
            offset, pending, partial, artifact = 0, 0, False, None
            while True:
                reply = call("decompile", target, hex(address), "--offset", str(offset),
                             "--detail", "full", "--no-debug-info", "--no-types",
                             "--no-classes", "--no-annotations", "--budget-ms", "600000")
                if reply["status"] == "preparing" or reply.get("refinement"):
                    pending += 1
                    require(pending <= 8, "analysis did not settle")
                    continue
                require(reply["status"] in {"complete", "partial"}
                        and number(reply["address"]) == address and reply["offset"] == offset,
                        "unexpected function page")
                require(reply["binary_id"] == (job["input"] if target == image else target),
                        "function returned for a different input")
                pin = reply["decompilation"]["artifact_id"]
                require(pin and (artifact is None or artifact == pin), "artifact changed between pages")
                artifact = pin
                stream.write(encode({"name": name, "page": reply}) + b"\n")
                partial |= reply["status"] != "complete" or reply.get("analysis_status") != "complete"
                nxt = reply["next_offset"]
                if nxt is None:
                    break
                require(type(nxt) is int and nxt > offset, "pagination stalled")
                offset = nxt
            statuses["partial" if partial else "complete"] += 1
    return {"status": "partial" if statuses["partial"] else "complete",
            "rows": statuses, "binary_id": reply["binary_id"]}


def is_digest(s):
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def check_dir(path):
    path.mkdir(exist_ok=True, mode=0o700)
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid() and s.st_mode & 0o077 == 0,
            f"{path} must be a private directory owned by this user (0700)")


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)


def execute(args, job, image):
    key = job["key"]
    hint = job.get("hint")
    shard = args.cache / (hint or key)[:2]
    check_dir(shard)
    lock = shard / ((hint or key) + ".lock")
    suffix = ".jsonl" if hint else ".tsv"

    def cached(k, kind):
        receipt = shard / (k + ".json")
        if not receipt.exists():
            return None
        require(not receipt.is_symlink(), "invalid cache receipt")
        record = json.loads(receipt.read_bytes())
        seal = record.pop("seal")
        source = record["input"]
        require(is_digest(source) and record["key"] == k and record["unit"] == job["unit"]
                and record.get("hint") == hint and digest(record) == seal, "invalid cache binding")
        if hint:
            require(k == digest(hint, source), "bad function binding")
        if kind == "exact":
            require(source == job["input"], "stale input")
        else:
            require(record["status"] == "complete" and not record["rows"].get("partial"),
                    "incomplete delta reference")
        data = shard / (k + suffix)
        require(not data.is_symlink() and data.is_file() and file_hash(data) == record["sha256"],
                "damaged cached data")
        return dict(record, requested_input=job["input"], reuse=kind,
                    output=str(data.relative_to(args.cache)))

    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+b") as held:
        try:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        found = cached(key, "exact")
        if found:
            return found
        require(args.command != "collect", "missing exact result for " + key)
        if hint:
            pointer = shard / (hint + ".ref")
            if args.delta and pointer.exists():
                require(not pointer.is_symlink(), "invalid delta reference")
                old_key = pointer.read_text()
                require(is_digest(old_key), "bad delta key")
                if old_key != key:
                    old = cached(old_key, "provisional")
                    if old:
                        return old
        with tempfile.TemporaryDirectory(dir=image.parent) as tmp:
            source = Path(tmp) / ("rows" + suffix)
            began = time.monotonic()
            summary = run_group(args, job, image, source)
            # Export locally. Only the immutable payload and receipt cross the network.
            dest = shard / (key + suffix)
            with tempfile.NamedTemporaryFile(dir=shard, delete=False) as staged:
                with source.open("rb") as f:
                    shutil.copyfileobj(f, staged)
                staged.flush()
                os.fsync(staged.fileno())
            checksum = file_hash(source)
            require(file_hash(Path(staged.name)) == checksum, "payload transfer failed")
            os.replace(staged.name, dest)
            record = dict(job, **summary, sha256=checksum,
                          seconds=round(time.monotonic() - began, 6))
            atomic(shard / (key + ".json"), encode(dict(record, seal=digest(record))))
            if hint and record["status"] == "complete":
                atomic(pointer, key.encode())
            return dict(record, requested_input=job["input"], reuse="computed",
                        output=str(dest.relative_to(args.cache)))


def run(args):
    args.zword = args.zword.resolve(strict=True)
    require(1 <= args.jobs <= 128 and 1 <= args.workers <= 64 and args.timeout > 0,
            "invalid jobs, workers or timeout")
    with tempfile.TemporaryDirectory() as folder:
        images, jobs, identity = plan(args.manifest, Path(folder), args.zword, args.workers)
        if args.expect_plan:
            require(identity == args.expect_plan, "plan mismatch")
        if args.command == "plan":
            return dict(plan=identity, groups=len(jobs), units=len(images))
        full_count = len(jobs)
        if args.shard:
            jobs = shard_jobs(jobs, args.shard)
        check_dir(args.cache)
        pending = list(range(len(jobs)))
        rows = [None] * len(jobs)

        def work(i):
            return execute(args, jobs[i], images[jobs[i]["unit"]])

        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            while pending:
                busy = []
                for i, row in zip(pending, pool.map(work, pending)):
                    if row is None:
                        busy.append(i)
                    rows[i] = row
                if len(busy) == len(pending):
                    time.sleep(0.2)
                pending = busy
        counts = collections.Counter(row["reuse"] for row in rows)
        return dict(plan=identity, groups=len(rows), plan_groups=full_count, shard=args.shard,
                    units=len(images), counts=counts,
                    provisional=bool(counts["provisional"]), results=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["plan", "run", "collect"])
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--zword", type=Path,
                        help="Override the repository's cargo native-cli executable")
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--jobs", type=int, default=1, help="Concurrent groups on this host")
    parser.add_argument("--workers", type=int, default=1, help="Threads per native sweep")
    parser.add_argument("--timeout", type=int, default=3600, help="Seconds per Zword invocation")
    parser.add_argument("--expect-plan", help="Fail on any image, build or plan change")
    parser.add_argument("--shard", help="Static zero-based I/N partition of a pinned plan")
    parser.add_argument("--delta", action="store_true",
                        help="Allow provisional function references to an earlier image")
    args = parser.parse_args()
    if args.command != "plan" and args.cache is None:
        parser.error("run and collect require --cache")
    if args.shard and not args.expect_plan:
        parser.error("--shard requires --expect-plan")
    if args.command != "run" and (args.shard or args.delta):
        parser.error("--shard and --delta are run options")
    if args.zword is None:
        args.zword = Path(__file__).resolve().parents[2] / "target/native-cli/release/zword"
        if not args.zword.is_file() or not os.access(args.zword, os.X_OK):
            parser.error("run 'cargo native-cli' at the repository root or pass --zword PATH")
    try:
        print(encode(run(args)).decode())
    except (ValueError, OSError, KeyError, TypeError, zipfile.BadZipFile, zlib.error,
            subprocess.TimeoutExpired) as error:
        parser.exit(1, f"fleet: {error}\n")


if __name__ == "__main__":
    main()
