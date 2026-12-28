"""Supplemental ZWORD_IO_STATS diagnostics with output equality checks."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import resource
import statistics
import subprocess
import tempfile
import time


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def once(exe, sample, folder, workers, phase):
    trace = folder / f"{phase}.jsonl"
    out = folder / f"{phase}.tsv"
    cmd = [exe, "sweep-export", sample, "--store", folder / "store",
           "--output", out, "--workers", str(workers)]
    (folder / "state").mkdir(mode=0o700, exist_ok=True)
    env = dict(os.environ, ZWORD_IO_STATS=str(trace), ZWORD_STATE_DIR=str(folder / "state"))
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic_ns()
    proc = subprocess.run(cmd, cwd=folder, env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=240)
    ns = time.monotonic_ns() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode()[-1600:])
    reply = json.loads(proc.stdout)
    status = collections.Counter()
    normalized = hashlib.sha256()
    with out.open("rb") as stream:
        for row in stream:
            address, label, body, metadata = row.rstrip(b"\n").split(b"\t", 3)
            extra = json.loads(metadata)
            extra.pop("graph_artifact_id", None)
            extra.pop("decompilation_artifact_id", None)
            if isinstance(extra.get("text"), dict):
                extra["text"].pop("decompilation_artifact_id", None)
            normalized.update(b"\t".join([address, label, body, json.dumps(extra, sort_keys=True).encode()]) + b"\n")
            status[label.decode()] += 1
    if not (reply["status"] in {"complete", "partial"} and not reply["sweep"]["progress"]["pending"]
            and 0 < reply["exported"] == reply["candidate_count"] == sum(status.values())
            and not (set(status) - {"complete", "partial"}) and reply["binary_id"] == sha(sample)):
        raise RuntimeError("incomplete export or failed function")
    counts = collections.Counter()
    recorded = trace.exists() and trace.stat().st_size > 0
    for row in trace.read_text().splitlines() if recorded else ():
        event = json.loads(row)
        for k, v in event.items():
            if isinstance(v, list):
                counts[k + "_count"] += v[0]
                counts[k + "_ns"] += v[1]
            elif k not in {"pid", "label", "units"}:
                counts[k] += v
    cpu = after.ru_utime - used.ru_utime + after.ru_stime - used.ru_stime
    return dict(phase=phase, wall_ns=ns, cpu_ns=round(cpu * 1e9), export_sha256=sha(out),
                normalized_sha256=normalized.hexdigest(), statuses=dict(status), io_stats=dict(counts) if recorded else None)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stock", type=Path)
    ap.add_argument("candidate", type=Path)
    ap.add_argument("sample", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--rounds", type=int, default=5)
    args = ap.parse_args()
    if args.rounds < 1 or args.workers < 1:
        raise ValueError("rounds and workers must be positive")
    output = args.output.resolve()
    output.mkdir(exist_ok=True, parents=True)
    sample = args.sample.resolve()
    executables = {k: getattr(args, k).resolve() for k in ("stock", "candidate")}
    info = dict(sample=sample.name, cpu_affinity=sorted(os.sched_getaffinity(0)), sha256=sha(sample), workers=args.workers, rounds=args.rounds,
                engines={k:sha(v) for k,v in executables.items()}, trials=[])
    for i in range(args.rounds):
        order = ["stock", "candidate"]
        if i % 2:
            order.reverse()
        for variant in order:
            with tempfile.TemporaryDirectory(dir=output) as folder:
                for phase in ("fresh", "reopen"):
                    trial = once(executables[variant], sample, Path(folder), args.workers, phase)
                    info["trials"].append(dict(variant=variant, round=i + 1, **trial))
    info["raw_matched"] = len({row["export_sha256"] for row in info["trials"]}) == 1
    info["matched"] = len({row["normalized_sha256"] for row in info["trials"]}) == 1
    summary = {}
    with (output / "timings.tsv").open("w") as times:
        for phase in ("fresh", "reopen"):
            for variant in executables:
                subset = [r for r in info["trials"] if r["phase"] == phase and r["variant"] == variant]
                trace = None
                if all(r["io_stats"] is not None for r in subset):
                    common = set.intersection(*(set(r["io_stats"]) for r in subset))
                    trace = {k: statistics.median(r["io_stats"][k] for r in subset) for k in sorted(common)}
                summary[f"{phase}_{variant}"] = {
                    "wall_ns": int(statistics.median(r["wall_ns"] for r in subset)),
                    "cpu_ns": int(statistics.median(r["cpu_ns"] for r in subset)), "counters": trace}
            print(f"{sample.name}_{phase}", int(info["matched"]), summary[phase+"_stock"]["wall_ns"],
                  summary[phase+"_candidate"]["wall_ns"], sep="\t", file=times)
    info["medians"] = summary
    (output / "measurements.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    print("Matched", info["matched"], "Rows", info["trials"][0]["statuses"])
    for k, row in summary.items():
        print(k, row["wall_ns"], row["cpu_ns"], {p: v for p,v in (row["counters"] or {}).items() if v})
    if not info["matched"]:
        raise SystemExit("outputs disagree, no claimed speedup")


if __name__ == "__main__":
    main()
