"""Run two shards in independent processes. Verify an exact cache replay."""
import argparse
import concurrent.futures
import json
from pathlib import Path
import subprocess
import sys
import time

from compare_native import export_digest, match

FLEET = Path(__file__).resolve().parents[2] / "tools" / "zword_fleet" / "fleet.py"


def check(exe, manifest, directory, shards):
    cache = directory / "cache"
    directory.mkdir(mode=0o700)

    def call(mode, *extra):
        args = [sys.executable, "-B", FLEET, mode, manifest, "--zword", exe,
                "--jobs", "1", "--workers", "1", "--cache", cache, *extra]
        return json.loads(subprocess.check_output(args, timeout=1800))

    plan = call("plan")
    pin = ["--expect-plan", plan["plan"]]

    def worker(i):
        return call("run", *pin, "--shard", f"{i}/{shards}")

    start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=shards) as pool:
        responses = list(pool.map(worker, range(shards)))
    split = time.perf_counter() - start
    computed = [row["key"] for report in responses for row in report["results"]]
    if len(computed) != len(set(computed)) or len(computed) != plan["groups"]:
        raise ValueError("duplicate or missing assignment")
    start = time.perf_counter()
    checked = call("collect", *pin)
    collect = time.perf_counter() - start
    start = time.perf_counter()
    replay = call("run", *pin)
    reuse = time.perf_counter() - start
    if (replay["results"] != checked["results"] or replay["counts"] != {"exact": len(computed)}):
        raise ValueError("cache replay was not exact")
    outputs = {x["unit"]: export_digest(cache / x["output"]) for x in replay["results"]}
    return dict(cold_s=split, collect_s=collect, replay_s=reuse,
                shards=[r["groups"] for r in responses], outputs=outputs)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ("stock", "candidate", "manifest", "out"):
        ap.add_argument(arg, type=Path)
    ap.add_argument("--shards", type=int, default=2)
    opts = ap.parse_args()
    if not 1 <= opts.shards <= 16:
        ap.error("shards must be in [1, 16]")
    opts.out.mkdir(mode=0o700)
    data = {}
    for name in ("stock", "candidate"):
        data[name] = check(getattr(opts, name), opts.manifest, opts.out / name, opts.shards)
    a, b = [r["outputs"] for r in data.values()]
    if a.keys() != b.keys():
        raise ValueError("different inputs")
    data["checks"] = {unit: match(a[unit], b[unit]) for unit in a}
    (opts.out / "report.json").write_text(json.dumps(data, indent=2))
    if not all(c["exact_semantics"] for c in data["checks"].values()):
        raise SystemExit("semantic mismatch")


if __name__ == "__main__":
    main()
