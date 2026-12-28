"""Alternate CPU partitions and verify complete native export bytes for two builds."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys

from compare_native import validate_inputs, version_info


def summarize(root, labels, builds, rounds):
    if len(labels) != len(set(labels)) or not labels or rounds < 1:
        raise ValueError("missing or duplicate inputs")
    reports = {}
    references = {}
    runs = {}
    lanes = []
    configuration = None
    phases = {"first": rounds, "repeat": rounds}
    for n in range(1, rounds + 1):
        for build in builds:
            folder = root / f"{n}-{build}"
            env = json.loads((folder / "environment.json").read_bytes())
            current = (env["workers"], env["harness"])
            if configuration is None:
                configuration = current
                if env["control"]:
                    phases["serial"] = 1
            if configuration != current or env["control"] != ("serial" in phases and n == 1):
                raise ValueError("inconsistent benchmark settings")
            cpus = set(env["cpus"])
            if n == 1:
                if not cpus or any(cpus & other or len(cpus) != len(other) for other in lanes):
                    raise ValueError("inconsistent CPU lanes")
                lanes.append(cpus)
            if lanes[(list(builds).index(build) + n - 1) % len(builds)] != cpus:
                raise ValueError("unexpected CPU assignment")
            if env["build"] != builds[build]:
                raise ValueError("changed engine")
            rows = list(map(json.loads, (folder / "observations.jsonl").read_text().splitlines()))
            if len(rows) != len(labels) or {row["label"] for row in rows} != set(labels):
                raise ValueError("incomplete or duplicate trial")
            for row in rows:
                label = row["label"]
                output = row["output"]
                reference = (row["sha256"], row["base"], output)
                if references.setdefault(label, reference) != reference:
                    raise ValueError(f"input, output or pin mismatch for {label}")
                if (not output["rows"] or sum(output["counts"].values()) != output["rows"]
                        or set(output["counts"]) - {"complete", "partial"}):
                    raise ValueError(f"invalid rows for {label}")
                for phase, limit in phases.items():
                    if n <= limit:
                        data = row["measurements"][phase]
                        if data["workers"] != (1 if phase == "serial" else env["workers"]):
                            raise ValueError("unexpected worker count")
                        if phase != "first" and (data["prepared_pending"] or data["published"]):
                            raise ValueError("unexpected sweep on replay")
                runs[n, build, label] = row
    for key, names in [('suite', labels)] + [('input/' + k, [k]) for k in labels]:
        result = {}
        for phase, limit in phases.items():
            result[phase] = {}
            for stat in ("wall_s", "cpu_s", "rss_kib", "prepare_ms", "sweep_ms", "export_ms"):
                reduce = max if stat == "rss_kib" else sum
                trials = {build: [reduce(runs[n, build, k]["measurements"][phase][stat]
                                         for k in names) for n in range(1, limit + 1)]
                          for build in builds}
                result[phase][stat] = dict(trials=trials, median={k: median(v) for k, v in trials.items()})
        reports[key] = result
    count = Counter()
    for _, _, output in references.values():
        count.update(output["counts"])
    return dict(rounds=rounds, counts=count, timings=reports)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("baseline", "candidate", "manifest", "output"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--lanes", nargs=2, default=["0,1,2,3", "4,5,6,7"])
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--serial-control", action="store_true")
    args = parser.parse_args()
    if args.rounds < 1 or not 1 <= args.workers <= 64:
        parser.error("invalid rounds or workers")
    cpus = [set(map(int, seq.split(','))) for seq in args.lanes]
    if (cpus[0] & cpus[1] or len(cpus[0]) != len(cpus[1])
            or not (cpus[0] | cpus[1]) <= os.sched_getaffinity(0)):
        parser.error("use two equal, disjoint sets of available CPUs")
    labels = [x["label"] for x in validate_inputs(args.manifest)]
    executables = {"baseline": args.baseline.resolve(), "candidate": args.candidate.resolve()}
    builds = {k: version_info(path) for k, path in executables.items()}
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    runner = Path(__file__).with_name("replay.py")
    for n in range(1, args.rounds + 1):
        active = {}
        for i, (name, exe) in enumerate(executables.items()):
            out = args.output / f"{n}-{name}"
            command = ["taskset", "-c", args.lanes[(n - 1 + i) % 2], sys.executable, "-B",
                       runner, exe, args.manifest, out, "--workers", str(args.workers)]
            if n % 2 == 0:
                command.append("--reverse")
            if args.serial_control and n == 1:
                command.append("--serial-control")
            with out.with_suffix(".log").open("x") as sink:
                active[name] = subprocess.Popen(command, stdout=sink, stderr=subprocess.STDOUT)
        outcomes = {k: p.wait() for k, p in active.items()}
        if any(outcomes.values()):
            raise RuntimeError(f"run {n} failed: {outcomes}")
        info = summarize(args.output, labels, builds, n)
        print(n, info["counts"], [info["timings"]["suite"][p]["wall_s"]["median"]
                                  for p in ("first", "repeat")], flush=True)
        (args.output / "summary.json").write_text(json.dumps(info, indent=2) + "\n")


if __name__ == "__main__":
    main()
