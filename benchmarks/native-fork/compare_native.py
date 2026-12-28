#!/usr/bin/env python3
"""Compare cold and repeated native exports with matched CPU placement on Linux.

Use python3 compare_native.py --help for arguments. Each input JSON row has
an opaque label in 'label', a local 'path', a lowercase hex 'sha256' and,
for a raw Cortex-M image only, its 'base' address. Keep the output private.
The store is always cold at the start of a trial. The OS page cache is not
evicted. Neither exported text nor raw addresses are written to the report.
"""

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def timed(argv, directory, label):
    """Read rusage for this process tree, avoiding cross-trial RSS carryover."""
    stdout = directory / (label + ".json")
    stderr = directory / (label + ".log")
    with stdout.open("xb") as out, stderr.open("xb") as err:
        t0 = time.perf_counter()
        with subprocess.Popen(argv, stdout=out, stderr=err, stdin=subprocess.DEVNULL) as proc:
            _, status, usage = os.wait4(proc.pid, 0)
            elapsed = time.perf_counter() - t0
            proc.returncode = os.waitstatus_to_exitcode(status)
    if proc.returncode:
        raise RuntimeError(f"{label} exited {proc.returncode}. See {stderr}")
    report = json.loads(stdout.read_text())
    if report.get("status") in ("failed", "unsupported", "error"):
        raise RuntimeError(f"{label} failed. See {stdout}")
    stats = {
        "wall_s": elapsed,
        "cpu_s": usage.ru_utime + usage.ru_stime,
        "user_s": usage.ru_utime,
        "system_s": usage.ru_stime,
        "rss_kib": usage.ru_maxrss,
        "major_faults": usage.ru_majflt,
        "minor_faults": usage.ru_minflt,
        "voluntary_switches": usage.ru_nvcsw,
        "involuntary_switches": usage.ru_nivcsw,
    }
    return report, stats


def export_digest(path):
    """Fingerprint ordered address/status/text fields separately from column four."""
    semantic, pins = hashlib.sha256(), hashlib.sha256()
    non_pin_details = hashlib.sha256()
    statuses = {}
    count = 0
    with path.open("rb") as stream:
        for line in stream:
            addr, status, text, metadata = line.rstrip(b"\n").split(b"\t", 3)
            int(addr, 16)
            if not status:
                raise ValueError("empty status")
            content = base64.b64decode(text, validate=True)
            content.decode("utf-8")
            for value in (addr, status, content):
                semantic.update(len(value).to_bytes(8, "big"))
                semantic.update(value)
            pins.update(len(metadata).to_bytes(8, "big"))
            pins.update(metadata)
            details = json.loads(metadata)
            details.pop("graph_artifact_id", None)
            # RowDetails flattens TextDetails into the outer object.
            details.pop("decompilation_artifact_id", None)
            if isinstance(details.get("text"), dict):
                details["text"].pop("decompilation_artifact_id", None)
            non_pin_details.update(json.dumps(details, sort_keys=True).encode() + b"\n")
            key = status.decode("ascii")
            statuses[key] = statuses.get(key, 0) + 1
            count += 1
    if not count:
        raise ValueError("export is empty")
    return dict(rows=count, counts=statuses, semantic=semantic.hexdigest(),
                pins_and_metadata=pins.hexdigest(), details=non_pin_details.hexdigest())


def version_info(path):
    return dict(sha256=digest(path), version=subprocess.check_output(
        [path, "--version"], text=True).strip())


def match(a, b):
    return dict(exact_semantics=a["semantic"] == b["semantic"],
                exact_non_pin_details=a["details"] == b["details"],
                exact_metadata=a["pins_and_metadata"] == b["pins_and_metadata"])


def validate_inputs(path):
    inputs = json.loads(path.read_text())
    if not isinstance(inputs, list) or not inputs:
        raise ValueError("expected a nonempty list of inputs")
    seen = set()
    for row in inputs:
        label = row["label"]
        if not re.fullmatch("[a-zA-Z0-9_-]+", label) or label in seen:
            raise ValueError(f"invalid or duplicate label {label!r}")
        seen.add(label)
        source = (path.parent / row["path"]).resolve(strict=True)
        if digest(source) != row["sha256"]:
            raise ValueError(f"digest mismatch for {label}")
        row["path"] = source
    return inputs

def trial(binary, row, directory, workers, graph_search, keep):
    directory.mkdir()
    store = directory / "store"
    store.mkdir()
    source = row["path"]
    common = ["--store", store]
    if "base" in row:
        setup = ["firmware", "select", source, "--arch", "cortex-m",
                 "--base", str(row["base"])]
    else:
        setup = ["import", source]
    identity, setup_time = timed([binary, *setup, *common], directory, "prepare")
    bid = identity["binary_id"]
    metrics = {"prepare": setup_time}
    exports = {}
    counts = {}
    for phase in ("cold", "warm"):
        output = directory / (phase + ".tsv")
        report, metrics[phase] = timed(
            [binary, "sweep-export", bid, "--output", output, "--workers",
             str(workers), *common], directory, phase)
        if not output.is_file() or report.get("exported") is None:
            raise ValueError(f"incomplete {phase} export in {directory}")
        if report["exported"] != report["candidate_count"]:
            raise ValueError(f"missing rows for {phase} in {directory}")
        counts[phase] = report["exported"]
        for field in ("prepare_ms", "sweep_ms", "export_ms"):
            metrics[phase][field] = report[field]
        exports[phase] = output
    if graph_search:
        _, metrics["search"] = timed(
            [binary, "search-const", bid, "42", "--where", "code",
             "--source", "functions", *common], directory, "search")
    hashes = {k: export_digest(p) for k, p in exports.items()}
    if any(info["rows"] != counts[k] for k, info in hashes.items()):
        raise ValueError(f"export row count mismatch for {directory}")
    if not keep:
        for output in exports.values():
            output.unlink()
        shutil.rmtree(store)
    return dict(metrics=metrics, exports=hashes, warm_match=match(hashes["cold"], hashes["warm"]))


def summary(trials):
    groups = {}
    for trial_data in trials:
        groups.setdefault(trial_data["label"], []).append(trial_data)
    result = {}
    for label, runs in groups.items():
        ref = runs[0]["exports"]["cold"]
        checks = [match(ref, run["exports"][p]) for run in runs for p in ("cold", "warm")]
        timings = {}
        for phase in runs[0]["metrics"]:
            timings[phase] = {}
            for stat in ("wall_s", "cpu_s", "rss_kib"):
                sides = {}
                for run in runs:
                    sides.setdefault(run["build"], {})[run["round"]] = run["metrics"][phase][stat]
                values = {k: statistics.median(by_round.values()) for k, by_round in sides.items()}
                if "candidate" in sides:
                    ratios = [sides["stock"][i] / c for i, c in sides["candidate"].items()
                              if i in sides["stock"] and c > 0]
                    if ratios:
                        values["median_paired_stock_over_candidate"] = statistics.median(ratios)
                        values["min_paired_ratio"] = min(ratios)
                        values["max_paired_ratio"] = max(ratios)
                timings[phase][stat] = values
        result[label] = dict(rows=ref["rows"], counts=ref["counts"],
                             exact_semantics=all(c["exact_semantics"] for c in checks),
                             exact_non_pin_details=all(c["exact_non_pin_details"] for c in checks),
                             exact_metadata=all(c["exact_metadata"] for c in checks),
                             median=timings)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, help="Omit only for a stock pilot")
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New private directory")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--cpus", help="Comma-separated CPU indices")
    parser.add_argument("--graph-search", action="store_true")
    parser.add_argument("--keep", action="store_true", help="Keep private stores and exports")
    opts = parser.parse_args()
    if opts.rounds <= 0 or opts.workers <= 0:
        parser.error("rounds and workers must be positive")
    if opts.cpus:
        affinity = set(map(int, opts.cpus.split(",")))
        if not affinity <= os.sched_getaffinity(0):
            parser.error("CPU outside process affinity")
        os.sched_setaffinity(0, affinity)
    rows = validate_inputs(opts.inputs)
    builds = {"stock": opts.stock.resolve(strict=True)}
    if opts.candidate:
        builds["candidate"] = opts.candidate.resolve(strict=True)
    os.umask(0o077)
    root = opts.output.resolve()
    root.mkdir()
    config = dict(rounds=opts.rounds, workers=opts.workers, cpus=sorted(os.sched_getaffinity(0)),
                  builds={k: version_info(v) for k, v in builds.items()},
                  inputs=[{k: v for k, v in row.items() if k != "path"} for row in rows],
                  kernel=platform.release(), arch=platform.machine(), python=platform.python_version(),
                  graph_search=opts.graph_search, harness=digest(Path(__file__)))
    (root / "configuration.json").write_text(json.dumps(config, indent=2) + "\n")
    results = []
    with (root / "trials.jsonl").open("x") as log:
        for i in range(opts.rounds):
            for j, row in enumerate(rows):
                order = list(builds)
                if (i + j) % 2:
                    order.reverse()
                for key in order:
                    name = f"{i + 1}-{row['label']}-{key}"
                    print("start", name, flush=True)
                    start = time.time()
                    outcome = trial(builds[key], row, root / name,
                                    opts.workers, opts.graph_search, opts.keep)
                    result = dict(round=i + 1, label=row["label"], build=key,
                                  started=start, **outcome)
                    results.append(result)
                    print(json.dumps(result), file=log, flush=True)
                    print("done", name, outcome["exports"]["cold"]["rows"],
                          {k: round(v["wall_s"], 4) for k, v in outcome["metrics"].items()},
                          flush=True)
    report = summary(results)
    (root / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    if not all(info["exact_semantics"] for info in report.values()):
        sys.exit("semantic mismatch in exports")


if __name__ == "__main__":
    main()
