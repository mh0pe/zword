"""Serial, counter-free Linux CLI comparison on a dedicated virtual machine."""
import argparse
import json
import os
from pathlib import Path
import tempfile
import time

import replay
from compare_native import digest, timed, validate_inputs, version_info


def topology():
    groups = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        d = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        key = (int((d / "physical_package_id").read_text()), int((d / "core_id").read_text()))
        groups.setdefault(key, []).append(cpu)
    return list(groups.values())


def ticks():
    result = {}
    for line in Path("/proc/stat").read_text().splitlines():
        cpu, *fields = line.split()
        if cpu.startswith("cpu") and cpu[3:].isdigit():
            user, nice, system, _, wait, irq, softirq, steal = map(int, fields[:8])
            result[int(cpu[3:])] = (user + nice + system + irq + softirq, steal, wait)
    return result


def load(before, after, placement, hz, duration, child_cpu, *, check_siblings=True):
    """Report aggregate activity and lost VM time. Never subtract from a timing."""
    if after.keys() != before.keys() or not set(placement).issubset(before):
        raise RuntimeError("CPU topology changed")
    def delta(fields, index):
        return sum(after[c][index] - before[c][index] for c in fields) / hz
    busy = delta(placement, 0)
    outside = delta(before.keys() - set(placement), 0)
    lost = delta(before, 1)
    selected_lost = delta(placement, 1)
    # Bound unrelated CPU activity on the test lanes and all other vCPUs.
    # Account for ticks at both edges of short commands, without adjusting time.
    margin = 2 * len(before) / hz
    capacity = duration * len(placement)
    valid = (busy - child_cpu <= margin + 0.02 * capacity
             and selected_lost <= margin + 0.01 * capacity)
    if check_siblings:
        valid = (valid and outside <= margin + 0.02 * capacity
                 and lost <= margin + 0.01 * capacity)
    return dict(eligible=valid, elapsed_s=duration, lane_busy_s=busy,
                other_busy_s=outside, steal_s=lost, iowait_s=delta(before, 2),
                lane_residual_s=busy - child_cpu, tick_margin_s=margin,
                lane_steal_s=selected_lost)


def processes():
    # Count CPU ticks of other persistent processes without recording names,
    # paths, command lines or process identifiers in the results.
    result = {}
    for f in Path("/proc").glob("[0-9]*/stat"):
        if f.parent.name == str(os.getpid()):
            continue
        try:
            fields = f.read_text(errors="replace").rsplit(")", 1)[1].split()
            result[f.parent.name, fields[19]] = int(fields[11]) + int(fields[12])
        except (OSError, IndexError, ValueError):
            continue
    return result


def quiet_timer(argv, folder, label, *, lane_guard=False):
    cpus = sorted(os.sched_getaffinity(0))
    hz = os.sysconf("SC_CLK_TCK")
    procs = processes()
    a = ticks()
    start = time.monotonic()
    reply, metrics = timed(argv, folder, label)
    end = time.monotonic()
    b = ticks()
    procs_after = processes()
    activity = load(a, b, cpus, hz, end - start, metrics["cpu_s"],
                    check_siblings=not lane_guard)
    activity["other_process_s"] = sum(max(0, procs_after[k] - procs[k])
                                      for k in procs.keys() & procs_after.keys()) / hz
    if activity["other_process_s"] > activity["tick_margin_s"] + 0.02 * len(cpus) * (end - start):
        activity["eligible"] = False
    metrics["activity"] = activity
    return reply, metrics


def rotate(keys, image, round_no, reverse):
    # Balance each build across slots for each input over len(keys) rounds.
    start = (image + round_no) % len(keys)
    order = keys[start:] + keys[:start]
    return order[::-1] if reverse else order


def trial(binary, item, dest, workers, lane_guard):
    def timer(*args):
        return quiet_timer(*args, lane_guard=lane_guard)
    start = time.time()
    with tempfile.TemporaryDirectory(dir=dest) as folder:
        obs = replay.run(binary, item, Path(folder), workers, False,
                         timer=timer, io_stats=False)
    a, b = (obs["measurements"][p] for p in ("first", "repeat"))
    if (a["prepared_pending"] != obs["output"]["rows"]
            or a["published"] != a["prepared_pending"] or b["published"] or b["prepared_pending"]):
        raise RuntimeError("unexpected sweep or replay counts")
    return dict(**obs, started=start)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "reference", "output"):
        ap.add_argument(name, type=Path)
    ap.add_argument("--build", nargs=2, action="append", required=True, metavar=("LABEL", "CLI"))
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--rounds", type=int)
    ap.add_argument("--reverse", action="store_true")
    ap.add_argument("--lane-guard", action="store_true",
                    help="Check all CPUs between groups and selected CPUs during commands")
    args = ap.parse_args()
    os.umask(0o077)
    cpus = topology()
    workers = args.workers
    if not 1 <= workers <= min(len(cpus), 64):
        ap.error("need a distinct guest core for each worker")
    lanes = [g[0] for g in cpus][:workers]
    builds = {key: Path(path).resolve(strict=True) for key, path in args.build}
    if len(builds) != len(args.build):
        ap.error("duplicate build name")
    rounds = len(builds) if args.rounds is None else args.rounds
    if rounds < 1:
        ap.error("positive round count required")
    items = validate_inputs(args.manifest)
    refs = {x["label"]: x for x in map(json.loads, args.reference.read_text().splitlines())}
    for item in items:
        ref = refs[item["label"]]
        if item["sha256"] != ref["sha256"] or ref["base"] != item.get("base"):
            ap.error("reference inputs do not match")
    for key in ("ZWORD_IO_STATS", "ZWORD_WALL_TRACE", "ZWORD_BATCH_FORMAT"):
        os.environ.pop(key, None)
    os.sched_setaffinity(0, lanes)
    facts = {key: version_info(path) for key, path in builds.items()}
    dest = args.output
    dest.mkdir()
    model = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                  if line.startswith("model name")), "unknown")
    hz = os.sysconf("SC_CLK_TCK")
    a = ticks()
    start = time.monotonic()
    time.sleep(4)
    idle = load(a, ticks(), lanes, hz, time.monotonic() - start, 0)
    meta = dict(cpu=model, topology=cpus, lanes=lanes, workers=workers, rounds=rounds,
                reverse=args.reverse, builds=facts, preflight=idle, hz=hz, lane_guard=args.lane_guard,
                harness=digest(Path(__file__)), reference=digest(args.reference),
                helper=digest(Path(replay.__file__)))
    (dest / "environment.json").write_text(json.dumps(meta, indent=2))
    if not idle["eligible"]:
        raise RuntimeError(f"runtime failed idle check {idle}")
    with (dest / "observations.jsonl").open("x") as log:
        for n in range(rounds):
            for i in list(range(len(items)))[::-1 if n % 2 else 1]:
                item = items[i]
                if args.lane_guard:
                    # Distinguish persistent VM activity from system work that
                    # appears only during a benchmark, including storage I/O.
                    for _ in range(16):
                        a = ticks()
                        start = time.monotonic()
                        time.sleep(4)
                        check = load(a, ticks(), lanes, hz, time.monotonic() - start, 0)
                        with (dest / "idle.jsonl").open("a") as idle_log:
                            print(json.dumps(dict(**check, round=n+1, label=item["label"])), file=idle_log)
                        if check["eligible"]:
                            break
                    else:
                        raise RuntimeError("runtime failed between-group idle checks")
                for name in rotate(list(builds), i, n, args.reverse):
                    for attempt in range(1, 7):
                        print("RUN", n + 1, item["label"], name, attempt, flush=True)
                        obs = trial(builds[name], item, dest, workers, args.lane_guard)
                        if obs["output"] != refs[item["label"]]["output"]:
                            raise RuntimeError("output mismatch")
                        accepted = all(m["activity"]["eligible"] for m in obs["measurements"].values())
                        log.write(json.dumps(dict(**obs, build=name, round=n+1, attempt=attempt,
                                                  accepted=accepted)) + "\n")
                        log.flush()
                        if accepted:
                            break
                        print("RETRY activity outside thresholds", flush=True)
                        time.sleep(6)
                    else:
                        raise RuntimeError("runtime too busy")
    if any(version_info(path) != facts[name] for name, path in builds.items()):
        raise RuntimeError("executable changed")
    print("SERIES-OK", flush=True)


if __name__ == "__main__":
    main()
