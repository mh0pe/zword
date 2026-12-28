"""Measure a native engine on a private manifest and retain only small receipts."""
import argparse
import json
import os
from pathlib import Path
import tempfile
import time

from compare_native import digest, timed, validate_inputs, version_info, export_digest
from trace_native import counters


def check_replay(result, sweep_id):
    if (result["sweep_id"] != sweep_id or result["prepared_pending"] != 0
            or result["sweep"]["published"] != 0):
        raise ValueError("expected a completed sweep without recomputation")


def run(binary, row, folder, workers, control, *, timer=timed, io_stats=True):
    state = folder / "state"
    state.mkdir(mode=0o700)
    os.environ["ZWORD_STATE_DIR"] = str(state)
    store = folder / "store"

    def command(name, *args):
        path = folder / f"{name}.events"
        if io_stats:
            os.environ["ZWORD_IO_STATS"] = str(path)
        else:
            os.environ.pop("ZWORD_IO_STATS", None)
        reply, stats = timer([binary, *args, "--store", store], folder, name)
        stats["events"] = counters(path) if io_stats else None
        return reply, stats

    if "base" in row:
        args = ("firmware", "select", row["path"], "--arch", "cortex-m", "--base", str(row["base"]))
    else:
        args = ("import", row["path"])
    identity, prep = command("setup", *args)
    bid = identity["binary_id"]
    if "base" not in row and bid != row["sha256"]:
        raise ValueError("unexpected image")
    phases = [("first", workers), ("repeat", workers)]
    if control:
        phases.append(("serial", 1))
    measurements = {}
    expected = None
    sweep_id = None
    for phase, count in phases:
        path = folder / f"{phase}.tsv"
        result, timing = command(phase, "sweep-export", bid, "--workers", str(count), "--output", path)
        if phase == "first":
            sweep_id = result["sweep_id"]
        else:
            check_replay(result, sweep_id)
        fingerprint = export_digest(path)
        fingerprint["bytes_sha256"] = digest(path)
        if (result["binary_id"] != bid or result["exported"] != result["candidate_count"]
                or result["exported"] != fingerprint["rows"] or result["sweep"]["progress"]["pending"]
                or set(fingerprint["counts"]) - {"complete", "partial"}):
            raise ValueError(f"invalid result for {row['label']} {phase}")
        if expected and expected != fingerprint:
            raise ValueError(f"changed output on {row['label']} {phase}")
        expected = fingerprint
        timing.update({k: result[k] for k in ("prepare_ms", "sweep_ms", "export_ms")})
        measurements[phase] = dict(**timing, workers=count, reported_workers=result["sweep"]["workers"],
                                   prepared_pending=result["prepared_pending"], published=result["sweep"]["published"])
        print(row["label"], phase, round(timing["wall_s"], 4), fingerprint["rows"], flush=True)
        path.unlink()
    return dict(label=row["label"], sha256=row["sha256"], base=row.get("base"),
                setup=prep, sweep_id=sweep_id, measurements=measurements, output=expected)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("engine", "manifest", "output"):
        ap.add_argument(name, type=Path)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--serial-control", action="store_true")
    ap.add_argument("--reverse", action="store_true")
    args = ap.parse_args()
    if not 1 <= args.workers <= 64:
        ap.error("invalid worker count")
    os.umask(0o077)
    binary = args.engine.resolve()
    inputs = validate_inputs(args.manifest)
    if args.reverse:
        inputs.reverse()
    args.output.mkdir(mode=0o700)
    facts = dict(build=version_info(binary), workers=args.workers, control=args.serial_control,
                 cpus=sorted(os.sched_getaffinity(0)), harness=digest(Path(__file__)))
    (args.output / "environment.json").write_text(json.dumps(facts, indent=2))
    with (args.output / "observations.jsonl").open("x") as f:
        for row in inputs:
            stamp = time.time()
            with tempfile.TemporaryDirectory(dir=args.output) as folder:
                info = run(binary, row, Path(folder), args.workers, args.serial_control)
                print(json.dumps(dict(**info, started=stamp)), file=f, flush=True)
    if version_info(binary) != facts["build"]:
        raise ValueError("engine changed during run")


if __name__ == "__main__":
    main()
