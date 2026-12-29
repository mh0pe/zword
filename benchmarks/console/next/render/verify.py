"""Validate XID events, scanouts and read-only guest samples from one run."""
import argparse
import csv
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parents[1] / "gaps/xid"
sys.path.insert(0, str(BASE))
from receipt import receipt

OLD = "3f64bcaafe1c3e744763fed4bae1fd5243798c91fee5f4d804f90a27ef36f32c"
ARCHIVE = "2ef2853f69c0eb8addbc8acf5df873d9c59bfa708288bed6226620eaa93e0b58"


def spans(rows):
    """Separate levels, resets, and gaps with no validated gameplay samples."""
    active = []
    for row in rows:
        live = (row["state"] == "0x211390" and row["drawn"] == "1" and
                row["xid_present"] == "True" and row["bx"] and row["bz"])
        if active and (not live or int(row["frames"]) < int(active[-1]["frames"]) or
                       float(row["state_time"]) < float(active[-1]["state_time"])):
            yield active
            active = []
        if live:
            active.append(row)
    if active:
        yield active


def timing(frame_delta, state_seconds, host_seconds):
    if min(frame_delta, state_seconds, host_seconds) <= 0:
        raise ValueError("No active interval")
    return dict(host_seconds=host_seconds, state_seconds=state_seconds, frame_delta=frame_delta,
                frames_per_host_second=frame_delta / host_seconds,
                game_to_host=state_seconds / host_seconds)


def summary(run, archive, hashes, digest=ARCHIVE):
    result = receipt(run, archive, digest, hashes)
    with (run / "samples.csv").open() as f:
        groups = list(spans(csv.DictReader(f)))
    live = max(groups, key=lambda g: float(g[-1]["elapsed"]) - float(g[0]["elapsed"]))
    a, b = live[0], live[-1]
    log = (run / "display-results/emu.log").read_text(errors="replace")
    counts = {int(n): int(k) for n, k in re.findall(r"SCANOUT (\d+) \d+ (\d+)", log)}
    indices = {int(row["frames"]) for row in live}
    # The last swap may still be queued at termination.
    complete = sorted(indices - {max(indices)})
    if len(complete) < 3 or not all(counts.get(n, 0) > 0 for n in complete):
        raise ValueError("Incomplete or empty scanout within sampled play")
    screen_samples = [r for r in live if r["display_sha256"]]
    if len({r["display_sha256"] for r in screen_samples}) < 3:
        raise ValueError("Expected multiple distinct visible frames")
    result["active_spans"] = len(groups)
    result["active"] = timing(int(b["frames"]) - int(a["frames"]),
                              float(b["state_time"]) - float(a["state_time"]),
                              float(b["elapsed"]) - float(a["elapsed"]))
    result["active"].update(first_frame=int(a["frames"]), last_frame=int(b["frames"]),
                            frames_verified_before_last=len(complete))
    frequencies = sorted({(int(r["qpf"]), int(r["sdl_freq"])) for r in live})
    if len(frequencies) != 1 or frequencies[0][0] != frequencies[0][1]:
        raise ValueError("Inconsistent frequencies")
    result["timer_hz"] = frequencies[0][0]
    if result["timer_hz"] != (83333333 if digest == OLD else 733333333):
        raise ValueError("Wrong guest TSC calibration")
    for label, fields in [
        ("PACKETS", ("texture_words", "additional_words", "unmatched_begin")),
        ("UPLOADS", ("invalid_ring", "ring_read_error", "unsupported_format", "size_mismatch",
                     "unit0", "unit1", "unit2", "unit3")),
    ]:
        values = [list(map(int, l.split()[1:])) for l in log.splitlines()
                  if l.startswith(label + " ") and len(l.split()) == len(fields) + 2
                  and l.split()[1].isdigit() and int(l.split()[1]) in indices]
        if values:
            result[label.lower()] = dict(zip(fields, map(sum, zip(*(v[1:] for v in values)))))
    result["coin_counter"] = dict(first=int(a["coins"]), last=int(b["coins"]),
                                  peak=max(int(r["coins"]) for r in live))
    trace = []
    for r in screen_samples:
        frame = int(r["frames"])
        trace.append(dict(frame=frame, elapsed=float(r["elapsed"]), game_seconds=float(r["state_time"]),
                          center=[float(r[k]) for k in ("cx", "cy", "cz")],
                          position=[float(r[k]) for k in ("px", "py", "pz")],
                          ball=[float(r[k]) for k in ("bx", "by", "bz")],
                          coins=int(r["coins"]), nonblack=counts.get(frame), digest=r["display_sha256"]))
    if len({tuple(t["position"]) for t in trace}) < 2:
        raise ValueError("Unchanging camera")
    result["screen_samples"] = trace
    baseline = json.loads((BASE / "windows-gl.json").read_text())
    start, end = baseline["first"], baseline["last"]
    old = timing(end["frame"] - start["frame"], end["game_seconds"] - start["game_seconds"],
                 end["elapsed"] - start["elapsed"])
    result["baseline"] = old
    result["observed_ratios"] = dict(
        frame_rate=result["active"]["frames_per_host_second"] / old["frames_per_host_second"],
        guest_clock=result["active"]["game_to_host"] / old["game_to_host"])
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("run", "archive", "hashes"):
        p.add_argument(name, type=Path)
    p.add_argument("--digest", default=ARCHIVE)
    print(json.dumps(summary(**vars(p.parse_args())), indent=2, allow_nan=False))
