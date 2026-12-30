"""Check the device used at the guest color clear, in addition to the XID gates."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "next/render"))
import verify


def renderer(log):
    # A driver probe or Wine's internal root context does not identify the
    # renderer used for the actual game. Only accept the adapter's report.
    claims = re.findall(r"^HARDWARE ([^|\r\n]+) \| ([^|\r\n]+) \| ([^\r\n]+)", log, re.M)
    if len(claims) != 1 or not re.search(r"^NV2A EGL device \d+ selected\r?$", log, re.M):
        raise ValueError("no unique GL renderer at guest color clear")
    vendor, model, version = claims[0]
    if vendor != "NVIDIA Corporation" or not model.startswith("NVIDIA ") or "NVIDIA" not in version:
        raise ValueError("not an NVIDIA hardware context")
    if any(k in model.lower() for k in ("software", "llvmpipe", "swiftshader", "swrast")):
        raise ValueError("software renderer")
    return dict(vendor=vendor, renderer=model, version=version)


def check_frames(log, active):
    first, stop = active["first_frame"], active["last_frame"]
    counts = {}
    for line in log.splitlines():
        if not line.startswith("SCANOUT "):
            continue
        _, index, draws, nonblack = line.split()
        index = int(index)
        if first <= index < stop:
            if index in counts or int(draws) <= 0 or not 0 < int(nonblack) <= 640*480:
                raise ValueError(f"invalid scanout {index}")
            counts[index] = int(nonblack)
    if not counts or len(counts) != stop - first:
        raise ValueError("missing scanouts between sampled guest frames")
    return dict(count=len(counts), first=first, last=stop-1,
                min_nonblack=min(counts.values()), max_nonblack=max(counts.values()))


def validate(run, archive):
    result = verify.summary(run, archive, run / "image.sha256")
    raw = (run / "display-results/emu.log").read_bytes()
    log = raw.decode(errors="replace")
    result["hardware"] = renderer(log)
    result["scanout_interval"] = check_frames(log, result["active"])
    result["log_sha256"] = hashlib.sha256(raw).hexdigest()
    if result["packets"]["unmatched_begin"] or any(result["uploads"][k] for k in
            ("invalid_ring", "ring_read_error", "unsupported_format", "size_mismatch")):
        raise ValueError("unresolved texture data")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("archive", type=Path)
    print(json.dumps(validate(**vars(parser.parse_args())), indent=2, allow_nan=False))
