"""Compare ticks after the first virtual joystick report reaches the game."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PHYS = Path(__file__).resolve().parents[2] / "gameplay/physics"
sys.path.insert(0, str(PHYS))
from compare_frame import read, trial, corpus, check, IMAGE, LEVEL


def main(image, module, snapshots, reference):
    data = read(reference)
    check(sys.byteorder == "little", "little-endian host required")
    check(data["xbe_sha256"] == hashlib.sha256(image.read_bytes()).hexdigest() == IMAGE, "XBE")
    check(data["level_sha256"] == LEVEL, "level")
    check([r["axis_y"] for r in data["runs"]] == [0, 24575, -24576], "input set")
    mem = bytearray(32 << 20)
    for a, block in corpus.segments("xbox", image):
        mem[a:a+len(block)] = block
    with tempfile.TemporaryDirectory() as td:
        exe = Path(td) / "step"
        subprocess.run([os.environ.get("CC", "cc"), "-O2", "-std=c11", PHYS.parent / "frame.c",
                        "-I", module, module.resolve() / "guest.so", "-lm", "-o", exe], check=True)
        rows = [trial(exe, mem, snapshots, name, dict(run, axis_x=run["axis_y"]))
                for name, run in zip(("idle", "tilt", "negative"), data["runs"], strict=True)]
    for row in rows:
        row["raw_axis_y"] = row.pop("axis_x")
    print(json.dumps(dict(xbe_sha256=IMAGE, level_sha256=LEVEL, runs=rows), indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "module", "snapshots", "reference"):
        parser.add_argument(name, type=Path)
    main(**vars(parser.parse_args()))
