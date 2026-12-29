"""Compare generated C with the original XBE over whole server steps."""
from collections import Counter
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
import corpus
from xbox_physics import IMAGE, LEVEL, SERVER_STEP, STEPS, TEXT_END, TILT_X, check


def read(p):
    return json.loads(p.read_text())


def floats(sample):
    return sample["xyz"] + sample["velocity"] + [sample["tilt_degrees"]]


def trial(exe, pristine, snapshots, case, run):
    ctx = read(snapshots / (case + ".json"))
    check(ctx["entry"] == SERVER_STEP and ctx["fpcw"] == 0x37f, "entry")
    check(ctx["data_base"] == TEXT_END and ctx["velocity"] == ctx["position"] + 12, "layout")
    mem = bytearray(pristine)
    mem[TEXT_END:] = (snapshots / (case + ".data")).read_bytes()
    check(len(mem) == 32 << 20 and ctx["regs"][4] == ctx["sp"], "memory")
    check(struct.unpack_from("<If", mem, ctx["sp"]) == (0, run["dt"]), "call frame")
    check(len(run["samples"]) == STEPS + 1 and run["ticks"] == STEPS, "ticks")
    initial = mem[ctx["position"]:ctx["position"]+24] + mem[TILT_X:TILT_X+4]
    check(initial == struct.pack("<7f", *floats(run["samples"][0])), "initial state")
    mem.extend(struct.pack("<12I", *ctx["regs"], ctx["fs"], ctx["flags"], ctx["position"], STEPS))
    result = subprocess.run([exe], input=mem, capture_output=True, timeout=60)
    actual, events = [], Counter()
    for line in result.stdout.decode().splitlines():
        fields = line.split()
        if fields[0] == "T":
            _, site, target, call = fields
            events[int(site, 16), int(target, 16), "call" if int(call) else "jump"] += 1
        else:
            check(fields[0] == "R" and int(fields[1]) == len(actual), "tick order")
            check(int(fields[2]) == 0 and int(fields[5]) == sum(events.values()), line)
            exchanges = int(fields[4])
            actual.append(struct.pack("<7I", *(int(v, 16) for v in fields[6:])))
    check(result.returncode == 0 and len(actual) == STEPS, "generated C failed")
    expected = [struct.pack("<7f", *floats(s)) for s in run["samples"][1:]]
    expected_events = {(e["site"], e["target"], e["kind"]): e["count"] for e in run["step_transfers"]}
    different = [i for i, (a, b) in enumerate(zip(expected, actual, strict=True), 1) if a != b]
    check(events == expected_events, "indirect callback counts")
    check(run["step_services"] == {"54": exchanges}, "exchange count")
    check(not different, f"{case} float mismatch on ticks {different}")
    return dict(case=case, axis_x=run["axis_x"], exact_ticks=len(actual),
                exact_float_words=len(actual)*7, interlocked_exchanges=exchanges,
                callbacks=sum(events.values()), last_xyz_velocity_tilt=struct.unpack("<7f", actual[-1]),
                float_words_sha256=hashlib.sha256(b"".join(actual)).hexdigest())


def main(image, module, snapshots, reference):
    data = read(reference)
    check(sys.byteorder == "little", "little-endian host required")
    check(data["xbe_sha256"] == hashlib.sha256(image.read_bytes()).hexdigest() == IMAGE, "XBE")
    check(data["level_sha256"] == LEVEL, "level")
    check([r["axis_x"] for r in data["runs"]] == [0, .75, -.75], "input set")
    mem = bytearray(32 << 20)
    for a, block in corpus.segments("xbox", image):
        mem[a:a+len(block)] = block
    with tempfile.TemporaryDirectory() as td:
        exe = Path(td) / "step"
        subprocess.run([os.environ.get("CC", "cc"), "-O2", "-std=c11", HERE.parent / "frame.c",
                        "-I", module, module.resolve() / "guest.so", "-lm", "-o", exe], check=True)
        rows = [trial(exe, mem, snapshots, name, run)
                for name, run in zip(("idle", "tilt", "negative"), data["runs"], strict=True)]
    print(json.dumps(dict(xbe_sha256=IMAGE, level_sha256=LEVEL, runs=rows), indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "module", "snapshots", "reference"):
        parser.add_argument(name, type=Path)
    main(**vars(parser.parse_args()))
