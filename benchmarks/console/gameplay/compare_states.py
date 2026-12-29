"""Compare generated C to the 140 frame and state-transition probes."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
import services
import corpus


def main(image, module, captures):
    if hashlib.sha256(image.read_bytes()).hexdigest() != services.HASHES["xbox"]:
        raise ValueError("wrong executable")
    rows = json.loads((captures / "cases.json").read_text())
    sections = list(corpus.segments("xbox", image))
    spans = corpus.executable("xbox", image)
    states = {arg for _, _, arg, _ in services.contexts("xbox", sections, spans)}
    if len(rows) != len(states) * 4 or {(r["state"], r["mode"]) for r in rows} != {
            (st, mode) for st in states for mode in ("enter", "paint", "timer", "back")}:
        raise ValueError("incomplete state probe set")
    tick, = struct.unpack("<I", struct.pack("<f", 1 / 60))
    inputs = []
    for r in rows:
        mode, st = r["mode"], r["state"]
        entry, init, arg = {"enter": (0x32110, 0, st), "back": (0x32230, st, 0),
                            "paint": (0x32260, st, tick), "timer": (0x32330, st, tick)}[mode]
        inputs.append((entry, 0x32100, init, arg))
    with tempfile.TemporaryDirectory() as folder:
        td = Path(folder)
        with (td / "ram.bin").open("wb") as f:
            f.truncate(32 << 20)
            for addr, block in sections:
                f.seek(addr)
                f.write(block)
        (td / "profile_config.h").write_text(
            "#define RAM 33554432u\n#define BASE 0u\n#define SP 4u\n"
            "#define XBOX 1\n#define XBOX_STATES 1\n#define PROFILE_BUDGET 65536u\n")
        subprocess.run([corpus.CC, "-O2", "-std=c11", "-ffp-contract=off", "-I", module,
                        "-I", td, BENCH / "profile.c", module.resolve() / "guest.so",
                        "-lm", "-o", td / "check"], check=True)
        with (td / "events.log").open("w") as log:
            subprocess.run([td / "check"], cwd=td, stdout=log, timeout=120, check=True,
                           input="".join("%d %d %d %d\n" % row for row in inputs), text=True)
        replay = list(services.cases(td / "events.log"))
    outcomes = Counter()
    verified = set()
    differences = []
    for row, case, (observed, _, trace, (rc, pc)) in zip(rows, inputs, replay, strict=True):
        if case != observed:
            raise ValueError("profile order")
        actual = []
        for kind, data in trace:
            if kind == "T":
                a, b, call = map(int, data[:3])
                if b and all(any(lo <= p < hi for lo, hi in spans) for p in (a, b)):
                    actual.append([a, b, "call" if call else "jump"])
        outcome = row["outcome"]
        reason = outcome["reason"]
        expected = {"return": 0, "budget": 2, "Invalid memory read (UC_ERR_READ_UNMAPPED)": 1}
        outcomes[row["mode"] + "/" + reason] += 1
        if actual == row["events"]:
            verified.update(tuple(t) for t in actual)
        if (actual != row["events"] or rc != expected.get(reason) or
                (rc == 1 and pc != outcome["pc"])):
            differences.append(dict(state=hex(row["state"]), mode=row["mode"], rc=rc, pc=hex(pc),
                                    reference=reason, same_transfers=actual == row["events"]))
    print(json.dumps(dict(contexts=len(rows), confirmed_pairs=len(verified), outcomes=outcomes,
                          differences=differences), indent=2))
    if differences:
        raise SystemExit("state replay divergence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "module", "captures"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    main(args.image, args.module, args.captures)
