"""Read the optional callback fields of the pinned game during an observed run."""
from collections import Counter
import json
import os
from pathlib import Path
import struct
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "closure/video"))
import observe


def fields():
    contracts = json.loads((HERE.parent / "providers.json").read_bytes())
    video = json.loads((HERE.parents[2] / "bindings/sdl/video.json").read_bytes())
    if video["image"] != observe.SHA256:
        raise ValueError("wrong SDL image")
    for pc, row in contracts.items():
        source = row["via"]
        if source == "SDL video":
            slot = 12 if pc == "0xfd177" else int(video["sites"][pc]["slot"], 0)
            yield pc, "video", slot
        elif source in ("SDL mouse", "SDL_SetEventFilter", "USB callback registrar",
                        "exit array", "cleanup array", "signal setter"):
            yield pc, "global", int(row["field"], 0)
        elif source == "USB class registrar":
            index = (int(row["field"], 0) - 0x510000) // 16
            if index not in range(6):
                raise ValueError("unexpected class index")
            yield pc, "class", 0x276058 + index * 4


def sample(fd, slots):
    def word(addr):
        return struct.unpack("<I", os.pread(fd, 4, addr))[0]

    def anchor():
        return (word(0x23b614), word(0x273d1c), word(0x26889c))

    state, device, frame = anchor()
    if not 0x8000000 <= device < 0x40000000:
        return
    values = {}
    for pc, kind, offset in slots:
        if kind == "video":
            value = word(device + offset)
        elif kind == "class":
            obj = word(offset)
            if not obj:
                value = 0
            elif 0x11000 <= obj < 0x40000000:
                value = word(obj)
                if obj != word(offset):
                    return
            else:
                return
        else:
            value = word(offset)
        if value:
            values[pc] = hex(value)
    if (state, device, frame) == anchor():
        return hex(state), frame, values


def watch(guest, proc, duration):
    rows = list(fields())
    signature = guest.read_bytes()[0x220d0:0x220da]
    seen = Counter()
    until = time.monotonic() + duration
    first = True
    while time.monotonic() < until:
        time.sleep(.25)
        try:
            directory = observe.launch_pid(proc, Path("display-results/emu.log"))
            with (directory / "mem").open("rb", buffering=0) as mem:
                if os.pread(mem.fileno(), 10, observe.CURR_STATE) != signature:
                    continue
                result = sample(mem.fileno(), rows)
            if result:
                state, frame, values = result
                seen[(state, tuple(sorted(values.items())))] += 1
                first = False
        except FileNotFoundError:
            if not first:
                break
        except (OSError, struct.error):
            continue
    if not any(state == "0x211390" for state, _ in seen):
        raise ValueError("no stable active-play sample")
    return dict(sha256=observe.SHA256, sites=len(rows),
                observations=[dict(state=state, samples=n, nonzero=dict(values))
                              for (state, values), n in sorted(seen.items())])


if __name__ == "__main__":
    import hashlib
    import subprocess
    if hashlib.sha256(observe.GAME.read_bytes()).hexdigest() != observe.SHA256:
        raise ValueError("wrong image")
    proc = subprocess.check_output(["winepath", "-w", str(observe.GAME)], text=True).strip()
    print(json.dumps(watch(observe.GAME, proc, int(sys.argv[1])), indent=2))
