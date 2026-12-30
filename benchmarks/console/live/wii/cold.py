"""Cold Wiicross Wii benchmark with a linked generated PowerPC C module."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import tempfile
import time

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[1]
BASE = 0x80000000
IMAGE = "c1787aa5410f0a66d03bd2eee3e20375d4eb5d755267ec05ebc97d5a18d8c57b"
PIXELS, BOARD = 640 * 480 * 2, 0xb80


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def dol_ram(dol):
    # Loading sections into pristine MEM1 is the only RAM initialization.
    src = dol.read_bytes()
    require(digest(src) == IMAGE, "wrong original Wii DOL")
    h = struct.unpack_from(">57I", src)
    require((h[56], h[18], h[36]) == (0x80004000, 0x80004000, 0x94b40), "entry or text")
    ram = bytearray(24 << 20)
    for off, addr, n in zip(h[:18], h[18:36], h[36:54]):
        if n:
            require(BASE <= addr <= BASE+len(ram)-n and off+n <= len(src), "segment")
            ram[addr-BASE:addr-BASE+n] = src[off:off+n]
    return ram


def roots(ram, module):
    # PC-relative zlib dispatch in the release. Include code for all cases,
    # separately from counting the destinations seen in an actual run.
    table = 0x804246e0
    entries = struct.unpack_from(">31i", ram, table-BASE)
    pcs = {table+delta for delta in entries}
    require(all(0x8005f000 <= pc < 0x80062000 and pc % 4 == 0 for pc in pcs), "inflate table")
    filters = 0x8042080c
    cases = {filters+delta for delta in struct.unpack_from(">5i", ram, filters-BASE)}
    require(all(0x8004f000<=pc<0x8004f400 and not pc%4 for pc in cases), "PNG filter table")
    pcs.update(cases)
    nodes = {pc for pc, in struct.iter_unpack("<I", (module/"nodes.bin").read_bytes())}
    return sorted({0x80004000, 0x8002c5d0} | (pcs-nodes))


def compile_runner(binary, dol, module, work):
    ram = dol_ram(dol)
    (work/"ram").write_bytes(ram)
    cc = os.getenv("CC", "cc")
    for name, pcs in (("phys", [0xc930]), ("ent", roots(ram, module))):
        path = work/name
        path.with_suffix(".txt").write_text("".join(f"{p:#x}\n" for p in pcs))
        flags = ["--mem1-physical"] if name == "phys" else []
        graph = json.loads(sp.check_output([binary, "wii", dol, "--entries", path.with_suffix(".txt"),
                                            *flags, "--module-dir", path]))
        require(not graph["gaps"] and set(pcs) <= set(map(int, graph["entries"])), "supplementary graph")
        sp.run([cc, "-std=c11", "-fPIC", "-shared", *sorted(path.glob("*.c")),
                "-lm", "-o", path.with_suffix(".so")], check=True)
    sp.run([cc, "-std=c11", "-Wall", "-O3", "-I", module, HERE/"cold.c",
            module/"guest.so", "-lm", "-ldl", "-o", work/"cold"], check=True)


def verify(tmp, reference):
    import sys
    sys.path.insert(0, str(BENCH/"next/nintendo"))
    sys.path.insert(0, str(HERE.parent/"ppc"))
    from evidence import summarize
    from verify import verify_board
    logs = [s.split() for s in (tmp/"log").read_text().splitlines()]
    lines = {s[0]:s[1:] for s in logs}
    records = [s for s in logs if s[0] == "FRAME"]
    require(len(records) == 38 and logs[-1][0] == "DONE", "cold run failed")
    require(lines["LEVEL"][-1] == "2", "GC pad option not selected")
    results = (tmp/"results.bin").read_bytes()
    require(len(results) == 38*(BOARD+PIXELS), "frame size")
    moves, seq, prev = [], [], None
    for i, rec in enumerate(records):
        offset = i * (BOARD+PIXELS)
        data = results[offset:offset+BOARD]
        pixels = results[offset+BOARD:offset+BOARD+PIXELS]
        require(len(set(pixels)) > 16, f"black or flat frame {i}")
        state = verify_board(data)
        require(state["frame"] == i == int(rec[1]), "game frame")
        change = {k:v for k,v in state.items() if k!="frame"}
        if prev != change:
            moves.append(state)
        prev = change
        seq.append([rec[2], digest(data), digest(pixels)])
    require(moves == reference["changes"], "Dolphin cursor, marks, errors, or fills")
    require(len({s[2] for s in seq}) > 2, "static framebuffer")
    jumps = [(int(s[1],16),int(s[2],16)) for s in logs if s[0]=="T"]
    require(jumps[:3] == [(0x8000c92c, 0xc930), (0xca5c, 0x8000cd74),
                           (0x8002c620, 0x8000d88c)], "physical transition and main callback")
    order = b"".join(struct.pack(">II", *p) for p in jumps if p[0]==0x8000f894)
    require(digest(order)==reference["branch_order_sha256"], "Dolphin dispatch order")
    return dict(platform="wii", sha256=IMAGE, entry="0x80004000",
                steps=int(lines["DONE"][0]), cpu_seconds=float(lines["DONE"][1]),
                menu_presentations=int(lines["LEVEL"][2]), menu_polls=int(lines["LEVEL"][3]),
                level_steps=int(lines["LEVEL"][1]), gameplay_steps=int(lines["START"][0]),
                changes=moves, distinct_pixels=len({s[2] for s in seq}), presentations=len(seq),
                sequence_sha256=digest(json.dumps(seq,separators=(",",":")).encode()),
                branch_order_sha256=digest(order), verified_branches=len(order)//8,
                transfer_count=len(jumps), sites=len({a for a,b in jumps}), pairs=len(set(jumps)),
                **summarize(tmp,HERE,logs,reference,0x80004000,76,int(lines["DONE"][0])))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "dol", "module", "report"):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    reference = json.loads((BENCH/"finish/ppc/wii-play.json").read_bytes())
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        compile_runner(a.binary.resolve(), a.dol.resolve(), a.module.resolve(), tmp)
        start = time.perf_counter()
        with (tmp/"log").open("w") as f:
            sp.run(["./cold", "./phys.so", "ram"], cwd=tmp, stdout=f, check=True, timeout=1800)
        elapsed = time.perf_counter()-start
        report = verify(tmp, reference)
    require(digest(a.dol.read_bytes()) == IMAGE, "modified DOL")
    report.update(module_sha256=digest((a.module/"guest.so").read_bytes()), wall_seconds=round(elapsed,6))
    a.report.write_text(json.dumps(report,indent=2)+"\n")


if __name__ == "__main__":
    main()
