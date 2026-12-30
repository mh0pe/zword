"""Build a frame and transfer receipt for uninterrupted extended Wiicross input."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

from extend import LIVE, check, controls, digest, load


def certify(platform, image, work, module):
    import unicorn as uc
    from unicorn import ppc_const as reg

    directory = LIVE/platform
    reference = load(directory/"cold.json")
    reviews = load(directory/"checks.json")
    raw = image.read_bytes()
    check(digest(raw) == reviews["sha256"], "release")
    h = struct.unpack_from(">57I", raw)
    base = h[18]
    text = raw[h[0]:h[0]+h[36]]
    log = [row.split() for row in (work/"trace").read_text().splitlines() if row]
    frames = [r for r in log if r[0]=="FRAME"]
    check(len(frames) == len(controls()), ("trace incomplete",len(frames)))
    cpu = uc.Uc(uc.UC_ARCH_PPC, uc.UC_MODE_PPC32 | uc.UC_MODE_BIG_ENDIAN)
    cpu.mem_map(0x80000000, 24<<20)
    cpu.mem_write(base,text)
    check(bytes(cpu.mem_read(base,len(text))) == text, "text mapping")
    hits = [w for w, in struct.iter_unpack("<I",(work/"hits.bin").read_bytes())]
    check(len(text)==len(hits)*4, "text counters")
    steps = sum(hits)+reference["physical_steps"]
    done, = [r for r in log if r[0]=="DONE"]
    check(steps==int(done[1 if platform=="wii" else 4]), "instruction accounting")
    trace, sites, observed, physical = hashlib.sha256(), Counter(), Counter(), []
    pending = None
    old = {(int(r["site"],0),int(r["target"],0),int(r["link"])) for r in reference["transfers"]}
    for r in log:
        if r[0]=="IROOT":
            check(pending is None, "missing BCTR trace")
            pc, ctr, lr, cr = (int(x,16) for x in r[1:])
            ins, = struct.unpack_from(">I",text,pc-base)
            check(ins in (0x4e800420, 0x4e800421), ("not bctr/l",hex(pc),hex(ins)))
            for index,value in ((reg.UC_PPC_REG_LR,lr),(reg.UC_PPC_REG_CTR,ctr),(reg.UC_PPC_REG_CR,cr)):
                cpu.reg_write(index,value)
            cpu.emu_start(pc,0,count=1)
            dst = cpu.reg_read(reg.UC_PPC_REG_PC)
            check(dst == ctr & ~3 and cpu.reg_read(reg.UC_PPC_REG_LR) == (pc+4 if ins&1 else lr)
                  and cpu.reg_read(reg.UC_PPC_REG_CTR)==ctr and cpu.reg_read(reg.UC_PPC_REG_CR)==cr,
                  ("Unicorn branch",hex(pc),hex(dst),hex(ctr)))
            trace.update(struct.pack(">5I",pc,ctr,lr,cr,dst))
            pending = (pc, dst, ins&1)
            sites[pc] += 1
        elif r[0]=="T":
            edge = (int(r[1],16),int(r[2],16),int(r[3]))
            if pending:
                check(pending==edge, ("transfer disagreement",pending,edge))
                pending = None
            else:
                physical.append(edge)
            observed[edge] += 1
    check(not pending and len(physical)==2 and set(physical)<=old,"physical transitions")
    check(all(sites[p]==hits[(p-base)//4] for p in sites), "counter mismatch")
    check(bytes(cpu.mem_read(base,len(text))) == text, "changed text")
    board = 0xb80
    size = board + 640*480*2
    pixels, cells, seen = hashlib.sha256(), hashlib.sha256(), set()
    positions, changes, last = set(), 0, None
    with (work/"results.bin").open("rb") as f:
        for i, r in enumerate(frames):
            data = f.read(size)
            check(len(data)==size and int(r[1])==i and struct.unpack_from(">I",data,0xae4)[0]==int(r[5]), "frame")
            position = struct.unpack_from(">2I",data,0xb50)
            check(max(position)<15 and tuple(map(int,r[3:5])) == position, position)
            positions.add(position)
            block = data[:225*8]
            changes += last!=block
            last = block
            cells.update(block)
            xfb = data[board:]
            pixels.update(xfb)
            seen.add(digest(xfb))
            if i==37:
                check(cells.hexdigest()==reference["cells_sha256"] and
                      pixels.hexdigest()==reference["pixels_sha256"], "cold prefix")
        check(not f.read(1), "unexpected frame")
    check(len(seen)>38 and len(positions)>15 and changes>3, "inert presentation")
    checks = {}
    for r in reviews["sites"]:
        if r["kind"] != "conditional":
            continue
        pc = int(r["site"],0)
        check(sites[pc]==hits[(pc-base)//4], ("missed callback",hex(pc)))
        checks[r["site"]] = dict(executions=sites[pc], guards={
            g:hits[(int(g,0)-base)//4] for g in r["guards"]})
    check(digest(image.read_bytes())==reviews["sha256"], "release changed")
    return dict(platform=platform,sha256=digest(raw),module=digest((module/"guest.so").read_bytes()),
                controls_sha256=digest(json.dumps(controls()).encode()),steps=steps,frames=len(frames),
                unique_images=len(seen),positions=len(positions),cell_changes=changes-1,
                pixels_sha256=pixels.hexdigest(),cells_sha256=cells.hexdigest(),distinct_pcs=sum(bool(x) for x in hits),
                unicorn_transfers=sum(sites.values()),trace_sha256=trace.hexdigest(),
                distinct_branches=len(sites),observed_pairs=len(observed),sites=checks,
                additional_edges=[[hex(a),hex(b),l] for a,b,l in sorted(observed.keys()-old)])


if __name__ == "__main__":
    k, dol, scratch, mod = sys.argv[1:]
    print(json.dumps(certify(k,Path(dol),Path(scratch),Path(mod)),indent=2))
