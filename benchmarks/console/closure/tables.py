"""Execute Xbox indirect instruction slices with unmodified image tables."""
import argparse
import json
import hashlib
from pathlib import Path
import struct
import sys
import tempfile

from capstone import x86_const as X
import capstone as cs
from codec import BENCH, U, SP, x, check, save, HASHES
from dispatch_xbox import GPR


def prefix(pc, nodes, image):
    chain = []
    for _ in range(12):
        prev = []
        for a in range(pc-15, pc):
            if a not in nodes:
                continue
            ins = next(image.decoder.disasm(image.read(a, 15, True), a, 1), None)
            if ins and ins.address + ins.size == pc:
                prev.append(ins)
        if len(prev) != 1:
            break
        chain.append(prev[0])
        pc = prev[0].address
    return list(reversed(chain))


def bound(before, reg):
    # Retain the actual comparison and branch in the CPU trial. Require
    # unchanged index and no intervening flag writer before that branch.
    for j in range(len(before)-2, -1, -1):
        c, br = before[j:j+2]
        if c.mnemonic != "cmp" or br.mnemonic not in ("ja", "jae"):
            continue
        a,b = c.operands
        if a.type != X.X86_OP_REG or a.reg != reg or b.type != X.X86_OP_IMM:
            continue
        if any(i.mnemonic not in ("nop","mov") or reg in i.regs_access()[1]
               for i in before[j+2:]):
            continue
        n = b.imm + (br.mnemonic == "ja")
        if 0 < n <= 4096:
            return c.address,n,len(before)-j+1
    return None


def main(xbe, build, output):
    digest = hashlib.sha256(xbe.read_bytes()).hexdigest()
    check(digest == HASHES["xbox"], "image")
    image = U.Xbe(xbe)
    gp = json.loads((BENCH/"gameplay/checks.json").read_text())["xbox"]
    sites = set(int(v,0) for v in gp["unobserved_sites"])
    nodes = {p for p, in struct.iter_unpack("<I", (build/"xbox.mod/nodes.bin").read_bytes())}
    graph = json.loads((build/"xbox.graph").read_text())
    events, rows = set(), []
    with tempfile.TemporaryDirectory() as td:
        guest = U.Guest(image, U.kernel(Path(td), BENCH.parents[1]/"src/console"))
        try:
            guest.init()
            for pc in sorted(sites & set(map(int, graph["guarded_targets"]))):
                ins = image.transfer(pc)
                op = ins.operands[0]
                if op.type != X.X86_OP_MEM or op.mem.base or op.mem.segment:
                    continue
                reg = op.mem.index
                bounds = bound(prefix(pc,nodes,image),reg) if reg else None
                first,n,steps = bounds or (pc,1,1)
                mode = "range" if bounds else "index-zero" if reg else "absolute"
                targets = set()
                for index in range(n):
                    slot = op.mem.disp + index * op.mem.scale
                    dst, = struct.unpack("<I",image.read(slot,4))
                    check(guest.word(slot) == dst, "table changed")
                    image.read(dst,1,True)
                    guest.u.context_restore(guest.initial)
                    if reg:
                        guest.u.reg_write(U.REG[GPR[reg]],index)
                    guest.u.reg_write(x.UC_X86_REG_ESP,SP)
                    guest.last = None
                    guest.u.emu_start(first,0,count=steps)
                    check(guest.last == (pc, "call" if ins.mnemonic=="call" else "jump"),
                          (hex(pc),index,guest.last))
                    check(guest.u.reg_read(x.UC_X86_REG_EIP)==dst,(hex(pc),index))
                    if ins.mnemonic=="call":
                        check(guest.word(SP-4)==pc+ins.size,"call link")
                    events.add((pc,dst,guest.last[1]))
                    targets.add(dst)
                rows.append(dict(site=hex(pc), start=hex(first), base=hex(op.mem.disp),
                                 inputs=n, targets=len(targets), mode=mode))
        finally:
            guest.close()
    output.mkdir(exist_ok=False)
    save(output/"xbox.json",digest,events)
    (output/"tables.json").write_text(json.dumps(rows,indent=2)+"\n")
    print(len(rows), "sites", len(events), "pairs",sum(r["inputs"]for r in rows),"inputs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("xbe","build","output"):
        parser.add_argument(name,type=Path)
    main(**vars(parser.parse_args()))
