"""Replay bounded register dispatch where the selector is spilled before JA."""
from switches import BENCH, U, x, X, GPR, SP, check, prefix, HASHES, save, hashlib
from pathlib import Path
import argparse
import json
import struct
import tempfile


def spilled(m, pc, seq, end):
    if end.mnemonic != 'jmp' or end.operands[0].type != X.X86_OP_REG or len(seq) < 5:
        return
    store, sub, br, restore, table = seq[-5:]
    if [s.mnemonic for s in seq[-5:]] != ['mov', 'sub', 'ja', 'mov', 'mov']:
        return
    slot, before = store.operands
    a,b = sub.operands
    after, reload = restore.operands
    dest, data = table.operands
    if (slot.type != X.X86_OP_MEM or slot.mem.base not in (X.X86_REG_EBP, X.X86_REG_ESP)
            or slot.mem.index or slot.mem.segment or not -4096 < slot.mem.disp < 4096
            or reload.type != X.X86_OP_MEM or reload.mem.base != slot.mem.base
            or reload.mem.index or reload.mem.segment or reload.mem.disp != slot.mem.disp
            or any(v.type!=X.X86_OP_REG or v.size!=4 for v in (before,a,after,dest))
            or before.reg!=a.reg or b.type!=X.X86_OP_IMM or not 0 <= b.imm <= 1023
            or data.type!=X.X86_OP_MEM or data.mem.base or data.mem.segment
            or data.mem.index!=after.reg or data.mem.scale!=4 or dest.reg!=end.operands[0].reg):
        return
    result = set()
    n = b.imm+1
    for i in range(n+1):
        m.u.context_restore(m.initial)
        m.u.reg_write(x.UC_X86_REG_ESP, SP)
        m.u.reg_write(x.UC_X86_REG_EBP, SP-0x1800)
        m.u.reg_write(U.REG[GPR[before.reg]], i)
        m.last=None
        m.u.emu_start(store.address, 0, count=3 if i==n else 6)
        actual = m.u.reg_read(x.UC_X86_REG_EIP)
        if i==n:
            check(actual==br.operands[0].imm and m.last is None, "default case")
            continue
        addr=data.mem.disp+4*i
        target,=struct.unpack('<I',m.image.read(addr,4))
        m.image.read(target,1,True)
        check(m.word(addr)==target==actual and m.last==(pc,"jump"), hex(pc))
        result.add((pc,target,"jump"))
    return result, dict(start=hex(store.address),base=hex(data.mem.disp),indices=n,
                        unique=len(result),default=hex(br.operands[0].imm))


def main(xbe, build, output):
    digest=hashlib.sha256(xbe.read_bytes()).hexdigest()
    check(digest==HASHES['xbox'],"wrong XBE")
    image=U.Xbe(xbe)
    sites=json.loads((BENCH/"gaps/checks.json").read_text())["xbox"]["all_missing_pcs"]
    nodes={a for a, in struct.iter_unpack("<I",(build/"xbox.mod/nodes.bin").read_bytes())}
    # Include newly discovered indirect jumps after expanding a switch.
    current=json.loads((build/"xbox.graph").read_text())
    previous=json.loads((BENCH/"gaps/checks.json").read_text())["xbox"]
    if len(current["indirect_sites"])>previous["sites"]:
        import csv
        with (BENCH/"gaps/sites.csv").open() as f:
            baseline={int(r["site"],0) for r in csv.DictReader(f) if r["platform"]=="xbox"}
        sites=sites+list(map(hex,sorted(set(current["indirect_sites"])-baseline)))
    pairs, cases=set(), {}
    with tempfile.TemporaryDirectory() as td:
        m=U.Guest(image,U.kernel(Path(td),BENCH.parents[1]/"src/console"))
        try:
            m.init()
            for addr in sites:
                pc=int(addr,0)
                end=image.transfer(pc)
                if end.mnemonic=='jmp':
                    result=spilled(m,pc,prefix(pc,nodes,image),end)
                    if result:
                        targets,cases[addr]=result
                        pairs.update(targets)
        finally:
            m.close()
    output.mkdir(exist_ok=True)
    save(output/"xbox.json",digest,pairs)
    (output/"ranges.json").write_text(json.dumps(cases,indent=2)+"\n")
    print(len(cases),len(pairs),sum(t['indices'] for t in cases.values()))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ["xbe","build","output"]:
        p.add_argument(name,type=Path)
    main(**vars(p.parse_args()))
