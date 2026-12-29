"""Replay real JPEG manager lookup sequences on objects initialized by the XBE.

This establishes conditional dispatch. It does not assert that a specific
image causes an error or picks the branch leading up to an error handler.
"""
from pathlib import Path
import argparse
import hashlib
import json
import struct
import tempfile

from codec import U, x, BENCH, HASHES, check, save, FileGuest, fixture
from tables import prefix, X

# Decoder, source manager, memory manager and codec modules in this XBE.
RANGES = ((0x399f0,0x39c30),(0xeb920,0xf0e80),(0x126920,0x12bb30),(0x15d000,0x173f00))
FRAME, STACK = 0x1c00200, 0x1c00100


def load(i, base):
    if i.mnemonic != "mov":
        return False
    a,b = i.operands
    return (a.type == X.X86_OP_REG and a.reg == X.X86_REG_EAX
            and b.type == X.X86_OP_MEM and b.mem.base == base
            and not b.mem.index and not b.mem.segment and b.size == 4)


def local_source(image, nodes, pc, seq):
    # These decoder methods cache cinfo->src in a stack local. Execute
    # both the original load/store and the later refill instruction slice.
    starts = (0xed5e0,0xeddf0,0xee760,0xee9e0,0xeeff0,0xef5d0,0xef8a0,
              0xeff10,0xf0380,0xf0570,0xf0980)
    if not starts[0] <= pc < starts[-1] or len(seq) < 4:
        return
    a,b,c,d = seq[-4:]
    if not (load(a,X.X86_REG_EBP) and load(b,X.X86_REG_EAX)
            and b.operands[1].mem.disp == 12 and a.operands[1].mem.disp < 0
            and c.op_str=="ecx, dword ptr [ebp + 8]" and c.mnemonic=="mov"
            and d.op_str=="dword ptr [esp], ecx" and d.mnemonic=="mov"):
        return
    entry = max(q for q in starts if q<pc)
    block = list(image.decoder.disasm(image.read(entry,pc-entry,True),entry,32))
    for i in range(len(block)-2):
        r,s,t = block[i:i+3]
        if (load(r,X.X86_REG_EBP) and r.operands[1].mem.disp==8
                and load(s,X.X86_REG_EAX) and s.operands[1].mem.disp==24
                and t.mnemonic=="mov" and t.op_str==a.op_str.split(", ")[1]+", eax"
                and all(q.address in nodes for q in (r,s,t))):
            return a.address,24,12,5,r.address


def match(image, nodes, pc):
    end = image.transfer(pc)
    if end.mnemonic != "call" or end.op_str != "eax":
        return
    seq = prefix(pc,nodes,image)
    if (local := local_source(image,nodes,pc,seq)):
        return local
    for j in range(len(seq)-2):
        a,b,c = seq[j:j+3]
        if not (load(a,X.X86_REG_EBP) and a.operands[1].mem.disp == 8
                and load(b,X.X86_REG_EAX) and load(c,X.X86_REG_EAX)):
            continue
        first,second = b.operands[1].mem.disp,c.operands[1].mem.disp
        if first not in (0,4,0x18,*range(0x1a4,0x1d0,4)) or not (0<=second<=0x30):
            continue
        for i in seq[j+3:]:
            if i.mnemonic not in ("mov","lea","xor","movzx","movsx"):
                break
            if X.X86_REG_EAX in i.regs_access()[1]:
                break
            dest = i.operands[0]
            if dest.type == X.X86_OP_MEM and (dest.mem.base != X.X86_REG_ESP
                    or dest.mem.index or not 0 <= dest.mem.disp < 64):
                break
        else:
            return a.address, first, second, len(seq)-j+1, None


def trial(m, sites):
    check(m.records is not None, "missing decoder state")
    m.ram[0x1de000:] = m.records[0x1de000:]
    result = []
    for pc,(start,manager,offset,steps,init) in sites.items():
        pointer = m.word(m.desc+manager)
        if not (0x800000<=pointer<0x1000000 or pointer==m.desc-0x9c):
            continue
        target = m.word(pointer+offset)
        if not (0x11000 <= target < 0x1dd800):
            continue
        m.u.context_restore(m.initial)
        m.u.reg_write(x.UC_X86_REG_EBP,FRAME)
        m.u.reg_write(x.UC_X86_REG_ESP,STACK)
        m.ram[STACK:FRAME+32] = bytes(FRAME+32-STACK)
        m.put(FRAME+8,m.desc)
        m.last = None
        if init is not None:
            m.u.emu_start(init,0,count=3)
        m.u.emu_start(start,0,count=steps)
        check(m.last == (pc,"call") and m.u.reg_read(x.UC_X86_REG_EIP)==target,hex(pc))
        check(m.word(STACK-4) == pc+2 and m.word(STACK) == m.desc,hex(start))
        result.append((pc,target,"call"))
    return result


def main(xbe, build, output):
    digest = hashlib.sha256(xbe.read_bytes()).hexdigest()
    check(digest==HASHES["xbox"], "XBE")
    image = U.Xbe(xbe)
    nodes = {a for a, in struct.iter_unpack("<I",(build/"xbox.mod/nodes.bin").read_bytes())}
    pcs = json.loads((BENCH/"gameplay/checks.json").read_text())["xbox"]["unobserved_sites"]
    sites = {}
    for p in sorted(map(lambda s:int(s,0),pcs)):
        if any(lo<=p<hi for lo,hi in RANGES) and (entry:=match(image,nodes,p)):
            sites[p] = entry
    events = set()
    with tempfile.TemporaryDirectory() as tmp:
        adapter = U.kernel(Path(tmp),BENCH.parents[1]/"src/console")
        for mode,prog in [("RGB",False),("RGB",True),("L",False)]:
            m = FileGuest(image,adapter)
            try:
                m.init()
                check(m.load(fixture(mode,prog,2))["reason"]=="return","loader")
                events.update(trial(m,sites))
            finally:
                m.close()
    output.mkdir(exist_ok=False)
    save(output/"xbox.json",digest,events)
    rows = {hex(p):dict(start=hex(v[0]),field=v[1],slot=v[2],steps=v[3],cache_load=hex(v[4]) if v[4] else None)
            for p,v in sites.items() if p in {s for s,t,k in events}}
    (output/"slices.json").write_text(json.dumps(rows,indent=2)+"\n")
    print(len(rows),"conditional sites",len(events),"pairs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("xbe","build","output"):
        parser.add_argument(name,type=Path)
    main(**vars(parser.parse_args()))
