"""Execute dispatch slices using SDL slots sampled while the release was running."""
from switches import BENCH, U, x, X, SP, check, prefix, HASHES, save, hashlib
from capture import VIDEO, GLOBALS
from pathlib import Path
import argparse
import json
import struct
import tempfile

OBJECT=0x400000


def absolute(m):
    return not m.base and not m.index and not m.segment


def sequence(pc, seq, ins, globals_, offsets):
    op=ins.operands[0]
    if ins.mnemonic!="call":
        return
    if op.type==X.X86_OP_MEM and absolute(op.mem) and op.mem.disp in globals_:
        return pc,1,globals_[op.mem.disp],hex(op.mem.disp)
    if op.type!=X.X86_OP_REG:
        return
    for i,first in enumerate(seq[:-1]):
        if first.mnemonic!="mov" or seq[i+1].mnemonic!="mov":
            continue
        a,b=first.operands
        c,d=seq[i+1].operands
        if (a.type!=X.X86_OP_REG or b.type!=X.X86_OP_MEM or not absolute(b.mem)
                or b.mem.disp!=VIDEO or c.type!=X.X86_OP_REG or c.reg!=op.reg
                or d.type!=X.X86_OP_MEM or d.mem.index or d.mem.segment or d.mem.base!=a.reg
                or d.mem.disp not in offsets):
            continue
        rest=seq[i+2:]
        if len(rest)<2 or rest[0].mnemonic!="test" or rest[1].mnemonic!="je":
            continue
        if any(q.type!=X.X86_OP_REG or q.reg!=c.reg for q in rest[0].operands):
            continue
        if any(q.mnemonic!="push" or q.operands[0].type==X.X86_OP_MEM for q in rest[2:]):
            continue
        return first.address,len(rest)+3,offsets[d.mem.disp],"video+"+hex(d.mem.disp)


def main(xbe,build,trace,output):
    digest=hashlib.sha256(xbe.read_bytes()).hexdigest()
    check(digest==HASHES["xbox"],"wrong release")
    image=U.Xbe(xbe)
    sites=json.loads((BENCH/"gaps/checks.json").read_text())["xbox"]["all_missing_pcs"]
    nodes={a for a, in struct.iter_unpack("<I",(build/"xbox.mod/nodes.bin").read_bytes())}
    evidence={}
    pairs=set()
    with tempfile.TemporaryDirectory() as td:
        adapter=U.kernel(Path(td),BENCH.parents[1]/"src/console")
        for row in json.loads(trace.read_text()):
            check(row["image"]==digest,"stale trace")
            if not row["state"]:
                continue
            global_slots={int(k,0):v for k,v in row["global_slots"].items()}
            video={int(k,0):v for k,v in row["video_slots"].items()}
            m=U.Guest(image,adapter)
            try:
                m.init()
                m.put(VIDEO,OBJECT)
                for k,v in global_slots.items():
                    check(k in GLOBALS,"wrong global")
                    m.put(k,v)
                for k,v in video.items():
                    check(k in range(0,0x120,4),"video offset")
                    m.put(OBJECT+k,v)
                for addr in sites:
                    pc=int(addr,0)
                    ins=image.transfer(pc)
                    if ins.mnemonic!="call":
                        continue
                    meta=sequence(pc,prefix(pc,nodes,image),ins,global_slots,video)
                    if not meta:
                        continue
                    start,count,target,slot=meta
                    image.read(target,1,True)
                    m.u.context_restore(m.initial)
                    m.u.reg_write(x.UC_X86_REG_ESP,SP)
                    m.last=None
                    m.u.emu_start(start,0,count=count)
                    check(m.last==(pc,"call") and m.u.reg_read(x.UC_X86_REG_EIP)==target,addr)
                    check(m.word(m.u.reg_read(x.UC_X86_REG_ESP))==pc+ins.size,"return")
                    pairs.add((pc,target,"call"))
                    evidence.setdefault(addr,dict(start=hex(start),slot=slot,states=[]))["states"].append(
                        [hex(row["state"]),hex(target)])
                check(m.ram[0x11000:0x1dd800]==image.read(0x11000,0x1cc800,True),"text")
            finally:
                m.close()
    output.mkdir(exist_ok=True)
    save(output/"xbox.json",digest,pairs)
    (output/"loads.json").write_text(json.dumps(evidence,indent=2)+"\n")
    print(len(evidence),len(pairs))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ["xbe","build","trace","output"]:
        p.add_argument(name,type=Path)
    main(**vars(p.parse_args()))
