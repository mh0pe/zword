"""Replay unrolled blitter selectors and their register or stack dispatch."""
import argparse
import json
import struct
import tempfile
from pathlib import Path
from switches import BENCH, U, x, X, SP, GPR, check, HASHES, save, hashlib


# Four loop latches reuse a value spilled before the first row. Confirm
# both transfers, preserving the stack slot between the two slices.
ROWS={
    # PC: selector mask, table, first jump, next row, row count argument
    0x1ae6cc:(0x1adb79,0x1fd954,0x1adb98,0x1ae6b3,x.UC_X86_REG_EDX),
    0x1af480:(0x1af1db,0x1fdab4,0x1af1fd,0x1af46b,0x3c),
    0x1b2821:(0x1b27d8,0x1fde34,0x1b27ed,0x1b2810,4),
    0x1b2cb6:(0x1b2add,0x1fde94,0x1b2af6,0x1b2ca5,x.UC_X86_REG_EAX),
}


def row_slice(m,pc,end):
    start,table,first,latch,counter=ROWS[pc]
    seq=list(m.image.decoder.disasm(m.image.read(start,64,True),start))
    first_ins=next(i for i in seq if i.mnemonic=="jmp")
    check(first==first_ins.address, "first branch")
    check(first_ins.operands[0].type==X.X86_OP_REG,"first jump")
    reg=seq[0].operands[0].reg
    check(seq[0].mnemonic=="and" and seq[0].operands[1].imm==7,"mask")
    mem=end.operands[0].mem
    check(mem.base==X.X86_REG_ESP and not mem.index and not mem.segment,"row slot")
    slot=SP+mem.disp
    targets=set()
    for selector in range(8):
        m.u.context_restore(m.initial)
        m.u.reg_write(x.UC_X86_REG_ESP,SP)
        m.ram[SP:SP+256]=bytes(256)
        if counter in (4,0x3c):
            m.put(SP+counter,2)
        else:
            m.u.reg_write(counter,2)
        m.u.reg_write(U.REG[GPR[reg]],8+selector)
        expected,=struct.unpack("<I",m.image.read(table+selector*4,4))
        m.image.read(expected,1,True)
        check(m.word(table+selector*4)==expected,"row table")
        m.last=None
        m.u.emu_start(start,first,count=32)
        check(m.u.reg_read(x.UC_X86_REG_EIP)==first and m.word(slot)==expected,"selector spill")
        m.u.emu_start(first,0,count=1)
        check(m.last==(first,"jump") and m.u.reg_read(x.UC_X86_REG_EIP)==expected,"first row")
        m.last=None
        m.u.emu_start(latch,pc,count=16)
        check(m.u.reg_read(x.UC_X86_REG_EIP)==pc and m.word(slot)==expected and
              m.u.reg_read(x.UC_X86_REG_ESP)==SP,"next row")
        m.u.emu_start(pc,0,count=1)
        check(m.last==(pc,"jump") and m.u.reg_read(x.UC_X86_REG_EIP)==expected,"row destination")
        targets.add((pc,expected,"jump"))
    return targets,dict(start=hex(start),first=hex(first),resume=hex(latch),table=hex(table),
                        operand=end.op_str,indices=8)


def run(m,nodes,pc):
    check(pc in nodes,"uncompiled dispatch")
    end=m.image.transfer(pc)
    if end.mnemonic!="jmp":
        return
    if pc in ROWS:
        return row_slice(m,pc,end)
    branch=end.operands[0]
    # Some loop setup instructions are absent from the reachable PC
    # set until the caller is compiled. Decode the original bytes and run
    # forward from the mask, including the branch around the loop latch.
    data=m.image.read(pc-640,640,True)
    for start in range(pc-3,pc-641,-1):
        off=start-(pc-640)
        if data[off]!=0x83 or not 0xe0<=data[off+1]<=0xe7 or data[off+2]!=7:
            continue
        seq=list(m.image.decoder.disasm(data[off:],start))
        if not seq or seq[-1].address+seq[-1].size!=pc:
            continue
        idx=seq[0].operands[0].reg
        if idx==X.X86_REG_ESP or any(i.mnemonic in ("ret","call") for i in seq):
            continue
        loads=[i for i in seq if i.mnemonic=="mov" and i.operands[0].type==X.X86_OP_REG
               and i.operands[1].type==X.X86_OP_MEM and i.operands[1].mem.index==idx
               and i.operands[1].mem.scale==4 and not i.operands[1].mem.base
               and not i.operands[1].mem.segment and 0x1de000<=i.operands[1].mem.disp<0x20f800]
        if len(loads)!=1:
            continue
        q=loads[0]
        a,b=q.operands
        if any(not pc-8192<dst<pc+8192 for dst in struct.unpack('<8I',m.image.read(b.mem.disp,32))):
            continue
        if branch.type==X.X86_OP_MEM:
            if branch.mem.base!=X.X86_REG_ESP or branch.mem.index or branch.mem.segment:
                return
        elif branch.type!=X.X86_OP_REG or branch.reg!=a.reg:
            continue
        result=set()
        for selector in range(8):
            m.u.context_restore(m.initial)
            for reg in U.REG:
                m.u.reg_write(reg,0x400000)
            m.ram[0x400000:0x401000]=bytes(4096)
            m.u.reg_write(x.UC_X86_REG_ESP,SP)
            m.ram[SP:SP+256]=bytes(256)
            m.u.reg_write(U.REG[GPR[idx]],8+selector)
            m.last=None
            expected=struct.unpack('<I',m.image.read(b.mem.disp+4*selector,4))[0]
            m.image.read(expected,1,True)
            check(m.word(b.mem.disp+4*selector)==expected,"table changed")
            m.u.emu_start(start,pc,count=len(seq)+1)
            check(m.u.reg_read(x.UC_X86_REG_EIP)==pc,"selector did not reach jump")
            check(m.u.reg_read(x.UC_X86_REG_ESP)==SP and m.last is None,hex(pc))
            value=(m.word(SP+branch.mem.disp) if branch.type==X.X86_OP_MEM
                   else m.u.reg_read(U.REG[GPR[a.reg]]))
            check(value==expected,"spill value")
            m.u.emu_start(pc,0,count=1)
            check(m.last==(pc,"jump") and m.u.reg_read(x.UC_X86_REG_EIP)==expected,hex(pc))
            result.add((pc,expected,"jump"))
        return result,dict(start=hex(seq[0].address),load=hex(q.address),last=hex(seq[-1].address),
                           table=hex(b.mem.disp),operand=end.op_str,indices=8)


def main(xbe,build,output):
    digest=hashlib.sha256(xbe.read_bytes()).hexdigest()
    check(digest==HASHES["xbox"],"wrong release")
    image=U.Xbe(xbe)
    nodes={a for a, in struct.iter_unpack("<I",(build/"xbox.mod/nodes.bin").read_bytes())}
    missing=json.loads((BENCH/"gaps/checks.json").read_text())["xbox"]["all_missing_pcs"]
    pairs=set()
    details={}
    with tempfile.TemporaryDirectory() as td:
        m=U.Guest(image,U.kernel(Path(td),BENCH.parents[1]/"src/console"))
        try:
            m.init()
            for addr in missing:
                pc=int(addr,0)
                if 0x1aa000<=pc<0x1b4000:
                    row=run(m,nodes,pc)
                    if row:
                        group,details[addr]=row
                        pairs.update(group)
            check(m.ram[0x11000:0x1dd800]==image.read(0x11000,0x1cc800,True),"text")
        finally:
            m.close()
    check(len(details)==28 and len(pairs)==224,"blitter dispatch count")
    output.mkdir(exist_ok=True)
    save(output/"xbox.json",digest,pairs)
    (output/"slices.json").write_text(json.dumps(details,indent=2)+"\n")
    print(len(details),len(pairs))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ["xbe","build","output"]:
        p.add_argument(name,type=Path)
    main(**vars(p.parse_args()))
