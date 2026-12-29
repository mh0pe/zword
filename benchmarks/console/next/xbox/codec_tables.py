"""Exercise file-backed Vorbis dispatch tables at their original load sites."""
from switches import BENCH, U, x, X, SP, check, prefix, HASHES, save, hashlib
from pathlib import Path
import argparse
import json
import struct
import tempfile

# Vorbis I floor0/1, residue0/1/2 and mapping0 backend descriptors.
KINDS={0x1e6680:2,0x1e6688:3,0x1e6694:1}


def dispatch(m,pc,seq,rows):
    for i,load in enumerate(seq[:-1]):
        if load.mnemonic!="mov" or load.operands[1].type!=X.X86_OP_MEM:
            continue
        base=load.operands[1].mem.disp
        if base not in KINDS:
            continue
        check(load.op_str==f"eax, dword ptr [eax*4 + {hex(base)}]","table load")
        member=seq[i+1]
        check(member.mnemonic=="mov" and member.operands[0].reg==X.X86_REG_EAX
              and member.operands[1].type==X.X86_OP_MEM,"descriptor")
        field=member.operands[1].mem
        check(field.base==X.X86_REG_EAX and not field.index and not field.segment,"method")
        for q in seq[i+2:]:
            check(q.mnemonic=="mov" and X.X86_REG_EAX not in q.regs_access()[1],hex(pc))
            if q.operands[0].type==X.X86_OP_MEM:
                check(q.operands[0].mem.base==X.X86_REG_ESP and
                      not q.operands[0].mem.index and 0<=q.operands[0].mem.disp<32,"argument")
        for index in range(KINDS[base]):
            def immutable(p):
                v,=struct.unpack("<I",m.image.read(p,4))
                check(v==m.word(p),"file-backed descriptor")
                return v
            table=immutable(base+4*index)
            target=immutable(table+field.disp)
            if not target:
                continue
            m.image.read(target,1,True)
            m.u.context_restore(m.initial)
            m.u.reg_write(x.UC_X86_REG_EBP,SP-0x200)
            m.u.reg_write(x.UC_X86_REG_ESP,SP)
            m.u.reg_write(x.UC_X86_REG_EAX,index)
            m.ram[SP-0x400:SP+0x100]=bytes(0x500)
            m.last=None
            m.u.emu_start(load.address,0,count=len(seq)-i+1)
            check(m.last==(pc,"call") and m.u.reg_read(x.UC_X86_REG_EIP)==target and
                  m.word(SP-4)==pc+2,hex(pc))
            rows.append(dict(pc=hex(pc),load=hex(load.address),base=hex(base),index=index,
                             table=hex(table),slot=field.disp,target=hex(target)))


def mapping(m,nodes,rows):
    # Mapping0 inverse caches backend methods across argument preparation.
    # Use a single channel and zero submap index in scratch setup data.
    for start,pc,base,offset,argc in ((0x9772a,0x97757,0x1e6680,20,2),
                                      (0x978ed,0x9793b,0x1e6688,28,5),
                                      (0x97b07,0x97b4c,0x1e6680,24,4)):
        if pc not in nodes:
            continue
        code = m.image.read(start,pc+2-start,True)
        seq = list(m.image.decoder.disasm(code,start))
        check(all(q.address in nodes for q in seq) and seq[-1].address==pc
              and (seq[-1].mnemonic,seq[-1].op_str)==("call","eax")
              and seq[0].op_str==f"eax, dword ptr [eax*4 + {hex(base)}]"
              and seq[1].operands[1].mem.disp==offset,"method load")
        for index in range(KINDS[base]):
            desc=m.word(base+index*4)
            target=m.word(desc+offset)
            check(desc==int.from_bytes(m.image.read(base+index*4,4),"little")
                  and target==int.from_bytes(m.image.read(desc+offset,4),"little"),
                  "descriptor changed")
            m.image.read(target,1,True)
            m.u.context_restore(m.initial)
            m.u.reg_write(x.UC_X86_REG_EAX,index)
            m.u.reg_write(x.UC_X86_REG_ESP,SP)
            m.u.reg_write(x.UC_X86_REG_EBP,SP-0x200)
            m.u.reg_write(x.UC_X86_REG_ESI,0x400000)
            m.ram[0x400000:0x407000]=bytes(0x7000)
            m.put(SP-0x200+8,0x406000)
            for addr,val in ((0x58,0x401000),(0x5c,0x402000),(0x3c,0x403000),
                             (0x2030,0x404000),(0x2034,0x405000)):
                m.put(0x400000+addr,val)
            m.last=None
            m.u.emu_start(start,0,count=len(seq))
            sp=SP-4*(argc+1)
            check(m.last==(pc,"call") and m.u.reg_read(x.UC_X86_REG_EIP)==target and
                  m.u.reg_read(x.UC_X86_REG_ESP)==sp and m.word(sp)==pc+2 and
                  m.word(sp+4)==0x406000,hex(pc))
            rows.append(dict(pc=hex(pc),load=hex(start),base=hex(base),index=index,
                             table=hex(desc),slot=offset,target=hex(target)))


def main(xbe, build, output):
    digest=hashlib.sha256(xbe.read_bytes()).hexdigest()
    check(digest==HASHES["xbox"],"wrong release")
    image=U.Xbe(xbe)
    sites=json.loads((BENCH/"gaps/checks.json").read_text())["xbox"]["all_missing_pcs"]
    nodes={a for a, in struct.iter_unpack("<I",(build/"xbox.mod/nodes.bin").read_bytes())}
    rows=[]
    with tempfile.TemporaryDirectory() as td:
        m=U.Guest(image,U.kernel(Path(td),BENCH.parents[1]/"src/console"))
        try:
            m.init()
            mapping(m,nodes,rows)
            for addr in sites:
                pc=int(addr,0)
                if 0x8b000<=pc<0xa7000 and image.transfer(pc).op_str=="eax":
                    dispatch(m,pc,prefix(pc,nodes,image),rows)
        finally:
            m.close()
    output.mkdir(exist_ok=True)
    pairs={(int(r["pc"],0),int(r["target"],0),"call") for r in rows}
    save(output/"xbox.json",digest,pairs)
    (output/"slots.json").write_text(json.dumps(rows,indent=2)+"\n")
    print(len({pc for pc,_,_ in pairs}),len(pairs))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ["xbe","build","output"]:
        p.add_argument(name,type=Path)
    main(**vars(p.parse_args()))
