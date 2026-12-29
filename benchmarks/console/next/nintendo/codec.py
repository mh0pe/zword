"""Exercise the shipped Vorbis mapping setup, decoder and cleanup dispatch blocks."""
import json
from pathlib import Path
import struct
import sys
import unicorn as uc
from unicorn import ppc_const as p
from verify import prepare, check, BASE, IMAGE


def recover(platform,image,private):
    _,text,_,state=prepare(image,private,platform)
    offset=0 if platform=="gamecube" else 0x3a1a8
    textbase=BASE+(0x3100 if platform=="gamecube" else 0x4000)
    mem=(private/"memory.bin").read_bytes()
    m=uc.Uc(uc.UC_ARCH_PPC,uc.UC_MODE_PPC32|uc.UC_MODE_BIG_ENDIAN)
    m.mem_map(BASE,len(mem))
    m.mem_write(BASE,mem)
    m.mem_protect(BASE,len(mem),uc.UC_PROT_READ|uc.UC_PROT_EXEC)
    ctx=0x1600000
    m.mem_map(ctx,0x10000,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    config=ctx+0x1000
    scratch=ctx+0x2000
    def ptr(a,v):
        m.mem_write(a,struct.pack(">I",v))
    def word(a):
        return struct.unpack(">I",m.mem_read(a,4))[0]
    def reg(i,v):
        m.reg_write(p.UC_PPC_REG_0+i,v)
    def get(i):
        return m.reg_read(p.UC_PPC_REG_0+i)
    def pc(a):
        return BASE+offset+a
    def run(start,end):
        m.emu_start(pc(start),pc(end),count=40)
        check(m.reg_read(p.UC_PPC_REG_PC)==pc(end),("short execution",hex(start)))
    stop=None
    fetch=[]
    def hook(machine,a,size,data):
        fetch.append(a)
        if a==stop:
            machine.emu_stop()
    m.hook_add(uc.UC_HOOK_CODE,hook)
    rows=[]
    def branch(start,site,kind,slot):
        nonlocal stop
        idx=fl if kind=="floor" else re
        table=floor_table if kind=="floor" else residue_table
        entry=word(table+4*idx)
        target=word(entry+slot)
        check(word(ctx+(16 if kind=="floor" else 20))!=0,"missing table")
        check(word(word(ctx+(16 if kind=="floor" else 20)))==entry,"wrong initializer")
        check(word(pc(site))==0x4e800421,"bctrl")
        check(0<=target-textbase<len(text) and target%4==0,"outside DOL")
        check(m.reg_read(p.UC_PPC_REG_CTR)==target,"CTR")
        stop=target
        fetch.clear()
        m.emu_start(pc(site),0,count=3)
        check(fetch==[pc(site),target] and m.reg_read(p.UC_PPC_REG_LR)==pc(site)+4,
              "next instruction")
        stop=None
        rows.append(dict(site=pc(site),kind="call",target=target,
                         codec=kind,table=table,index=idx,entry=entry,slot=slot,
                         initializer=pc(0x3d208),start=pc(start)))
    # A single mapping submap with in-range selectors. Guest code populates
    # both arrays from the actual image's tables. Data arguments are scratch.
    for fl,re in ((0,0),(1,1),(0,2)):
        for i in range(32):reg(i,0)
        m.mem_write(ctx,bytes(0x10000))
        for off in (8,12,16,20):ptr(ctx+off,ctx+0x3000+off*16)
        ptr(config+0x420,fl)
        ptr(config+0x620,re)
        reg(31,ctx)
        reg(22,config)
        reg(26,scratch)
        ptr(scratch,1)
        reg(30,0)
        run(0x3d208,0x3d278)
        floor_table,residue_table=get(20),get(21)
        branch(0x3d208,0x3d278,"floor",4)
        run(0x3d288,0x3d2b4)
        branch(0x3d288,0x3d2b4,"residue",4)
        reg(24,ctx)
        reg(28,scratch)
        reg(29,scratch)
        reg(19,scratch)
        ptr(scratch,scratch+0x100)
        for start,end,codec,slot in (
            (0x3cc44,0x3cc6c,"floor",16),(0x3cd9c,0x3cdc8,"residue",16),
            (0x3ce70,0x3ceac,"floor",20),(0x3d058,0x3d074,"floor",12),
            (0x3d078,0x3d094,"residue",12)):
            reg(30,0)
            reg(27,0)
            run(start,end)
            branch(start,end,codec,slot)
    unique={(r["site"],r["target"]):r for r in rows}
    return dict(checkpoint_sha256=state,observations=list(unique.values()))


def main():
    _,platform,image,private,out=sys.argv
    proof=recover(platform,Path(image),Path(private))
    out=Path(out)
    out.mkdir(exist_ok=True)
    edges=[{k:r[k] for k in ("site","target","kind")}for r in proof["observations"]]
    result=dict(version=1,platform=platform,sha256=IMAGE[platform],edges=edges)
    (out/(platform+".json")).write_text(json.dumps(result,indent=2)+"\n")
    (out/(platform+"-codec.json")).write_text(json.dumps(proof,indent=2)+"\n")
    print(platform,len({e["site"]for e in edges}),len(edges))


if __name__=="__main__":
    main()
