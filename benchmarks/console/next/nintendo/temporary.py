"""Replay a temporary controller registration and its original dispatch."""
from pathlib import Path
import json
import struct
import sys
import unicorn as uc
from unicorn import ppc_const as ppc
from verify import check, prepare, IMAGE, BASE


def recover(image,private):
    _, text, _, state=prepare(image,private,"wii")
    regs=struct.unpack(">39I",(private/"registers.bin").read_bytes())
    mem=(private/"memory.bin").read_bytes()
    m=uc.Uc(uc.UC_ARCH_PPC,uc.UC_MODE_PPC32|uc.UC_MODE_BIG_ENDIAN)
    m.mem_map(BASE,len(mem))
    m.mem_write(BASE,mem)
    m.mem_protect(BASE,len(mem),uc.UC_PROT_READ|uc.UC_PROT_EXEC)
    for i,r in enumerate(regs[:32]):
        m.reg_write(ppc.UC_PPC_REG_0+i,r)
    def word(a):
        return struct.unpack(">I",m.mem_read(a,4))[0]
    root=regs[13]+0x234
    obj=word(root)
    check(BASE+0x4000+len(text)<obj<BASE+len(mem)-0x58,"bad context")
    m.mem_protect(obj&~4095,4096,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    fetch=[]
    def hook(machine,a,size,user):
        fetch.append(a)
        if a==target:
            machine.emu_stop()
    target=None
    m.hook_add(uc.UC_HOOK_CODE,hook)
    m.emu_start(0x80024644,0x80024650,count=8)
    check(fetch==[0x80024644,0x80024648,0x8002464c,0x80024d84,0x80024d88,0x80024d8c],"producer")
    target=word(obj+0x44)
    check(target==m.reg_read(ppc.UC_PPC_REG_3) and 0<=target-0x80004000<len(text),"installed")
    # Supply only a scratch status byte and controller command word.
    scratch=0x1600000
    m.mem_map(scratch,0x1000,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    m.mem_write(scratch+4,struct.pack(">I",scratch+16))
    m.reg_write(ppc.UC_PPC_REG_31,scratch)
    m.reg_write(ppc.UC_PPC_REG_30,3<<10)
    start=0x800268d8
    site=0x80026900
    fetch.clear()
    m.emu_start(start,site,count=16)
    check(m.reg_read(ppc.UC_PPC_REG_PC)==site and word(site)==0x4e800421,"site")
    ctr=m.reg_read(ppc.UC_PPC_REG_CTR)
    check(ctr==target and m.reg_read(ppc.UC_PPC_REG_3)==word(obj),"CTR")
    m.emu_start(site,0,count=3)
    check(fetch==[*range(start,site+4,4),target] and
          m.reg_read(ppc.UC_PPC_REG_LR)==site+4 and
          m.reg_read(ppc.UC_PPC_REG_PC)==target,"fetch")
    return dict(checkpoint_sha256=state,root=root,controller=obj,call=0x8002464c,
                store=0x80024d88,slot=0x44,start=start,site=site,kind="call",
                ctr=ctr,target=target,first_instruction=word(target))


if __name__=="__main__":
    _,image,private,out=sys.argv
    row=recover(Path(image),Path(private))
    result=dict(version=1,platform="wii",sha256=IMAGE["wii"],
                edges=[{k:row[k]for k in ("site","kind","target")}])
    prefix=Path(out)
    prefix.mkdir(exist_ok=True)
    (prefix/"temporary.json").write_text(json.dumps(result,indent=2)+"\n")
    (prefix/"temporary-checks.json").write_text(json.dumps(row,indent=2)+"\n")
