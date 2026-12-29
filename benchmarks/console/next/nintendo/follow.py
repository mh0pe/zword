"""Follow-up codebook dispatch and temporary request completion."""
from registered import recover as completion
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
    # Each wrapper compacts one nonempty channel, loads its own codebook
    # routine in r7 and enters the common residue decoder, which saves r14.
    for caller in (0x3c490,0x3c4e8):
        stop=None
        for i in range(32):reg(i,0)
        reg(1,ctx+0xf000)
        reg(4,ctx+0x1000)
        reg(5,ctx+0x2000)
        reg(6,ctx+0x3000)
        reg(7,1)
        ptr(get(5),ctx+0x4000)
        ptr(get(6),1)
        run(caller,0x3c19c)
        stop=get(14)
        check(stop==get(7) and 0<=stop-textbase<len(text) and stop%4==0,"caller")
        # Single stage and codebook. All data pointers use the private
        # scratch area. The function pointer comes from the wrapper.
        reg(25,ctx+0x5000)
        reg(27,ctx+0x6000)
        ptr(get(25),ctx+0x5100)
        ptr(ctx+0x5100,ctx+0x5200)
        ptr(get(27)+20,1)
        ptr(get(22)+24,ctx+0x7000)
        ptr(ctx+0x7000,ctx+0x7100)
        ptr(ctx+0x7100,ctx+0x7200)
        reg(20,1)
        site=pc(0x3c428)
        start=pc(0x3c3b8)
        check(word(site)==0x4e800421,"bctrl")
        fetch.clear()
        run(0x3c3b8,0x3c428)
        ctr=m.reg_read(p.UC_PPC_REG_CTR)
        check(ctr==stop and get(3)==ctx+0x7200,"CTR or book")
        m.emu_start(site,0,count=3)
        check(fetch==[*range(start,site+4,4),stop] and
              m.reg_read(p.UC_PPC_REG_LR)==site+4,"call")
        rows.append(dict(site=site,target=stop,kind="call",caller=pc(caller),
                         saved=pc(0x3c180),start=start,ctr=ctr))
    if platform=="wii":
        rows+=completion(image,private,extra=True)["dispatches"]
    return dict(checkpoint_sha256=state,observations=rows)


def main():
    _,platform,image,private,out=sys.argv
    proof=recover(platform,Path(image),Path(private))
    out=Path(out)
    out.mkdir(exist_ok=True)
    edges=[{k:r[k] for k in ("site","target","kind")}for r in proof["observations"]]
    result=dict(version=1,platform=platform,sha256=IMAGE[platform],edges=edges)
    (out/(platform+".json")).write_text(json.dumps(result,indent=2)+"\n")
    (out/(platform+"-checks.json")).write_text(json.dumps(proof,indent=2)+"\n")
    print(platform,edges)


if __name__=="__main__":
    main()
