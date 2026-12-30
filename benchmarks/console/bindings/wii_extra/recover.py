"""Exercise homebrew registrations from original DOL code without a snapshot."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

import unicorn as uc
from unicorn import ppc_const as p

BASE=0x80000000
SHA={"gamecube":"ea9d0577523c1b476bcd3be98dcb4e1612c5d689e7617ecd27cd69cc042c2e30",
     "wii":"c1787aa5410f0a66d03bd2eee3e20375d4eb5d755267ec05ebc97d5a18d8c57b"}


def check(ok,what):
    if not ok:
        raise ValueError(what)


def recover(k,path):
    raw=path.read_bytes()
    digest=hashlib.sha256(raw).hexdigest()
    check(digest==SHA[k],"original DOL")
    hdr=struct.unpack_from(">54I",raw)
    ram=bytearray(24<<20)
    for off,addr,length in zip(hdr[:18],hdr[18:36],hdr[36:54]):
        if not length:
            continue
        check(BASE<=addr and addr+length<=BASE+len(ram) and off+length<=len(raw),"DOL bounds")
        ram[addr-BASE:addr-BASE+length]=raw[off:off+length]
    low,high=hdr[18],hdr[18]+hdr[36]
    m=uc.Uc(uc.UC_ARCH_PPC,uc.UC_MODE_PPC32|uc.UC_MODE_BIG_ENDIAN)
    m.mem_map(BASE,len(ram))
    m.mem_write(BASE,bytes(ram))
    m.mem_protect(BASE,len(ram),uc.UC_PROT_READ|uc.UC_PROT_EXEC)
    scratch=0x01600000
    m.mem_map(scratch,65536,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    obj,args,sd,stack=scratch+0x1000,scratch+0x2000,scratch+0x5000,scratch+0xf000
    trace,rows=[],[]
    stop=None

    def hook(machine,pc,size,user):
        if pc==stop:
            machine.emu_stop()
        else:
            trace.append(pc)

    m.hook_add(uc.UC_HOOK_CODE,hook)

    def get(i):
        return m.reg_read(p.UC_PPC_REG_0+i)

    def put(i,v):
        check(not low<=v<high,"host function pointer")
        m.reg_write(p.UC_PPC_REG_0+i,v)

    def word(a):
        return struct.unpack(">I",m.mem_read(a,4))[0]

    def data(a,v):
        check(scratch<=a<scratch+65533 and not low<=v<high,"host function pointer")
        m.mem_write(a,struct.pack(">I",v))

    def reset():
        for i in range(32):
            put(i,0)
        m.mem_write(scratch,bytes(65536))
        for r in (p.UC_PPC_REG_LR,p.UC_PPC_REG_CTR,p.UC_PPC_REG_CR):
            m.reg_write(r,0)
        put(1,stack)
        put(13,sd)
        trace.clear()

    def run(first,last):
        nonlocal stop
        stop=BASE+last
        m.emu_start(BASE+first,0,count=200)
        check(m.reg_read(p.UC_PPC_REG_PC)==stop,(hex(first),hex(last),hex(trace[-1])))

    def dispatch(site,target,source,**details):
        pc=BASE+site
        op=word(pc)
        check(op in (0x4e800420,0x4e800421),"transfer")
        check(low<=target<high and target%4==0,"outside text")
        check(m.reg_read(p.UC_PPC_REG_CTR)==target,"CTR")
        link=m.reg_read(p.UC_PPC_REG_LR)
        run(site,target-BASE)
        check(trace[-1]==pc and m.reg_read(p.UC_PPC_REG_LR)==(pc+4 if op&1 else link),"link")
        rows.append(dict(site=pc,target=target,kind="call" if op&1 else "jump",source=source,
                         steps=len(trace),**details))

    if k=="wii":
        # Preserve the guest's two adjacent initialization stores. The shutdown
        # path reads the first slot, resets it, then invokes the old callback.
        reset()
        run(0x337cc,0x337e4)
        target=word(sd+0x364)
        run(0x3243c,0x32450)
        dispatch(0x32450,target,"shutdown",producer=BASE+0x337cc,store=BASE+0x337dc,
                 start=BASE+0x3243c,slot=0x364)

        # Wii controller manager. The original caller passes 5 objects and
        # a callback to the constructor. Use a zeroed scratch allocation,
        # then run its stores and the disconnect path with no pending work.
        reset()
        run(0x1df1c,0x21578)
        check(get(3)==5 and get(25)==get(4),"controller arguments")
        put(30,args)
        data(args,obj)
        run(0x215dc,0x21608)
        target=word(obj+44)
        check(target==get(25) and get(3)==obj,"controller registration")
        put(3,args+0x100)
        data(args+0x110,obj)
        run(0x1f3a0,0x1f428)
        check(get(3)==obj and get(4)==4 and word(obj+0x48)==0,"disconnect")
        dispatch(0x1f428,target,"controller",producer=BASE+0x1df1c,store=BASE+0x21600,
                 start=BASE+0x1f3a0,slot=44)
    check(m.mem_read(low,high-low)==raw[hdr[0]:hdr[0]+hdr[36]],"modified guest code")
    check(path.read_bytes()==raw,"modified image")
    return dict(sha256=digest,observations=rows)


def main(image,output):
    k="wii"
    checks=recover(k,image)
    rows=sorted({(r["site"],r["target"],r["kind"]) for r in checks["observations"]})
    data=dict(version=1,platform=k,sha256=SHA[k],
              edges=[dict(site=a,target=b,kind=c) for a,b,c in rows])
    output.mkdir(exist_ok=True,parents=True)
    for name,value in [(k,data),(k+"-checks",checks)]:
        (output/(name+".json")).write_text(json.dumps(value,indent=2)+"\n")
    print(json.dumps([data,checks]))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("output",type=Path)
    main(**vars(parser.parse_args()))
