"""Check optional Wiicross callback guards using unmodified DOL code."""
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
    trace=[]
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
        m.emu_start(BASE+first,0,count=3000)
        check(m.reg_read(p.UC_PPC_REG_PC)==stop,(hex(first),hex(last),hex(trace[-1])))

    skips = []
    def skip(a,site,dest,source,slot=0,guard=None,**details):
        start=len(trace)
        run(a,dest)
        path=trace[start:]
        check(BASE+site not in path and word(BASE+site) in (0x4e800420,0x4e800421),"skipped site")
        if guard is not None:
            check(BASE+guard in path,"skipped guard")
        if slot:
            check(word(slot)==0,"empty field")
        skips.append(dict(site=hex(BASE+site),case=source,start=hex(BASE+a),guard=hex(BASE+guard) if guard else hex(path[-1]),
            next_pc=hex(BASE+dest),slot=hex(slot) if slot else None,steps=len(path),**details))
    gc=k=="gamecube"
    bss,size=struct.unpack_from(">II",raw,0xd8)
    def writeable(page):
        check(bss<=page and page+4<=bss+size,"BSS")
        m.mem_protect(page&~4095,4096,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    def sda():
        reset()
        entry=struct.unpack_from(">I",raw,0xe0)[0]-BASE
        run(entry+0x108,entry+0x118)
        return get(13)
    # Recover startup r13 from the binary and test the slots read by
    # the asynchronous input and device paths. Keep every empty slot
    # out of the manifest. No conclusion about all runtime states.
    sd0=sda()
    if gc:
        writeable(sd0+0x17c)
        run(0x1b828,0x1b830)
        run(0x1b878,0x1b880)
        check(get(10)==0,"video callback defaults")
        # The first video handler includes a hardware read. Stop
        # before it and resume at the first subsequent RAM access.
        run(0x1b1fc,0x1b20c)
        check(get(10)==0,"video pre field")
        skip(0x1b210,0x1b228,0x1b22c,"video pre",sd0+0x168,load="0x8001b1fc")
        skip(0x1b238,0x1b24c,0x1b250,"video post",sd0+0x164)
        writeable(sd0+0x270)
        for a,pc,last in ((0x1fcdc,0x1fcf4,0x1fcf8),(0x1fec8,0x1fee8,0x1feec),
                          (0x20b88,0x20ba0,0x20d58)):
            skip(a,pc,last,"disc completion",sd0+0x208)
    a,off=(0x2f948,0x34c) if gc else (0x69af0,0x460)
    skip(a,a+16,a+20,"post-update",sd0+off)

    reset()
    a=0x185c4 if gc else 0x1ac64
    put(31,obj)
    skip(a,a+0x30,a+0x3c,"empty scratch object, no completion",obj+0xc18)

    reset()
    d=0 if gc else 0xfe78
    table=BASE+(0x47f390 if gc else 0x50a150)
    check(bss<=table<=bss+size-16,"serial table BSS")
    # Resume after the hardware acknowledgement and check all four entries.
    put(26,args+0x6000)
    put(27,args)
    put(31,4)
    run(0x24b60+d,0x24b78+d)
    check(get(28)+4==table,"serial index")
    skip(0x24b78+d,0x24b90+d,0x24b9c+d,"serial listener table",table,
         0x24b88+d,slots=4)
    check(get(31)==0 and get(28)==table+12 and trace.count(BASE+0x24b88+d)==4,
          "serial iteration")
    check(all(word(table+i*4)==0 for i in range(4)),"serial contents")

    d=0 if gc else 0x177c0
    table=BASE+(0x404744 if gc else 0x41fe90)
    for a,pc,last,count in [(0x2c838,0x2c858,0x2c80c,3),(0x2de8c,0x2dea8,0x2df00,2)]:
        for i in range(count):
            reset()
            put(31,i)
            put(28,i*4)
            skip(a+d,pc+d,last+d,"channel callback",table+i*4,
                 channel=i)

    reset()
    d=0 if gc else 0x1c098
    run(0x73944+d,0x73954+d)
    root=get(27)
    check(BASE<=root<BASE+len(ram)-0x14c,"exit handler state")
    for pc in [0x73a1c,0x73a60,0x73a78]:
        skip(0x73954+d,pc+d,0x739ac+d,"no registered exit list",root+0x148,
             root=hex(root),load=hex(BASE+0x73944+d))

    if not gc:
        reset()
        m.mem_write(obj,b"\xff"*0x5c)
        put(3,obj)
        run(0x24bb4,0x24bcc)
        check(word(sd+0x234)==obj and not any(m.mem_read(obj,0x5c)),"HCI initialization")
        data(args+4,args+256)
        for a,pc,last,off in [(0x263a0,0x263d4,0x26388,0x48),(0x263d8,0x26410,0x26388,0x50),
                              (0x26480,0x264ac,0x264b8,0x58),(0x26844,0x26874,0x26c08,0x3c)]:
            put(31,args)
            skip(a,pc,last,"HCI after guest initialization",obj+off,initializer="0x80024bb4")

        # This synchronous IPC request allocates its argument block, then
        # writes zero to the two words used by the completion dispatcher.
        reset()
        m.mem_write(obj,b"\xff"*0x14)
        put(3,obj)
        run(0x36ce4,0x36d18)
        check(get(31)==obj and not any(m.mem_read(obj,0x14)),"IPC request")
        run(0x36d5c,0x351d8)
        check(get(30)==obj,"IPC request pointer")
        run(0x351d8,0x351f0)
        check(get(28)==0,"IPC completion")
        skip(0x35200,0x35234,0x35258,"synchronous IPC completion",obj,initializer="0x80036ce4")

        reset()
        put(31,obj)
        put(30,args)
        skip(0x22d68,0x22d98,0x22dec,"empty scratch request",args+16)
        reset()
        put(3,obj)
        data(obj+12,args)
        skip(0x22fd4,0x23004,0x23074,"empty scratch request",args+16)

        reset()
        put(4,obj)
        skip(0x3973c,0x39790,0x397ac,"empty scratch completion list",obj+0x304)
        for a,pc,last,r,off in [(0x27cd8,0x27cf8,0x27cfc,17,0x3c),(0x28368,0x28388,0x27cfc,17,0x34),
                              (0x28b00,0x28b20,0x28b24,17,0x34),(0x29504,0x29538,0x295b8,31,0x34)]:
            reset()
            put(r,obj)
            skip(a,pc,last,"empty scratch channel",obj+off)

    # Run both libpng callers through the default wrappers. Only the
    # allocation result and a successful setjmp return are supplied.
    d=0 if gc else 0x6d40
    for writing in (False,True):
        caller=((0x6b80 if gc else 0x7d90) if writing else (0x3fb8 if gc else 0x5074))
        init=0x4f688 if writing else 0x42890
        reset()
        for r in range(4,10):
            put(r,0xffffffff)
        m.mem_write(obj,b"\xff"*0x348)
        skip(caller,0x4170c+d,0x41754+d,"default allocation",guard=0x416f8+d,
             caller=hex(BASE+caller))
        check(get(31)==0x348 and get(0)==0,"PNG allocation")
        put(3,obj)
        run(0x4175c+d,0x41724+d)
        check(not any(m.mem_read(obj,0x348)),"zeroed PNG")
        run(0x41724+d,init+0x5c+d)
        put(3,0)
        run(init+0x60+d,init+0x90+d)
        check(get(3)==obj,"PNG owner")
        fields=[(0x4f444,0x4f460,0x4f464,31,0x25c),(0x50bac,0x50bc8,0x50b50,31,0x11c)] if writing else [
                (0x40dc4,0x40dd8,0x40ddc,3,0x104),(0x40f40,0x40f58,0x40f5c,30,0x100),
                (0x41504,0x4151c,0x41530,9,0x30c),(0x41628,0x41640,0x41670,30,0x308),
                (0x41e64,0x41e80,0x41e84,31,0x258),(0x479fc,0x47a1c,0x47a20,31,0x118),
                (0x4996c,0x49984,0x49a0c,31,0x2dc)]
        for a,pc,last,r,off in fields:
            put(r,obj)
            put(4,args)
            skip(a+d,pc+d,last+d,"libpng default initialization",obj+off,
                 caller=hex(BASE+caller),initializer=hex(BASE+init+d))
    reset()
    put(3,obj)
    put(4,0xffffffff)
    skip(0x41598+d,0x41570+d,0x41584+d,"default deallocation")
    check(get(0)==0,"libpng deallocation")
    check(m.mem_read(low,high-low)==raw[hdr[0]:hdr[0]+hdr[36]],"modified guest code")
    check(path.read_bytes()==raw,"modified image")
    check(len({x["site"] for x in skips})==(24 if gc else 31),"incomplete guards")
    return dict(sha256=digest,observations=[],skips=skips)


def main(k,image,output):
    checks=recover(k,image)
    data=dict(version=1,platform=k,sha256=SHA[k],edges=[])
    output.mkdir(exist_ok=True,parents=True)
    for name,value in [(k,data),(k+"-checks",checks)]:
        (output/(name+".json")).write_text(json.dumps(value,indent=2)+"\n")
    print(k,len(checks["skips"]),"conditional guard trials")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("k",choices=SHA)
    parser.add_argument("image",type=Path)
    parser.add_argument("output",type=Path)
    main(**vars(parser.parse_args()))
