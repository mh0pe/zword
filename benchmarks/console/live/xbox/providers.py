"""Check optional Xbox provider slots. No host marker is a release binding."""
import argparse
import csv
import ctypes as C
import subprocess
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile


def run(xbe, build, output, bench):
    bench = bench.resolve()
    sys.path[:0] = [str(bench/k) for k in (".", "closure", "bindings/memory", "gaps/hinting")]
    import uc_xbox as U
    import memory as M
    from memory import check

    image = U.Xbe(xbe)
    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "wrong release")
    nodes = {p for p, in struct.iter_unpack("<I", (build/"xbox.mod/nodes.bin").read_bytes())}
    with (bench/"finish/remaining.csv").open() as f:
        sites = {int(r["site"],0):r for r in csv.DictReader(f)
                 if r["platform"]=="xbox" and r["disposition"]!="kernel"}
    S,F = M.STACK,M.STACK+0x100
    results = {}
    def mark(pc):
        return 0x70000000+pc

    def reg(k):
        return getattr(U.x,"UC_X86_REG_"+k.upper())

    def start(**kw):
        M.reset(m,U)
        for k,v in kw.items():
            m.u.reg_write(reg(k),v)

    def step(pc,slot,entry=0,via="field",clear=True):
        check(pc in nodes and pc in sites and hex(pc) not in results, hex(pc))
        check(m.word(slot)==mark(pc) or not clear, (hex(pc),hex(slot),"unset"))
        before = len(m.edges)
        if entry and entry!=pc:
            M.between(m,U,entry,pc,512)
        check(m.last is None and len(m.edges)==before, (hex(pc),"other call"))
        sp = m.u.reg_read(reg("esp"))
        ins = image.transfer(pc)
        kind = "call" if ins.mnemonic=="call" else "jump"
        check(ins.mnemonic in ("call","jmp"),"indirect")
        regs=(C.c_uint32*8)(*(m.u.reg_read(reg(k)) for k in
                              ("eax","ecx","edx","ebx","esp","ebp","esi","edi")))
        check(compare(m.buf,len(m.ram),pc,mark(pc),regs,pc+ins.size if kind=="call" else 0)==0,
              ("generated dispatch",hex(pc)))
        m.u.emu_start(pc,mark(pc),count=1)
        check(m.last==(pc,kind) and m.u.reg_read(reg("eip"))==mark(pc), ("target",hex(pc)))
        if kind=="call":
            check(m.u.reg_read(reg("esp"))==sp-4 and m.word(sp-4)==pc+ins.size, "link")
        else:
            check(m.u.reg_read(reg("esp"))==sp,"tail stack")
        m.last = None
        results[hex(pc)]=dict(via=via,from_pc=hex(entry or pc),field=hex(slot),kind=kind)
        if clear:
            m.put(slot,0)

    def bind(pc,slot,entry,via="field",**kw):
        start(**kw)
        check(m.word(slot)==0, (hex(pc),"occupied slot"))
        m.put(slot,mark(pc))
        step(pc,slot,entry,via)

    def video():
        struct.pack_into("<4I",m.ram,0x2738a0,640,480,32,60)
        check(m.invoke(0xfdbc0,0x20)==0,"video init")
        device = m.invoke(0xf5dd0)
        check(device and m.word(0x273d1c)==device,"SDL device")
        table = json.loads((bench/"bindings/sdl/video.json").read_text())["sites"]
        for addr,row in table.items():
            pc = int(addr,0)
            if pc not in sites:
                continue
            offset = int(row["slot"],0)
            entry = int(row.get("load",addr),0)
            ins = next(image.decoder.disasm(image.read(entry,15,True),entry))
            mem = ins.operands[-1].mem
            check(mem.disp==offset,hex(pc))
            if pc==0xfbb31:
                m.invoke(0xfbc60,mark(pc),0)
                start()
                step(pc,offset,entry,"SDL_SetEventFilter")
                continue
            check(mem.base and not mem.segment and not mem.index,hex(pc))
            bind(pc,device+offset,entry,"SDL video",**{ins.reg_name(mem.base):device})
        optional=json.loads((bench/"bindings/optional/empty.json").read_text())
        for addr,row in optional.items():
            pc=int(addr,0)
            if row["source"]!="SDL mouse":
                continue
            slot=int(row["slot"],0)
            entry=int(row["start"],0)
            if image.transfer(pc).operands[0].type==3:
                entry=pc
            if pc==0x1013f1:
                m.put(0x275064,0x500000)
                entry=0x1013db
            if pc==0x102359:
                entry=0x10234e
            bind(pc,slot,entry,"SDL mouse")
        bind(0xfd177,device+12,0xfd16e,"SDL video",eax=device)
        surf = m.invoke(0xf37e0, 0, 64, 48, 32, 0xff0000, 0xff00, 0xff, 0xff000000)
        renderer = m.invoke(0x13fcc0,surf)
        check(renderer,"software renderer")
        bind(0x140a2c,renderer+12,0x140a23,"renderer",eax=renderer,esi=3)

    def png():
        obj=m.invoke(0xdbbc0,0x20afb3,0,0,0)
        check(obj,"PNG reader")
        for pc,entry,regname,off in (
            (0xdc414,0xdc3fb,"esi",0x198), (0xe0e29,0xe0e10,"esi",0x19c),
            (0xe9648,0xe9637,"esi",0x3c), (0xe288a,0xe2880,"ecx",0x238),
            (0xe28bf,0xe28b3,"edi",0x234), (0xe291d,0xe2911,"esi",0x234),
            (0xe296a,0xe2960,"ecx",0x234), (0xe29b3,0xe29a7,"esi",0x234),
            (0xe2a4a,0xe2a3e,"edx",0x234), (0xe2aff,0xe2af3,"esi",0x234),
            (0x1216cf,0x1216c7,"esi",0x210), (0x122dc2,0x122db1,"ebp",0x40)
        ):
            bind(pc,obj+off,entry,"PNG",**{regname:obj})
        start()
        m.put(S+4,obj)
        m.put(obj+0x150,mark(0xeb88e))
        step(0xeb88e,obj+0x150,0xeb880,"PNG")
        start()
        m.put(S+4,obj)
        m.put(obj+0x238,mark(0xe2841))
        M.between(m,U,0xe2800,0xe2824,10000)
        copy=m.u.reg_read(reg("esp"))
        step(0xe2841,copy+0x238,0xe2834,"PNG copy")

    def objects():
        start()
        m.put(F+0x24,mark(0xaa66d))
        step(0xaa66d,F+0x24,0xaa649,"Vorbis filter")
        m.put(0x272bac,1)
        bind(0xd2012,0x272bc0,0xd2000,"exit array")
        check(m.word(0x272bac)==0,"pop")
        for i,pc in enumerate((0x1dd524,0x1dd5a4,0x1dd624,0x1dd6a4)):
            bind(pc,0x276660+4*i,pc,"cleanup array",edi=i,esi=0x500000)
        pc=0x117ab4
        index=m.invoke(0x117ad0,mark(pc))
        check(index<64,"TLS")
        check(m.invoke(0x117c50,index,0x500000),"TLS set")
        start(edi=index,esi=m.word(0x27564c))
        step(pc,0x27565c+index*4,0x117aa0,"TLS allocator")
        pc=0x159676
        slot=m.word(0x1f9dd0+8)
        m.invoke(0x19ddb0,2,mark(pc))
        check(m.word(slot)==mark(pc),"signal")
        start()
        m.put(S+4,2)
        M.between(m,U,0x159640,pc,256)
        check(m.word(slot)==0,"signal reset")
        step(pc,slot,pc,"signal setter",False)
        m.invoke(0x17e3f0,mark(0x17ece4),mark(0x17e382))
        for pc,slot,entry in [(0x17e382,0x276074,0x17e376),(0x17ece4,0x276070,0x17ecd5)]:
            start(esi=0x500000)
            step(pc,slot,entry,"USB callback registrar")
        for fun in (0x1804e0,0x17f9d0):
            check(m.invoke(fun)==0,"USB class setup")
        for i in range(6):
            pc=(0x17f0aa,0x17f0c1,0x17f0d4,0x17f0e7,0x17f0fa,0x17f10d)[i]
            cls=0x510000+i*16
            m.put(cls,mark(pc))
            check(m.invoke(0x17e4b0,cls)==0 and m.word(0x276058+4*i)==cls,"USB descriptor")
            start()
            step(pc,cls,pc-10,"USB class registrar")
        pc=0x147b76
        start(esi=0x520000)
        m.put(S+0x14,100)
        m.put(S+0x18,mark(pc))
        m.put(S+0x1c,0x520100)
        M.between(m,U,0x147d6b,0x147d91,200)
        start(ebp=0x520000)
        step(pc,0x520004,0x147b70,"timer registration store")
    def font():
        face,_,_=M.font(m)
        glyph = m.word(face+0x54)
        size = m.word(face+0x58)
        driver = m.word(face+0x60)
        # Private class copies isolate the test from the image's fixed tables.
        cls = m.word(driver+12)
        copy = 0x510000
        m.ram[copy:copy+0x60] = m.ram[cls:cls+0x60]
        m.put(driver+12,copy)
        bind(0x14d7c9,copy+0x44,0x14d7b0,"FT driver",ecx=glyph)
        m.put(driver+12,cls)
        bind(0x14f09e,glyph+0x14,0x14f096,"FT glyph",ebx=glyph)
        bind(0x14f0cf,face+0x30,0x14f0c7,"FT face",ebx=face)
        bind(0x14f11b,size+8,0x14f113,"FT size",edi=size)
        bind(0x1873fc,face+0x290,0x1873ec,"FT extra",esi=face)
        internal = m.word(face+0x80)
        incremental = 0x520000
        methods = 0x521000
        m.put(internal+0x30,incremental)
        m.put(incremental,methods)
        m.put(incremental+4,0x522000)
        bind(0x187fd7,methods+8,0x187fad,"FT incremental",eax=incremental)
        bind(0x18e123,methods,0x18e109,"FT incremental",esi=face,ebx=1)
        bind(0x18e29c,methods+8,0x18e262,"FT incremental",eax=internal,ebx=1)
        bind(0x18e3ed,methods+8,0x18e3a7,"FT incremental",ecx=face,ebx=1)
        bind(0x18e6b2,methods+4,0x18e6a1,"FT incremental",esi=face,ebp=0x523000)
        m.put(internal+0x30,0)
        names=0x530000
        m.put(face+0x214,names)
        bind(0x198b74,names+16,0x198b64,"PS names",esi=face)
        bind(0x198bff,names+16,0x198bdb,"PS names",ebx=names,ecx=1)
        m.put(face+0x214,0)
        M.autohint(m,face)
        g=m.word(face+0x74)
        script=m.ram[m.word(g+8)+1]&0x7f
        metrics=m.word(g+16+4*script)
        system=m.word(metrics)
        m.ram[copy:copy+0x24]=m.ram[system:system+0x24]
        bind(0x1837c7,copy+0x18,0x1837bf,"FT metrics",ebp=copy,edi=metrics)

    def jpeg():
        check(m.load(fixture("RGB",True,2))["reason"]=="return" and m.records, "JPEG")
        m.ram[0x1de000:]=m.records[0x1de000:]
        desc=m.desc
        progress=0x530000
        m.put(desc+8,progress)
        for pc,entry in [(0xec295,0xec27e),(0xec424,0xec3ec),(0xec86f,0xec837)]:
            start()
            m.put(F+8,desc)
            m.put(progress,mark(pc))
            step(pc,progress,entry,"JPEG progress")
        m.put(desc+8,0)
        def invoke(entry,*args):
            sp=0x1d0f000
            m.u.context_restore(m.initial)
            m.put(sp,0)
            for i,arg in enumerate(args,1):
                m.put(sp+4*i,arg)
            rc=m.execute(entry,1000000,sp)
            check(rc["reason"]=="return" and m.u.reg_read(reg("esp"))==sp+4,hex(entry))
            return m.u.reg_read(reg("eax"))
        sample=invoke(0x127130,desc,1,1,24,16,1)
        blocks=invoke(0x1271f0,desc,1,1,3,2,1)
        invoke(0x1272b0,desc)
        for obj,accessor,entry,pcs,close,off,store in (
            (sample,0x127610,0x127d10,(0x127e2f,0x127e66),0x127af9,0x14,0x127ad0),
            (blocks,0x127840,0x127e90,(0x127faf,0x127fe6),0x127b4a,0x18,0x127b21)
        ):
            check(invoke(accessor,desc,obj,0,1,1),"defined JPEG row")
            m.put(obj+0x28,1)
            for write,pc in zip((1,0),pcs):
                start()
                m.put(S+4,desc)
                m.put(S+8,obj)
                m.put(S+12,write)
                slot=obj+0x30+4*write
                m.put(slot,mark(pc))
                step(pc,slot,entry,"JPEG backing store")
            start()
            m.put(F+8,desc)
            m.put(F-off,obj)
            m.put(obj+0x38,mark(close))
            step(close,obj+0x38,store,"JPEG backing store")
    with tempfile.TemporaryDirectory() as td:
        module=(build/"xbox.mod").resolve()
        lib=Path(td)/"provider.so"
        subprocess.run(["cc","-std=c11","-O2","-fPIC","-shared","-I",module,
                        Path(__file__).with_name("provider.c"),module/"guest.so","-lm","-o",lib],
                       check=True)
        compare=C.CDLL(str(lib)).dispatch_check
        compare.argtypes=[C.c_void_p,C.c_uint32,C.c_uint32,C.c_uint32,C.c_void_p,C.c_uint32]
        compare.restype=C.c_int
        adapter=U.kernel(Path(td),bench.parents[1]/"src/console")
        for test in (video,png,objects,font,jpeg):
            if test is jpeg:
                from codec import FileGuest, fixture
                m=FileGuest(image,adapter)
                m.init()
            else:
                m=M.emulation(U,image,adapter)
            try:
                test()
            finally:
                m.close()
    remaining = {pc for pc in sites if hex(pc) not in results}
    check(remaining == {0x11baf2,0x11bc12,0x1751d0,0x1db7e0,0x1dd211}, sorted(map(hex,remaining)))
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"changed XBE")
    print(len(results),"optional provider fields checked")
    output.mkdir(exist_ok=True,parents=True)
    (output/"providers.json").write_text(json.dumps(results,indent=2)+"\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("xbe", "build", "output"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--bench", type=Path, default=Path(__file__).resolve().parents[2])
    run(**vars(parser.parse_args()))
