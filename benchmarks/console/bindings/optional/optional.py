"""Check optional SDL mouse and JPEG progress callbacks in the release XBE."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

# site, original branch sequence, original bypass destination, global slot
MOUSE = (
    (0x100d0f,0x100ce7,0x100d14,0x274fdc),
    (0x100e37,0x100df7,0x100e3c,0x274fdc),
    (0x100ed7,0x100ea6,0x100e5c,0x274fdc),
    (0x101037,0x101023,0x10103b,0x274fe8),
    (0x1013f1,0x1013db,0x1013f3,0x274fe0),
    (0x101b0f,0x101af3,0x101b21,0x274ff4),
    (0x101b70,0x101b3f,0x101b75,0x274fdc),
    (0x101be0,0x101bb6,0x101be5,0x274fdc),
    (0x101c1d,0x101c0e,0x101b80,0x274fe4),
    (0x101c4f,0x101c44,0x101c5e,0x274fe4),
    (0x101ce8,0x101cb1,0x101cfc,0x274ff4),
    (0x101d0c,0x101cb1,0x101cfc,0x274ff4),
    (0x101de8,0x101dac,0x101ded,0x274fdc),
    (0x101e11,0x101e05,0x101e2a,0x274fe8),
    (0x101e76,0x101e59,0x101e99,0x274ff0),
    (0x101ee7,0x101edb,0x101eeb,0x274fe8),
    (0x101f5d,0x101f1f,0x101f62,0x274fdc),
    (0x101fd8,0x101f9f,0x101fdf,0x274fdc),
    (0x10218a,0x10217e,0x10218e,0x274fe8),
    (0x102359,0x10230b,0x10238c,0x274fd4),
)

JPEG = ((0xec295,0xec27e,0xec297),(0xec424,0xec3ec,0xec426),(0xec86f,0xec837,0xec871))


def run(xbe,build,output,bench):
    bench=bench.resolve()
    sys.path[:0]=list(map(str,[bench/"bindings/memory",bench,bench/"closure"]))
    import memory as M
    import uc_xbox as U
    from memory import check
    from codec import FileGuest,fixture
    image=U.Xbe(xbe)
    nodes={p for p, in struct.iter_unpack("<I",(build/"xbox.mod/nodes.bin").read_bytes())}
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"image")
    empty={}
    def branch(m,pc,start,dest,slot,source):
        check({pc,start,dest}<=nodes and m.word(slot)==0,hex(pc))
        image.transfer(pc)
        M.between(m,U,start,dest,20)
        check(m.last is None,"unexpected indirect transfer")
        rec=empty.setdefault(hex(pc),dict(source=source,slot=hex(slot),value=0,
                            start=hex(start),next_pc=hex(dest),checks=0))
        check(rec["slot"]==hex(slot) and rec["next_pc"]==hex(dest),hex(pc))
        rec["checks"]+=1

    def mouse(m):
        video=m.invoke(0xf5dd0)
        check(video and m.word(0x273d1c)==video,"device")
        M.reset(m,U)
        branch(m,0xfd177,0xfd14d,0xfd17e,video+12,"SDL video")
        for pc,start,dest,slot in MOUSE:
            M.reset(m,U)
            check(struct.pack("<I",slot) in image.read(start,40,True),hex(pc))
            branch(m,pc,start,dest,slot,"SDL mouse")

    def joystick(m):
        M.reset(m,U)
        obj=m.invoke(0x12e260,0x60,1)
        check(obj,"SDL joystick allocation")
        M.reset(m,U)
        m.u.reg_write(U.x.UC_X86_REG_EAX,obj)
        M.between(m,U,0xfe0fb,0xfe118)
        driver=m.word(obj+0x50)
        check(driver==0x2132f4,"joystick driver")
        target=m.word(driver+0x20)
        check(target==0x14ae10,"joystick method")
        image.read(target,1,True)
        M.reset(m,U)
        m.put(M.STACK+4,obj)
        M.between(m,U,0xfe770,0xfe77b)
        m.u.emu_start(0xfe77b,0,count=1)
        check(m.last==(0xfe77b,"jump") and m.u.reg_read(U.x.UC_X86_REG_EIP)==target and
              m.u.reg_read(U.x.UC_X86_REG_ESP)==M.STACK,"joystick tail call")
        m.last=None
        return [dict(pc="0xfe77b",target=hex(target),slot=hex(driver+0x20),kind="jump",
                     start="0xfe770",store="0xfe101",source="SDL joystick driver",
                     operand=image.transfer(0xfe77b).op_str)]

    with tempfile.TemporaryDirectory() as td:
        adapter=U.kernel(Path(td),bench.parents[1]/"src/console")
        m=M.emulation(U,image,adapter)
        try:
            struct.pack_into("<4I",m.ram,0x2738a0,640,480,32,60)
            check(m.invoke(0xfdbc0,0x20)==0,"SDL_Init")
            mouse(m)
            m.ram[0x400000:0x400006]=b"title\0"
            window=m.invoke(0xf6fa0,0x400000,0,0,640,480,4)
            check(window,"window")
            mouse(m)
            events=joystick(m)
            m.invoke(0xf7630,window)
            m.invoke(0xfdda0)
            check(all(m.ram[p:p+len(buf)]==buf for p,buf,f in image.sections if f&4),"changed text")
        finally:
            m.close()
        for mode,progressive in (("RGB",False),("RGB",True),("L",False)):
            m=FileGuest(image,adapter)
            try:
                m.init()
                check(m.load(fixture(mode,progressive,2))["reason"]=="return","image load")
                check(m.records is not None,"JPEG snapshot")
                m.ram[0x1de000:]=m.records[0x1de000:]
                for pc,start,dest in JPEG:
                    M.reset(m,U)
                    m.put(M.STACK+0x108,m.desc)
                    branch(m,pc,start,dest,m.desc+8,"JPEG progress manager")
                check(all(m.ram[p:p+len(buf)]==buf for p,buf,f in image.sections if f&4),"JPEG text")
            finally:
                m.close()
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"changed release")
    check(len(empty)==24 and 0xfe77b in nodes,"cohort")
    manifest=dict(version=1,platform="xbox",sha256=M.DIGEST,
                  edges=[dict(site=int(e["pc"],0),target=int(e["target"],0),kind=e["kind"]) for e in events])
    output.mkdir(exist_ok=True,parents=True)
    for name,data in [("xbox",manifest),("observations",events),("empty",empty)]:
        (output/(name+".json")).write_text(json.dumps(data,indent=2)+"\n")
    print(len(empty),len(events))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("xbe","build","output"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--bench",type=Path,default=Path(__file__).resolve().parents[2])
    run(**vars(parser.parse_args()))
