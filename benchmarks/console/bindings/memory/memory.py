"""Re-run conditional XBE memory calls with release-created objects."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

DIGEST = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
STACK = 0x1c00200


def check(value, message):
    if not value:
        raise ValueError(message)


def emulation(U, image, adapter):
    class Probe(U.Guest):
        def observe(self, u, pc, size, ignored):
            if self.buf[pc] == 15 and self.buf[pc+1] in (0x31, 0xa2):
                check(self.last is None, "unobserved transfer")
                self.count += 1
                self.end_return = False
                return
            super().observe(u, pc, size, ignored)

        def invoke(self, pc, *args):
            self.u.context_restore(self.initial)
            self.put(U.SP, 0)
            for index, value in enumerate(args, 1):
                self.put(U.SP + 4 * index, value)
            rc = self.execute(pc, 2500000, U.SP)
            check(rc["reason"] == "return" and self.u.reg_read(U.x.UC_X86_REG_ESP) == U.SP+4, (hex(pc), rc))
            return self.u.reg_read(U.x.UC_X86_REG_EAX)

        def slot(self, pc, obj, offset, provenance, push=None, expected=None):
            ins = self.image.transfer(pc)
            mem = ins.operands[0].mem
            check(ins.mnemonic == "call" and not mem.index and not mem.segment and
                  mem.disp == offset and bool(obj) == bool(mem.base), hex(pc))
            dst = self.word(obj+offset)
            self.image.read(dst, 1, True)
            check(expected is None or expected == dst, (hex(pc), hex(dst)))
            self.u.context_restore(self.initial)
            self.u.reg_write(U.x.UC_X86_REG_ESP, STACK)
            if mem.base:
                self.u.reg_write(getattr(U.x, "UC_X86_REG_"+ins.reg_name(mem.base).upper()), obj)
            self.last = None
            if push:
                self.u.emu_start(push, pc, count=4)
                check(self.u.reg_read(U.x.UC_X86_REG_EIP) == pc and self.word(STACK-4) == obj, hex(pc))
            sp = self.u.reg_read(U.x.UC_X86_REG_ESP)
            self.u.emu_start(pc, 0, count=1)
            check(self.last == (pc, "call") and self.u.reg_read(U.x.UC_X86_REG_EIP) == dst
                  and self.u.reg_read(U.x.UC_X86_REG_ESP) == sp-4 and self.word(sp-4) == pc+ins.size, hex(pc))
            self.last = None
            self.rows.append(dict(pc=hex(pc), operand=ins.op_str, source=provenance, slot=hex(obj+offset),
                                  target=hex(dst), push=hex(push) if push else None))

    m = Probe(image, adapter)
    m.rows = []
    m.init()
    return m


def font(m):
    from xbox_hinting import HINTS, tinyhint
    raw = tinyhint(HINTS)
    source = 0x400000
    m.ram[source:source+len(raw)] = raw
    check(m.invoke(0x103930) == 0, "TTF_Init")
    rw = m.invoke(0x100050, source, len(raw))
    check(rw, "RWFromConstMem")
    label = m.invoke(0x103980, rw, 1, 10, 0)
    check(label, "TTF_OpenFontIndexRW")
    face = m.word(label)
    check(m.invoke(0x14dcd0, face, 65) == 1, "char index")
    check(m.invoke(0x14b8d0, face, 1, 0x80) == 0, "glyph load")
    check(raw == m.ram[source:source+len(raw)], "font changed")
    return face, rw, label


def font_probes(m, face):
    mem, driver = m.word(face+0x64), m.word(face+0x60)
    cls = m.word(driver+0xc)
    library = m.word(driver+4)
    tables = m.word(face+0x210)
    check(m.word(driver+8) == mem == m.word(library), "driver allocator")
    check(m.word(driver) == cls, "driver class")
    check((0x14bb6a, "call", m.word(cls+0x48)) in m.edges, "glyph callback")
    m.slot(0x14badb, cls, 0x48, "FT_Face.driver.clazz")
    methods = {4: 0x19d240, 8: 0x19d270, 12: 0x19d250}
    check(all(m.word(mem + k) == v for k, v in methods.items()), "FT_Memory")
    for pc in (0x14cd74,0x14ce54,0x14d62a,0x14d63d,0x14d766,0x14dfe1,
               0x14e2a2,0x14e2b6,0x14e45d,0x14e712,0x14e765,0x14ebb2,
               0x14ed6f,0x14edab,0x14f13d,0x150445,0x150ff0,0x1511b3,
               0x151269,0x15176a,0x15207d,0x152095,0x1520ad,0x154104,
               0x1541ec,0x154263,0x15477f,0x15524c,0x15526e,0x15528e,
               0x15556a,0x1555b0,0x155884,0x155cc9,0x155cd9):
        # A single push of this allocator object, possibly followed by a
        # two-byte register move, ends each caller's argument sequence.
        ins = m.image.transfer(pc)
        field = ins.operands[0].mem.disp
        before = pc - (3 if pc in (0x14ce54,0x14ed6f,0x14edab,0x151269,0x154104,
                                     0x15477f,0x155cc9,0x155cd9) else 1)
        arg = next(m.image.decoder.disasm(m.image.read(before, 3, True), before))
        check(arg.mnemonic=="push" and arg.op_str==ins.reg_name(ins.operands[0].mem.base), hex(pc))
        m.slot(pc, mem, field, "FT_Face.memory", before, methods[field])
    for pc,offset in ((0x187699,0x48),(0x1881d1,0x68),(0x188247,0x6c),
                      (0x18e0ca,0x70),(0x19798b,0x5c),(0x197da8,0x6c)):
        m.slot(pc, tables, offset, "TT_Face.sfnt")
    for pc,offset in ((0x187813,0x1f8),(0x18e68f,0x200),(0x19a6d8,0x1f8),(0x198a67,0x1f8),(0x198a7c,0x1f8)):
        m.slot(pc, face, offset, "TT_Face")


def streams(m, rw):
    check(tuple(m.word(rw+4*k) for k in range(5)) == (0xfff30,0xfff40,0xfff90,0x1000d0,0x100030),
          "SDL memory stream")
    for pc,offset in ((0x100104,0),(0x100144,8),(0x1001d2,16),(0x103ab4,16),
                      (0x1481f1,0),(0x148211,8),(0x148225,16),(0x148300,16),(0x148312,16)):
        m.slot(pc, rw, offset, "SDL_RWFromConstMem", pc-1)


def renderer(m):
    surface = m.invoke(0xf37e0, 0, 64, 48, 32, 0xff0000, 0xff00, 0xff, 0xff000000)
    check(surface and m.word(surface+16)==256, "RGB surface")
    renderer = m.invoke(0x13fcc0, surface)
    check(renderer and m.word(renderer+0x30)==0x17c8f0, "software renderer")
    for pc in (0x1401b4,0x140cc8,0x1410ec,0x141469,0x1450d6):
        m.slot(pc,renderer,0x30,"SDL_CreateSoftwareRenderer",pc-(3 if pc==0x1450d6 else 1))
    m.invoke(0x145180, renderer)
    m.invoke(0xf35d0, surface)


def platform(m):
    # The OHCI binding in the XBE is the controller fixture descriptor.
    # The child hub and its class driver have separate method tables.
    controller = m.word(0x1dca90)
    check(controller == int.from_bytes(m.image.read(0x1dca90,4),"little"), "controller slot")
    check(controller==0x213d94 and m.word(controller+0x18)==0x1dc170,"OHCI descriptor")
    for pc, offset in ((0x17e390,0x20),(0x17e5e4,0x10),(0x17e61f,0x20),
                       (0x17e694,0x20),(0x17eaa9,0x24),(0x17f88a,0x20)):
        m.slot(pc,controller,offset,"OHCI descriptor at XBE 0x1dca90")
    # Use the mode cache and SDL_Init(SDL_INIT_VIDEO) from the SDL lifecycle test.
    struct.pack_into("<4I",m.ram,0x2738a0,640,480,32,60)
    check(m.invoke(0xfdbc0,0x20)==0,"video init")
    video = m.invoke(0xf5dd0)
    check(video and m.word(0x273d1c)==video,"SDL_GetVideoDevice")
    for pc, offset in ((0xf91c5,0x8c),(0xfb9db,0xe8),(0xfba64,0xe8)):
        m.slot(pc,video,offset,"SDL_GetVideoDevice",pc-1)
    for offset in (0x120,0x78,0xb8):
        check(m.word(video+offset)==0,"unexpected SDL video method")
    m.invoke(0xfdda0)


def outline(m,face):
    lib = m.word(m.word(face+0x60)+4)
    default = m.word(lib+0x9c)
    check(default and m.word(default+16)==0x6f75746c,"outline renderer")
    m.slot(0x14bc44, m.word(default+12), 0x2c, "FT_Library.cur_renderer.clazz")
    m.slot(0x150565, m.word(m.word(face+0x5c)+0xc), 0x10, "FT_Face.charmap.clazz")
    link = m.word(lib+0x94)
    while link:
        render = m.word(link+8)
        if m.word(render+16)==0x6f75746c:
            raster = m.word(m.word(render+12)+0x38)
            check(m.word(render+0x34) and m.word(render+0x38)==m.word(raster+16),"raster state")
            m.slot(0x150fe8,raster,20,"FT_Renderer.clazz.raster_class " + hex(render))
            m.slot(0x1524c9,render,0x38,"FT_Library.renderers")
        link = m.word(link+4)
    m.slot(0x15247a,default,0x38,"FT_Library.cur_renderer")
    auto = m.word(lib+0xa0)
    methods=m.word(m.word(auto)+0x14)
    m.slot(0x14bb24,methods,12,"FT_Library.auto_hinter.clazz.module_interface")


def empty_methods(m,U):
    rows = {}
    stages = (0x17f0a0,0x17f0b7,0x17f0ca,0x17f0dd,0x17f0f0,0x17f103,0x17f116)
    for i, (start,end) in enumerate(zip(stages,stages[1:]),2):
        pc = start+10
        slot = 0x276050+4*i
        check(m.word(slot)==0 and m.image.transfer(pc).mnemonic=="call", hex(pc))
        reset(m,U)
        m.u.emu_start(start,end,count=3)
        check(m.u.reg_read(U.x.UC_X86_REG_EIP)==end and
              m.u.reg_read(U.x.UC_X86_REG_EAX)==0, "USB guard")
        rows[hex(pc)] = dict(source="USB class",slot=hex(slot),count=1,
                             start=hex(start),next_pc=hex(end))
    table = 0x276660
    check(all(m.word(table+4*i)==0 for i in range(64)), "registered cleanup")
    for start in (0x1dd4f6,0x1dd576,0x1dd5f6,0x1dd676):
        pc = start+0x2e
        check(m.image.transfer(pc).mnemonic=="call", hex(pc))
        for index in range(64):
            reset(m,U)
            m.u.reg_write(U.x.UC_X86_REG_EDI,index)
            m.u.emu_start(start,start-6,count=2)
            check(m.u.reg_read(U.x.UC_X86_REG_EIP)==start-6, "cleanup guard")
        rows[hex(pc)] = dict(source="cleanup array",slot=hex(table),count=64,
                             start=hex(start),next_pc=hex(start-6))
    return rows


def drivers(m):
    # Register only the two linked class descriptors. Their order is
    # hub followed by XID, as selected by the linked USB entry points.
    m.invoke(0x1804e0)
    m.invoke(0x17f9d0)
    for i, (pc, descriptor) in enumerate(((0x17f07c,0x213398),(0x17f093,0x213388))):
        check(m.word(0x276050+4*i)==descriptor,"class registration")
        m.slot(pc,descriptor,0,"USB driver list",expected=m.word(descriptor))
        m.slot(0x17e3ba,descriptor,4,"USB driver disconnect")
    check(not any(m.word(0x276050+4*i) for i in range(2,8)),"unexpected extra USB registration")
    m.slot(0xfe35b,0x2132f4,0x28,"SDL Xbox joystick driver",expected=0x14b0f0)


def blit(m):
    a,b = [m.invoke(0xf37e0,0,64,48,32,0xff0000,0xff00,0xff,0xff000000) for _ in range(2)]
    check(a and b and m.invoke(0x1306b0,a,b)==0,"SDL_MapSurface")
    obj=m.word(a+0x34)
    check(m.word(obj)==b,"mapped destination")
    m.slot(0xf4699,obj,8,"SDL_MapSurface")
    for p in (a,b):
        m.invoke(0xf35d0,p)


def reset(m, U):
    m.u.context_restore(m.initial)
    m.u.reg_write(U.x.UC_X86_REG_ESP,STACK)
    m.u.reg_write(U.x.UC_X86_REG_EBP,STACK+0x100)
    m.ram[STACK-1024:STACK+512]=bytes(1536)
    m.last = None


def between(m,U,start,end,limit=48):
    m.u.ctl_flush_tb()
    m.u.emu_start(start,end,count=limit)
    check(m.u.reg_read(U.x.UC_X86_REG_EIP)==end, (hex(start),hex(end)))


def step(m,U,pc,expected,source,slot):
    ins = m.image.transfer(pc)
    check(ins.mnemonic=="call" and m.word(slot)==expected,hex(pc))
    m.image.read(expected,1,True)
    sp = m.u.reg_read(U.x.UC_X86_REG_ESP)
    m.last = None
    m.u.emu_start(pc,0,count=1)
    check(m.last==(pc,"call") and m.u.reg_read(U.x.UC_X86_REG_EIP)==expected
          and m.u.reg_read(U.x.UC_X86_REG_ESP)==sp-4 and m.word(sp-4)==pc+ins.size,hex(pc))
    m.last = None
    m.rows.append(dict(pc=hex(pc),operand=ins.op_str,source=source,slot=hex(slot),target=hex(expected)))


def menu(m, U):
    for call,dst in ((0x3ca89,0x3cda0),(0x5a1eb,0x5a4c0),(0x67448,0x68200),(0x811af,0x81460)):
        # Run the caller's LEA, parameter store, call and entire setter.
        reset(m,U)
        between(m,U,call-9,call+5)
        expected=m.word(0x2141ec)
        check(expected==dst and m.word(STACK)==dst,hex(call))
        source = f"setter 0x11ce0 called at {hex(call)}"
        for pc in (0x11ed9,0x11efb,0x11f1d,0x11fdd,0x12013,0x12049):
            m.slot(pc,0,0x2141ec,source,expected=expected)
        for load,resume,pc in ((0x11e5b,0x11e81,0x11e8b),(0x11f78,0x11f9e,0x11fa8)):
            reset(m,U)
            between(m,U,load,load+8)
            between(m,U,resume,pc)
            check(m.u.reg_read(U.x.UC_X86_REG_EAX)==expected,"callback reload")
            step(m,U,pc,expected,source,STACK+0x100-12)


def librecords(m,U,face):
    # Decompose uses the same four-method outline table throughout.
    table=0x1fce40
    check(m.word(0x19bcdf)==table and m.word(table)==0x19bdb0,"outline table")
    check(tuple(m.word(table+4*i) for i in range(4))==(0x19bdb0,0x19be90,0x19beb0,0x19c070),"outline methods")
    m.slot(0x151ee0,table,12,"outline decomposition record",expected=0x19c070)
    # FT_Done_Face unlinks a list entry and frees it through the allocator.
    # Replay the actual push pair and stack reload from the saved local.
    reset(m,U)
    alloc=m.word(face+0x64)
    m.put(STACK,alloc)
    between(m,U,0x1518dc,0x1518e5)
    check(m.u.reg_read(U.x.UC_X86_REG_EAX)==alloc and m.word(STACK-8)==alloc,"list allocator")
    step(m,U,0x1518e5,m.word(alloc+8),"FT_Face.memory saved local",alloc+8)
    # SDL audio stream method stores on the resampling path.
    obj=0x610000
    reset(m,U)
    m.u.reg_write(U.x.UC_X86_REG_EBP,obj)
    between(m,U,0x12d445,0x12d463)
    m.slot(0x12d8ca,obj,0xfc,"SDL resampler setup at 0x12d445",0x12d8c7,0x12d500)


def physics(m,U):
    for pc in (0x2164a,0x21660,0x216e3,0x2177b,0x217e5,0x21884):
        reset(m,U)
        between(m,U,0x503cf,0x21473)
        bp=m.u.reg_read(U.x.UC_X86_REG_EBP)
        check(bp==STACK-8,"stack frame")
        step(m,U,pc,0x508b0,"server callback from 0x503d5",bp+12)
    # Follow the same application callback through actual outgoing stores,
    # guest CALL instructions and callee prologues. Only the arithmetic
    # between the frames is skipped. Each frame must preserve the value.
    for pc in (0x20c83,0x20eb5,0x20ed4,0x21ffa):
        reset(m,U)
        route=[(0x4ec8f,0x6add0),(0x6b42c,0x6ad00)]
        route.append((0x6ad63,0x20dc0) if pc in (0x20eb5,0x20ed4) else (0x6ad87,0x20ba0))
        if pc==0x21ffa:
            route.append((0x20cd7,0x21f60))
        for start,prologue in route:
            between(m,U,start,prologue)
            sp=m.u.reg_read(U.x.UC_X86_REG_ESP)
            check(m.word(sp+8)==0x508b0,"forwarded callback")
            # Execute the frame pointer setup and stack reservation.
            m.u.emu_start(prologue,0,count={0x6add0:5,0x6ad00:3,0x20dc0:3,0x20ba0:4,0x21f60:3}[prologue])
            bp=m.u.reg_read(U.x.UC_X86_REG_EBP)
            check(bp==sp-4 and m.word(bp+12)==0x508b0,"callback frame")
        step(m,U,pc,0x508b0,"server callback via "+" ".join(hex(a) for a,b in route),bp+12)


def spill(m,U,start,end,pc,slot,expected,setup=()):
    reset(m,U)
    for reg,value in setup:
        m.u.reg_write(getattr(U.x,'UC_X86_REG_'+reg), value)
    between(m,U,start,end)
    field=m.image.transfer(pc).operands[0].mem
    check(field.base and not field.index and m.image.transfer(pc).reg_name(field.base)=='esp',"stack call")
    args = {0x134262:0x134257,0x1342fc:0x1342f1,0x134541:0x134540,0x134591:0x134590,
            0x134acf:0x134ac7,0x134b11:0x134b0c}
    between(m,U,args[pc],pc)
    check(m.u.reg_read(U.x.UC_X86_REG_ESP)+field.disp==slot,"selector spill")
    step(m,U,pc,expected,"stack selector "+hex(start),slot)


def rle(m,U):
    # The first pair of method choices share a cmp on output pixel size.
    for width in (2,4):
        spill(m,U,0x1341c0,0x1341df,0x134262,STACK+0x14,0x1350d0 if width==2 else 0x1352d0,
              (("EAX",width),))
        spill(m,U,0x1341c0,0x1341df,0x1342fc,STACK+0x10,0x1351d0 if width==2 else 0x1352d0,
              (("EAX",width),))
    for pc in (0x134acf,0x134b11):
        for store,target in ((0x134820,0x135040),(0x134871,0x134df0)):
            spill(m,U,store,store+8,pc,STACK+0x28,target)
    for pc in (0x134541,0x134591):
        for size in (1,2,3,4):
            target = m.word(0x1f9850+size*4)
            check(m.image.read(0x1f9850+size*4,4)==struct.pack("<I",target),"pixel method table")
            spill(m,U,0x13449f,0x1344aa,pc,STACK+0x20,target,(("EDX",size),))
    for pc in (0x134cc3,0x134d0c):
        for select, target in ((0x1347f5,0x134ec0),(0x134828,0x135040),(0x13484e,0x134f80)):
            reset(m,U)
            between(m,U,select,select+5)
            between(m,U,0x134903,0x134907)
            check(m.word(STACK+0x30)==target,"transparent pixel method")
            between(m,U,0x134cb8 if pc==0x134cc3 else 0x134d01,pc)
            check(m.u.reg_read(U.x.UC_X86_REG_ESP)==STACK-20,"arguments")
            step(m,U,pc,target,"alpha pixel selector "+hex(select),STACK+0x30)


def sort(m,U):
    import random
    import collections
    ptr=0x645000
    rng=random.Random(42)
    n=32
    found=set()
    for start,call,width,callback,rp,rn in (
            (0x15373d,0x153746,8,0x153840,U.x.UC_X86_REG_ESI,U.x.UC_X86_REG_EAX),
            (0x400a7,0x400c0,20,0x498f0,U.x.UC_X86_REG_EDX,U.x.UC_X86_REG_ECX)):
        data=[struct.pack("<I",value)*int(width/4) for value in range(n)]
        rng.shuffle(data)
        m.ram[ptr:ptr+n*width]=b''.join(data)
        reset(m,U)
        m.u.reg_write(rp,ptr)
        m.u.reg_write(rn,n)
        before=len(m.edges)
        between(m,U,start,0xd3200)
        sp=m.u.reg_read(U.x.UC_X86_REG_ESP)
        check(struct.unpack_from("<5I",m.ram,sp)==(call+5,ptr,n,width,callback),"qsort arguments")
        between(m,U,0xd3200,call+5,500000)
        result=[m.ram[p:p+width] for p in range(ptr,ptr+n*width,width)]
        check(result == sorted(data),"qsort result")
        counts=collections.Counter(m.edges[before:])
        for (pc,kind,dst),count in sorted(counts.items()):
            if not 0xd3200<=pc<0xd3500:
                continue
            check(kind=="call" and dst==callback,"wrong comparator")
            found.add(pc)
            m.rows.append(dict(pc=hex(pc),operand=m.image.transfer(pc).op_str,
                          source="guest qsort call "+hex(call),slot=hex(sp+16),
                          target=hex(callback),hits=count))
    check(len(found)==7,sorted(map(hex,found)))


def more(m,U):
    reset(m,U)
    between(m,U,0x14a9bb,0x14a9ca)
    for addr,start,pc,dst in ((0x276080,0x17f837,0x17f846,0x14b150),(0x276084,0x17f951,0x17f95d,0x14b140)):
        between(m,U,start,pc)
        step(m,U,pc,dst,"XID callbacks at 0x14a9bb",addr)
    reset(m,U)
    # Run the hub setup for its first empty class object.
    m.u.reg_write(U.x.UC_X86_REG_EDI,0x645000)
    m.u.reg_write(U.x.UC_X86_REG_EBX,0x643000)
    between(m,U,0x17fe0a,0x17fea7,200)
    check(m.word(0x27615c)==0x645000,"USB hub slot")
    m.slot(0x17ea94,0x27615c,24,"hub setup at 0x17fe9e",0x17ea93,0x180aa0)
    reset(m,U)
    once=0x640000
    m.u.reg_write(U.x.UC_X86_REG_ESI,once)
    between(m,U,0xd6645,0xd5fd6)
    check(m.word(once)==1,"once guard")
    step(m,U,0xd5fd6,0xd6180,"init-once callback at 0xd6648",STACK-12)
    for store,dst in ((0x191d48,0x192100),(0x191dbb,0x193240)):
        reset(m,U)
        m.u.reg_write(U.x.UC_X86_REG_ESI,0x642000)
        between(m,U,store,store+10)
        m.slot(0x192a01,0x642000,0xb0,"raster method at "+hex(store),0x192a00,dst)


def png(m,U):
    # Follow the PNG write struct's original registration and the copy
    # constructor's memcpy. No compressor state is supplied to the called
    # method. Only the conditional allocation lookup is under test.
    reset(m,U)
    dst=0x660000
    between(m,U,0xd82f4,0xd8311)
    src=STACK+0x94-0x20
    check(m.word(src+32)==0xd8060 and m.word(src+36)==0xd80b0,"zlib callbacks")
    m.u.reg_write(U.x.UC_X86_REG_ECX,src)
    m.put(STACK+16,dst)
    between(m,U,0x125b91,0x125baa,1000)
    check(m.ram[dst:dst+56]==m.ram[src:src+56],"z_stream copy")
    for pc in (0x125baf,0x125bdc,0x125bed,0x125bfe,0x125c12):
        m.slot(pc,dst,32,"PNG z_stream copy",expected=0xd8060)


def autohint(m,face):
    # The writing-system table has four classes followed by a null pointer.
    records=[m.word(0x1fbd74+i*4) for i in range(5)]
    check(records[-1]==0 and all(records[:-1]),"writing system terminator")
    check(struct.pack("<5I",*records)==m.image.read(0x1fbd74,20),"changed writing system table")
    check(all(m.word(v)==i and m.word(v+0x18)==0 for i,v in enumerate(records[:-1])),
          "unexpected metrics destructor")
    before=len(m.edges)
    for _ in range(2):
        check(m.invoke(0x14b8d0,face,1,32)==0,"forced autohint")
    globals_=m.word(face+0x74)
    script=m.ram[m.word(globals_+8)+1]&0x7f
    check(script < len(records)-1, ("unexpected script",script))
    record=records[script]
    check(m.word(m.word(globals_+16+4*script))==record,"autohint metrics")
    for pc,offset,n in ((0x1837ab,16,1),(0x18372e,20,2),(0x183825,28,2),(0x186cd1,32,2)):
        dst=m.word(record+offset)
        m.image.read(dst,1,True)
        hits=[(kind,t) for p,kind,t in m.edges[before:] if p==pc]
        check(hits==[("call",dst)]*n,(hex(pc),hex(dst),hits))
        m.rows.append(dict(pc=hex(pc),operand=m.image.transfer(pc).op_str,
                           source="FT_Load_Glyph forced autohint",slot=hex(record+offset),
                           target=hex(dst),hits=n))


def hints(m,U):
    # Run the SDL mouse hint registrations. Walk the guest list and use
    # the hint API to trigger the six registered methods.
    for producer in range(0x100984,0x100a0e,23):
        reset(m,U)
        between(m,U,producer,producer+15)
        check(m.u.reg_read(U.x.UC_X86_REG_ESP)==STACK-12,"hint frame")
        entry=next(m.image.decoder.disasm(m.image.read(producer+15,5,True),producer+15))
        check(entry.mnemonic=="call" and entry.operands[0].imm==0x1006a0,"SDL_AddHintCallback")
        m.invoke(0x1006a0,*(m.word(STACK-n) for n in (12,8,4)))
    value=0x642000
    m.ram[value:value+2]=b"1\0"
    for key,target in ((0x20a69d,0x100a30),(0x2099ba,0x100a60),(0x20a718,0x100a90),
                       (0x20a735,0x100ad0),(0x209a0a,0x100b10),(0x2099f3,0x100b50)):
        node=m.word(0x274fd0)
        name=m.ram[key:key+80].split(b"\0")[0]
        seen=set()
        while node and m.ram[m.word(node):m.word(node)+len(name)+1]!=name+b"\0":
            check(node not in seen,"cyclic hint list")
            seen.add(node)
            node=m.word(node+16)
        check(node,"hint lookup")
        slot=m.word(node+12)
        check(slot and m.word(slot)==target,("registered method",name,hex(slot)))
        m.image.read(target,1,True)
        before=len(m.edges)
        check(m.invoke(0x100480,key,value,2)==1,"SDL_SetHintWithPriority")
        count=m.edges[before:].count((0x10056b,"call",target))
        check(count==1,("hint delivery",hex(key),count))
        m.rows.append(dict(pc="0x10056b",operand=m.image.transfer(0x10056b).op_str,
                           source="SDL hint "+name.decode(),slot=hex(slot),
                           target=hex(target),hits=count))


def run(xbe, build, output, bench, probe="all"):
    bench = bench.resolve()
    sys.path[:0] = [str(bench),str(bench/"gaps/hinting")]
    import uc_xbox as U
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==DIGEST, "wrong executable")
    image = U.Xbe(xbe)
    with (bench/"next/sites.csv").open() as fp:
        missing = {int(r["site"],16) for r in csv.DictReader(fp)
                   if r["platform"]=="xbox" and not r["recorded_targets"]
                   and r["live_operand"].startswith("dword") and r["instruction"]=="call"}
    check(len(missing)==142, "expected previous memory census")
    missing -= {0x3439f,0x343ed}
    missing |= {0x11e8b,0x11fa8,0xd32ce,0xd32f1,0xd3315,0xd3492}
    # The dispatch at 0x186cd1 belongs to the previous cohort, so require
    # that the starting module contains it. Only freshly exposed PCs are extra.
    extra={0x198a67,0x198a7c,0x17f88a,0x17f846,0x17f95d}
    if probe in ("all","glyph"):
        extra.update((0x18372e,0x1837ab,0x1837c7,0x183825))
        missing.add(0x186cd1)
    missing |= extra
    nodes = {p for p, in struct.iter_unpack("<I",(build/"xbox.mod/nodes.bin").read_bytes())}
    with tempfile.TemporaryDirectory() as td:
        adapter = U.kernel(Path(td),bench.parents[1]/"src/console")
        m = emulation(U,image,adapter)
        try:
            face,rw,label=font(m)
            font_probes(m,face)
            streams(m,rw)
            renderer(m)
            outline(m,face)
            librecords(m,U,face)
            platform(m)
            drivers(m)
            empty=empty_methods(m,U)
            blit(m)
            menu(m,U)
            physics(m,U)
            rle(m,U)
            sort(m,U)
            more(m,U)
            png(m,U)
            if probe in ("all","glyph"):
                autohint(m,face)
            if probe in ("all","hints"):
                hints(m,U)
            m.invoke(0x103d50,label)
            m.invoke(0x1075c0)
            for base,data,flags in image.sections:
                if flags&4:
                    check(m.ram[base:base+len(data)] == data,"modified XBE text")
            rows = m.rows
        finally:
            m.close()
    entries = sorted({(int(r["pc"],0),int(r["target"],0)) for r in rows})
    check({s for s,d in entries} <= missing & (nodes|extra),"site outside cohort")
    check(len(rows)==len({(r["pc"],r["target"],r["slot"],r["source"]) for r in rows}),"duplicate observation")
    counts=(len({pc for pc,_ in entries}),len(entries))
    expected={"base":(127,176),"glyph":(131,180),"hints":(128,182),"all":(132,186)}
    check(counts==expected[probe],("cohort size",probe,counts))
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==DIGEST,"executable changed")
    manifest=dict(version=1,platform="xbox",sha256=DIGEST,
                  edges=[dict(site=s,target=d,kind="call") for s,d in entries])
    result=dict(sha256=DIGEST,conditional=sorted(rows,key=lambda r:int(r["pc"],0)),
                open=sorted(map(hex,missing-{s for s,d in entries})))
    output.mkdir(exist_ok=True,parents=True)
    for filename,data in [("xbox.json",manifest),("proof.json",result),("empty.json",empty)]:
        (output/filename).write_text(json.dumps(data,indent=2)+"\n")
    print(len({s for s,d in entries}),len(entries),len(result["open"]))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("xbe","build","output"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--bench",type=Path,default=Path(__file__).resolve().parents[2])
    parser.add_argument("--probe",choices=("all","base","glyph","hints"),default="all",
                        help="Base cohort plus both, neither or one additional probe")
    run(**vars(parser.parse_args()))
