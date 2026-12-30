"""Replay conditional callbacks in the pinned Neverball Xbox executable."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile


def run(xbe, build, output, bench):
    bench = bench.resolve()
    sys.path[:0] = list(map(str, [bench/"bindings/memory", bench, bench/"closure"]))
    import memory as M
    from memory import check, STACK
    import uc_xbox as U
    from codec import FileGuest, fixture

    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "image")
    image = U.Xbe(xbe)
    nodes = {p for p, in struct.iter_unpack("<I", (build/"xbox.mod/nodes.bin").read_bytes())}
    frame = STACK+0x100
    empty, observations = {}, []

    def begin(**registers):
        M.reset(m, U)
        for name, value in registers.items():
            m.u.reg_write(getattr(U.x, "UC_X86_REG_"+name.upper()), value)

    def guard(pc, start, dest, slot, source, extra=()):
        check({pc, start, dest} <= nodes, hex(pc))
        check(image.transfer(pc).mnemonic == "call", hex(pc))
        slots = (slot, *extra)
        check(all(m.word(s) == 0 for s in slots), (hex(pc), hex(m.word(slot))))
        before = len(m.edges)
        M.between(m, U, start, dest, 128)
        check(m.last is None and len(m.edges) == before, "unexpected indirect transfer")
        empty[hex(pc)] = dict(source=source, slot=hex(slot), value=0, start=hex(start),
                              next_pc=hex(dest), checks=1, slots=list(map(hex, slots)))

    def probe(pc, start, slot, source):
        check({pc, start} <= nodes, (hex(pc), hex(start)))
        M.between(m, U, start, pc)
        M.step(m, U, pc, m.word(slot), source, slot)
        observations.append(dict(m.rows.pop(), start=hex(start), kind="call"))

    def platform():
        begin()
        guard(0x1dd211, 0x1dd1ef, 0x1dd215, 0x20f5e8, "release termination list")
        begin()
        M.between(m, U, 0x17e2bd, 0x17e2d1)
        begin()
        guard(0x17e382, 0x17e376, 0x17e387, 0x276074, "USB registration reset at 0x17e2c7")
        begin()
        guard(0x17ece4, 0x17ecd5, 0x17ed32, 0x276070, "USB registration reset at 0x17e2bd")
        obj = 0x480000
        begin(eax=obj)
        M.between(m, U, 0x1db81f, 0x1db829)
        begin(esi=obj)
        guard(0x1db7e0, 0x1db7d3, 0x1db7a3, obj+0x84, "completion reset at 0x1db81f")
        for i in range(64):
            begin(edi=i)
            guard(0x117ab4, 0x117aa0, 0x117a83, 0x27565c+4*i, "runtime TLS destructor array")
        empty["0x117ab4"].update(slot=hex(0x27565c), checks=64,
                                 slots=[hex(0x27565c+4*i) for i in range(64)])
        signals = (2, 4, 6, 8, 11, 15)
        slots = []
        for sig in signals:
            slot = m.word(0x1f9dd0+4*sig)
            check(slot, "signal table")
            slots.append(hex(slot))
            begin()
            m.put(STACK+4, sig)
            guard(0x159676, 0x159640, 0x15969a, slot, "signal defaults")
        empty["0x159676"].update(slot=slots[0], checks=len(slots), slots=slots, signals=signals)

    def renderer():
        surf = m.invoke(0xf37e0, 0, 64, 48, 32, 0xff0000, 0xff00, 0xff, 0xff000000)
        renderer = m.invoke(0x13fcc0, surf)
        check(renderer and m.word(renderer+0x30) == 0x17c8f0, "software renderer")
        begin(edi=renderer)
        probe(0x13f327, 0x13f317, renderer+8, "SDL software renderer")
        begin(eax=renderer)
        guard(0x140a2c, 0x140a23, 0x140a35, renderer+12, "SDL software renderer")

    def threads():
        value = m.invoke(0x12e580)
        array = m.invoke(0x1752f0)
        index = m.word(0x275808)-1
        check(value and array and index < m.word(array), "SDL local storage")
        check(m.word(array+index*8+4) == value, "wrong thread")
        begin(esi=array, ebx=index)
        probe(0x12e6d1, 0x12e6c5, array+index*8+8, "SDL error TLS set via 0x12e580")

        # Carry the caller's stack through SDL_CreateThreadWithStackSize.
        # Substitute two allocation results, then hand the real start record
        # to SDL_RunThread. No host-supplied code pointers or kernel threads.
        for entry, selector, expected in [(0x14798d,0,0x1479e0),
                                          (0xf2694,0,0xf31c0),(0xf2694,1,0xf2f70)]:
            begin(esi=selector)
            if entry==0xf2694:
                m.put(STACK+4,0x483000)
                M.between(m,U,entry,0xf26d0)
                # Skip the name formatter, which preserves EDI.
                M.between(m,U,0xf26d5,0x12e742)
            else:
                M.between(m,U,entry,0x12e742)
            obj, record = 0x481000, 0x482000
            m.u.reg_write(U.x.UC_X86_REG_EDI,record)
            m.u.reg_write(U.x.UC_X86_REG_ESI,obj)
            M.between(m,U,0x12e7ab,0x12e7bb)
            check(m.word(record)==expected and m.word(record+8)==obj, "thread creation args")
            check(m.word(record+4)==(0x275b68 if entry==0x14798d else 0x483000),"thread data")
            begin()
            m.put(STACK+4,record)
            M.between(m,U,0x12e670,0x12e681)
            probe(0x12e6a2,0x12e6a1,record,"SDL timer" if entry==0x14798d else "SDL audio")
            observations[-1].update(producer=hex(entry),store="0x12e7b3",consumer="0x12e670",
                                    selector=selector)
            if entry==0x14798d:
                # Thread argument points at the release's timer manager.
                # No prior registration in the initial state.
                timer = m.word(record+4)
                begin(edi=timer)
                guard(0x147b76,0x147b1f,0x147be0,timer+0xa4,"SDL empty timer list")

    def jpeg():
        check(m.load(fixture("RGB",True,2))["reason"] == "return", "JPEG")
        desc = m.desc
        check(m.records, "no JPEG object")
        m.ram[0x1de000:] = m.records[0x1de000:]
        m.rows = []

        # Preserve the suspended loader's JPEG object and stack.
        def invoke(entry,*args):
            sp = 0x1d0f000
            m.u.context_restore(m.initial)
            m.put(sp,0)
            for i,arg in enumerate(args,1):
                m.put(sp+4*i,arg)
            reason = m.execute(entry,1000000,sp)
            check(reason["reason"] == "return" and m.u.reg_read(U.x.UC_X86_REG_ESP) == sp+4, (hex(entry),reason))
            return m.u.reg_read(U.x.UC_X86_REG_EAX)
        sample = invoke(0x127130, desc, 1, 1, 24, 16, 1)
        block = invoke(0x1271f0, desc, 1, 1, 3, 2, 1)
        invoke(0x1272b0, desc)
        for pc, start, end, obj, off in (
                (0x127af9, 0x127ad0, 0x127afb, sample, 0x14),
                (0x127b4a, 0x127b21, 0x127b4c, block, 0x18)):
            check(obj and m.word(obj), "JPEG virtual array missing")
            begin()
            m.put(frame-off, obj)
            guard(pc, start, end, obj+0x28, "resident JPEG virtual array has no backing store")
        invoke(0x15d730, desc)
        begin()
        m.put(frame+8, desc)
        probe(0x15d9ab, 0x15d992, m.word(desc), "JPEG unsupported dither error")
        table = m.word(desc+0x1cc)
        check(table, "missing color quantizer")
        for pc,start,off in ((0x129894,0x129879,0),(0x1299d3,0x1299b8,0),(0x129ad0,0x129abe,8)):
            begin()
            m.put(frame+8, desc)
            m.put(frame-8, m.word(desc+0x1a4))
            probe(pc, start, table+off, "JPEG one-pass quantizer via 0x15d730")
        begin()
        m.put(frame+8, desc)
        m.put(frame-0x10, m.word(desc+0x1a8))
        probe(0x173c8c, 0x173c2e, m.word(desc+0x1b0)+4, "JPEG postprocessor")
        for obj, entry, stop, sites in (
                (sample, 0x127d10, 0x127e82, (0x127e2f, 0x127e66)),
                (block, 0x127e90, 0x128002, (0x127faf, 0x127fe6))):
            for mode,pc in zip((1,0), sites):
                begin()
                m.put(STACK+4,desc)
                m.put(STACK+8,obj)
                m.put(STACK+12,mode)
                guard(pc, entry, stop, obj+0x1c, "fresh JPEG array has no defined rows", (obj+0x28,))

    def png_read():
        png = m.invoke(0xdbbc0, 0x20afb3, 0, 0, 0)
        check(png, "PNG creation")
        begin(esi=png)
        guard(0x1216cf, 0x1216af, 0x121712, png+0x210, "PNG optional chunk callback")
        begin(ebp=png)
        guard(0x122dc2, 0x122db1, 0x122dca, png+0x40, "PNG row callback")
        stream = png+0x5c
        check(m.word(stream+0x24)==0xd80b0, "guest zfree")
        count = len(m.edges)
        check(m.invoke(0x11bb20, stream, 7, 0x20b54b, 0x38)==0xfffffffe, "invalid window")
        check((0x11bc4c,"call",m.word(stream+0x24)) in m.edges[count:], "free on invalid window")
        check(0x11bc4c in nodes, "inflate site")
        image.read(m.word(stream+0x24), 1, True)
        observations.append(dict(pc="0x11bc4c",start="0x11bb20",source="inflateInit2 invalid window",
                           slot=hex(stream+0x24), target=hex(m.word(stream+0x24)),
                           operand=image.transfer(0x11bc4c).op_str, kind="call"))
        check(m.invoke(0x11bb20, stream, 15, 0x20b54b, 0x38)==0, "valid window")
        state = m.word(stream+0x1c)
        check(state and m.word(state)==stream, "inflate state")
        begin(edi=state)
        guard(0x11bc12, 0x11bc02, 0x11bc1e, state+0x38, "new inflate window")
        begin(esi=state)
        guard(0x11baf2, 0x11bae2, 0x11bafe, state+0x38, "new inflate window")

    def audio():
        obj = 0x4a0000
        for base in (obj, obj+0x54):
            check(m.invoke(0x12bf80,base,8,1,44100,0x8010,2,44100)==1, "audio conversion")
        begin(esi=obj)
        probe(0x12d85a, 0x12d846, obj+0x28, "SDL audio input conversion")
        begin(esi=obj, eax=obj+0x54)
        probe(0x12d909, 0x12d8f0, obj+0x7c, "SDL audio output conversion")
        begin(esi=obj)
        probe(0x12dd41, 0x12dd29, obj+0x2c, "SDL audio filter chain")

        # Follow the complete SDL conversion configured above. Check the
        # actual successor of each transfer against the next guest filter.
        buf = obj+0x200
        m.put(obj+0x10,buf)
        m.put(obj+0x18,4)
        m.put(buf,0x80808080)
        m.put(obj+0x50,0)  # first filter
        first = len(m.edges)
        m.invoke(m.word(obj+0x28),obj,8)
        check(m.word(obj+0x50)==3 and m.word(obj+0x18)==16,"filter consumption")
        begin(eax=obj)
        m.put(obj+0x50,2)
        guard(0x1751d0,0x1751b9,0x1751d5,obj+0x34,"SDL final PCM filter")
        for pc,kind,slot in [(0x174b93,"call",obj+0x2c),(0x12c8a2,"jump",obj+0x30)]:
            target = m.word(slot)
            check(pc in nodes and (pc,kind,target) in m.edges[first:],hex(pc))
            image.read(target,1,True)
            observations.append(dict(pc=hex(pc),target=hex(target),kind=kind,
                  source="SDL conversion filter continuation",start=hex(m.word(obj+0x28)),
                  operand=image.transfer(pc).op_str,slot=hex(slot)))

    with tempfile.TemporaryDirectory() as td:
        adapter = U.kernel(Path(td), bench.parents[1]/"src/console")
        for case in (platform, renderer, threads, png_read, audio, jpeg):
            if case == jpeg:
                m = FileGuest(image,adapter)
                m.init()
            else:
                m = M.emulation(U, image, adapter)
            try:
                case()
                for addr, data, flags in image.sections:
                    if flags & 4:
                        check(m.ram[addr:addr+len(data)] == data, "XBE code changed")
            finally:
                m.close()
    pairs = sorted({(int(r["pc"],0),int(r["target"],0),r["kind"]) for r in observations})
    sites = {hex(s) for s,t,kind in pairs}
    check(not sites.intersection(empty), "duplicate disposition")
    check((len(sites), len(pairs), len(empty)) == (14, 16, 19), "cohort changed")
    manifest = dict(version=1, platform="xbox", sha256=M.DIGEST,
                    edges=[dict(site=s,target=t,kind=kind) for s,t,kind in pairs])
    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "image changed")
    output.mkdir(parents=True,exist_ok=True)
    for filename, data in (("xbox.json",manifest),("observations.json",observations),("empty.json",empty)):
        (output/filename).write_text(json.dumps(data,indent=2)+"\n")
    print([(hex(s),hex(t)) for s,t,kind in pairs], list(empty))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("xbe","build","output"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--bench",type=Path,default=Path(__file__).resolve().parents[2])
    run(**vars(parser.parse_args()))
