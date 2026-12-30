"""Resolve release-owned Xbox callbacks through original library entry points."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import zlib


def run(xbe, build, output, bench):
    bench = bench.resolve()
    sys.path[:0] = [str(bench/k) for k in (".", "closure", "bindings/memory")]
    import uc_xbox as U
    import memory as M
    from memory import check
    from codec import FileGuest, fixture

    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "wrong release")
    image = U.Xbe(xbe)
    nodes = {p for p, in struct.iter_unpack("<I", (build/"xbox.mod/nodes.bin").read_bytes())}
    observations = []
    trials = {}

    def record(pc, first, slot, expected, origin):
        ins = image.transfer(pc)
        check(pc in nodes and ins.mnemonic == "call", hex(pc))
        image.read(expected, 1, True)
        matches = [(s, k, t) for s, k, t in m.edges[first:] if s == pc]
        check(matches == [(pc, "call", expected)], (hex(pc), matches))
        observations.append(dict(pc=hex(pc), target=hex(expected), source=origin,
                                 slot=hex(slot), operand=ins.op_str, kind="call"))

    def pcm():
        obj = 0x4a0000
        buf = obj+0x200
        trial = trials["pcm"] = {}
        for fmt, order in [(0x8010, "<"), (0x9010, ">")]:
            m.ram[obj:obj+0x54] = bytes(0x54)
            check(m.invoke(0x12bf80, obj, 8, 1, 44100, fmt, 2, 44100) == 1, "converter")
            filters = [m.word(obj+i) for i in range(0x28, 0x50, 4) if m.word(obj+i)]
            check(filters == [0x174b00, 0x12c850, 0x175150] + ([0x12c7a0] if order == ">" else []),
                  ("PCM setup", filters))
            m.put(obj+0x10, buf)
            m.put(obj+0x18, 4)
            m.put(buf, 0x8040c0ff)
            m.put(obj+0x50, 0)
            first = len(m.edges)
            m.invoke(filters[0], obj, 8)
            check(m.word(obj+0x18)==16 and m.word(obj+0x50)==len(filters), "PCM length")
            values = struct.unpack_from(order+"8h", m.ram, buf)
            expected = tuple(int((v-128)*32767/128) for v in (255,192,64,128) for _ in range(2))
            check(values == expected, ("PCM channel or endian", values, expected))
            if order == ">":
                record(0x1751d0, first, obj+0x34, filters[-1], "SDL mono U8 to stereo S16BE")
            else:
                check(not any(pc == 0x1751d0 for pc,_,_ in m.edges[first:]), "S16LE extra filter")
            trial[hex(fmt)] = dict(filters=list(map(hex, filters)), converted=values)

        # Exercise the swap filter at the start of the chain as well as its end.
        # The output must have the same stereo layout as an equivalent LE input.
        for fmt, second, downstream in ((0x9010,0x174c50,0x174d9a),
                                        (0x9020,0x174f30,0x175021),
                                        (0x1010,0x174db0,0x174f1e),
                                        (0x9120,0x12c850,None)):
            width = (fmt & 255)//8
            samples = struct.pack(">2f", .5, -.25) if fmt==0x9120 else bytes((255,192,64,128,0,224,255,7))
            outputs = []
            for src in (fmt,fmt ^ 0x1000):
                m.ram[obj:obj+0x54] = bytes(0x54)
                check(m.invoke(0x12bf80,obj,src,1,44100,0x8010,2,44100)==1,"source PCM setup")
                chain = [m.word(obj+i) for i in range(0x28,0x50,4) if m.word(obj+i)]
                m.put(obj+0x10,buf)
                m.put(obj+0x18,len(samples))
                m.put(obj+0x50,0)
                m.ram[buf:buf+len(samples)] = samples if src==fmt else b"".join(
                    samples[i:i+width][::-1] for i in range(0,len(samples),width))
                first = len(m.edges)
                m.invoke(chain[0],obj,src)
                n = m.word(obj+0x18)
                check(n==4*len(samples)//width and m.word(obj+0x50)==len(chain),"decoded length")
                outputs.append(bytes(m.ram[buf:buf+n]))
                if src==fmt:
                    check(chain[:2]==[0x12c7a0,second],"filter setup")
                    record(0x12c842,first,obj+0x2c,second,"SDL BE input "+hex(src))
                    if downstream:
                        record(downstream,first,obj+0x30,0x12c850,"SDL stereo "+hex(src))
                    trial[hex(fmt)+"-input"] = dict(filters=list(map(hex,chain)), stereo_bytes=n)
            check(outputs[0]==outputs[1] and any(outputs[0]),"endian conversion")

    def usb():
        import itertools
        table = 0x276050
        wrappers = {0x1804e0:0x213398, 0x17f9d0:0x213388}
        # The register function tests equality before looking for a free slot.
        # Try both orders and duplicate registrations from each entry point.
        evidence = []
        for order in itertools.permutations(wrappers):
            check(not any(m.word(table+4*i) for i in range(8)), "nonempty list at startup")
            seen = []
            for entry in [*order, *order, *order[::-1]]:
                check(m.invoke(entry) == 0, "USB registration")
                if wrappers[entry] not in seen:
                    seen.append(wrappers[entry])
                values = [m.word(table+4*i) for i in range(8)]
                check(values == seen + [0]*(8-len(seen)), "USB registration changed")
            stages = [0x17f0a0,0x17f0b7,0x17f0ca,0x17f0dd,0x17f0f0,0x17f103,0x17f116]
            M.reset(m, U)
            first = len(m.edges)
            for start,end in zip(stages,stages[1:]):
                M.between(m, U, start, end)
            check(len(m.edges)==first and m.last is None, "extra USB registration")
            evidence.append(dict(wrappers=list(map(hex,order)), calls=6,
                                 values=list(map(hex,values))))
            M.reset(m,U)
            M.between(m, U, 0x17e330, 0x17e355, 1200)
        trials["usb"] = evidence

    def window():
        png = m.invoke(0xdbbc0, 0x20afb3, 0, 0, 0)
        stream = png+0x5c
        check(png and m.word(stream+0x24)==0xd80b0, "PNG stream")
        check(m.invoke(0x11bb20,stream,15,0x20b54b,0x38)==0, "inflate initialization")
        state = m.word(stream+0x1c)
        check(state and m.word(state)==stream and not m.word(state+0x38), "fresh window")
        raw = bytes(range(256))*2
        packed = zlib.compress(raw)
        m.ram[0x400000:0x400000+len(packed)] = packed
        for off,value in ((0,0x400000),(4,len(packed)),(12,0x420000),(16,128)):
            m.put(stream+off,value)
        check(m.invoke(0x11bd10,stream,0)==0, "partial inflate")
        check(m.ram[0x420000:0x420080]==raw[:128] and m.word(stream+20)==128, "output")
        ptr = m.word(state+0x38)
        check(ptr and m.word(state+0x28)==15, "allocated window")
        check(m.invoke(0x11ba80,stream,15)==0 and m.word(state+0x38)==ptr, "equal window")
        first = len(m.edges)
        check(m.invoke(0x11ba80,stream,14)==0 and not m.word(state+0x38), "free window")
        check(m.word(state+0x28)==14 and m.word(stream+20)==0, "reset output")
        record(0x11baf2,first,stream+0x24,0xd80b0,"PNG inflateReset2, 15 to 14 bits")
        check(all(pc != 0x11bc12 for pc,_,_ in m.edges), "unexpected constructor free")
        trials["window"] = dict(output=128, retained_bits=15, released_bits=14,
                                window_slot=hex(state+0x38), released=hex(ptr))

    def xid():
        # Keep the same pre-enumerated controller as the gameplay test.
        # The emulated host sets SOF status only. The release's USB stack
        # allocates the request and selects its own completion callback.
        m.invoke(0x2fc60)
        m.invoke(0xfda50, 0x4000)
        ohci = pad.OHCI(m, 0)
        m.put(U.SP, 0)
        rc = m.execute(0x39ed0, 3700000, U.SP)
        check(rc["reason"]=="return" and m.word(0x23bf84), "joy_init")
        frame, ed, head = ohci.next_read(ohci.regs[24])
        td = head & ~15
        request = m.word(td+0x28)
        check(0x81000000 <= request < 0x81400000, "OHCI request")
        phys = request & 0x7fffffff
        slot = phys+0x84
        check(m.word(phys+0x74)==1 and m.word(slot)==0x14b1a0, "XID registration")
        check(ohci.regs[24] != phys and not m.word(0x27658c), "packet is not HCCA")
        first = len(m.edges)
        check(m.invoke(0x1dc700, request, 0)==0, "OHCI cancellation")
        check(m.word(0x27658c)==ed|0x80000000 and ohci.regs[16]&4, "unlink pending")
        ohci.regs[12] = ohci.regs.get(12,0) | 4
        m.lib.deliver()
        check(not m.word(0x27658c) and not (ohci.regs[12]&4), "queue and SOF")
        check(m.word(phys+0x78)==0xffffff33 and m.ram[phys+0x14]==1
              and m.word(phys+0x74)==0xffffffff, "cancelled request")
        record(0x1db7e0, first, slot, 0x14b1a0, "XID interrupt-IN cancellation")
        trials["xid"] = dict(request=hex(request), descriptor=hex(td), endpoint=hex(ed),
                             pending_after=hex(m.word(phys+0x74)), hcca=hex(ohci.regs[24]), status=hex(m.word(phys+0x78)),
                             queue_after=m.word(0x27658c), setup="0x39ed0", cancel="0x1dc700")

    def jpeg():
        # Start from the suspended progressive decoder in the existing
        # image-load harness. Use a separate stack for the nested API calls.
        check(m.load(fixture("RGB",True,2))["reason"]=="return" and m.records, "JPEG")
        desc = m.desc
        stack = 0x1d0f000

        def invoke(entry, *args, unwinds=False):
            m.u.context_restore(m.initial)
            m.put(stack, 0)
            for i, arg in enumerate(args,1):
                m.put(stack+4*i, arg)
            reason = m.execute(entry,1000000,stack)
            check(reason["reason"]=="return", (hex(entry),reason))
            check(m.u.reg_read(U.x.UC_X86_REG_ESP)==(U.SP+4 if unwinds else stack+4), "return stack")
            return m.u.reg_read(U.x.UC_X86_REG_EAX)

        outcomes = trials["jpeg"] = []
        for maker,accessor,width,height in [(0x127130,0x127610,24,16),(0x1271f0,0x127840,3,2)]:
            for limit in (0,1):
                m.ram[0x1de000:] = m.records[0x1de000:]
                mem = m.word(desc+4)
                check(m.word(mem+0x2c)==0, "unexpected memory cap")
                arr = invoke(maker,desc,1,1,width,height,1)
                check(arr, "virtual array")
                if limit:
                    m.put(mem+0x2c, limit)
                first = len(m.edges)
                invoke(0x1272b0,desc,unwinds=bool(limit))
                check(not any(m.word(arr+k) for k in (0x28,0x30,0x34,0x38)), "backing methods")
                if limit:
                    check((0x15d176,"call",0x16630) in m.edges[first:] and
                          (0xd2e3a,"jump",0x15f65) in m.edges[first:], "JPEG error unwind")
                    check(not m.word(arr), "array on failure")
                else:
                    check(m.word(arr) and m.word(arr+0x10)==height, "resident array")
                    for row in range(height):
                        slot = invoke(accessor,desc,arr,row,1,1)
                        m.put(m.word(slot), row+1)
                    check(m.word(arr+0x1c)==height, "defined rows")
                    for row in range(height):
                        slot = invoke(accessor,desc,arr,row,1,0)
                        check(m.word(m.word(slot))==row+1, "row data")
                    invoke(0x127a70,desc,1)
                excluded = {0x127af9,0x127b4a,0x127e2f,0x127e66,0x127faf,0x127fe6}
                check(not any(pc in excluded for pc,k,t in m.edges[first:]), "JPEG backing store")
                outcomes.append(dict(allocator=hex(maker), cap_bytes=limit, rows_verified=0 if limit else height,
                                     outcome="error unwind" if limit else "resident", backing=False))

    sys.path.insert(0, str(bench/"closure/controller"))
    import xbox_controller as pad
    pad.U = U
    with tempfile.TemporaryDirectory() as td:
        adapter = U.kernel(Path(td), bench.parents[1]/"src/console")
        for test in (pcm, window, usb, xid, jpeg):
            if test is xid:
                irq = pad.Interrupts(adapter[0])
                names = dict(adapter[1])
                names[119] = "xboxkrnl!119:KeInsertQueueDpc:stdcall:12"
                m = M.emulation(U, image, (irq,names))
                irq.m = m
            elif test is jpeg:
                m = FileGuest(image,adapter)
                m.init()
            else:
                m = M.emulation(U, image, adapter)
            try:
                test()
                check(all(m.ram[a:a+len(d)]==d for a,d,f in image.sections if f&4), "text changed")
            finally:
                m.close()
    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "changed release")
    import flush
    observations.extend(flush.run(xbe, build, bench))
    edges = sorted({(int(e["pc"], 0), int(e["target"], 0), e["kind"]) for e in observations})
    manifest = dict(version=1, platform="xbox", sha256=M.DIGEST,
                    edges=[dict(site=s, target=t, kind=k) for s,t,k in edges])
    output.mkdir(exist_ok=True, parents=True)
    for name,data in (("xbox", manifest), ("observations", observations), ("trials", trials)):
        (output/(name+".json")).write_text(json.dumps(data, indent=2)+"\n")
    print([(hex(s), hex(t)) for s,t,k in edges])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("xbe", "build", "output"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--bench", type=Path, default=Path(__file__).resolve().parents[2])
    run(**vars(parser.parse_args()))
