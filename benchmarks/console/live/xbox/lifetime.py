"""Check codec and font guard paths on release objects in generated C and Unicorn."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REGS = "eax ecx edx ebx esp ebp esi edi".split()


def run(xbe, build, bench):
    sys.path[:0] = [str(bench/k) for k in (".", "closure", "bindings/memory", "gaps/hinting")]
    import uc_xbox as U
    import memory as M
    from memory import check
    from codec import FileGuest, fixture

    image = U.Xbe(xbe)
    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "XBE")
    mod = build.resolve()/"xbox.mod"
    nodes = {p for p, in struct.iter_unpack("<I", (mod/"nodes.bin").read_bytes())}
    groups = json.loads((bench/"live/xbox/providers.json").read_bytes())
    selected = {pc for pc, r in groups.items()
                if r["via"].startswith(("FT ", "PS names", "PNG", "Vorbis", "JPEG"))}
    selected.add("0x11bc12")
    sites, tests = {}, {}
    S, F = M.STACK, M.STACK+0x100

    def reg(name):
        return getattr(U.x, "UC_X86_REG_"+name.upper())

    def prepare(**kwargs):
        M.reset(m, U)
        for k, v in kwargs.items():
            m.u.reg_write(reg(k), v)

    def snapshot(pc):
        return [pc] + [m.u.reg_read(reg(k)) for k in REGS]

    def skip(pcs, entry, stop, field, origin):
        # Replay a short window with only stack writes, from identical memory.
        check(m.word(field) == 0, ("occupied", origin, hex(field)))
        path = []
        token = m.u.hook_add(U.uc.UC_HOOK_CODE,
                             lambda u, pc, size, d: path.append(snapshot(pc)))
        sp = m.u.reg_read(reg("esp"))
        before = m.ram[sp-256:sp+256]
        try:
            M.between(m, U, entry, stop, 64)
        finally:
            m.u.hook_del(token)
        after = m.ram[sp-256:sp+256]
        m.ram[sp-256:sp+256] = before
        check(path and path[0][0] == entry and all(r[0] in nodes for r in path), origin)
        path.append(snapshot(stop))
        seq = (C.c_uint32 * (9*len(path)))(*(v for r in path for v in r))
        rc = compare(m.buf, len(m.ram), seq, len(path))
        check(rc == 0 and m.ram[sp-256:sp+256] == after, ("C replay", hex(entry), rc))
        for pc in pcs:
            check(pc not in [r[0] for r in path] and pc in nodes and hex(pc) in selected, hex(pc))
            row = dict(via=groups.get(hex(pc), {}).get("via", "inflate constructor"),
                       origin=origin, path=[hex(r[0]) for r in path], checks=1)
            old = sites.setdefault(hex(pc), row)
            if old is not row:
                row["checks"] = old["checks"]
                check(old == row, ("changed path", hex(pc)))
                old["checks"] += 1

    def direct(entry, calls):
        base, text, _ = image.sections[0]
        found = []
        for pc in sorted(nodes):
            j = pc-base
            if 0 <= j < len(text)-4 and text[j] in (232, 233) and (
                    pc+5+struct.unpack_from("<i", text, j+1)[0] == entry):
                found.append(pc)
        check(found == calls, ("direct callers", hex(entry), list(map(hex, found))))
        tests.setdefault("direct", {})[hex(entry)] = list(map(hex, found))

    def filter_argument():
        direct(0xaa500, [0xaac3c])
        prepare()
        m.put(S-0x20, 0xffffffff)
        M.between(m, U, 0xaabd0, 0xaa503)
        frame = m.u.reg_read(reg("ebp"))
        check(frame+0x24 == S-0x20 and m.word(frame+0x28) == 0, "wrapper stack")
        skip([0xaa66d], 0xaa649, 0xaa66f, frame+0x24, "filter argument from 0xaabd0")

    def png():
        direct(0xdbbc0, [0x15c10])
        obj = m.invoke(0xdbbc0, 0x20afb3, 0, 0, 0)
        check(obj, "PNG reader")
        for pc, stop, base, off in (
            (0xdc414, 0xdc419, "esi", 0x198),
            (0xe0e29, 0xe0e2e, "esi", 0x19c),
            (0xe9648, 0xe964d, "esi", 0x3c),
            (0xe288a, 0xe288c, "ecx", 0x238),
            (0xe28bf, 0xe28ca, "edi", 0x234),
            (0xe291d, 0xe292c, "esi", 0x234),
            (0xe296a, 0xe296c, "ecx", 0x234),
            (0xe29b3, 0xe29be, "esi", 0x234),
            (0xe2a4a, 0xe2a51, "edx", 0x234),
            (0xe2aff, 0xe2b0a, "esi", 0x234),
            (0x1216cf, 0x121712, "esi", 0x210),
            (0x122dc2, 0x122dca, "ebp", 0x40),
            (0xeb88e, 0xeb890, "eax", 0x150),
        ):
            prepare(**{base: obj})
            m.put(S+4, obj)
            start = 0x1216af if pc == 0x1216cf else int(groups[hex(pc)]["from_pc"], 0)
            skip([pc], start, stop, obj+off, "PNG reader "+hex(off))
        prepare()
        m.put(S+4, obj)
        record = m.ram[obj:obj+0x2e8]
        M.between(m, U, 0xe2800, 0xe2834, 10000)
        copy = m.u.reg_read(reg("esp"))
        check(m.ram[copy:copy+0x2e8] == record and not any(m.ram[obj:obj+0x2e8]), "PNG copy")
        skip([0xe2841], 0xe2834, 0xe2848, copy+0x238, "PNG destructor copy +0x238")

    def window():
        direct(0x11bb20, [0x11faa4])
        for bits in [*range(-15, -7), 0, *range(8, 16), 16, *range(24, 32), 32, *range(40, 48)]:
            png = m.invoke(0xdbbc0, 0x20afb3, 0, 0, 0)
            stream = png+0x5c
            check(png and m.word(stream+0x24) == 0xd80b0, "PNG stream")
            check(m.invoke(0x11bb20, stream, bits & 0xffffffff, 0x20b54b, 0x38) == 0, bits)
            obj = m.word(stream+0x1c)
            check(obj and m.word(obj) == stream and m.word(obj+0x38) == 0, "new state")
            prepare(esi=stream, eax=obj)
            m.put(S+0x1c, bits & 0xffffffff)
            m.put(obj+0x38, 0xdeadbeef)
            M.between(m, U, 0x11bb8a, 0x11bc02)
            check(m.u.reg_read(reg("edi")) == obj and m.word(obj+0x38) == 0, "constructor clear")
            skip([0x11bc12], 0x11bc02, 0x11bc1e, obj+0x38, "new window after 0x11bb8f")
        check(all(pc != 0x11bc12 for pc, _, _ in m.edges), "constructor free")

    def font():
        face, _, _ = M.font(m)
        glyph = m.word(face+0x54)
        size = m.word(face+0x58)
        cls = m.word(m.word(face+0x60)+12)
        internal = m.word(face+0x80)
        library = m.word(m.word(face+0x60)+4)
        modules = tests["font_modules"] = {}
        drivers = []
        check(m.word(library+16) == 7, "registered module count")
        for index in range(7):
            module = m.word(library+20+index*4)
            record = m.word(module)
            label = m.word(record+8)
            name = m.ram[label:label+48].split(bytes(1))[0].decode("ascii")
            require_null = m.invoke(0x1513d0, module, 0x202941)
            check(not require_null and name not in modules, "postscript-cmaps service")
            modules[name] = hex(record)
            if m.word(record) & 1:
                drivers.append(record)
        check(drivers == [cls] and not m.word(cls+0x44), "additional driver method")
        M.autohint(m, face)
        check(all([face, glyph, size, cls, internal]), "FT initialization")
        for i in range(4):
            system = m.word(0x1fbd74+4*i)
            prepare(ebp=system)
            skip([0x1837c7], 0x1837bf, 0x1837cc, system+0x18, "four FT writing systems")
        for pc, start, stop, name, value, slot in (
            (0x14d7c9, 0x14d7b0, 0x14d7ce, "ecx", glyph, cls+0x44),
            (0x14f09e, 0x14f096, 0x14f040, "ebx", glyph, glyph+0x14),
            (0x14f0cf, 0x14f0c7, 0x14f0d4, "ebx", face, face+0x30),
            (0x14f11b, 0x14f113, 0x14f120, "edi", size, size+8),
            (0x1873fc, 0x1873ec, 0x187401, "esi", face, face+0x290),
            (0x187fd7, 0x187fa6, 0x187fec, "eax", internal, internal+0x30),
            (0x18e123, 0x18e109, 0x18e168, "esi", face, internal+0x30),
            (0x18e29c, 0x18e25c, 0x18e2da, "ebp", face, internal+0x30),
            (0x18e3ed, 0x18e3a7, 0x18e42b, "ecx", face, internal+0x30)
        ):
            prepare(**{name: value})
            skip([pc], start, stop, slot, "TTF_OpenFontIndexRW after autohint")
        prepare(esi=face)
        skip([0x198b74, 0x198bff], 0x198b64, 0x198bae, face+0x214, "PS names service")
        prepare(esi=face)
        m.put(S+0x44, 0xffffffff)
        M.between(m, U, 0x18e109, 0x18e16c)
        skip([0x18e6b2], 0x18e69a, 0x18e6ba, S+0x44, "incremental cleanup from 0x18e168")

    def jpeg():
        # Start from the suspended progressive decoder in the existing
        # image-load harness. Use a separate stack for the nested API calls.
        check(m.load(fixture("RGB",True,2))["reason"]=="return" and m.records, "JPEG")
        desc = m.desc
        m.ram[0x1de000:] = m.records[0x1de000:]
        for pc, stop in ((0xec295, 0xec297), (0xec424, 0xec426), (0xec86f, 0xec871)):
            prepare()
            m.put(F+8, desc)
            skip([pc], int(groups[hex(pc)]["from_pc"], 0), stop, desc+8, "JPEG progress")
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

        outcomes = tests["jpeg"] = []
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
                    prepare()
                    if maker == 0x127130:
                        m.put(F-0x14, arr)
                        skip([0x127af9], 0x127ad0, 0x127afb, arr+0x28, "resident JPEG samples")
                    else:
                        m.put(F-0x18, arr)
                        skip([0x127b4a], 0x127b21, 0x127b4c, arr+0x28, "resident JPEG blocks")
                    invoke(0x127a70,desc,1)
                excluded = {0x127af9,0x127b4a,0x127e2f,0x127e66,0x127faf,0x127fe6}
                check(not any(pc in excluded for pc,k,t in m.edges[first:]), "JPEG backing store")
                outcomes.append(dict(allocator=hex(maker), cap_bytes=limit, rows_verified=0 if limit else height,
                                     outcome="error unwind" if limit else "resident", backing=False))

            for pc in ((0x127e2f, 0x127e66) if maker == 0x127130 else (0x127faf, 0x127fe6)):
                check(pc in nodes and not any(s == pc for s, _, _ in m.edges), hex(pc))
                sites[hex(pc)] = dict(via="JPEG backing store", origin=hex(maker), checks=2,
                                      outcomes=["resident", "error unwind"])

    with tempfile.TemporaryDirectory() as td:
        lib = Path(td)/"states.so"
        subprocess.run(["cc", "-std=c11", "-O2", "-fPIC", "-shared", "-I", mod,
                        HERE/"states.c", mod/"guest.so", "-lm", "-o", lib], check=True)
        compare = C.CDLL(str(lib)).check_states
        compare.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_uint32]
        adapter = U.kernel(Path(td), bench.parents[1]/"src/console")
        for test in (filter_argument, png, window, font, jpeg):
            if test is jpeg:
                m = FileGuest(image, adapter)
                m.init()
            else:
                m = M.emulation(U, image, adapter)
            try:
                test()
                check(all(m.ram[a:a+len(d)] == d for a, d, f in image.sections if f & 4), "text changed")
                check(not any(hex(pc) in selected for pc, _, _ in m.edges), "new dispatch")
            finally:
                m.close()
    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "release changed")
    check(selected == sites.keys() and len(selected) == 38, selected ^ sites.keys())
    return dict(platform="xbox", sha256=M.DIGEST, sites=sites, tests=tests)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xbe", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--bench", type=Path, default=HERE.parents[1])
    print(json.dumps(run(**vars(parser.parse_args())), indent=2))
