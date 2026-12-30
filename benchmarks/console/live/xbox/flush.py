"""Replay the release's own PNG writer registrations at the flush dispatch."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def run(xbe, build, bench):
    sys.path[:0] = [str(bench/k) for k in (".", "closure", "bindings/memory", "gaps/hinting")]
    import uc_xbox as U
    import memory as M
    from memory import check

    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "release")
    mod = build.resolve()/"xbox.mod"
    image = U.Xbe(xbe)
    observations = []
    sp = M.STACK
    pc = 0xeb88e
    regs = [getattr(U.x, "UC_X86_REG_"+k) for k in "EAX ECX EDX EBX ESP EBP ESI EDI".split()]

    def dispatch(obj, source, expected):
        slot = obj+0x150
        check(m.word(slot) == expected and obj, "writer flush")
        image.read(expected, 1, True)
        M.reset(m, U)
        m.put(sp+4, obj)
        path = []

        def collect(u, addr, size, d):
            path.append([addr]+[u.reg_read(reg) for reg in regs])

        token = m.u.hook_add(U.uc.UC_HOOK_CODE, collect)
        try:
            M.between(m, U, 0xeb880, expected)
        finally:
            m.u.hook_del(token)
        check(m.last == (pc, "jump") and path[-1][0] == pc and
              m.u.reg_read(regs[4]) == sp and m.word(sp+4) == obj, "tail transfer")
        collect(m.u, expected, 0, None)
        trace = (C.c_uint32*(len(path)*9))(*(v for row in path for v in row))
        check(compare(m.buf, len(m.ram), trace, len(path)) == 0, "C dispatch")
        m.last = None
        observations.append(dict(pc=hex(pc), target=hex(expected), slot=hex(slot),
                                 source=source, operand=image.transfer(pc).op_str, kind="jump"))

    with tempfile.TemporaryDirectory() as td:
        lib = Path(td)/"states.so"
        subprocess.run(["cc", "-std=c11", "-O2", "-fPIC", "-shared", "-I", mod,
                        HERE/"states.c", mod/"guest.so", "-lm", "-o", lib], check=True)
        compare = C.CDLL(str(lib)).check_states
        compare.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_uint32]
        adapter = U.kernel(Path(td), bench.parents[1]/"src/console")
        m = M.emulation(U, image, adapter)
        try:
            writer = m.invoke(0xe0960, 0x20afb3, 0, 0, 0)
            dispatch(writer, "PNG writer constructor 0xe0960", 0xeb8a0)

            # Use the application's setup block. Supply the writer and opaque
            # stream handle in the caller frame. The guest picks both methods.
            M.reset(m, U)
            m.put(sp+0x100-0x14, writer)
            m.put(sp+0x100-0x10, 0x400000)
            M.between(m, U, 0x1679e, 0x167c4, 256)
            check(m.word(writer+0x30) == 0x39990, "application writer")
            dispatch(writer, "PNG file registration 0x167bf", 0x399d0)

            # The memory writer follows three levels of indirection to the
            # PNG object. None of these arguments contains a code address.
            writer = m.invoke(0xe0960, 0x20afb3, 0, 0, 0)
            M.reset(m, U)
            m.put(sp+4, 0x450000)
            m.put(0x450000, 0x450100)
            m.put(0x450100, 0x450200)
            m.put(0x450200, writer)
            M.between(m, U, 0xe1780, 0xe179a, 256)
            check(m.word(writer+0x30) == 0xe23f0, "memory writer")
            dispatch(writer, "PNG memory registration 0xe1795", 0xe23e0)
            check(all(m.ram[a:a+len(d)] == d for a, d, f in image.sections if f & 4), "text")
        finally:
            m.close()
    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "XBE changed")
    return observations


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xbe", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--bench", type=Path, default=HERE.parents[1])
    print(json.dumps(run(**vars(parser.parse_args())), indent=2))
