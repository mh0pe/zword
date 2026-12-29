#!/usr/bin/env python3
"""Compare six Neverball Xbox kernels against both source and machine code.

python -m pip install unicorn
python benchmarks/console/xbox.py target/debug/zword-console /tmp/neverball
The two upstream inputs are fetched if missing and verified before use.
The stripped addresses are hypotheses based on the matrix layouts and order
in share/vec3.c. Equality is checked independently for each case.
"""
import argparse
import ctypes as ct
import hashlib
import json
import pathlib
import random
import struct
import subprocess
import tempfile
import time
import urllib.request
import zipfile
import unicorn
from unicorn import x86_const as reg

TAG = "v0.2.0-alpha.2"
PREFIX = "neverball-nxdk-" + TAG
BASE = f"https://github.com/ZacharyLeahan/neverball-nxdk/releases/download/{TAG}/"
XBE = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
SRC = "be9781bdcaf88d5af049ff60455ae2e607d3cf2d0c04dbe1041ff246f6e825d0"
CASES = (
    ("m_cpy", 0x13BD0, 1),
    ("m_xps", 0x13CE0, 1),
    ("m_ident", 0x14010, 0),
    ("m_basis", 0x140E0, 3),
    ("m_xlt", 0x141D0, 1),
    ("m_scl", 0x142B0, 1),
)
MEM = 0x400000
STACK = 0x380000
END = 0x370000
OUT = 0x300000
IN = [OUT + i * 128 for i in range(1, 4)]


def asset(root, suffix, digest):
    f = root / (PREFIX + suffix)
    if not f.exists():
        data = urllib.request.urlopen(BASE + f.name, timeout=90).read()
    else:
        data = f.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"bad SHA-256 of {f}")
    if not f.exists():
        f.write_bytes(data)
    return f


def compile_shared(src, libraries=()):
    so = src.with_suffix(".so")
    subprocess.run(["cc", "-std=c11", "-O2", "-ffp-contract=off", "-fPIC",
                    "-shared", str(src), "-o", str(so), *libraries, "-lm"], check=True)
    return ct.CDLL(str(so))


def benchmark(args):
    root = args.cache.resolve()
    root.mkdir(parents=True, exist_ok=True)
    exe = asset(root, ".xbe", XBE)
    source = asset(root, "-source.zip", SRC)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        td = pathlib.Path(tmp)
        with zipfile.ZipFile(source) as archive:
            for f in ["vec3.c", "vec3.h"]:
                (td / f).write_bytes(archive.read(PREFIX + "-source/share/" + f))
        ref = compile_shared(td / "vec3.c")
        data = exe.read_bytes()
        # This is the pinned release's RVA == file offset layout.
        assert data[:4] == b"XBEH" and len(data) < OUT - 0x10000
        mem = bytearray(MEM)
        mem[0x10000:0x10000 + len(data)] = data
        vm = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        vm.mem_map(0, MEM)
        vm.mem_write(0x10000, data)
        vm.reg_write(reg.UC_X86_REG_CR4, vm.reg_read(reg.UC_X86_REG_CR4) | 0x200)
        host = (ct.c_ubyte * MEM).from_buffer(mem)
        rng = random.Random(0x584245)
        rows = []
        if args.linked:
            from linked import Linked
            group = Linked(td,args.translator.resolve(),"xbox",exe,[a for _,a,_ in CASES])
        for name, pc, nin in CASES:
            start = time.perf_counter()
            job = subprocess.run([str(args.translator.resolve()), "xbox", str(exe),
                                  hex(pc), "--strict"], text=True, capture_output=True)
            if job.returncode:
                raise ValueError(name + " failed to translate: " + job.stderr)
            seconds = time.perf_counter() - start
            out = td / (name + ".c")
            code = group.harness(pc) if args.linked else job.stdout
            out.write_text(code + f"""
int invoke(unsigned char *mem) {{
    CPU cpu={{0}};
    cpu.pc={pc}; cpu.mem=mem; cpu.base=0; cpu.size={MEM};
    cpu.r[4]={STACK}; cpu.x87_control=0x37f;
    int rc=zrun(&cpu,4096);
    if(rc || cpu.fault || cpu.r[4]!={STACK+4} || cpu.r[5]!=0)return 1;
    return 0;
}}
""")
            run = compile_shared(out, [group.lib] if args.linked else []).invoke
            run.argtypes = [ct.c_void_p]
            oracle = getattr(ref, name)
            oracle.restype = None
            oracle.argtypes = [ct.c_void_p] * (nin + 1)
            fingerprint = hashlib.sha256()
            for trial in range(args.trials):
                buf = ct.create_string_buffer(64)
                for j, ptr in enumerate(IN[:nin]):
                    values = [rng.uniform(-1e3, 1e3) for _ in range(16)]
                    if trial == 0:
                        values = [float(k + 16*j) for k in range(16)]
                    raw = struct.pack("<16f", *values)
                    mem[ptr:ptr+64] = raw
                    vm.mem_write(ptr, raw)
                oracle(buf, *(ct.byref(host, p) for p in IN[:nin]))
                stack = struct.pack("<5I", END, OUT, *IN)
                mem[STACK:STACK+len(stack)] = stack
                vm.mem_write(STACK, stack)
                mem[OUT:OUT+64] = b"\xa5"*64
                vm.mem_write(OUT, b"\xa5"*64)
                vm.reg_write(reg.UC_X86_REG_ESP, STACK)
                vm.reg_write(reg.UC_X86_REG_EBP, 0)
                vm.emu_start(pc, END, count=4096)
                if (vm.reg_read(reg.UC_X86_REG_EIP) != END or
                    vm.reg_read(reg.UC_X86_REG_ESP) != STACK + 4 or
                    vm.reg_read(reg.UC_X86_REG_EBP) != 0):
                    raise AssertionError((name, trial, "guest return"))
                guest = bytes(vm.mem_read(OUT, 64))
                if guest != buf.raw:
                    raise AssertionError((name, trial, "source and Xbox disagree"))
                if run(host) or mem[OUT:OUT+64] != guest:
                    raise AssertionError((name, trial, "generated C differs"))
                fingerprint.update(guest)
            rows.append(dict(function=name, pc=hex(pc), cases=args.trials,
                             linked=args.linked, seconds=seconds, c_bytes=len(job.stdout),
                             outputs_sha256=fingerprint.hexdigest()))
        print(json.dumps(dict(title=PREFIX, xbe_sha256=XBE, source_sha256=SRC,
                              reference="source + Unicorn " + unicorn.__version__,
                              total=sum(row["cases"] for row in rows), rows=rows)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("translator", type=pathlib.Path)
    parser.add_argument("cache", type=pathlib.Path)
    parser.add_argument("--trials", type=int, default=64)
    parser.add_argument("--linked", action="store_true",help="also build the complete routines together and test via zrun_at")
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("at least one case required")
    benchmark(args)
