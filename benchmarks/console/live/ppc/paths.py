"""Compare entire callback setup and dispatch paths against Unicorn."""
from argparse import ArgumentParser
from collections import Counter
import ctypes as C
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile
from unittest.mock import patch

import unicorn as uc
from unicorn import ppc_const as p

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"ppc"))
from inspect_sites import run, check

REGS = [p.UC_PPC_REG_0+i for i in range(32)] + [
    p.UC_PPC_REG_PC, p.UC_PPC_REG_CR, p.UC_PPC_REG_CTR,
    p.UC_PPC_REG_LR, p.UC_PPC_REG_MSR]


def collect(images, platform):
    # Observe the pinned tests, without changing any branch inputs.
    original = uc.Uc
    slices = []
    def factory(*args, **kwargs):
        machine = original(*args, **kwargs)
        execute = machine.emu_start
        pages, pcs = {}, []
        def code(m,a,size,data):
            pcs.append(a)
        def touch(m,access,addr,size,value,data):
            for a in range(addr & ~4095, addr+size, 4096):
                if a not in pages:
                    pages[a] = bytes(m.mem_read(a,4096))
        def registers():
            return [machine.reg_read(r) for r in REGS]
        def record(start,*args,**kwargs):
            pages.clear()
            pcs.clear()
            state = registers()
            state[32] = start
            result = execute(start,*args,**kwargs)
            final = registers()
            if pcs and pcs[-1] == final[32]:
                pcs.pop()  # The stop hook executes before its instruction.
            if pcs:
                check(start==pcs[0], "unexpected entry")
                after = {a:bytes(machine.mem_read(a,4096)) for a in pages}
                slices.append((list(pcs),state,dict(pages),final,after))
            return result
        machine.hook_add(uc.UC_HOOK_CODE,code)
        machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE,touch)
        machine.emu_start = record
        return machine

    expected = json.loads((HERE.parent/platform/"checks.json").read_bytes())
    with patch.object(uc,"Uc",factory):
        check(run(HERE.parents[1],images,platform)==expected,"fixture changed")
    return expected,slices


def compiled(binary,module,image,tmp,pcs):
    nodes = {a for a, in struct.iter_unpack("<I",(module/"nodes.bin").read_bytes())}
    extra = pcs-nodes
    cc = os.getenv("CC","cc")
    aux, driver = module/"guest.so", tmp/"driver.so"
    if extra:
        roots = tmp/"roots"
        roots.write_text("".join(f"{pc:#x}\n" for pc in sorted(extra)))
        path = tmp/"slices"
        result = json.loads(sp.check_output([binary,image.stem,image,"--entries",roots,
                                             "--module-dir",path]))
        check(not result["gaps"], result["gaps"])
        aux = tmp/"extra.so"
        sp.run([cc,"-std=c11","-fPIC","-shared",*sorted(path.glob("*.c")),"-lm","-o",aux],
               check=True)
    sp.run([cc,"-std=c11","-fPIC","-shared","-I",module,HERE/"paths.c",module/"guest.so",
            "-ldl","-lm","-o",driver],check=True)
    lib = C.CDLL(str(driver))
    lib.setup.argtypes = [C.c_char_p]
    lib.page.argtypes = [C.c_uint32,C.c_char_p,C.c_int]
    lib.reset.argtypes = [C.c_void_p]
    lib.reset.restype = None
    lib.replay.argtypes = [C.c_void_p,C.c_uint32,C.c_void_p]
    check(lib.setup(os.fsencode(aux))==0, "ABI")
    return lib,extra


def verify(binary,module,images,platform):
    image = images/(platform+".dol")
    checks,slices = collect(images,platform)
    pcs = {addr for trace,*_ in slices for addr in trace}
    state = C.c_uint32*len(REGS)
    edges = Counter()
    digest = sha256()
    with tempfile.TemporaryDirectory() as d:
        lib,extra = compiled(binary,module,image,Path(d),pcs)
        for trace,start,before,final,after in slices:
            lib.reset(state(*start))
            for a,buf in before.items():
                check(lib.page(a,buf,0)==0,hex(a))
            actual = state()
            code = (C.c_uint32*len(trace))(*trace)
            rc = lib.replay(code,len(trace),actual)
            check(rc==0,(hex(trace[0]),rc,hex(trace[rc-1]) if rc>0 else "divergence"))
            check(list(actual)==final,(hex(trace[0]),[(i,hex(a),hex(b))
                for i,(a,b) in enumerate(zip(actual,final)) if a!=b]))
            for a,buf in after.items():
                check(lib.page(a,buf,1)==0,("memory",hex(trace[0]),hex(a)))
            edges.update(zip(trace,trace[1:]+[final[32]]))
            digest.update(struct.pack(f">{len(trace)+len(final)}I",*trace,*final))

    check(sha256(image.read_bytes()).hexdigest()==checks["sha256"],"DOL changed")
    rows = []
    for row in checks["sites"]:
        site = int(row["site"],16)
        results = {hex(target):count for (pc,target),count in edges.items() if pc==site}
        if row["kind"] in ("physical","external"):
            check(set(results)=={row["target"]},row["site"])
        else:
            check(not results,row["site"])
        guards = {g:{hex(dst):n for (pc,dst),n in edges.items() if pc==int(g,16)}
                  for g in row.get("guards",[])}
        check(all(guards.values()),row["site"])
        rows.append(dict(site=row["site"],test=row["kind"],transfers=results,guards=guards))
    return dict(platform=platform,sha256=checks["sha256"],paths=len(slices),
                verified_steps=sum(edges.values()),unique_pcs=len(pcs),supplemental=len(extra),
                page_comparisons=sum(len(item[4]) for item in slices),
                trace_sha256=digest.hexdigest(),sites=rows)


if __name__=="__main__":
    parser = ArgumentParser(description=__doc__)
    for key in ("binary","module","images"):
        parser.add_argument(key,type=Path)
    parser.add_argument("platform",choices=["gamecube","wii"])
    args = parser.parse_args()
    print(json.dumps(verify(args.binary.resolve(),args.module.resolve(),args.images.resolve(),
                            args.platform),indent=2))
