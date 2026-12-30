"""Compare branch state from the unmodified Nintendo tests with generated C."""
import argparse
from collections import defaultdict
import ctypes as C
import json
from pathlib import Path
import subprocess
import struct
import tempfile
from unittest.mock import patch

import unicorn as uc
from unicorn import ppc_const as p
from inspect_sites import run, check

HERE = Path(__file__).resolve().parent
C_SOURCE = """
int compare(u32 pc, u32 *words, u32 *next) {
    u32 budget=2;
    CPU state = {.pc=pc,.cr=words[0],.ctr=words[1],.lr=words[2]};
#ifdef SINGLE_GUARD
    if (zrun(&state,budget)!=0 || state.fault) return -2;
#else
    const ZModule *module = zmodule();
    unsigned depth=1;
    if (!module || module->abi!=1 || module->cpu_size!=sizeof(CPU)) return -1;
    if (module->step(&state,&depth,&budget)!=1 || state.fault) return -2;
#endif
    next[0]=state.cr; next[1]=state.ctr; next[2]=state.lr; next[3]=state.pc;
    return 0;
}
"""


def replay(images, build, folder):
    platform = folder.name
    checks = json.loads((folder/"checks.json").read_bytes())
    sites = defaultdict(set)
    for row in checks["sites"]:
        pc = int(row["site"],0)
        if row["kind"]=="external":
            sites[pc].add(pc)
        for g in row.get("guards",[]):
            sites[int(g,0)].add(pc)
        for test in row.get("initializers",[]):
            sites[int(test["guard"],0)].add(pc)
    machine = uc.Uc
    observations = []

    def capture(*args,**kw):
        cpu = machine(*args,**kw)
        pending = None
        def observe(m,a,size,data):
            nonlocal pending
            if pending is None and a not in sites:
                return
            regs = [m.reg_read(r) for r in (p.UC_PPC_REG_CR,p.UC_PPC_REG_CTR,p.UC_PPC_REG_LR)]
            if pending is not None:
                observations.append((*pending, regs+[a]))
                pending = None
            if a in sites and int.from_bytes(m.mem_read(a,4),"big")>>26 in (16,18,19):
                pending = (a, regs)
        # The harness can stop before a watched PC and restart a new slice.
        original_start = cpu.emu_start
        def start(*a, **kw):
            nonlocal pending
            pending = None
            result = original_start(*a, **kw)
            # Unicorn stops on the zero link without another code hook.
            if pending and not cpu.reg_read(p.UC_PPC_REG_PC):
                observe(cpu,0,0,None)
            return result
        cpu.emu_start = start
        cpu.hook_add(uc.UC_HOOK_CODE, observe)
        return cpu

    with patch.object(uc,"Uc",capture):
        check(run(HERE.parents[1],images,platform)==checks,"different guard replay")
    module = (build/(platform+".mod")).resolve()
    nodes = {pc for pc, in struct.iter_unpack("<I",(module/"nodes.bin").read_bytes())}
    extra = sites.keys()-nodes
    check(extra <= ({0x80027ce4} if platform=="wii" else set()),"new auxiliary PC")
    reached = defaultdict(set)
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp)/"branch.c"
        src.write_text('#include "replay.h"\n'+C_SOURCE)
        lib = src.with_suffix(".so")
        subprocess.run(["cc","-std=c11","-O0","-I",module,"-fPIC","-shared",src,
                        module/"guest.so","-lm","-o",lib],check=True)
        fn = C.CDLL(str(lib)).compare
        fn.argtypes = [C.c_uint32,C.c_void_p,C.c_void_p]
        # The Wii corpus includes the callback but omits a preceding guard.
        # Lift that branch on its own, with exits at both legal successors.
        if extra:
            pc, = extra
            src = Path(tmp)/"guard.c"
            src.write_bytes(subprocess.check_output([
                HERE.parents[3]/"target/debug/zword-console", platform, images/(platform+".dol"),
                hex(pc), "--stop-at",hex(pc+4),"--stop-at",hex(pc+24)]))
            with src.open("a") as out:
                out.write("\n#define SINGLE_GUARD 1\n"+C_SOURCE)
            aux = src.with_suffix(".so")
            subprocess.run(["cc","-std=c11","-O0","-fPIC","-shared",src,"-lm","-o",aux],check=True)
            guard = C.CDLL(str(aux)).compare
            guard.argtypes = fn.argtypes
        for pc,before,after in observations:
            out = (C.c_uint32*4)()
            step = guard if pc in extra else fn
            check(step(pc,(C.c_uint32*3)(*before),out)==0,hex(pc))
            check(list(out)==after,(hex(pc),list(out),after))
            reached[pc].add(hex(after[-1]))
    check(reached.keys()==sites.keys(),("missing branches",list(map(hex,sites.keys()-reached.keys()))))
    return dict(platform=platform,sha256=checks["sha256"],steps=len(observations),
                sites=len(set().union(*sites.values())),
                standalone=list(map(hex,sorted(extra))),
                destinations={hex(a):sorted(reached[a]) for a in sorted(reached)})


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("images",type=Path)
    ap.add_argument("build",type=Path)
    ap.add_argument("platform",choices=["gamecube","wii"])
    args=ap.parse_args()
    print(json.dumps(replay(args.images,args.build,HERE.parent/args.platform),indent=2))
