"""Build linked C for every discovered entry and probe it with synthetic inputs.

Linux, Python 3.10+, Capstone 5, readelf, C11 compiler. Retain all outputs in
a new scratch directory. No download or game distribution. Use only on trusted
fixtures, since this compiles and runs the generated code.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time

from coverage_sample import candidates
from dispatch import replay
from dispatch_xbox import Xbe

FILES = {"gamecube": "ppc/gamecube.dol", "wii": "ppc/wii.dol",
         "ps2": "ps2/source/demos/bin/dungeon_game.elf",
         "xbox": "xbox/neverball-nxdk-v0.2.0-alpha.2.xbe"}
CC = os.environ.get("CC","cc")


def segments(kind, image):
    if kind == "xbox":
        for a, buf, _ in Xbe(image).sections:
            yield a, buf
        return
    data = image.read_bytes()
    if kind == "ps2":
        table, = struct.unpack_from("<I", data, 28)
        width, count = struct.unpack_from("<HH", data, 42)
        for i in range(count):
            typ, off, va, _, n = struct.unpack_from("<5I", data, table+i*width)
            if typ == 1 and n:
                yield va, data[off:off+n]
        return
    hdr = struct.unpack_from(">54I", data)
    for off, va, n in zip(hdr[:18],hdr[18:36],hdr[36:]):
        if n:
            yield va, data[off:off+n]


# This probes dispatch, bounded termination and explicit faults. The zero
# argument profile is not expected to implement each game's calling convention.
PROBE = r"""
#include "replay.h"
#include <stdio.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void){
    int fd=open("ram.bin",O_RDONLY);
    if(fd<0)return 1;
    unsigned entry;
    while(scanf("%x",&entry)==1){
        CPU s={0};
        s.size=RAM;
        s.base=BASE;
        s.mem=mmap(NULL,RAM,PROT_READ|PROT_WRITE,MAP_PRIVATE,fd,0);
        if(s.mem==MAP_FAILED)return 2;
        s.r[SP]=BASE+RAM-4096;
        s.flags=2;s.x87_control=0x37f;
        int rc=zrun_at(&s,entry,PROBE_BUDGET);
        printf("%x %d %x\n",entry,rc,s.pc);
        if(munmap(s.mem,RAM))return 3;
    }
    return close(fd);
}
"""


def probe(kind, image, graph, mod, budget=4096):
    power = kind in ("gamecube","wii")
    base = 0x80000000 if power else 0
    size = (24 if power else 32) << 20
    sp = 1 if power else 29 if kind == "ps2" else 4
    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        with (td/"ram.bin").open("wb") as out:
            out.truncate(size)
            for va, buf in segments(kind,image):
                if not base <= va <= base+size-len(buf):
                    raise ValueError(f"unmapped {kind} section {va:#x}")
                out.seek(va-base)
                out.write(buf)
        src = td/"probe.c"
        src.write_text(PROBE)
        subprocess.run([CC,"-O0","-std=c11","-I",mod,src,mod/"guest.so","-lm",
                        f"-DPROBE_BUDGET={int(budget)}u", f"-DSP={sp}",f"-DRAM={size}u",f"-DBASE={base}u","-o",td/"probe"],
                       check=True)
        entries = sorted(map(int,graph["entries"]))
        p = subprocess.run([td/"probe"],input="".join(f"{a:x}\n" for a in entries),text=True,
                           stdout=subprocess.PIPE,cwd=td,check=True,timeout=120)
    rows = [(int(a,16),int(rc),int(pc,16)) for a,rc,pc in
            (line.split() for line in p.stdout.splitlines())]
    if [a for a,_,_ in rows] != entries:
        raise RuntimeError("probe omitted an entry")
    return rows


def executable(kind, image):
    """Return file-backed executable ranges. DOL has seven text slots."""
    if kind == "xbox":
        return [(a,a+len(data)) for a,data,flags in Xbe(image).sections if flags & 4]
    data = image.read_bytes()
    if kind == "ps2":
        table, = struct.unpack_from("<I", data, 28)
        width, count = struct.unpack_from("<HH", data, 42)
        rows = [struct.unpack_from("<7I",data,table+i*width) for i in range(count)]
        return [(va,va+n) for typ,_,va,_,n,_,flags in rows if typ == 1 and flags & 1]
    hdr = struct.unpack_from(">54I",data)
    return [(a,a+n) for a,n in zip(hdr[18:25],hdr[36:43]) if n]


def additions(kind,image,starts,prior):
    """A miss can suggest an additional root, never an unconditional binding."""
    sections = executable(kind,image)
    extra = set()
    for folder in prior:
        rows = json.loads((folder/(kind+".probe")).read_text())
        for root, rc, pc in rows:
            if root not in starts or rc != 3 or not pc or (kind != "xbox" and pc % 4):
                continue
            if any(a <= pc < b for a,b in sections):
                extra.add(pc)
    return sorted(extra-starts)


def build(binary, fixtures, out, jobs, prior=(), bindings=None, supplemental=None, trace_sites=False):
    if trace_sites and not bindings:
        raise ValueError("trace sites require a binding directory")
    out.mkdir(parents=True)
    def translate(kind):
        img = fixtures/FILES[kind]
        _, starts = candidates(kind,img)
        pcs = out/(kind+".pcs")
        extra = additions(kind,img,starts,prior)
        if supplemental:
            known = json.loads(supplemental.read_text())[kind]
            spans = executable(kind,img)
            if not all(any(a <= va < b for a,b in spans) for va in known):
                raise ValueError(f"{kind} supplemental entry outside text")
            extra = sorted((set(extra) | set(known)) - set(starts))
        (out/(kind+".extra")).write_text("".join(f"{a:#x}\n" for a in extra))
        pcs.write_text("".join(f"{a:#x}\n" for a in sorted(starts)+extra))
        with (out/(kind+".graph")).open("w") as f:
            options = ["--bindings", bindings/(kind+".json")] if bindings else []
            if trace_sites:
                options.append("--trace-sites")
            subprocess.run([binary,kind,img,"--entries",pcs,"--module-dir",out/(kind+".mod"),*options],
                           stdout=f,check=True)
    def compile_unit(path):
        subprocess.run([CC,"-std=c11","-O0","-ffp-contract=off","-fPIC","-c",path,
                        "-o",str(path)+".o"],check=True)
    with ThreadPoolExecutor(jobs) as pool:
        list(pool.map(translate,FILES))
        list(pool.map(compile_unit,sorted(out.glob("*.mod/*.c"))))
    for mod in sorted(out.glob("*.mod")):
        subprocess.run([CC,"-shared","-Wl,-z,defs",*sorted(mod.glob("*.o")),
                        "-lm","-o",mod/"guest.so"],check=True)


def check(fixtures, out, kind):
    image = fixtures/FILES[kind]
    mod = (out/(kind+".mod")).resolve()
    graph = json.loads((out/(kind+".graph")).read_text())
    extra = out/(kind+".extra")
    for pc in extra.read_text().splitlines() if extra.exists() else []:
        del graph["entries"][str(int(pc,16))]
    rows = probe(kind,image,graph,mod)
    (out/(kind+".probe")).write_text(json.dumps(rows))
    checks = replay(kind,image,graph,mod)
    (out/(kind+".dispatch")).write_text(json.dumps(checks))
    return {"platform":kind,"entries":len(rows),"graph":dict(Counter(graph["entries"].values())),
            "gaps":graph["gaps"],"nodes":graph["instruction_nodes"],"dispatch":checks,
            "synthetic_probe":dict(Counter(rc for _,rc,_ in rows))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary",type=Path)
    parser.add_argument("fixtures",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("-j",type=int,default=6)
    parser.add_argument("--extend-from",action="append",type=Path,default=[],
                        help="prior output on the same inputs, repeat once per earlier round")
    parser.add_argument("--bindings",type=Path,help="directory of PLATFORM.json trace manifests")
    parser.add_argument("--trace-sites",action="store_true",help="include disconnected observed sites in compiled code")
    parser.add_argument("--supplemental",type=Path,help="fixed extra PCs by platform, excluded from counts")
    args = parser.parse_args()
    start = time.monotonic()
    build(args.binary.resolve(),args.fixtures,args.output,args.j,args.extend_from,args.bindings,args.supplemental,args.trace_sites)
    with ThreadPoolExecutor(args.j) as pool:
        results = list(pool.map(lambda k: check(args.fixtures,args.output,k),FILES))
    print(json.dumps({"results":results,"seconds":time.monotonic()-start},indent=2))
