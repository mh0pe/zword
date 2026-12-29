"""Exercise late module loading at every original and current dynamic site.

This is a synthetic dispatch test. It contributes zero observed bindings.
"""
import argparse
import ctypes as C
from lazy import Lookup, Modules
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BENCH))
import corpus
import dispatch
from services import HASHES
import hashlib

CC = os.environ.get("CC","cc")
HEADER = dispatch.HEADER.split("static void transfer")[0] + r"""
#include <dlfcn.h>
static ZLookup resolve_module;
static u32 found,source,target,kind;
static unsigned lookups;
static const ZModule *resolver(void *ctx,u32 pc) {
    lookups++;
    return pc==found ? resolve_module(NULL,pc) : NULL;
}
static void report(const CPU *s,u32 pc,u32 dst,unsigned call,unsigned depth) {
    source=pc;target=dst;kind=call;
}
static void try_site(CPU *s,u32 pc,u32 dst) {
    ZTrace trace={NULL,report,NULL};
    s->trace=&trace;
    lookups=source=target=0;
    found=dst;
    int rc=zrun_linked(s,pc,2,resolver,NULL);
    /* One branch plus the second module's return. An indirect call
       comes back with no budget left. A tail jump exits at depth zero. */
    if(source!=pc || target!=dst || lookups!=1 || rc!=(kind?2:0)){
        fprintf(stderr,"failed %x %x %x %d %d %d\n",pc,source,target,lookups,rc,kind);
        failures++;
    }
    count++;
    free(s->mem);
}
int run_all(ZLookup lookup){
    CPU state,*s=&state;
    resolve_module=lookup;
"""

def test(k, binary, image, build, original):
    if hashlib.sha256(image.read_bytes()).hexdigest()!=HASHES[k]:
        raise ValueError(k)
    mod = (build/(k+".mod")).resolve()
    nodes = {a for a, in struct.iter_unpack("<I",(mod/"nodes.bin").read_bytes())}
    graph = json.loads((build/(k+".graph")).read_text())
    setup = dict({"ps2":dispatch.dispatch_ps2.cases,"xbox":dispatch.dispatch_xbox.cases}
                 .get(k,dispatch.power)(image,graph))
    old = set(int(v,0) for v in original["unobserved_sites"])
    if not old<=setup.keys() or set(graph["indirect_sites"])!=setup.keys():
        raise ValueError("dynamic site disappeared")
    spans = corpus.executable(k,image)
    marker = bytes.fromhex({"xbox":"c3", "ps2":"0800e00300000000"}.get(k,"4e800020"))
    def choices():
        for a,buf in corpus.segments(k,image):
            pos=-1
            while (pos:=buf.find(marker,pos+1))>=0:
                p=a+pos
                if p in nodes or (k!="xbox" and p%4):
                    continue
                if any(lo<=p and p+len(marker)<=hi for lo,hi in spans):
                    yield p
    addr = next(choices())
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        linker=Modules(binary,k,image,limit=1)
        if linker.lookup(None,0) or linker.lookup(None,0xffffffff):
            raise ValueError("out-of-range lookup")
        rows=[HEADER,f"u32 dst={addr}u;"]
        for p,s in sorted(setup.items()):
            rows.append(f"{{start(s);{s}try_site(s,{p}u,dst);}}")
        rows.append("return failures ? -1 : (int)count;}")
        (d/"trial.c").write_text("\n".join(rows))
        sp.run([CC,"-std=c11","-O0","-fPIC","-shared","-I",mod,d/"trial.c",mod/"guest.so",
                "-lm","-o",d/"trial.so"],check=True)
        so=C.CDLL(str(d/"trial.so"),mode=C.RTLD_LOCAL)
        so.run_all.argtypes=[Lookup]
        n=so.run_all(linker.callback)
        if n!=len(setup) or len(linker.loaded)!=1 or linker.last_error:
            raise ValueError((k,n,len(linker.loaded),linker.last_error))
    return dict(previously_unobserved_tested=len(old),all_sites_tested=n,failures=0,
                synthetic_return_address=hex(addr),compiled_on_first_use=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("binary","fixtures","build"):
        p.add_argument(arg,type=Path)
    opts=p.parse_args()
    baseline=json.loads((BENCH/"gameplay/checks.json").read_text())
    print(json.dumps({k:test(k,opts.binary,opts.fixtures/v,opts.build,baseline[k])
                      for k,v in corpus.FILES.items()},indent=2))
