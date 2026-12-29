"""Exercise each real indirect PC with controlled destinations and a one-node budget.

No game is launched. These tests do not assert that the injected states can be
reached from a console's entry point. Kernel stubs verify the calling sequence
only. Dependencies are Capstone 5, a C11 compiler and the linked guest.so.
"""
from pathlib import Path
import argparse
import json
import os
import struct
import subprocess
import tempfile

import dispatch_ps2
import dispatch_xbox


def power(image, graph):
    data = image.read_bytes()
    hdr = struct.unpack_from(">54I", data)
    sections = list(zip(hdr[:7], hdr[18:25], hdr[36:43]))
    for pc in graph["indirect_sites"]:
        off, = [off+pc-a for off, a, n in sections if a <= pc <= a+n-4]
        word, = struct.unpack_from(">I", data, off)
        yield pc, {
            0x4e800420: "s->ctr=dst;",
            0x4e800421: "s->ctr=dst;",
            0x4e800021: "s->lr=dst;",
            0x4c000064: "s->ppc_srr_valid=3;s->ppc_srr0=dst;",
        }[word]


HEADER = r"""
#include "replay.h"
#include <stdlib.h>
#include <stdio.h>
static unsigned failures, count, seen;
static const char *expect;
static u32 slot, cleanup;
static int handler(CPU *s,const char *name,u32 a){
    if(strcmp(name,expect)||a!=slot) return 1;
    seen++;
    s->r[4]+=4+cleanup;
    return 0;
}
static void start(CPU *s){
    memset(s,0,sizeof(*s));
    s->size=32<<20;
    s->mem=calloc(1,s->size);
    if(!s->mem) abort();
    for(int i=0;i<32;i++)s->r[i]=0x200000;
}
static void transfer(CPU *s,u32 pc,u32 dst){
    int rc=zrun_at(s,pc,1);
    if(rc!=2 || s->pc!=dst){
        fprintf(stderr,"transfer %#x got %#x rc %d expected %#x\n",pc,s->pc,rc,dst);
        ++failures;
    }
    ++count;
    free(s->mem);
}
static void kernel(CPU *s,u32 pc,const char *name,u32 a,u32 n,int reg,u32 token){
    for(unsigned test=0;test<3;++test){
        start(s);
        if(reg>=0){s->r[reg]=token;wr32(s,a,token);}
        seen=0; slot=a; expect=name; cleanup=n+(test==2?4:0);
        if(test)s->service=handler;
        int rc=zrun_at(s,pc,1);
        if(test==1 ? ((rc!=0&&rc!=2)||seen!=1) : (rc!=10||seen!=(test==2))){
            fprintf(stderr,"kernel %#x test %u rc %d seen %u\n",pc,test,rc,seen);
            ++failures;
        }
        ++count;
        free(s->mem);
    }
}
int main(void){
    CPU state,*s=&state;
"""
FOOTER = r"""
    printf("%u %u\n",count,failures);
    return failures!=0;
}
"""


def replay(kind, image, graph, module):
    build = {"xbox": dispatch_xbox.cases, "ps2": dispatch_ps2.cases}.get(kind, power)
    sites = list(build(image, graph))
    assert [pc for pc, _ in sites] == graph["indirect_sites"]
    services = dispatch_xbox.kernels(image, graph) if kind == "xbox" else []
    aliases = list(dispatch_xbox.imports(image, graph)) if kind=="xbox" else []
    entries = sorted(int(k) for k, v in graph["entries"].items() if v == 0 and int(k) % 4 == 0)
    assert len(entries) >= 2
    targets = [entries[0], entries[-1]]
    c = [HEADER, f"u32 targets[]={{ {targets[0]}u, {targets[1]}u }};",
         "for(int i=0;i<2;i++){u32 dst=targets[i];"]
    for pc, setup in sites:
        c.append(f"start(s);{setup}transfer(s,{pc}u,dst);")
    c.append("}")
    for pc, name, slot, cleanup, reg, token in aliases:
        c.append(f'kernel(s,{pc}u,"{name}",{slot}u,{cleanup}u,{reg},{token}u);')
        # Slot was patched after the load. A register with an ordinal-like
        # value must follow guest dispatch, never the service handler.
        c.append(f'start(s); s->service=handler;s->r[{reg}]={token}u;transfer(s,{pc}u,{token}u);')
    for pc, name, slot, cleanup in services:
        c.append(f'kernel(s,{pc}u,"{name}",{slot}u,{cleanup}u,-1,0);')
    c.append(FOOTER)
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test.c"
        src.write_text("\n".join(c))
        exe = Path(td) / "probe"
        subprocess.run([os.environ.get("CC", "cc"), "-O0", "-std=c11", "-I", module,
                        src, module/"guest.so", "-lm", "-o", exe], check=True)
        p = subprocess.run([exe], stdout=subprocess.PIPE, text=True, timeout=120, check=True)
        total, failed = map(int, p.stdout.split())
        assert not failed and total == len(sites)*2 + 3*len(services) + 4*len(aliases)
    return dict(sites=len(sites), targets=list(map(hex,targets)),
                injected_transfers=2*len(sites), kernel_sites=len(services),
                kernel_protocol_checks=3*(len(services)+len(aliases)),
                guarded_imports=len(aliases), patched_slots=len(aliases), failures=failed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=["gamecube","wii","ps2","xbox"])
    parser.add_argument("image", type=Path)
    parser.add_argument("graph", type=Path)
    parser.add_argument("module", type=Path)
    args = parser.parse_args()
    print(json.dumps(replay(args.platform,args.image,json.loads(args.graph.read_text()),
                            args.module.resolve())))
