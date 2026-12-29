"""Execute the released libogc transition into physical MEM1 and back."""
import argparse
import json
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import corpus
from services import HASHES

DRIVER = r"""
#define Z_CONSOLE_SERVICES 1
#include "replay.h"
#include <dlfcn.h>
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
static const ZModule *real;
static unsigned calls, count;
static u32 edges[4];
static const ZModule *lookup(void *ctx, u32 pc){
    calls++;
    return pc==LOW ? real : NULL;
}
static void event(const CPU *s,u32 site,u32 dst,unsigned link,unsigned depth){
    assert(!link && depth==1 && count<2);
    edges[count*2]=site; edges[2*count+1]=dst; count++;
}
int main(int argc,char **argv){
    assert(argc==3);
    void *lib=dlopen(argv[1],RTLD_LOCAL|RTLD_NOW);
    assert(lib);
    const ZModule *(*get)(void)=dlsym(lib,"zmodule");
    assert(get);
    real=get();
    assert(real && !strcmp(zmodule()->image,real->image));
    CPU s={.base=0x80000000u,.size=24u<<20,.ppc_msr=0x40u};
    s.mem=calloc(1,s.size);
    u8 *ref=calloc(1,s.size);
    assert(s.mem && ref);
    FILE *in=fopen(argv[2],"rb");
    assert(in && fread(ref,1,s.size,in)==s.size);
    fclose(in);
    memcpy(s.mem,ref,s.size);
    ZPower p={.wii=WII,.mem1_boot=true,.reference=ref,.reference_size=s.size,
              .text_base=BASES,.text_size=SIZES};
    s.ppc_hid4=WII ? 0x80000000u : 0;
    zp_bind(&s,&p);
    ZTrace trace={NULL,event,NULL};
    s.trace=&trace;
    int rc=zrun_linked(&s,START,STEPS,lookup,NULL);
    if(rc!=2 || s.pc!=BACK){
        fprintf(stderr,"result %d at %x msr=%x count=%u calls=%u\\n",rc,s.pc,s.ppc_msr,count,calls);
        return 1;
    }
    assert(calls==1 && count==2 && s.ppc_msr==0x70 && !p.mem1_boot);
    assert(edges[0]==SITE && edges[1]==LOW && edges[2]==FINAL && edges[3]==BACK);
    assert(!memcmp(s.mem,ref,s.size));
    /* Physical fetch with IR enabled must fail. A disabled profile, stale
       code or a mismatched cached BAT must reject the mode transition. */
    s.pc=LOW; s.fault=0;
    unsigned depth=0,remaining=4;
    assert(real->step(&s,&depth,&remaining)<0 && s.pc==LOW);
    s.ppc_msr=0x40;
    assert(zp_service(&s,"ppc.rfi.translation",0x70));
    p.mem1_boot=true;
    p.bat[1]^=1;
    assert(zp_service(&s,"ppc.rfi.translation",0x70));
    p.bat[1]^=1;
    s.mem[BACK-s.base]^=1;
    assert(zp_service(&s,"ppc.rfi.translation",0x70));
    free(ref);free(s.mem);
    return dlclose(lib);
}
"""


def check(binary, fixtures, build, k, evidence):
    image = fixtures / corpus.FILES[k]
    if hashlib.sha256(image.read_bytes()).hexdigest() != evidence["sha256"] or evidence["sha256"] != HASHES[k]:
        raise ValueError(k)
    pc = evidence["physical_pc"]
    target = evidence["caller"]+4
    if pc+0x80000000 != evidence["dol_alias"] or pc != evidence["srr0_input"]:
        raise ValueError("unexpected cached address")
    spans = corpus.executable(k,image)
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        mod = d/"physical"
        (d/"roots").write_text(hex(pc)+"\n")
        result = subprocess.check_output([binary,k,image,"--entries",d/"roots",
                                          "--mem1-physical","--module-dir",mod])
        graph = json.loads(result)
        if graph["gaps"] or len(graph["indirect_sites"])!=1:
            raise ValueError(graph["gaps"])
        last, = graph["indirect_sites"]
        size = graph["instruction_nodes"]
        if pc+4*(size-1) != last or size not in (53,76):
            raise ValueError("physical sequence")
        cc = os.getenv("CC","cc")
        subprocess.run([cc,"-std=c11","-fPIC","-shared",*sorted(mod.glob("*.c")),
                        "-lm","-o",d/"physical.so"],check=True)
        with (d/"ram").open("wb") as f:
            f.truncate(24<<20)
            for a,b in corpus.segments(k,image):
                f.seek(a-0x80000000)
                f.write(b)
        hdr = "#define BASES {"+",".join(str(a)+"u" for a,b in spans)+"}\n"
        hdr += "#define SIZES {"+",".join(str(b-a)+"u" for a,b in spans)+"}\n"
        code = evidence["instructions"]
        for name,value in dict(LOW=pc, BACK=target, WII=int(k=="wii"), START=code[0]["pc"],
                               SITE=evidence["site"], FINAL=last, STEPS=len(code)+size).items():
            hdr += f"#define {name} {value}u\n"
        (d/"test.c").write_text(hdr+DRIVER)
        main = (build/(k+".mod")).resolve()
        subprocess.run([cc,"-std=c11","-I",main,d/"test.c",main/"guest.so","-ldl",
                        "-lm","-o",d/"test"],check=True)
        subprocess.run([d/"test",d/"physical.so",d/"ram"],check=True)
        return dict(site=hex(evidence["site"]),physical=hex(pc),real_instructions=size,
                    physical_rfi=hex(last),resume=hex(target),msr_before=64,msr_after=112)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ("binary","fixtures","build"):
        parser.add_argument(arg,type=Path)
    args=parser.parse_args()
    receipt=json.loads((HERE/"ppc/rfi.json").read_text())
    print(json.dumps({k:check(args.binary.resolve(),args.fixtures,args.build,k,receipt[k])
                      for k in ("gamecube","wii")},indent=2))
