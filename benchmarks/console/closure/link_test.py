"""Check out-of-module indirect calls, guest returns and rejected lookups."""
import argparse
from pathlib import Path
import os
import subprocess as sp
import tempfile

CC = os.environ.get("CC", "cc")
DRIVER = r"""
#include "replay.h"
#include <assert.h>
#include <dlfcn.h>
#include <stdlib.h>
static ZModule extra;
static unsigned n;
static const ZModule *find(void *ctx, u32 pc){
    assert(ctx==&extra && pc==0x1010);
    n++;
    return &extra;
}
static CPU call(int mode,unsigned budget, unsigned expect){
    static unsigned char mem[65536];
    memset(mem,0,sizeof(mem));
    CPU s={.size=sizeof(mem),.mem=mem};
    s.r[4]=0x4000;
    SETUP
    n=0;
    int rc=mode?zrun_linked(&s,0x1000,budget,find,&extra):zrun_at(&s,0x1000,budget);
    assert(rc==expect && s.fault==expect);
    return s;
}
int main(int argc,char **argv){
    void *h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
    assert(h);
    const ZModule *(*get)(void)=dlsym(h,"zmodule");
    assert(get);
    extra=*get();
    CPU s=call(0,BUDGET,3);assert(!n && s.pc==0x1010);
    s=call(1,BUDGET,0);assert(n==1 && RESULT);
    s=call(1,BUDGET-1,2);assert(n==1);
    s=call(1,1,2);assert(!n && s.pc==0x1010);
    extra.image="different";call(1,BUDGET,3);
    extra=*get();extra.cpu_size++;call(1,BUDGET,3);
    extra=*get();extra.abi++;call(1,BUDGET,3);
    extra=*zmodule();call(1,BUDGET,3);
    return dlclose(h);
}
"""


def test(binary, k):
    if k == "xbox":
        first, cb, ret = map(bytes.fromhex, ("ff d0 43 c3", "43 c3", "c3"))
        setup, result, budget = "s.r[0]=0x1010;", "s.r[3]==2 && s.r[4]==0x4004", 5
    elif k == "ps2":
        first = bytes.fromhex("09f82003 01004224 0800e003 01004224")
        cb,ret = first[8:], bytes.fromhex("0800e003 00000000")
        setup, result, budget = "s.r[25]=0x1010;", "s.r[2]==3 && s.r[31]==0x1008", 3
    else:
        first = bytes.fromhex("4e800421 38630001 4e800020")
        cb,ret = first[4:],first[8:]
        setup, result, budget = "s.ctr=0x1010;", "s.r[3]==2 && s.lr==0x1004", 5
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        img = d/"guest"
        img.write_bytes(first.ljust(16,b"\0")+cb.ljust(16,b"\0")+ret)
        for name, roots in [("primary","0x1000\n0x1020\n"),("extra","0x1010\n")]:
            entries = d/"entries"
            entries.write_text(roots)
            mod = d/name
            sp.run([binary,k,img,"--raw-base","0x1000","--entries",entries,"--module-dir",mod],
                   check=True,stdout=sp.DEVNULL)
            sp.run([CC,"-std=c11","-fPIC","-shared",*mod.glob("*.c"),"-lm","-o",d/(name+".so")],
                   check=True)
        src = d/"driver.c"
        src.write_text(DRIVER.replace("SETUP",setup).replace("RESULT",result).replace("BUDGET",str(budget)))
        sp.run([CC,"-std=c11","-I",d/"primary",src,d/"primary.so","-ldl","-lm","-o",d/"check"],check=True)
        sp.run([d/"check",d/"extra.so"],check=True)
        print("pass",k,"same-image module lookup and denial")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    binary = p.parse_args().binary.resolve()
    for platform in ("gamecube","wii","ps2","xbox"):
        test(binary,platform)
