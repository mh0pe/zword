"""Check XBE indirect edges using the pointer words actually stored in the file."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone.x86_const import X86_OP_MEM
from dispatch_xbox import GPR, Xbe


def verify(image, graph, module):
    xbe = Xbe(image)
    cases = []
    sites = graph["guarded_targets"]
    for addr, targets in sites.items():
        pc = int(addr)
        inst = xbe.transfer(pc)
        op = inst.operands[0]
        if op.type != X86_OP_MEM or op.mem.base or op.mem.segment:
            raise ValueError(f"expected base-free guest memory at {pc:#x}")
        m = op.mem
        index = GPR[m.index] if m.index else -1
        unseen = set(targets)
        # Search original slot words, independent of the translator's stride
        # calculation. Pick one witness per distinct target at this site.
        for n in range(256*9 if m.index else 1):
            at = (m.disp + n*m.scale) & 0xffffffff
            buf = xbe.read(at,4)
            dest, = struct.unpack("<I",buf)
            if dest not in unseen:
                continue
            unseen.remove(dest)
            cases.append(f"{{{pc}u,{at}u,{index},{n}u,{dest}u}}")
            if not unseen:
                break
        if unseen:
            raise ValueError(f"no image witness at {pc:#x} for {sorted(unseen)}")
    code = r"""
#include "replay.h"
#include <stdlib.h>
#include <stdio.h>
static const struct { u32 pc,addr; int reg; u32 index,expected; } test[]={
""" + ",\n".join(cases) + r"""
};
int main(void){
    for(unsigned i=0;i<sizeof(test)/sizeof(*test);i++){
        CPU cpu={0},*s=&cpu;
        s->size=32u<<20;
        s->mem=calloc(1,s->size);
        s->r[4]=0x1800000;
        if(test[i].reg>=0)s->r[test[i].reg]=test[i].index;
        wr32(s,test[i].addr,test[i].expected);
        if(zrun_at(s,test[i].pc,1)!=2 || s->pc!=test[i].expected){
            fprintf(stderr,"file dispatch failed at %#x to %#x\n",test[i].pc,test[i].expected);
            return 1;
        }
        free(s->mem);
    }
    return 0;
}
"""
    with tempfile.TemporaryDirectory() as td:
        path = Path(td)/"probe.c"
        exe = path.with_suffix("")
        path.write_text(code)
        subprocess.run([os.environ.get("CC","cc"),"-std=c11","-I",module,path,
                        module/"guest.so","-lm","-o",exe],check=True)
        subprocess.run([exe],check=True,timeout=90)
    return dict(sites=len(sites),image_edges=len(cases))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("module_output",type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.image,json.loads((args.module_output/"xbox.graph").read_text()),
                            (args.module_output/"xbox.mod").resolve())))
