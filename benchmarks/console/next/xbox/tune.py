"""Recompile the busiest generated objects, then check repeatability."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import statistics
import struct
import subprocess as sp
import sys
import tempfile
import time

HERE=Path(__file__).resolve().parent
CC=os.getenv("CC","cc")

# Added only to a temporary copy of dispatch.c for measuring the hot set.
INSTRUMENT = r"""
#include <stdio.h>
#include <stdlib.h>
static unsigned long long hits[sizeof(parts)/sizeof(*parts)];
__attribute__((destructor)) static void flush_counts(void){
    FILE *out=fopen(getenv("Z_SHARD_FILE"),"wb");
    if(!out || fwrite(hits,sizeof(hits),1,out)!=1 || fclose(out))abort();
}
"""


def link(dest, m, source, replacements):
    dest.mkdir()
    (dest/"replay.h").symlink_to(m/"replay.h")
    (dest/"dispatch.c").write_text(source)
    objects=[replacements.get(i,m/f"zpart{i}.c.o") for i in range(len(list(m.glob("zpart*.c"))))]
    sp.run([CC,"-O2","-std=c11","-ffp-contract=off","-fPIC","-shared","-Wl,-z,defs",
            dest/"dispatch.c",*objects,"-lm","-o",dest/"guest.so"],check=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("image","level","module","device","reference","output"):
        parser.add_argument(name,type=Path)
    parser.add_argument("-j",type=int,default=3)
    args=parser.parse_args()
    m=args.module.resolve()
    dest=args.output.resolve()
    dest.mkdir()
    code=(m/"dispatch.c").read_text()
    if code.count("return parts[lo].run")!=1:
        raise ValueError("unknown dispatch implementation")

    def run(mod, path):
        sp.run([sys.executable,HERE/"play.py",args.image,args.level,mod,args.device,
                args.reference,path],check=True,env=dict(os.environ,Z_SHARD_FILE=str(dest/"counts")))
        result=json.loads(path.read_text())["results"]
        totals={key:sum(r.pop(key) for r in result) for key in ("run_seconds","loop_seconds")}
        return result,totals

    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        d=Path(tmp)
        instrumented=code.replace("static int zstep(",INSTRUMENT+"static int zstep(")
        link(d/"profile",m,instrumented.replace("return parts[lo].run","++hits[lo];return parts[lo].run"),{})
        truth,_=run(d/"profile",d/"ref.json")
        hits=[n for n, in struct.iter_unpack("=Q",(dest/"counts").read_bytes())]
        order=sorted(range(len(hits)),key=lambda k:-hits[k])
        selected=[]
        total=0
        for index in order:
            selected.append(index)
            total+=hits[index]
            if total>=sum(hits)*.98 or len(selected)>=32:
                break
        print("selected",selected,total,sum(hits),flush=True)

        def compile_one(i):
            src=m/f"zpart{i}.c"
            obj=d/f"{i}.o"
            sp.run([CC,"-std=c11","-O2","-ffp-contract=off","-fPIC","-c",src,"-o",obj],check=True)
            return i,obj

        begin=time.perf_counter()
        with ThreadPoolExecutor(args.j) as pool:
            compiled=dict(pool.map(compile_one,selected))
        link(dest/"tuned",m,code,compiled)
        elapsed=time.perf_counter()-begin
        samples={"base":[],"tuned":[]}
        for mode in ("base","tuned","tuned","base","base","tuned"):
            obs,metrics=run(m if mode=="base" else dest/"tuned",dest/(mode+".json"))
            if obs!=truth:
                raise RuntimeError("guest trace changed")
            samples[mode].append(metrics)
        medians={key:{mode:statistics.median(r[key] for r in rows) for mode,rows in samples.items()}
                 for key in ("run_seconds","loop_seconds")}
        result=dict(compiler=sp.check_output([CC,"--version"],text=True).splitlines()[0],
                    compile_seconds=elapsed,shards=len(hits),selected=selected,
                    selected_hits=total,total_hits=sum(hits),samples=samples,medians=medians)
        (dest/"performance.json").write_text(json.dumps(result,indent=2)+"\n")
        print(medians)


if __name__=="__main__":
    main()
