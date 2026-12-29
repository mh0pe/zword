"""Use the same guest objects and work in both dispatcher timing samples."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("image","level","module","device","reference","output"):
        p.add_argument(name,type=Path)
    args=p.parse_args()
    m=args.module.resolve()
    driver=(m/"dispatch.c").read_text()
    if driver.count("#ifdef Z_FIRST_BUCKET")!=1 or "#define Z_FIRST_BUCKET " not in driver:
        raise ValueError("requires indexed dispatcher")
    elapsed={"binary":[],"index":[]}
    truth=None
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for variant in elapsed:
            v=d/variant
            v.mkdir()
            (v/"replay.h").symlink_to(m/"replay.h")
            code=driver if variant=="index" else driver.replace("#ifdef Z_FIRST_BUCKET","#if 0")
            (v/"dispatch.c").write_text(code)
            sp.run([os.getenv("CC","cc"),"-O0","-std=c11","-fPIC","-shared","-Wl,-z,defs",
                    v/"dispatch.c",*sorted(m.glob("zpart*.c.o")),"-lm","-o",v/"guest.so"],check=True)
        for mode in ("binary","index","index","binary","index","binary","binary","index"):
            path=d/"sample.json"
            sp.run([sys.executable,HERE/"play.py",args.image,args.level,d/mode,
                    args.device,args.reference,path],check=True)
            obs=json.loads(path.read_text())
            sample=obs["results"]
            elapsed[mode].append(dict(full=sum(r.pop("run_seconds") for r in sample),
                                      input_and_steps=sum(r.pop("loop_seconds") for r in sample)))
            if truth is not None and truth!=sample:
                raise ValueError("different guest observations")
            truth=sample
    summary={}
    for field in ("full","input_and_steps"):
        baseline,fast=(statistics.median(r[field] for r in a) for a in elapsed.values())
        summary[field]=dict(binary_seconds=baseline,index_seconds=fast,ratio=baseline/fast)
    report=dict(image=obs["image"],steps_per_triplet=sum(r["guest_steps"] for r in truth),
                compile="-O0 -std=c11 -fPIC",medians=summary,samples=elapsed)
    args.output.write_text(json.dumps(report,indent=2)+"\n")
    print(summary)


if __name__=="__main__":
    main()
