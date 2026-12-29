"""Compare normal Zword --emit-c and console replay on the same selected starts."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path
import hashlib

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("zword",type=Path)
    ap.add_argument("fixtures",type=Path)
    args=ap.parse_args()
    results=json.loads(Path(__file__).with_name("results.json").read_text())
    binaries={'xbox':next((args.fixtures/'xbox').glob('neverball-nxdk-v0.2.0-alpha.2.xbe')),
              'gamecube':args.fixtures/'ppc/gamecube.dol','wii':args.fixtures/'ppc/wii.dol',
              'ps2':args.fixtures/'ps2/source/demos/bin/dungeon_game.elf'}
    for k,p in binaries.items():
        if hashlib.sha256(p.read_bytes()).hexdigest()!=results["coverage"][k]["sha256"]:
            raise ValueError(f"wrong input for {k}")
    positions = [(item["platform"],item["entry"]) for item in results["power"] if item["kind"]!='inline']
    positions += [('xbox',item["pc"]) for item in results["xbox"]["rows"]]
    positions += [('ps2',item["entry"]) for item in results["ps2"]["functions"]]
    output=[]
    with tempfile.TemporaryDirectory() as tmp:
        wd=Path(tmp)
        for k,pc in positions:
            r=subprocess.run([args.zword.resolve(),'decompile',binaries[k].resolve(),pc,'--emit-c',
                              '--store',wd/'store','--budget-ms','60000'],cwd=wd,
                              capture_output=True,timeout=120)
            row={'platform':k,'entry':pc,'exit':r.returncode,'bytes':len(r.stdout)}
            if r.returncode==0 and r.stdout:
                obj=wd/(k+pc+'.o')
                c=subprocess.run([os.environ.get("CC","cc"),'-std=c11','-O0','-c','-x','c','-','-o',obj],
                                 cwd=wd,input=r.stdout,capture_output=True,timeout=15)
                row['compiled']=c.returncode==0 and obj.exists() and obj.stat().st_size>0
                row['partial']=b'partial' in r.stdout[:600]
            output.append(row)
    print(json.dumps(output,indent=2))
if __name__=='__main__':
    main()
