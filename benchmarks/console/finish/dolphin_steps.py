"""Replay observed Wiicross branch operands, independently of private RAM captures."""
import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

BENCH = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BENCH), str(BENCH/"gameplay")]
from dolphin.verify_gc import verify
from services import HASHES

GP = BENCH/"gameplay"

DRIVER = """
#include "replay.h"
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    u32 pc, dst, op, seen = 0;
    while (scanf("%u %u %u",&pc,&dst,&op)==3) {
        CPU s = {0};
        if (op==0x4e800021) s.lr = dst;
        else s.ctr = dst;
        if (zrun_at(&s,pc,1)!=2 || s.pc!=dst ||
            s.ctr!=(op==0x4e800021 ? 0 : dst) ||
            s.lr!=((op&1) ? pc+4 : 0)) return 1;
        ++seen;
    }
    printf("%u\\n", seen);
    return 0;
}
"""


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def observed(k, image):
    cases = []
    if k == "gamecube":
        for run in ("stock","normal","gamecube"):
            trace = GP/"dolphin"/(run+".steps")
            report = verify(image, trace, trace.with_suffix(".json"))
            check(not report["rejects"], report)
            for line in trace.read_text().splitlines():
                if line.startswith("0x"):
                    pc, before, after = [int(s,16) for s in line.split()]
                    check(before == after, line)
                    cases.append((pc, after, None))
    else:
        with (GP/"wii-visits.csv").open() as f:
            for row in csv.DictReader(f):
                total = sum(int(row["run"+str(i)]) for i in range(1,7))
                cases.extend([(int(row["site"],0),int(row["target"],0),row["kind"])] * total)
    original = len(cases)
    archived = json.loads((BENCH/"next/nintendo"/(k+"-checks.json")).read_bytes())
    check(archived["original_sha256"] == HASHES[k], "checkpoint image")
    for row in archived["branch_histogram"]:
        cases.extend([(row["site"],row["target"],row["kind"])] * row["count"])
    check(len(cases)-original == archived["branch_order_verified"] == 87, "checkpoint counts")
    return cases, original


def run(k, fixtures, build):
    image = fixtures/"ppc"/(k+".dol")
    module = build/(k+".mod")
    image_bytes = image.read_bytes()
    check(sha256(image_bytes).hexdigest()==HASHES[k], "DOL digest")
    hdr = struct.unpack_from(">54I",image_bytes)
    sections = list(zip(hdr[:7],hdr[18:25],hdr[36:43]))
    graph = json.loads((build/(k+".graph")).read_bytes())
    events, initial = observed(k, image)
    lines = []
    for pc,dst,kind in events:
        offset, = [f+pc-a for f,a,n in sections if a<=pc<=a+n-4 and pc%4==0]
        op, = struct.unpack_from(">I",image_bytes,offset)
        check(op in (0x4e800021,0x4e800420,0x4e800421), hex(pc))
        check(kind is None or kind==("call" if op&1 else "jump"), hex(pc))
        check(any(a<=dst<=a+n-4 and dst%4==0 for f,a,n in sections), hex(dst))
        check(dst in graph["runtime_bindings"][str(pc)], (hex(pc),hex(dst)))
        lines.append(f"{pc} {dst} {op}\n")
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp)/"verify.c"
        src.write_text(DRIVER)
        prog = src.with_suffix("")
        subprocess.run(["cc","-std=c11","-O2","-I",module,src,module/"guest.so","-lm","-o",prog],check=True)
        count = int(subprocess.check_output([prog],input="".join(lines),text=True))
        check(count == len(events), "short execution")
    check(sha256(image.read_bytes()).hexdigest()==HASHES[k], "DOL changed")
    return dict(sha256=HASHES[k], historical_visits=initial, checkpoint_visits=count-initial,
                single_steps=count, distinct_pairs=len(set(lines)), sites=len({a for a,_,_ in events}))


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures",type=Path)
    parser.add_argument("build",type=Path)
    args = parser.parse_args()
    print(json.dumps({k:run(k,args.fixtures,args.build.resolve()) for k in ("gamecube","wii")},indent=2))

