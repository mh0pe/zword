"""Write a per-site evidence ledger. Never infer a destination from testing alone."""
from collections import defaultdict
import csv
import struct
import argparse
import sys
from pathlib import Path
from audit import BENCH, HERE, sets, read, check, corpus, services, hashlib
from dispatch_xbox import Xbe


def operand(platform, image, text, xbe, pc):
    if xbe:
        ins=xbe.transfer(pc)
        return ins.mnemonic, ins.op_str
    raw, = [buf[pc-start:pc-start+4] for start,buf in text
            if start<=pc and pc+4<=start+len(buf)]
    if platform=="ps2":
        word,=struct.unpack("<I",raw)
        return ("jalr" if word&63==9 else "jr"), "r%d before delay slot" % (word>>21&31)
    return {0x4e800421:("bctrl","CTR"),0x4e800420:("bctr","CTR"),
            0x4e800021:("blrl","LR"),0x4c000064:("rfi","SRR0")}[int.from_bytes(raw,"big")]


def records(fixtures, build, out, sets=sets, checks=None):
    if checks is None:
        checks=read(HERE/"checks.json")
    out.writerow(["platform","site","initial_status","instruction","live_operand",
                  "load_pc","load_register","offset","guarded_service","recorded_targets","evidence"])
    for k, name in corpus.FILES.items():
        image=fixtures/name
        check(hashlib.sha256(image.read_bytes()).hexdigest()==services.HASHES[k],k)
        graph=read(build/(k+".graph"))
        text=list(corpus.segments(k,image))
        xbe=Xbe(image) if k=="xbox" else None
        old,feeds,all_edges=sets(k)
        baseline=read(BENCH/"gameplay/checks.json")[k]
        opened={int(i,0) for i in baseline["unobserved_sites"]}
        existing={p for p,t,op in old}
        sources=defaultdict(set)
        destinations=defaultdict(set)
        for label,rows in dict(previous=old,**feeds).items():
            for p,t,op in rows:
                sources[p].add(label)
                destinations[p].add(t)
        pending=set()
        for pc in sorted(graph["indirect_sites"]):
            op,src=operand(k,image,text,xbe,pc)
            state="open" if pc in opened else "previous" if pc in existing else "new"
            slot=graph["callback_loads"].get(str(pc))
            location=[hex(slot[0]),"r%d"%slot[1],slot[2]] if slot else ["","",""]
            service=graph["guarded_imports"].get(str(pc))
            check(destinations[pc]==set(graph["runtime_bindings"].get(str(pc),[])),hex(pc))
            if not destinations[pc]:
                pending.add(pc)
            out.writerow([k,hex(pc),state,op,src,*location,service[3] if service else "",
                          " ".join(map(hex,sorted(destinations[pc]))),
                          " ".join(sorted(sources[pc]))])
        check(pending==set(int(v,0) for v in checks[k]["all_missing_pcs"]), k)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures",type=Path)
    parser.add_argument("build",type=Path)
    args=parser.parse_args()
    records(args.fixtures,args.build,csv.writer(sys.stdout,lineterminator="\n"))
