"""Compare the exact same starts across two bounded censuses and a shared replay."""
from collections import Counter
from pathlib import Path
import argparse
import csv
import json

NAMES = {0:"static", 2:"dynamic", 4:"service", 6:"both"}


def read(path):
    return json.loads(path.read_text())


def reconcile(before, after, corpus, strict, output):
    tail = {(k,int(a,0)):n for k,a,status,n,_ in map(json.loads,strict.read_text().splitlines())
            if status == "compiled"}
    totals = {}
    output.mkdir(parents=True,exist_ok=True)
    for k, old in before.items():
        new = after[k]
        assert old["sha256"] == new["sha256"]
        graph = read(corpus/(k+".graph"))
        probes = {pc:(rc,stop) for pc,rc,stop in read(corpus/(k+".probe"))}
        extra = (corpus/(k+".extra")).read_text().splitlines()
        statuses = Counter()
        prior_faults = Counter()
        all_faults = Counter()
        recovered = 0
        target_count = 0
        maximum = 0
        with (output/(k+".csv")).open("w",newline="") as f:
            writer = csv.writer(f,lineterminator="\n")
            writer.writerow(["pc","old512","new512","graph","strict_nodes","probe_rc","probe_pc"])
            for a,b in zip(old["entries"],new["entries"],strict=True):
                assert a["address"] == b["address"]
                pc = int(a["address"],0)
                state = NAMES[graph["entries"][str(pc)]]
                prev = int(a["state"]=="compiled")
                now = int(b["state"]=="compiled")
                n = b["nodes"] if now else tail.pop((k,pc),0)
                assert (n>0) == (state=="static")
                assert not prev or now
                maximum = max(n,maximum)
                rc,stop = probes[pc]
                all_faults[rc] += 1
                statuses[state] += 1
                if not prev:
                    prior_faults[rc] += 1
                    recovered += bool(n)
                target_count += 1
                writer.writerow([hex(pc),prev,now,state,n or "",rc,hex(stop)])
        assert target_count == old["population"] == new["population"] == len(probes)
        assert target_count+len(extra)==len(graph["entries"])
        assert not graph["gaps"]
        totals[k] = dict(sha256=old["sha256"], population=target_count,
            old512=old["counts"], new512=new["counts"], requirements=dict(statuses),
            previously_rejected_now_static=recovered, largest_static_graph=maximum,
            extra_roots=extra, module_nodes=graph["instruction_nodes"],
            constant_branches=len(graph["constant_branches"]),
            guarded_imports=graph.get("guarded_imports",{}),
            service_sites=len(graph["services"]),services=dict(Counter(graph["services"].values())),
            constant_indirect_targets=len(graph["fixed_targets"]),
            guarded_sites=len(graph["guarded_targets"]),
            guarded_edges=sum(map(len,graph["guarded_targets"].values())),
            callback_loads=len(graph["callback_loads"]), gaps=graph["gaps"],
            replay=read(corpus/(k+".dispatch")), probe=dict(all_faults),
            previously_rejected_probe=dict(prior_faults))
        with (output/(k+"-sites.csv")).open("w",newline="") as f:
            writer = csv.writer(f,lineterminator="\n")
            writer.writerow(["pc","kind","service","load_pc","base_reg","displacement","guarded_targets"])
            for pc in graph["indirect_sites"]:
                load = graph["callback_loads"].get(str(pc))
                info = [hex(load[0]),*load[1:]] if load else ["","",""]
                targets = " ".join(map(hex,graph["guarded_targets"].get(str(pc),[])))
                name = graph.get("guarded_imports",{}).get(str(pc),[None,None,None,""])[3]
                writer.writerow([hex(pc),"dynamic",name,*info,targets])
            for pc,name in graph["services"].items():
                writer.writerow([hex(int(pc)),"service",name,"","","",""])
    if tail:
        raise ValueError("unexpected individual compilation records")
    (output/"summary.json").write_text(json.dumps(totals,indent=2)+"\n")
    return totals


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before","after","corpus","strict","output"):
        parser.add_argument(name,type=Path)
    args = parser.parse_args()
    reconcile(read(args.before),read(args.after),args.corpus,args.strict,args.output)
