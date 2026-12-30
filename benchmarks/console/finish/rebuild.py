"""Integrate conditional bindings and compare the expanded graph to the previous run."""
import argparse
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bindings"))
import integrate as baseline
from integrate import check, corpus, ledger, load, read, report


def sets(k):
    previous, feeds, old = baseline.sets(k)
    groups = {"xbox": ["low", "high", "driver", "audio"], "ps2": [],
              "gamecube": ["ppc"], "wii": ["ppc"]}
    for group in groups[k]:
        feeds[group+"_finish"] = load(HERE/group/(k+".json"), k)
    return previous, feeds, old.union(*feeds.values())


def compare_one(k, args, prior, late):
    data = report.compare_one(k,args,read(baseline.compare.HERE/"checks.json")[k],
                              late,sets,baseline.original_digest)
    data["recovered_since_758"] = data.pop("prior_open_recovered")
    before = baseline.sets(k)[2]
    after = sets(k)[2]
    pending = {int(p,0) for p in prior["all_missing_pcs"]}
    old_sites = {a for a,_,_ in before} | pending
    graph = read(args.build/(k+".graph"))
    sites = set(graph["indirect_sites"])
    resolved = {a for a,_,_ in after}
    check(before<=after and old_sites<=sites and len(old_sites)==prior["sites"],"lost data")
    check(data["service_log_sha256"]==prior["service_log_sha256"],"startup digest")
    data.update(prior_open_recovered=len(pending & resolved),prior_still_open=len(pending-resolved),
                added_sites=len(sites-old_sites),added_open=len(sites-old_sites-resolved),
                added_pairs=len(after-before),added_pcs=list(map(hex,sorted(sites-old_sites))),
                retracted_pairs=len(before-after))
    check(len(sites-resolved)==data["prior_still_open"]+data["added_open"],"reconciliation")
    if k=="xbox":
        guarded = {int(a) for a in graph["guarded_imports"]}
        records = read(baseline.HERE/"imports/receipt.json")["imports"]
        check(guarded=={int(p,0) for p in records}, "kernel import set changed")
        check(guarded<=sites-resolved,"kernel entry counted as code")
        data["separate_import_sites"] = len(guarded)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command",required=True)
    sub.add_parser("merge").add_argument("out",type=Path)
    test = sub.add_parser("check")
    for name in ("fixtures","build","control","startup","late","out"):
        test.add_argument(name,type=Path)
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True,parents=True)
    if args.command=="merge":
        report.merge(args.out,sets)
        return
    prior, late = read(baseline.HERE/"checks.json"), read(args.late)
    checks = {}
    for k in corpus.FILES:
        checks[k] = r = compare_one(k,args,prior[k],late)
        print(k,r["covered_sites"],r["sites"],r["added_pairs"],r["service_exits"],flush=True)
    with (args.out/"sites.csv").open("w",newline="") as stream:
        ledger.records(args.fixtures,args.build,csv.writer(stream,lineterminator="\n"),
                       sets=sets,checks=checks)
    (args.out/"checks.json").write_text(json.dumps(checks,indent=2)+"\n")


if __name__=="__main__":
    main()
