"""Integrate conditional bindings and compare the expanded graph to the previous run."""
import argparse
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"next"))
import report
from profiles import original_digest
from report import audit, check, corpus, compare, ledger, load, read


def sets(k):
    previous, feeds, old = report.sets(k)
    groups = {"xbox": ["registers","memory","sdl","font","streams","variation","sfnt","optional"], "ps2": ["ps2"],
              "gamecube": ["nintendo","ppc_more"], "wii": ["nintendo","wii_extra","ppc_more"]}
    for group in groups[k]:
        feeds[group+"_bindings"] = load(HERE/group/(k+".json"),k)
    return previous, feeds, old.union(*feeds.values())


def compare_one(k, args, prior, late):
    data = report.compare_one(k,args,read(compare.HERE/"checks.json")[k],late,sets,original_digest)
    data["recovered_since_758"] = data.pop("prior_open_recovered")
    before = report.sets(k)[2]
    after = sets(k)[2]
    pending = {int(p,0) for p in prior["all_missing_pcs"]}
    old_sites = {a for a,_,_ in before} | pending
    graph = read(args.build/(k+".graph"))
    sites = set(graph["indirect_sites"])
    resolved = {a for a,_,_ in after}
    check(before<=after and old_sites<=sites and len(old_sites)==prior["sites"],"lost data")
    archived = original_digest(k, args.startup/(k+".log"))
    check(archived==prior["service_log_sha256"],"startup digest")
    if k == "xbox":
        data["prior_service_log_sha256"] = archived
        data["changed_root"] = "0xd7d40"
    data.update(prior_open_recovered=len(pending & resolved),prior_still_open=len(pending-resolved),
                added_sites=len(sites-old_sites),added_open=len(sites-old_sites-resolved),
                added_pairs=len(after-before),added_pcs=list(map(hex,sorted(sites-old_sites))),
                retracted_pairs=len(before-after))
    check(len(sites-resolved)==data["prior_still_open"]+data["added_open"],"reconciliation")
    if k=="xbox":
        guarded = {int(a) for a in graph["guarded_imports"]}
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
    prior, late = read(report.HERE/"checks.json"), read(args.late)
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
