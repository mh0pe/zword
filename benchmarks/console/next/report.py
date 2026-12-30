"""Regenerate manifests and check new code against the frozen entry cohort."""
import argparse
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"gaps"))
import compare
from compare import audit, check, corpus, differential, ledger, load, read, save


# Play! originally identified identical EE instruction tails by bytes alone.
# Their callers materialize different values in t0. See ps2/README.md.
WRONG = (0x100190,0x135d98,"call")
CORRECT = {(0x100190,0x126ec0,"call"),(0x1001a8,0x135d98,"call")}


def sets(k):
    previous, feeds, _ = compare.sets(k)
    if k == "xbox":
        for group in ("tables", "spill", "dec", "registered", "vorbis", "blit"):
            feeds["next_" + group] = load(HERE/"xbox"/group/"xbox.json", k)
    elif k in ("gamecube","wii"):
        feeds["codec_slots"]=load(HERE/"nintendo/codec"/(k+".json"),k)
        feeds["codec_followup"]=load(HERE/"nintendo/follow"/(k+".json"),k)
    if k=="wii":
        feeds["dolphin"] = load(HERE/"nintendo/wii.json",k)
        feeds["wii_slots"] = load(HERE/"nintendo/registered.json",k)
        feeds["temporary"] = load(HERE/"nintendo/temporary.json",k)
    elif k=="ps2":
        check(WRONG in previous,"missing legacy pair")
        previous.remove(WRONG)
        new_trace = read(HERE/"ps2/evidence.json")
        check(new_trace["elf_sha256"] == audit.services.HASHES[k], "PS2 evidence release")
        corrected = {(int(a,16),int(t,16)) for mode in ("idle","attack")
                     for a,t in new_trace[mode]["pc_specific_only"]}
        feeds["play_corrected"] = {r for r in previous.union(*feeds.values()) if r[:2] in corrected}
        check(len(feeds["play_corrected"])==len(corrected)==4,"PS2 evidence mismatch")
    return previous, feeds, previous.union(*feeds.values())


def merge(dest, sets=sets):
    roots = read(HERE.parent/"runtime/supplemental.json")
    for k in corpus.FILES:
        save(dest/(k+".json"), k, sets(k)[2])
    roots["xbox"] = sorted(set(roots["xbox"]) | {0x1db260, 0x1db280})
    (dest/"supplemental.json").write_text(json.dumps(roots,indent=2)+"\n")


def compare_one(k, args, prior, late, sets=sets, profile_digest=None):
    data = audit.verify(k, args.fixtures, args.build, args.startup, late, sets=sets)
    graph = read(args.build/(k+".graph"))
    before = compare.sets(k)[2]
    previous, feeds, after = sets(k)
    # The historic verifier predates the independent Dolphin observations
    # and the corrected Play! run. Exclude both from slice-only evidence.
    if k in ("ps2","wii"):
        live = feeds["play_corrected" if k=="ps2" else "dolphin"]
        data["controlled_only_pairs"] -= len(live-previous)
        check(data["controlled_only_pairs"]>=0,"negative slice count")
    old_sites = {a for a,_,_ in before}
    old_pending = {int(a,0) for a in prior["all_missing_pcs"]}
    sites = {a for a,_,_ in after}
    census = set(graph["indirect_sites"])
    fresh = census - old_sites - old_pending
    removed = before-after
    check(removed==({WRONG} if k=="ps2" else set()),"unexpected pair removal")
    check(old_sites <= sites and old_sites | old_pending <= census, "lost site")
    if k=="ps2":
        probes=load(args.startup/"ps2.json","ps2")
        check(CORRECT <= probes and not removed & probes, "startup caller identity")
    data["retracted_pairs"]=len(removed)
    check(len(old_sites | old_pending) == prior["sites"], "previous denominator")
    def digest(folder):
        path = folder/(k+".log")
        if profile_digest is not None:
            return profile_digest(k, path)
        return audit.hashlib.sha256(path.read_bytes()).hexdigest()
    check(digest(args.startup) == prior["service_log_sha256"], "startup behavior changed")
    base_digest = digest(args.control)
    check(base_digest==read(audit.HERE/"checks.json")[k]["service_log_sha256"],"control changed")
    control = compare.entries(args.control,k)
    startup = compare.entries(args.startup,k)
    check(control.keys()==startup.keys() and len(control)==data["roots"], "entry cohort")
    check(all(not startup[pc][0] for pc,v in control.items() if not v[0]), "lost return")
    data.update(prior_open_recovered=len(old_pending & sites), prior_still_open=len(old_pending-sites),
                added_sites=len(fresh), added_open=len(fresh-sites), added_pairs=len(after-before))
    if k=="xbox":
        imports = read(HERE/"xbox/tables/imports.json")
        check(len(imports)==13,"unexpected imports")
        for pc, record in imports.items():
            a = int(pc,0)
            entry = graph["guarded_imports"][str(a)]
            check(entry == [int(record[key],0) for key in ("load","slot","target")] + [record["service"]]
                  and a in census-sites, "external ordinal")
        data["separate_import_sites"] = len(imports)
    data["differential"] = differential.oracle(
        k, args.fixtures/corpus.FILES[k], graph, (args.build/(k+".mod")).resolve(),
        int(late[k]["synthetic_return_address"],0), after)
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
        merge(args.out)
        return
    prior, late = read(compare.HERE/"checks.json"), read(args.late)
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
