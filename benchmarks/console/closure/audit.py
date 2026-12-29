"""Rebuild evidence sets and verify old and new code coverage independently."""
import argparse
from collections import Counter
from pathlib import Path
import json
import sys
import hashlib

HERE = Path(__file__).resolve().parent
BENCH = HERE.parent
sys.path.insert(0, str(BENCH/"gameplay"))
from merge import load, save
from verify import check, read, corpus, services, replay_targets


def feeds(k):
    if k == "xbox":
        return {name: HERE/name/"xbox.json"
                for name in ("controller","font","styles","jpeg","png","sdl","tables","objects")}
    inputs = {"ppc_ee": HERE/"ppc_ee/controlled"/(k+".json")}
    if k == "ps2":
        inputs["resample"] = HERE/"resample/ps2.json"
    return inputs


def sets(k):
    name = k + ".json"
    previous = load(BENCH/"gameplay/combined"/name,k)
    incoming = {n: load(f,k) for n,f in feeds(k).items()}
    return previous, incoming, previous.union(*incoming.values())


def build_manifests(out):
    out.mkdir(exist_ok=False)
    for k in corpus.FILES:
        _,_,merged = sets(k)
        save(out/(k+".json"),k,merged)


def verify(k, fixtures, build, replay, late, sets=sets):
    image = fixtures / corpus.FILES[k]
    check(hashlib.sha256(image.read_bytes()).hexdigest()==services.HASHES[k],k)
    old = read(BENCH/"gameplay/checks.json")[k]
    previous,incoming,merged = sets(k)
    baseline = set(int(v,0) for v in old["unobserved_sites"])
    previous_sites = {a for a,b,c in previous}
    check(not previous_sites & baseline, "overlapping sets")
    initial = baseline | previous_sites
    check(len(initial)==old["dynamic_sites"],"baseline")
    graph = read(build/(k+".graph"))
    module = build/(k+".mod")
    sites = set(graph["indirect_sites"])
    check(not graph["gaps"] and initial <= sites, "lost prior site or new gap")
    applied = {(int(a),b) for a,tt in graph["runtime_bindings"].items() for b in tt}
    check(applied=={(a,b) for a,b,_ in merged} and len(applied)==len(merged), "unapplied")
    with_target = {a for a,b in applied}
    check(with_target <= sites, "dynamic evidence promoted")
    check(late[k]["all_sites_tested"]==len(sites) and late[k]["failures"]==0 and
          late[k]["previously_unobserved_tested"]==len(baseline), "late lookup tests")
    dispatch = read(build/(k+".dispatch"))
    check(dispatch["sites"]==len(sites) and not dispatch["failures"], "dispatch")
    service = read(replay/"summary.json")[k]
    probes = load(replay/(k+".json"),k)
    check(probes <= merged and not service["uncompiled"], "unmapped service targets")
    check(service["roots"]==old["roots"],"denominator changed")
    check(len(probes)==service["entered_pairs"], "service count")
    # Distinguish real function exercises from branch, manager and table slices.
    routines = previous.union(*(v for n,v in incoming.items()
                                 if n in ("controller","font","styles","jpeg","png","sdl","renderer","archive","containers","hinting")))
    types = Counter(op for _,_,op in merged-previous)
    pending = sorted(sites-with_target)
    remaining = sorted(baseline-with_target)
    return dict(image=services.HASHES[k], prior_open=len(baseline),
                previously_open_with_targets=len(baseline & with_target),
                prior_open_remaining=len(remaining),
                original_missing_pcs=list(map(hex,remaining)),
                newly_discovered_sites=len(sites-initial),
                newly_discovered_without_target=len(sites-initial-with_target),
                all_missing_pcs=list(map(hex,pending)),
                pairs=len(merged), new_calls=types["call"], new_jumps=types["jump"],
                sites=len(sites), covered_sites=len(with_target),
                controlled_only_pairs=len(merged-routines),
                feeds={n:dict(sites=len({a for a,b,c in v}),pairs=len(v)) for n,v in incoming.items()},
                nodes=graph["instruction_nodes"], roots=service["roots"],
                service_exits=service["services"],service_pairs=len(probes),
                paired_operand_checks=replay_targets(k,image,module,graph,merged),
                dispatch_checks=dispatch["injected_transfers"],
                service_log_sha256=hashlib.sha256((replay/(k+".log")).read_bytes()).hexdigest())


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="command",required=True)
    sub.add_parser("merge").add_argument("out",type=Path)
    test=sub.add_parser("check")
    for name in ("fixtures","build","replay","late"):
        test.add_argument(name,type=Path)
    opts=parser.parse_args()
    if opts.command=="merge":
        build_manifests(opts.out)
    else:
        print(json.dumps({k:verify(k,opts.fixtures,opts.build,opts.replay,read(opts.late))
                          for k in corpus.FILES},indent=2))
