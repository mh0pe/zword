"""Reconcile each platform with its prior graph and rerun all indirect transfers."""
import argparse
import hashlib
import json
from pathlib import Path

from combine import BENCH, HERE, join
import rebuild
import differential
from services import HASHES


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def compare(platform, fixtures, build):
    k = platform
    join.verify(k)
    root = HERE/k
    graph = json.loads((build/(k+".graph")).read_bytes())
    prior = json.loads((BENCH/"finish/checks.json").read_bytes())[k]
    before = rebuild.sets(k)[2]
    new = rebuild.load(root/(k+".json"),k) if (root/(k+".json")).exists() else set()
    edges = before|new
    unbound = {int(s,0) for s in prior["all_missing_pcs"]}
    old = {a for a,_,_ in before}|unbound
    sites = set(graph["indirect_sites"])
    bound = {a for a,_,_ in edges}
    check(old<=sites and not graph["gaps"],"lost site or instruction gap")
    check(sites-old=={a for a,_,_ in new}-old, "another unrecorded site was discovered")
    check(len(old)==prior["sites"] and not before&new,"unreconciled baseline")
    image = fixtures/rebuild.corpus.FILES[k]
    check(hashlib.sha256(image.read_bytes()).hexdigest()==HASHES[k],"wrong input")
    late = json.loads((BENCH/"finish/late.json").read_bytes())[k]
    comparisons = differential.oracle(k,image,graph,(build/(k+".mod")).resolve(),
                                        int(late["synthetic_return_address"],0),edges)
    check(hashlib.sha256(image.read_bytes()).hexdigest()==HASHES[k],"input changed")
    return dict(platform=k,sha256=HASHES[k],nodes=graph["instruction_nodes"],
                previous_bound=len(old)-len(unbound),added_sites=len(sites-old),
                previous_open_now_bound=len(unbound & bound),sites=len(sites),
                bound=len(bound),remaining=len(sites-bound),added_pairs=len(new),
                gaps=graph["gaps"],differential=comparisons)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform",choices=join.PLATFORMS)
    parser.add_argument("fixtures",type=Path)
    parser.add_argument("build",type=Path)
    print(json.dumps(compare(**vars(parser.parse_args())),indent=2))
