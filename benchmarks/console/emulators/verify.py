"""Reconcile emulator traces with the service-only census and rebuilt C modules."""
import argparse
import csv
import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLATFORMS = ("gamecube", "wii", "ps2", "xbox")


def read(path):
    return json.loads(path.read_text())


def require(valid, message):
    if not valid:
        raise ValueError(message)


def edges(path, platform, digest):
    m = read(path)
    require((m["version"], m["platform"], m["sha256"]) == (1, platform, digest), str(path))
    rows = {(r["site"], r["target"], r["kind"]) for r in m["edges"]}
    require(len(rows) == len(m["edges"]) == len({(a, b) for a, b, _ in rows}),
            f"{path} contains duplicate or conflicting transfers")
    require(all(c in ("call", "jump") and a > 0 and b > 0 for a, b, c in rows), str(path))
    return rows


def nodes(path):
    data = (path / "nodes.bin").read_bytes()
    result = {pc for pc, in struct.iter_unpack("<I", data)}
    require(len(result) * 4 == len(data), f"{path} contains duplicate PCs")
    return result


def verify(corpus, replay, previous):
    recorded = {k: {} for k in PLATFORMS}
    with (HERE / "observations.csv").open(newline="") as f:
        for r in csv.DictReader(f):
            pairs = recorded[r["platform"]]
            pair = (int(r["site"], 0), int(r["target"], 0), r["kind"])
            require(pair not in pairs and int(r["observations"]) > 0, str(pair))
            pairs[pair] = (int(r["observations"]), int(r["new_pair"]))
    prior = HERE.parent / "runtime"
    result = {}
    for k, counts in recorded.items():
        name = k + ".json"
        digest = read(prior / name)["sha256"]
        old = edges(prior / name, k, digest)
        seen = edges(HERE / "observed" / name, k, digest)
        union = edges(HERE / "combined" / name, k, digest)
        require(seen == counts.keys() and union == old | seen, f"{k} inconsistent union")
        require(all(fresh == int(e not in old) for e, (_, fresh) in counts.items()), k)
        sites = {a for a, b, c in seen}
        old_sites = {a for a, b, c in old}
        row = dict(events=sum(n for n, _ in counts.values()), pairs=len(seen),
                   calls=sum(c == "call" for a, b, c in seen),
                   new_calls=sum(c == "call" for a, b, c in seen - old),
                   new_pairs=len(seen - old), sites=len(sites), new_sites=len(sites - old_sites),
                   combined_pairs=len(union), combined_sites=len(sites | old_sites))
        result[k] = row
        if corpus is None:
            continue
        graph = read(corpus / (k + ".graph"))
        dispatch = read(corpus / (k + ".dispatch"))
        pcs = nodes(corpus / (k + ".mod"))
        applied = {(int(a), b) for a, targets in graph["runtime_bindings"].items() for b in targets}
        require(applied == {(a, b) for a, b, c in union}, f"{k} missing or extra bindings")
        require(all(a in pcs and b in pcs for a, b in applied), f"{k} uncompiled transfers")
        require(not graph["gaps"] and len(pcs) == graph["instruction_nodes"], f"{k} translation")
        require(sites | old_sites <= set(graph["indirect_sites"]), f"{k} non-dynamic site")
        require(dispatch["failures"] == 0 and dispatch["sites"] == len(graph["indirect_sites"]),
                f"{k} dispatch")
        row.update(nodes=len(pcs), dynamic_sites=dispatch["sites"],
                   dispatch_checks=dispatch["injected_transfers"], failures=dispatch["failures"])
        if previous is not None:
            old_pcs = nodes(previous / (k + ".mod"))
            require(old_pcs <= pcs, f"{k} lost PCs")
            row.update(additional_nodes=len(pcs - old_pcs),
                       new_destinations=len({b for a, b, c in seen} - old_pcs))
        if replay is None:
            continue
        before = read(prior / "summary.json")[k]
        after = read(replay / "summary.json")[k]
        require(edges(replay / name, k, digest) == old, f"{k} service pairs changed")
        require(not after["new_pairs"] and after["stale_pairs"] == len(seen - old)
                and after["entered_pairs"] == len(old) and not after["uncompiled"],
                f"{k} unexplained replay differences")
        for key in ("roots", "services", "baseline", "transitions"):
            require(before[key] == after[key], f"{k} changed {key}")
        row.update(roots=after["roots"], returns=after["services"]["0"],
                   log_sha256=hashlib.sha256((replay / (k + ".log")).read_bytes()).hexdigest())
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path, nargs="?")
    parser.add_argument("replay", type=Path, nargs="?")
    parser.add_argument("--previous", type=Path, help="prior service-only corpus")
    args = parser.parse_args()
    print(json.dumps(verify(args.corpus, args.replay, args.previous), indent=2))
