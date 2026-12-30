"""Reconcile evidence membership for the 177 conditional sites in resolution.csv.

Run in a combined checkout. This validates coverage only. No outcome is inferred
from an empty trace, and overlapping Nintendo receipts count once per site.
"""
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path

LIVE = Path(__file__).resolve().parent
IMAGES = {
    "gamecube": "ea9d0577523c1b476bcd3be98dcb4e1612c5d689e7617ecd27cd69cc042c2e30",
    "wii": "c1787aa5410f0a66d03bd2eee3e20375d4eb5d755267ec05ebc97d5a18d8c57b",
    "xbox": "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47",
}
COHORT = "b1d12f4e73be8e14bd25dd675cbc3e6daef23157e9b27f1c47a1835a92eac8b4"
XBOX = {"xbox/vacant.json": "release_sdl.json", "xbox/lifetime.json": "codec_proof.json"}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate key {key}")
        result[key] = value
    return result


def pending(rows):
    ledger = unique(((r["platform"], r["site"]), r) for r in rows)
    require(len(ledger) == 278, "wrong baseline size")
    items = {k: r for k, r in ledger.items() if r["outcome"] == "conditional"}
    identity = sorted(f"{p} {s} {r['receipt']}" for (p, s), r in items.items())
    require(len(items) == 177 and sha256("\n".join(identity).encode()).hexdigest() == COHORT,
            "changed conditional site set or receipt assignment")
    return items


def reconcile(items, read):
    index = {}
    expected = {}
    for (platform, pc), row in items.items():
        names = ((XBOX[row["receipt"]],) if platform == "xbox" else ("flow.json", "extended.json"))
        keys = tuple(f"{platform}/{name}" for name in names)
        index[platform, pc] = keys
        for key in keys:
            expected.setdefault(key, set()).add(pc)
    docs = {}
    for name, sites in expected.items():
        platform, filename = name.split("/")
        doc = docs[name] = read(name)
        require(doc.get("sha256") == IMAGES[platform] and doc.get("platform", platform) == platform,
                f"{name} wrong release")
        rows = doc.get("sites")
        require(isinstance(rows, dict) and all(isinstance(r, dict) and r for r in rows.values()),
                f"{name} invalid sites")
        require(sites == rows.keys(),
                f"{name} missing {sorted(sites - rows.keys())}, unexpected {sorted(rows.keys() - sites)}")
        if platform == "xbox":
            for pc, info in rows.items():
                require(info.get("via") == items[platform, pc]["evidence type"], f"{name} {pc} owner")
        elif filename == "flow.json":
            require(doc.get("count") == len(sites), f"{name} count")
    for (platform, pc), keys in index.items():
        if platform != "xbox":
            flow, trace = (docs[k]["sites"][pc].get("guards") for k in keys)
            require(isinstance(flow, dict) and flow and isinstance(trace, dict) and
                    trace.keys() == flow.keys(), f"{platform} {pc} guard mismatch")
    return index


def check(root=LIVE):
    with (root/"resolution.csv").open(newline="") as stream:
        items = pending(csv.DictReader(stream))
    return reconcile(items, lambda name: json.loads((root/name).read_bytes(), object_pairs_hook=unique))


if __name__ == "__main__":
    index = check()
    print(len(index), "unique conditional sites", dict(Counter(p for p, pc in index)))
