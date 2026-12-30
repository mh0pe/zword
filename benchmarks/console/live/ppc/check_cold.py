"""Check a stored Nintendo cold-run report or compare two independent runs."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

LIVE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LIVE))
from join import require, verify as join


def load(path):
    return json.loads(path.read_bytes())


def check_cold(platform, report, root=LIVE):
    folder = root/platform
    gc = platform == "gamecube"
    count = 31 if gc else 39
    reference = load(root.parent/"finish"/"ppc"/(platform+"-play.json"))
    checks = load(folder/"checks.json")
    manifest = load(folder/(platform+".json"))
    paths = load(folder/"paths.json")
    graph = load(folder/"graph.json")
    ledger = join(platform, root)["totals"]
    require(ledger["sites"] == count and ledger["physical"] == 1, "review")
    require(ledger["additional_sites"] == 3 and len(manifest["edges"]) == 10, "new jumps")
    require(report["platform"] == platform, "wrong platform")
    image = report["original_sha256" if gc else "sha256"]
    require(image == reference["original_sha256"] == checks["sha256"] == manifest["sha256"]
            == paths["sha256"] == graph["sha256"], "wrong DOL")
    require(report["entry_pc" if gc else "entry"] == ("0x80003100" if gc else "0x80004000"), "entry")
    require(report["physical_steps"] == (53 if gc else 76), "real mode")
    require(report["guest_steps" if gc else "steps"] > reference["guest_steps"], "startup absent")
    require(report["presentations"] == reference["presentations"] == 38, "frame count")
    require(report["changes"] == reference["changes"], "gameplay mismatch")
    require(report["branch_order_sha256"] == reference["branch_order_sha256"], "switch order")
    require(report["branch_order_verified" if gc else "verified_branches"] ==
            reference["branch_order_verified"] == 87, "switch count")
    require(report["unique_xfb_images" if gc else "distinct_pixels"] > 2, "static display")
    for key in ("cells_sha256", "pixels_sha256", "module_sha256", "sequence_sha256"):
        require(re.fullmatch("[a-f0-9]{64}", report[key]), key)
    stored = load(folder/"cold.json")
    for field in ("cells_sha256", "pixels_sha256", "sequence_sha256"):
        require(report[field] == stored[field], "cold regression in " + field)
    transfers = Counter()
    for row in report["transfers"]:
        key = (int(row["site"],0), int(row["target"],0), row["link"])
        require(key not in transfers and row["count"] > 0, "invalid transfer counts")
        transfers[key] = row["count"]
    for edge in manifest["edges"]:
        require(edge["kind"]=="jump" and transfers[edge["site"],edge["target"],False], "missing jump")
    switches = load(folder/"switches.json")
    cases = {(int(row["site"],16),int(value,16))
             for row in switches["tables"] for value in row["targets"]}
    require(switches["sha256"]==image and switches["platform"]==platform
            and len(cases)==switches["selectors"]==switches["checked_pairs"]==43,
            "incomplete switch checks")
    require(all((e["site"],e["target"]) in cases for e in manifest["edges"]),
            "unverified table target")
    physical = ((0x8000a42c,0xa430),(0xa500,0x8000a808)) if gc else (
                (0x8000c92c,0xc930),(0xca5c,0x8000cd74))
    require(all(transfers[a,b,False] == 1 for a,b in physical), "physical transition")
    for rows in (paths["sites"], report["former_sites"]):
        require(len(rows) == count and [s["site"] for s in rows] ==
                [s["site"] for s in checks["sites"]], "missing or reordered site")
    guards = 0
    for prior, controlled, live in zip(checks["sites"], paths["sites"], report["former_sites"]):
        kind = prior["kind"]
        require(kind == controlled["test"] == live["kind"], "classification")
        if kind in ("physical","external"):
            require(controlled["transfers"] == {prior["target"]:1}, "controlled destination")
        else:
            require(not controlled["transfers"], "controlled callback changed")
        hits = {hex(b):v for (a,b,_),v in transfers.items() if a==int(prior["site"],0)}
        require(live["transfers"]==hits and live["visits"]==sum(hits.values()), "visit mismatch")
        require(bool(hits)==(kind=="physical"), "unreviewed live branch")
        require(set(live["guard_visits"]) == set(prior.get("guards", [])), "missing guard")
        guards += any(live["guard_visits"].values())
    require(not graph["gaps"] and graph["remaining"] == count, "graph")
    require(graph["added_pairs"] == len(manifest["edges"]) and graph["added_sites"] == 0,
            "new pairs must retain their site identities")
    return {"platform":platform, "presentations":report["presentations"],
            "previous_sites":count, "guarded_sites_seen":guards,
            "new_jump_pairs":len(manifest["edges"]), "verified_steps":paths["verified_steps"]}


def compare(first, second):
    require({first["platform"],second["platform"]} == {"gamecube","wii"}, "two distinct platforms")
    for key in ("pixels_sha256","cells_sha256","changes","presentations"):
        require(first[key]==second[key], "cross-platform mismatch in "+key)


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform",choices=("gamecube","wii","both"))
    parser.add_argument("--report",type=Path,help="fresh report for a single platform")
    args=parser.parse_args()
    kinds=["gamecube","wii"] if args.platform=="both" else [args.platform]
    if len(kinds)==2 and args.report:
        parser.error("--report needs a single platform")
    reports=[]
    for k in kinds:
        report=load(args.report or LIVE/k/"cold.json")
        print(json.dumps(check_cold(k,report)))
        reports.append(report)
    if len(reports)==2:
        compare(*reports)
        print("Identical cell and framebuffer sequences")
