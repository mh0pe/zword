"""Reconcile the 278-site follow-up against all four branch receipts."""
import argparse
import csv
from io import StringIO
from pathlib import Path
from collections import Counter

from audit_sites import read, recount
from join import LIVE, PLATFORMS, require


PRIOR = {"0x11baf2", "0x1751d0", "0x1db7e0"}


def account(platform, root=LIVE):
    folder = root/platform
    summary = recount(platform, root)
    review = read(folder/"review.json")
    items = {r["site"]: r for r in review["sites"]
             if platform != "xbox" or r["site"] not in PRIOR}
    rows = {}

    def add(pc, outcome, basis, source, targets=()):
        require(pc in items and pc not in rows, f"{platform} duplicate or unexpected {pc}")
        r = items[pc]
        if targets:
            require(r["result"] == outcome and r["target"] in targets, pc)
        else:
            require(r["result"] in ("conditional", "caller") and "target" not in r, pc)
        rows[pc] = (platform, pc, outcome, basis, " ".join(targets), f"{platform}/{source}.json")

    def evidence(name, key="sha256"):
        doc = read(folder/(name+".json"))
        require(doc[key] == review["sha256"], f"{name} wrong image")
        return doc

    if platform == "ps2":
        result = evidence("certify", "elf")
        require(result["added_targets"] == 0 and
                result["graph"] == evidence("reach")["graph_sha256"], "PS2 graph")
        for pc, data in result["sites"].items():
            why = data["exclusion"]
            require("target" not in data, pc)
            if why == "no_api_entry":
                require(not data["entry_path"] and not result["boundaries"][data["api"]]["incoming"], pc)
            else:
                require(why in ("memory_context", "empty_sdk_slot") and
                        data["excluded_edge"] != data["successor"] and data["remaining_sites"] == 45, pc)
            add(pc, "excluded in release model", why, "certify")

    elif platform in ("gamecube", "wii"):
        groups = evidence("providers")
        narrow = {p: category for category, record in groups.items() if isinstance(record, dict)
                  for p in record.get("sites", [])}
        require(len(narrow) == (15 if platform == "gamecube" else 16), "PPC provider census")
        for r in evidence("registrations")["sites"]:
            pc, kind = r["site"], r["kind"]
            if kind in ("external", "physical"):
                add(pc, "loader" if kind == "external" else kind, kind, "registrations", [r["target"]])
            elif kind in ("empty-destructor-list", "constructor-end"):
                add(pc, "empty linker list", kind, "registrations")
            else:
                require(kind == "conditional" and "target" not in r, pc)
                if pc in narrow:
                    add(pc, "conditional", narrow[pc], "providers")
                else:
                    add(pc, "conditional", r["scope"], "registrations")
        require(narrow.keys() <= rows.keys(), "unmatched provider")
    else:
        for pc, r in evidence("imports")["sites"].items():
            add(pc, "kernel", r["service"], "imports", [r["target"]])
        v = evidence("vacant")
        profile = evidence("cold/media")
        require(not v["bindings"] and not v["exhaustive_gameplay"] and
                v["replay"]["transfer_digest"] == profile["ordered_transfers_sha256"] and
                v["replay"]["observations"] == 1+profile["generated_steps"], "Xbox replay")
        walks = evidence("roots")
        absent = set(walks["widened"]["absent"])
        require(len(absent) == 10 and absent <= v["sites"].keys() and
                absent <= set(walks["linked"]["absent"]) <= set(walks["entry"]["absent"]),
                "Xbox reachability drift")
        for pc, r in v["sites"].items():
            require("target" not in r and r["evidence"], pc)
            if pc in absent:
                add(pc, "excluded in release model", r["via"], "roots")
            else:
                add(pc, "conditional", r["via"], "vacant")
        methods = read(folder/"flush.json")
        life = evidence("lifetime")
        require(len(life["sites"]) == 38 and len(v["sites"]) == 92, "Xbox provider coverage")
        for pc, r in life["sites"].items():
            require("target" not in r and r["checks"] > 0, pc)
            if "path" in r:
                require(len(r["path"]) > 2 and pc not in r["path"], pc)
            else:
                require(r["outcomes"] == ["resident", "error unwind"], pc)
            if pc == "0xeb88e":
                add(pc, "in_image", "PNG writer", "flush", [x["target"] for x in methods])
            else:
                add(pc, "conditional", r["via"], "lifetime")
    require(rows.keys() == items.keys(), f"{platform} incomplete review")
    require(len(rows) == summary["without_image_target"] + (platform == "xbox"), "graph count")
    return [rows[k] for k in sorted(rows, key=lambda v: int(v, 0))]


def export(platforms=PLATFORMS, root=LIVE):
    result = StringIO()
    writer = csv.writer(result, lineterminator="\n")
    writer.writerow(["platform", "site", "outcome", "evidence type", "destinations", "receipt"])
    for platform in platforms:
        writer.writerows(account(platform, root))
    return result.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=(*PLATFORMS, "all"))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    selected = PLATFORMS if args.platform == "all" else (args.platform,)
    generated = export(selected)
    if args.check:
        with (LIVE/"resolution.csv").open(newline="") as file:
            expected = [r for r in csv.reader(file) if r[0] in selected]
        actual = list(csv.reader(StringIO(generated)))[1:]
        require(actual == expected, "stale resolution ledger")
        print(len(actual), dict(Counter(r[2] for r in actual)))
    else:
        print(generated, end="")
