"""Verify every recorded destination, all discovered sites and both entry profiles."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "closure"))
import audit
import differential
import ledger
from audit import check, corpus, load, read, save, services


def sets(k):
    previous, incoming, _ = audit.sets(k)
    groups = {"gamecube": ["ppc"], "wii": ["ppc"], "ps2": [],
              "xbox": ["renderer", "archive", "containers", "hinting"]}
    for name in groups[k]:
        incoming[name] = load(HERE/name/(k+".json"), k)
    return previous, incoming, previous.union(*incoming.values())


def entries(folder, kind):
    data = {}
    for (entry, init, _, _), _, events, (rc, pc) in services.cases(folder/(kind+".log")):
        if init:
            continue
        check(entry not in data, "duplicate root")
        last = next((fields[1] for op, fields in reversed(events) if op == "S"), "")
        data[entry] = (rc, pc, last)
    return data


def compare(k, fixtures, build, control, startup, late, out):
    old = read(audit.HERE/"checks.json")[k]
    data = audit.verify(k, fixtures, build, startup, late, sets=sets)
    check(old["service_log_sha256"] == hashlib.sha256((control/(k+".log")).read_bytes()).hexdigest(),
          "previous service logs changed")
    _, _, original = audit.sets(k)
    _, _, merged = sets(k)
    sites = {a for a, b, op in merged}
    closed = {int(pc, 0) for pc in old["all_missing_pcs"]} & sites
    graph = read(build/(k+".graph"))
    prior_sites = {a for a,b,op in original} | {int(pc, 0) for pc in old["all_missing_pcs"]}
    check(len(prior_sites) == old["sites"] and prior_sites <= set(graph["indirect_sites"]),
          "missing prior site")
    check(original <= merged, "removed observations")
    data.update(prior_ledger_recovered=len(closed), prior_ledger_open=len(prior_sites-sites),
                added_pairs=len(merged-original), added_sites=data["sites"]-len(prior_sites))
    data["differential"] = differential.oracle(
        k, fixtures/corpus.FILES[k], graph, (build/(k+".mod")).resolve(),
        int(late[k]["synthetic_return_address"], 0), merged)
    a, b = entries(control,k), entries(startup,k)
    check(a.keys() == b.keys() and len(b) == data["roots"], "entry cohort changed")
    check(all(b[e][0] == 0 for e in a if a[e][0] == 0), "lost a normal return")
    check(Counter(str(row[0]) for row in b.values()) == Counter(data["service_exits"]),
          "entry outcomes do not reconcile")
    data["transitions"] = dict(sorted(Counter(f"{a[e][0]}->{b[e][0]}" for e in a).items()))
    for entry, (rc, stop, service) in sorted(b.items()):
        before, pc, _ = a[entry]
        if rc or before:
            out.writerow([k, hex(entry), before, hex(pc), rc, hex(stop), service])
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="command", required=True)
    cmd.add_parser("merge").add_argument("out", type=Path)
    test = cmd.add_parser("check")
    for name in ("fixtures","build","control","startup","late","out"):
        test.add_argument(name, type=Path)
    opts = parser.parse_args()
    opts.out.mkdir(parents=True, exist_ok=True)
    if opts.command == "merge":
        for k in corpus.FILES:
            save(opts.out/(k+".json"), k, sets(k)[2])
        return
    checks = {}
    with (opts.out/"entries.csv").open("w", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["platform","root","control_rc","control_pc","startup_rc",
                         "startup_pc","last_service_seen"])
        for k in corpus.FILES:
            checks[k] = compare(k, opts.fixtures, opts.build, opts.control, opts.startup,
                                read(opts.late), writer)
            print(k, checks[k]["covered_sites"], checks[k]["sites"], flush=True)
    with (opts.out/"sites.csv").open("w", newline="") as stream:
        ledger.records(opts.fixtures, opts.build, csv.writer(stream, lineterminator="\n"),
                       sets=sets, checks=checks)
    (opts.out/"checks.json").write_text(json.dumps(checks, indent=2)+"\n")


if __name__ == "__main__":
    main()
