"""Reconcile per-run emulator evidence with the manifests for the compiler."""
import argparse
from collections import Counter
import csv
import hashlib
from pathlib import Path

from verify import HERE, check, corpus, pairs, read, services
from merge import load
from dolphin.verify_gc import verify as gc_steps

XBOX = HERE / "xbox"


def counted(path, names, separator=","):
    rows = Counter()
    with path.open() as f:
        for row in csv.DictReader(f, delimiter=separator):
            key = int(row["site"], 0), int(row["target"], 0), row["kind"]
            values = [int(row[s]) for s in names]
            check(key not in rows and min(values) >= 0, row)
            rows[key] = sum(values)
    return +rows


def xbox(image):
    sections = list(corpus.segments("xbox", image))
    capture = read(XBOX / "console/branches.json")
    check(capture["sha256"] == services.HASHES["xbox"], "Cxbx image")
    observed = set()
    for r in capture["observed"]:
        src, dst = int(r["site"], 0), int(r["target"], 0)
        opcode = next(buf[src-a:src-a+2] for a, buf in sections if a <= src <= a+len(buf)-2)
        check(opcode.hex() == r["opcode"] and
              (r["kind"], opcode.hex(), r["stack_delta"]) in
              {("call", "ffd0", -4), ("jump", "ffe0", 0)}, r)
        observed.add((src, dst, r["kind"]))
    check(observed == load(XBOX / "cxbx.json", "xbox"), "Cxbx")
    physics = read(HERE / "physics/physics.json")
    check(physics["xbe_sha256"] == services.HASHES["xbox"], "Unicorn image")
    simulation = set()
    for run in physics["runs"]:
        for e in run["step_transfers"] + run["setup_transfers"]:
            check(e["count"] > 0, e)
            simulation.add((e["site"], e["target"], e["kind"]))
    check(simulation == pairs(HERE / "physics", "xbox"), "physics traces")
    return observed | simulation | load(XBOX / "cpu.json", "xbox")


def main(fixtures):
    images = {k: fixtures / path for k, path in corpus.FILES.items()}
    for k, image in images.items():
        check(hashlib.sha256(image.read_bytes()).hexdigest() == services.HASHES[k], k)
    gc = HERE / "dolphin"
    combined = set()
    for run in ("stock", "normal", "gamecube"):
        steps, path = gc / (run + ".steps"), gc / (run + ".json")
        result = gc_steps(images["gamecube"], steps, path)
        check(not result["rejects"], result)
        combined |= load(path, "gamecube")
    wii = counted(HERE / "wii-visits.csv", [f"run{i}" for i in range(1, 7)])
    ps2 = counted(HERE / "play/observations.tsv", ["input"], "\t")
    check(sum(ps2.values()) == read(HERE / "play/evidence.json")["input"]["trace"]["branches"],
          "PS2 movement count")
    sets = dict(gamecube=combined, wii=set(wii), ps2=set(ps2), xbox=xbox(images["xbox"]))
    for k, observed in sets.items():
        check(observed == pairs(HERE / "observed", k), k)
        print(k, len(observed), "distinct observed pairs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", type=Path)
    main(parser.parse_args().fixtures)
