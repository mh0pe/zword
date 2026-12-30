"""Reconcile every unresolved instruction against probe results."""
from collections import defaultdict
import csv
import json
from os.path import normpath
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "bindings"


def rows(file):
    with file.open(newline="") as stream:
        yield from csv.DictReader(stream)


def index():
    notes = {}
    for row in rows(PRIOR/"remaining.csv"):
        if row["disposition"] != "unverified":
            notes[row["platform"], row["site"]] = (
                row["disposition"], row["detail"], normpath("../bindings/" + row["evidence"]))

    def add(key, result, detail, path):
        if key in notes:
            raise ValueError(("duplicate site",key))
        notes[key] = result, detail, path

    for group in ("high","low"):
        path = group + "/empty.json"
        for pc, record in json.loads((HERE/path).read_bytes()).items():
            if record["value"] or record["next_pc"] == pc or record["checks"] < 1:
                raise ValueError((group,pc))
            add(("xbox",pc), "guard_skipped", record["source"], path)

    for platform in ("gamecube","wii"):
        path = f"ppc/{platform}-checks.json"
        groups = defaultdict(set)
        for trial in json.loads((HERE/path).read_bytes())["skips"]:
            if trial["steps"] < 1 or trial["site"] == trial["next_pc"]:
                raise ValueError(trial)
            groups[trial["site"]].add(trial["case"])
        for pc, cases in groups.items():
            assumed = all(c.startswith("empty scratch") for c in cases)
            add((platform,pc), "scratch_only" if assumed else "guard_skipped",
                " / ".join(sorted(cases)), path)
    return notes


def write(stream):
    writer = csv.writer(stream,lineterminator="\n")
    writer.writerow(["platform","site","instruction","operand","disposition","detail","evidence"])
    notes = index()
    for row in rows(HERE/"sites.csv"):
        if row["recorded_targets"]:
            continue
        key = row["platform"], row["site"]
        note = notes.pop(key, ("unverified","",""))
        if note[2] and not (HERE/note[2]).is_file():
            raise FileNotFoundError(note[2])
        writer.writerow([*key,row["instruction"],row["live_operand"],*note])
    if notes:
        raise ValueError(("not open", notes.keys()))


if __name__ == "__main__":
    write(sys.stdout)
