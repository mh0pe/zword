"""Give every open PC a disposition without inferring a guest target."""
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def read(path):
    return json.loads((HERE / path).read_bytes())


def index():
    evidence = {}

    def add(k, pc, reason, detail, path):
        key = k, hex(int(pc, 16)) if isinstance(pc, str) else hex(pc)
        if key in evidence or not (HERE / path).is_file():
            raise ValueError((key, path))
        evidence[key] = (reason, detail, path)

    path = "imports/receipt.json"
    for pc, r in read(path)["imports"].items():
        add("xbox", pc, "kernel", r["service"], path)
    path = "sdl/video.json"
    for pc, r in read(path)["sites"].items():
        if r["result"] in ("skipped", "empty-slot"):
            add("xbox", pc, "empty_device_method", r["object"] + " " + r["slot"], path)
    for path in ("optional/empty.json", "memory/empty.json"):
        for pc, r in read(path).items():
            if int(r["next_pc"], 0) == int(pc, 0) or r.get("value", 0) != 0:
                raise ValueError(pc)
            add("xbox", pc, "guard_skipped", r["source"] + " " + r["slot"], path)
    path = "font/empty.json"
    for pc, r in read(path).items():
        if r["value"] != 0:
            raise ValueError(pc)
        add("xbox", pc, "empty_font_method", r["source"], path)
    add("xbox", 0x1837c7, "empty_font_method", "four metrics destructor slots", "memory/memory.py")
    path = "ps2/audit.json"
    for pc, r in read(path)["sites"].items():
        add("ps2", pc, r["classification"], r.get("function", ""), path)
    path = "boot.json"
    for k, r in read(path).items():
        add(k, r["site"], "physical", r["physical"], path)
    path = "../gaps/ppc/evidence.json"
    for k, records in read(path).items():
        for r in records["excluded"]:
            add(k, r["site"], r["type"], hex(r["target"]) if "target" in r else "", path)
    path = "wii_extra/wii-checks.json"
    cases = {}
    for r in read(path)["skips"]:
        cases.setdefault(r["site"], []).append(r["case"])
    for pc, details in cases.items():
        add("wii", pc, "guard_skipped", " / ".join(details), path)
    return evidence


def write(stream):
    out = csv.writer(stream, lineterminator="\n")
    out.writerow(["platform", "site", "instruction", "operand", "disposition", "detail", "evidence"])
    evidence = index()
    with (HERE / "sites.csv").open(newline="") as f:
        for r in csv.DictReader(f):
            if r["recorded_targets"]:
                continue
            key = r["platform"], r["site"]
            note = evidence.get(key, ("unverified", "", ""))
            out.writerow([*key, r["instruction"], r["live_operand"], *note])


if __name__ == "__main__":
    write(sys.stdout)
