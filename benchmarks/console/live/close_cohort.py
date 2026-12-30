"""Render model-scoped exclusions. No observation or target is synthesized.

The platform checkers establish the proofs from release inputs. This offline
join checks their structure and freezes the reviewed seven JSON receipts.
"""
import argparse
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path

from check_cohort import IMAGES, LIVE, check, require, unique

RECEIPTS = "a6474d0b83a1251ea86d09f466e5eb48acdb596231a25530620e55c622311239"
WIDE_ABSENT = {"0x800263d4", "0x80026410", "0x800264ac", "0x80026874", "0x80029538"}
JPEG = {"0x127e2f", "0x127e66", "0x127faf", "0x127fe6"}
JUMP = {"0x127faf", "0x127fe6"}
INVARIANTS = {
    "0xf9c3d": ("no current GL window", "Requires a live window and no external GL state writer."),
    "0x101e76": ("relative mode equals emulation", "Requires serialized Boolean mode changes."),
    "0x147b76": ("empty timer lists", "Requires the initialized queue and no outside enqueue."),
}
OWNER_RULES = {
    "audio-setup": "Assumes the cleared audio object and standard initialization.",
    "sda": "Assumes the disc field at r13+0x208 remains zero.",
    "listener-table": "Assumes empty listener tables and the recognized registration forms.",
    "exit-list": "Assumes separate thread context and C library storage.",
    "ipc-request": "Assumes request ownership without an asynchronous writer.",
    "png-abi": "Assumes null hooks from the application and separate metadata objects.",
}
EXPECTED = {
    ("gamecube", "owner and guard"): 20, ("gamecube", "no synchronous path"): 4,
    ("wii", "owner and guard"): 18, ("wii", "no synchronous path"): 16,
    ("xbox", "zero slot"): 79, ("xbox", "state invariant"): 3,
    ("xbox", "codec guard"): 33, ("xbox", "JPEG fatal exit"): 4,
}


def inputs(root):
    index = check(root)
    names = {path for paths in index.values() for path in paths} | {"xbox/sdl_paths.json"}
    docs = {n: json.loads((root/n).read_bytes(), object_pairs_hook=unique) for n in names}
    with (root/"resolution.csv").open(newline="") as stream:
        old = {(r["platform"], r["site"]): r for r in csv.DictReader(stream)}
    return index, old, docs


def nintendo(platform, pc, row, trace, fallback):
    require(trace["executions"] == 0 and row["guards"].keys() == trace["guards"].keys(), pc)
    bypass = "0x80028160" if (platform, pc) == ("wii", "0x80027cf8") else None
    require(row["bypass"] == bypass, f"{pc} wider bypass")
    absent = platform == "wii" and pc in WIDE_ABSENT
    require(row["wide"] is (not absent), f"{pc} wider reachability")
    if row["model"] == "no-sync-path":
        require(row["sync"] is False and row["operand"] is None, f"{pc} synchronous path")
        caveat = "The wider graph admits a path."
        if absent:
            caveat = "Also absent with wider literal roots. Computed entries remain outside scope."
        elif bypass:
            caveat = f"Wider entry {bypass} bypasses the guard."
        elif row["original"]:
            caveat = "Restoring original guest services admits a path."
        return ("synchronous cold host", "no synchronous path", row["producer"] or fallback,
                "Absent with both direct branch outcomes enabled.", caveat)
    require(row["model"] == "producer-cut" and row["sync"] is True and row["producer"]
            and not bypass and len(row["guards"]) == 1, f"{pc} owner proof")
    guard, = row["guards"]
    op = row["operand"]
    require(op and op["skip"] == row["guards"][guard][0], f"{pc} guard branch")
    caveat = OWNER_RULES[row["producer"]]
    if op["alternate_entries"]:
        caveat += " Alternate PNG size path preserves null r0."
    return ("cold host with audited owners", "owner and guard", row["producer"],
            f"Zero in r{op['register']} takes {guard} to {op['skip']}. No wider bypass.", caveat)


def sdl(pc, producer, path):
    require(producer["exclusion"] == "linked registration model" and path["reads"] and
            path["blocked"] and path["reverse_nodes"] > 0, f"{pc} SDL path")
    invariant, caveat = INVARIANTS.get(pc, ("zero", "Assumes linked owners and no outside registrations."))
    require(path["invariant"] == invariant, f"{pc} SDL invariant")
    if pc == "0xf9c3d":
        require(path["writer"]["blocked"] == [pc], "GL first call")
    if pc == "0x147b76":
        require(len(path["writers"]) == 4 and path["writers"]["0x147bb9"]["blocked"] == [pc],
                "timer first call")
    if pc == "0x101e76":
        require(path["transitions"] == [[[i, i], j, [j, j]] for i in (0, 1) for j in (0, 1)],
                "mouse transitions")
    condition = invariant[0].upper() + invariant[1:]
    basis = (f"{condition} at {', '.join(path['reads'])}. "
             f"Path blocked at {', '.join(path['blocked'])}.")
    return ("linked registrations and entries", "zero slot" if invariant == "zero" else "state invariant",
            producer["via"], basis, caveat)


def codec(pc, row):
    require(row["predecessor_count"] > 0 and row["alternate_entries"] == [] and
            len(row["removed"]) == (2 if pc in JPEG else 1), f"{pc} codec predecessor proof")
    edges = " and ".join(f"{a} to {b}" for a, b in row["removed"])
    caveat = "Assumes ordinary library ownership and the linked provider set."
    if row["via"].startswith(("FT ", "PS ")):
        caveat = "Assumes the linked font modules and no caller-supplied records or finalizers."
    elif row["via"].startswith("PNG"):
        caveat = "Assumes the linked PNG wrappers and no direct writes to private fields."
    elif pc in JPEG:
        caveat = "Requires nonlocal error exit through 0x16630."
    if pc in JUMP:
        caveat += " Treats 0x1cc64c as a relative jump. A root at 0x1278e9 bypasses the guard."
    return ("linked codec APIs", "JPEG fatal exit" if pc in JPEG else "codec guard",
            row["via"], f"No alternate entry after excluding {edges}.", caveat)


def render(index, old, docs):
    paths = docs["xbox/sdl_paths.json"]
    require(paths["sha256"] == IMAGES["xbox"] and paths["scope"] == "linked registration and entry model"
            and paths["sites"].keys() == docs["xbox/release_sdl.json"]["sites"].keys(), "SDL path set")
    proof = docs["xbox/codec_proof.json"]
    require(proof["relative_branches"] == ["0x1cc64c"] and proof["seeds"] == 71086, "JPEG jump scope")
    for platform in ("gamecube", "wii"):
        trace = docs[platform+"/extended.json"]
        require(trace["frames"] == 796 and not trace["additional_edges"], f"{platform} changed trace")
    output = StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["platform", "site", "exclusion scope", "reason", "owner", "basis", "caveats", "receipts"])
    counts = Counter()
    for (p, pc), files in sorted(index.items(), key=lambda item: (item[0][0], int(item[0][1], 16))):
        source = old[p, pc]
        row = docs[files[0]]["sites"][pc]
        require("target" not in row and not source["destinations"], f"{pc} new target")
        if p != "xbox":
            result = nintendo(p, pc, row, docs[files[1]]["sites"][pc], source["evidence type"])
        elif files == ("xbox/release_sdl.json",):
            result = sdl(pc, row, paths["sites"][pc])
            files += ("xbox/sdl_paths.json",)
        else:
            require(files == ("xbox/codec_proof.json",), pc)
            result = codec(pc, row)
        counts[p, result[1]] += 1
        writer.writerow([p, pc, *result, " ".join((*files, source["receipt"]))])
    require(counts == EXPECTED, "exclusion counts changed")
    # Pin all fields, including witnesses summarized rather than copied to CSV.
    encoded = json.dumps(docs, sort_keys=True, separators=(",", ":")).encode()
    require(sha256(encoded).hexdigest() == RECEIPTS, "unreviewed receipt changes")
    return output.getvalue()


def verify(root=LIVE):
    require((root/"exclusions.csv").read_bytes() == render(*inputs(root)).encode(), "stale exclusions.csv")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=LIVE)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        verify(args.root)
    else:
        print(render(*inputs(args.root)), end="")
