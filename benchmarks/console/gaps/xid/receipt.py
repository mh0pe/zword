"""Validate a run on a dedicated display. Retain hashes and numeric observations only."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile

IMAGE = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
STATE = {"0x211474":"title", "0x211408":"set", "0x211440":"start", "0x211250":"level",
         "0x211328":"ready", "0x21135c":"countdown", "0x211390":"playing"}


def verify(ok, item):
    if not ok:
        raise ValueError(item)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def receipt(folder, archive, expected, hashes, negative=False):
    verify(digest(archive) == expected, "unexpected build archive")
    dll = digest(folder/"cx/cxbxr-emu.dll")
    with ZipFile(archive) as f:
        verify(hashlib.sha256(f.read("cxbxr-emu.dll")).hexdigest() == dll, "DLL differs")
    verify(digest(folder/"guest/default.xbe") == IMAGE, "wrong image")
    values = [line.split()[0] for line in hashes.read_text().splitlines()
              if line.endswith("  guest/default.xbe")]
    verify(values == [IMAGE, IMAGE], "missing before/after hashes")
    log = (folder/"display-results/emu.log").read_text(errors="replace")
    verify("LLE for USB is enabled" in log, "USB disabled")
    scan = {int(a):int(c) for a,b,c in re.findall(r"SCANOUT (\d+) (\d+) (\d+)",log)}
    with (folder/"samples.csv").open() as f:
        rows = list(csv.DictReader(f))
    titles = [r for r in rows if r["state"] == "0x211474" and r["drawn"] == "1"]
    verify(len(titles) > 1, "title never drawn")
    seen = [r for r in rows if r["xid_present"] == "True"]
    result = dict(archive_sha256=expected, dll_sha256=dll, xbe_sha256_before_after=values,
                  profile_sha256=digest(folder/"cx/settings.ini"),
                  samples_sha256=digest(folder/"samples.csv"), xid_samples=len(seen),
                  samples=len(rows), title_frames=len({r["frames"] for r in titles}))
    if negative:
        verify(not seen, "unexpected controller in negative control")
        return result
    inputs = [json.loads(line) for line in (folder/"inputs.jsonl").read_text().splitlines()]
    verify(len(inputs) % 2 == 0, "missing release")
    for p, q in zip(inputs[::2], inputs[1::2]):
        verify(p["action"] == "press" and q["action"] == "release" and
               p["key"] == q["key"] and float(p["t"]) <= float(q["t"]), "input order")
    transitions = []
    for r in rows:
        if r["state"] not in STATE:
            continue
        name = STATE[r["state"]]
        if not transitions or transitions[-1]["state"] != name:
            transitions.append(dict(state=name, frame=int(r["frames"]), elapsed=float(r["elapsed"])))
    for name in ("title","set","start","level","ready","playing"):
        verify(any(t["state"] == name for t in transitions), name)
    for state in ("0x211474","0x211408","0x211440","0x211250"):
        verify(any(p["key"] == "a" and p["state"] == state for p in inputs[::2]), state)
    for key in "ijds":
        verify(any(p["key"] == key and p["state"] == "0x211390" for p in inputs[::2]), key)
    play = [r for r in rows if r["state"] == "0x211390" and r["drawn"] == "1"
            and r["xid_present"] == "True" and r["bx"] and r["bz"]]
    verify(len(play) > 1, "no gameplay with controller")
    screens = {r["display_sha256"] for r in play if r["display_sha256"]}
    coverage = [scan[n] for n in {int(r["frames"]) for r in play} if n in scan]
    verify(len(screens) >= 3 and len(coverage) >= 3 and min(coverage) > 0, "display")
    def frame(r):
        return dict(frame=int(r["frames"]), elapsed=float(r["elapsed"]),
                    game_seconds=float(r["state_time"]), xyz=[float(r[key]) for key in ("bx","by","bz")])
    start, end = frame(play[0]), frame(play[-1])
    for key in ("bx","bz"):
        coords = [float(r[key]) for r in play]
        verify(max(coords) - min(coords) > .001, key)
    result.update(inputs=inputs, transitions=transitions, first=start, last=end,
                  sampled_play_frames=len({r["frames"] for r in play}),
                  distinct_play_screen_hashes=len(screens),
                  matched_scanout_indices=len(coverage), nonblack_pixel_range=[min(coverage),max(coverage)],
                  display_hashes_sha256=hashlib.sha256("".join(sorted(screens)).encode()).hexdigest())
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("hashes", type=Path)
    parser.add_argument("--negative", action="store_true")
    args = parser.parse_args()
    print(json.dumps(receipt(args.folder,args.archive,args.sha256,args.hashes,args.negative), indent=2))
