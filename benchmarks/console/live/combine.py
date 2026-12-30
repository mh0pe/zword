"""Add only observed image targets supplied by the checked-out branches."""
import argparse
import json
from pathlib import Path
import sys

import join

HERE = Path(__file__).resolve().parent
BENCH = HERE.parent
sys.path[:0] = [str(BENCH / d) for d in ("finish", ".", "closure", "gameplay")]


def merge(dest):
    import rebuild
    dest.mkdir(parents=True, exist_ok=False)
    rebuild.report.merge(dest, rebuild.sets)
    for k in join.PLATFORMS:
        folder = HERE/k
        if not folder.exists():
            continue
        join.verify(k)
        path = folder/(k+".json")
        if not path.exists():
            continue
        saved = dest/path.name
        old = rebuild.load(saved, k)
        new = rebuild.load(path, k)
        review = json.loads((folder/"review.json").read_bytes())
        reviews = review["sites"] + review.get("additional", [])
        approved = {(int(r["site"],0), int(r["target"],0)) for r in reviews if r["result"]=="in_image"}
        if {(a,b) for a,b,_ in new} != approved:
            raise ValueError("unreviewed edge in "+k)
        rebuild.report.save(saved, k, old | new)
        if rebuild.load(saved,k) != old | new:
            raise ValueError("export mismatch")
        print(k, len(old), "+", len(new-old), "=", len(old|new))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dest",type=Path)
    merge(p.parse_args().dest)
