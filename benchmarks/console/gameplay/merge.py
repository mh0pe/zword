"""Make image-bound manifests from verified traces and the prior census."""
import argparse
import json
from pathlib import Path
import sys

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
from services import HASHES


def load(path, platform):
    data = json.loads(path.read_text())
    if (data["platform"], data["version"], data["sha256"]) != (platform, 1, HASHES[platform]):
        raise ValueError(f"foreign image in {path}")
    pairs = set()
    for row in data["edges"]:
        a, b, op = row["site"], row["target"], row["kind"]
        if (not all(type(v) is int and 0 < v < 2**32 for v in (a, b))
                or op not in ("call", "jump") or (platform != "xbox" and (a | b) & 3)):
            raise ValueError(f"invalid transfer in {path}")
        pairs.add((a, b, op))
    return pairs


def save(path, platform, pairs):
    if len(pairs) != len({(a, b) for a, b, _ in pairs}):
        raise ValueError("conflicting transfer kinds")
    data = dict(version=1, platform=platform, sha256=HASHES[platform], edges=[
        dict(site=a, target=b, kind=op) for a, b, op in sorted(pairs)])
    path.write_text(json.dumps(data, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    for k in HASHES:
        parser.add_argument("--" + k, action="append", type=Path, required=True)
    args = parser.parse_args()
    for folder in ("observed", "combined"):
        (args.output / folder).mkdir(parents=True, exist_ok=True)
    for k in HASHES:
        prior = load(BENCH / "emulators/combined" / (k + ".json"), k)
        fresh = set()
        for path in getattr(args, k):
            fresh.update(load(path, k))
        if not fresh:
            raise ValueError(f"no observations for {k}")
        save(args.output / "observed" / (k + ".json"), k, fresh)
        save(args.output / "combined" / (k + ".json"), k, fresh | prior)
        print(k, len(fresh), "observed,", len(fresh - prior), "new")


if __name__ == "__main__":
    main()
