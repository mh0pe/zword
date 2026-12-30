"""Re-run each conditional dispatch against the final expanded graph."""
from pathlib import Path
import argparse
import json
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent


def expectation(path, expanded):
    result = json.loads(path.read_text())
    if not expanded or path.parent.name != "spill":
        return result
    # These two new instructions also match the older spill pattern.
    # Require the exact union, keeping all archived observations intact.
    registers = HERE.parents[1] / "bindings/registers"
    extra = json.loads((registers / "spill.json").read_text())
    if path.name == "ranges.json":
        if result.keys() & extra.keys():
            raise ValueError("overlapping selector ranges")
        return result | extra
    if path.name == "xbox.json":
        rows = json.loads((registers / "xbox.json").read_text())
        if rows["sha256"] != result["sha256"]:
            raise ValueError("different release")
        additions = [r for r in rows["edges"] if hex(r["site"]) in extra]
        for pc, record in extra.items():
            edges = [r for r in additions if r["site"] == int(pc, 16)]
            if len(edges) != record["unique"] or any(r["kind"] != "jump" for r in edges):
                raise ValueError(pc)
        result["edges"] = sorted(result["edges"] + additions, key=lambda e: (e["site"], e["target"]))
    return result


def check(image,build,expanded=False):
    with TemporaryDirectory() as d:
        for script,out in [("switches","tables"),("indirect","spill"),("decoder","dec"),
                           ("registered","registered"),("codec_tables","vorbis"),("blit","blit")]:
            target=Path(d)/out
            extra=[HERE/"registrations.json"] if script=="registered" else []
            subprocess.run([sys.executable,HERE/(script+".py"),image,build,*extra,target],check=True)
            for expected in (HERE/out).glob("*.json"):
                if expectation(expected, expanded)!=json.loads((target/expected.name).read_text()):
                    raise RuntimeError(f"changed result in {expected}")


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--expanded", action="store_true",
                        help="include the two additional state switches in the bindings build")
    check(**vars(parser.parse_args()))
