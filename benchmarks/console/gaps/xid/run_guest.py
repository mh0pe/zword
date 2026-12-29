"""Run the original Xbox controller probe with direct Cxbx DMA and record statistics."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
from guest_ohci import attach_controller


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("controller", type=Path, help="directory containing xbox_controller.py")
    parser.add_argument("image", type=Path)
    parser.add_argument("level", type=Path)
    parser.add_argument("out", type=Path)
    args, options = parser.parse_known_args()
    sys.path.insert(0, str(args.controller.resolve()))
    import xbox_controller as runner
    rows = []
    runner.OHCI = attach_controller(runner, args.library, rows)
    sys.argv = [runner.__file__, str(args.image), str(args.level), str(args.out), *options]
    runner.main()
    report = json.loads((args.out / "controller.json").read_text())
    for row, run in zip(rows, report["runs"], strict=True):
        row.update(axis_y=run["axis_y"], final=run["samples"][-1])
        runner.require(row["reports"] == row["done_consumed"] == row["dma_verified"] == 31,
                       "report count")
    summary = dict(so_sha256=sha256(args.library.read_bytes()).hexdigest(),
                   xbe_sha256=report["xbe_sha256"], level_sha256=report["level_sha256"],
                   pre_enumerated=True, runs=rows)
    (args.out / "dma.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
