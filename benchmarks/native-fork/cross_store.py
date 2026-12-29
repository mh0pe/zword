"""Check ordered exports across two versions, in both directions, in temporary stores."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from compare_native import digest, export_digest, validate_inputs, version_info
from replay import check_replay


def exercise(writer, reader, row, root):
    store, state = root / "store", root / "state"
    state.mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith("ZWORD_")}
    env["ZWORD_STATE_DIR"] = str(state)

    def command(exe, *args):
        return json.loads(subprocess.check_output([exe, *args, "--store", store],
                                                  cwd=root, env=env, stdin=subprocess.DEVNULL))

    if "base" in row:
        prep = command(writer, "firmware", "select", row["path"], "--arch", "cortex-m",
                       "--base", str(row["base"]))
    else:
        prep = command(writer, "import", row["path"])
        if prep["binary_id"] != row["sha256"]:
            raise ValueError("unexpected binary")
    bid = prep["binary_id"]
    expected = None
    for i, exe in enumerate((writer, reader)):
        out = root / f"pass-{i}.tsv"
        reply = command(exe, "sweep-export", bid, "--workers", "4", "--output", out)
        result = export_digest(out)
        result["bytes_sha256"] = digest(out)
        count = result["rows"]
        if (not count or reply["binary_id"] != bid or reply["exported"] != count
                or reply["candidate_count"] != count or reply["sweep"]["progress"]["pending"]
                or set(result["counts"]) - {"complete", "partial"}):
            raise ValueError("incomplete sweep")
        if i == 0:
            if reply["prepared_pending"] != count or reply["sweep"]["published"] != count:
                raise ValueError("store was not fresh")
            expected, sweep_id = result, reply["sweep_id"]
        else:
            check_replay(reply, sweep_id)
            if result != expected:
                raise ValueError("cross-version output changed")
        out.unlink()
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reference", "candidate", "manifest", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    executables = [p.resolve(strict=True) for p in (args.reference, args.candidate)]
    builds = list(map(version_info, executables))
    if builds[0]["sha256"] == builds[1]["sha256"]:
        parser.error("choose different builds")
    rows = validate_inputs(args.manifest)
    with args.output.open("x") as dest:
        for row in rows:
            forward = None
            for i in (0, 1):
                with tempfile.TemporaryDirectory() as tmp:
                    value = exercise(executables[i], executables[1-i], row, Path(tmp))
                if forward is not None and forward != value:
                    raise ValueError("forward and reverse output differ")
                forward = value
                receipt = dict(label=row["label"], sha256=row["sha256"], base=row.get("base"),
                               writer=builds[i], reader=builds[1-i], output=value)
                print(json.dumps(receipt), file=dest, flush=True)
                print(row["label"], i, value["rows"], flush=True)


if __name__ == "__main__":
    main()
