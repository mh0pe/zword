"""Exercise format selection, refusal and journal recovery on two private projects.

Run alongside test_explicit_migration.py. The first two manifest entries must
be distinct Cortex-M images. All pack and journal changes stay in scratch stores.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from compare_native import digest, export_digest, validate_inputs, version_info
from test_explicit_migration import inspect, inventory, require


def call(exe, root, *args, fmt=None, refuse=None, project=True):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ZWORD_")}
    env["ZWORD_STATE_DIR"] = str(root / "state")
    if fmt:
        env["ZWORD_BATCH_FORMAT"] = fmt
    opts = ["--store", root / "store"] if project else []
    proc = subprocess.run([exe, *args, *opts], cwd=root, env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=300)
    result = json.loads(proc.stdout)
    if refuse:
        require(proc.returncode == 1 and result.get("status") == "error"
                and refuse in result.get("message", ""), f"expected refusal for {refuse}")
    else:
        require(proc.returncode == 0, f"{args[0]} failed with exit {proc.returncode}")
    return result


def write_image(exe, root, row, fmt, expected):
    bid = call(exe, root, "firmware", "select", row["path"], "--arch", "cortex-m",
               "--base", str(row["base"]), fmt=fmt)["binary_id"]
    require(re.fullmatch("[a-f0-9]{64}", bid), "invalid binary ID")
    path = root / "rows.tsv"
    result = call(exe, root, "sweep-export", bid, "--workers", "4", "--output", path, fmt=fmt)
    output = dict(export_digest(path), bytes_sha256=digest(path))
    path.unlink()
    rows = output["rows"]
    require(result["binary_id"] == bid and rows == result["candidate_count"] == result["exported"]
            and rows == result["prepared_pending"] == result["sweep"]["published"]
            and result["sweep"]["progress"]["pending"] == 0
            and set(output["counts"]) <= {"complete", "partial"}, "expected a complete fresh sweep")
    folder = root / "store" / "objects" / bid[:2] / bid / "packs"
    layout = inspect(folder, "ZWDBAT" + expected)
    return folder, layout, dict(binary_id=bid, sweep_id=result["sweep_id"], output=output)


def check_info(exe, root, expected, opposite):
    for project, selected in ((False, opposite), (True, expected)):
        reply = call(exe, root, "hash-info", fmt=opposite, project=project)
        require(reply["scope"] == ("project" if project else "new_project")
                and reply["batch_sections"]["write_format"] == "ZWDBAT" + selected,
                "hash-info selected an incorrect writer")


def check_recovery(exe, root, folders, first):
    objects = root / "store" / "objects"
    marker = objects / ".zword-batch-format"
    journal = objects / ".zword-batch-migration"

    def snapshot():
        # Also detect a newly created marker, staging file or journal.
        meta = {p.name: (digest(p), p.stat().st_ino, p.stat().st_mtime_ns)
                for p in objects.iterdir() if p.is_file() and p.name != ".zword-batch.lock"}
        return meta, [inventory(p) for p in folders]

    before = snapshot()
    count = sum(layout.total() for layout in folders.values())
    require(not journal.exists() and all(all(k.endswith(".zwb") for k in files)
                                        for files in before[1]), "unexpected initial backup or journal")
    dry = call(exe, root, "migrate", "--to", "04", "--dry-run")
    require(dry["dry_run"] is True and dry["planned"] == count and dry["migrated"] == 0
            and (dry["from"], dry["to"]) == ("03", "04") and snapshot() == before,
            "dry run changed the store or returned the wrong plan")
    if os.name == "posix":
        import fcntl
        fd = os.open(objects, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            call(exe, root, "migrate", refuse="project busy")
            require(snapshot() == before, "migration changed a leased store")
        finally:
            os.close(fd)

    source = next(next(iter(folders)).glob("*.zwb"))
    backup = source.with_suffix(".zwb.v3")
    with backup.open("xb") as f:
        f.write(b"conflicting backup")
    conflict = snapshot()
    call(exe, root, "migrate", refuse="conflicting backup")
    require(snapshot() == conflict, "conflicting backup or project changed")
    backup.unlink()

    # Simulate interruption after journaling with an already verified backup.
    with journal.open("xb") as f:
        f.write(b"ZWDBAT04")
    with source.open("rb") as src, backup.open("xb") as dest:
        shutil.copyfileobj(src, dest)
    pending = snapshot()
    call(exe, root, "sweep-progress", first["binary_id"], first["sweep_id"],
         refuse="unfinished batch migration")
    call(exe, root, "migrate", "--to", "03", refuse="resume the pending migration")
    require(snapshot() == pending, "refusal changed pending migration state")
    resumed = call(exe, root, "migrate", "--to", "04")
    require(resumed["planned"] == resumed["migrated"] == count and not resumed["dry_run"]
            and not journal.exists() and marker.read_bytes() == b"ZWDBAT04", "resume failed")
    for (folder, layout), old in zip(folders.items(), before[1], strict=True):
        require(inspect(folder, "ZWDBAT04") == layout, "resume changed stored data")
        saved = {k: v[0] for k, v in inventory(folder).items() if k.endswith(".v3")}
        require(saved == {k + ".v3": v[0] for k, v in old.items()}, "incorrect backup bytes")
    require(inventory(backup.parent)[backup.name] == pending[1][0][backup.name],
            "resume replaced the existing backup")
    check_info(exe, root, "04", "03")
    progress = call(exe, root, "sweep-progress", first["binary_id"], first["sweep_id"])
    require(progress["pending"] == 0 and progress["sweep_id"] == first["sweep_id"],
            "resumed project no longer readable")
    return dict(dry_run=dry, resumed=resumed, backup_conflict_refused=True,
                busy_refused=os.name == "posix", pending_read_refused=True,
                reverse_refused=True, existing_backup_preserved=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline", "candidate", "manifest", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    baseline, candidate = args.baseline.resolve(strict=True), args.candidate.resolve(strict=True)
    rows = validate_inputs(args.manifest)[:2]
    require(len(rows) == 2 and all("base" in row for row in rows)
            and rows[0]["sha256"] != rows[1]["sha256"], "need two distinct firmware images")
    receipt = dict(baseline=version_info(baseline), candidate=version_info(candidate), appends=[])
    for key, version in (("baseline", "0.2.6"), ("candidate", "0.3.0-rc.1")):
        require(receipt[key]["version"].split()[:2] == ["zword", version], "wrong build version")
    for fmt, opposite, writer in (("03", "04", baseline), ("04", "03", candidate)):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "state").mkdir(mode=0o700)
            a, original, first = write_image(writer, root, rows[0], None, fmt)
            before = inventory(a)
            check_info(candidate, root, fmt, opposite)
            b, added, second = write_image(candidate, root, rows[1], opposite, fmt)
            check_info(candidate, root, fmt, opposite)
            require(a != b and inventory(a) == before, "append changed the earlier image")
            for row, outcome in zip(rows, (first, second), strict=True):
                require(receipt.setdefault("images", {}).setdefault(row["label"], outcome) == outcome,
                        "IDs or output changed between layouts")
            receipt["appends"].append(dict(project=fmt, environment=opposite, writer=fmt,
                                           existing_packs=original.total(), new_packs=added.total()))
            if fmt == "03":
                receipt["recovery"] = check_recovery(candidate, root, {a: original, b: added}, first)
    require(version_info(baseline) == receipt["baseline"] and version_info(candidate) == receipt["candidate"],
            "CLI changed during the test")
    with args.output.open("x") as dest:
        print(json.dumps(receipt, indent=2), file=dest)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, StopIteration, struct.error,
            subprocess.SubprocessError) as error:
        raise SystemExit(f"edge check failed ({type(error).__name__})") from None
