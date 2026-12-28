"""Check explicit migration with two real CLIs and disposable, installation-local stores.

Run beside replay.py and compare_native.py. Omit the manifest to smoke-test
/bin/true. With --all, round-trip every input but test fresh writer defaults
and refusal cases on the first one only. No exported text or paths are retained.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from compare_native import digest, export_digest, validate_inputs, version_info
from replay import check_replay


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def invoke(exe, root, *args, legacy=False, reject=False):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ZWORD_")}
    env["ZWORD_STATE_DIR"] = str(root / "state")
    if legacy:
        env["ZWORD_BATCH_FORMAT"] = "03"
    opts = [] if args[0] == "hash-info" else ["--store", root / "store"]
    p = subprocess.run([exe, *args, *opts], cwd=root, env=env, stdin=subprocess.DEVNULL,
                       capture_output=True, timeout=1800)
    reply = json.loads(p.stdout)
    if reject:
        require(p.returncode == 1 and reply.get("status") == "error",
                "unsafe migration was not refused")
        return
    require(p.returncode == 0, f"{args[0]} failed, exit {p.returncode}")
    return reply


def inventory(folder):
    files = {}
    for path in folder.iterdir():
        require(not path.name.startswith(".stage-"), "unfinished batch staging file")
        if path.name.endswith((".zwb", ".zwb.v3", ".zwb.v4")):
            require(not path.is_symlink() and path.is_file(), "unexpected pack type")
            info = path.stat()
            files[path.name] = (digest(path), info.st_ino, info.st_mtime_ns)
    return files


def inspect(folder, fmt):
    """Hash the stored stream and all layout bytes except the changed check fields."""
    fingerprints = Counter()
    for path in folder.glob("*.zwb"):
        require(not path.is_symlink() and path.is_file(), "unexpected pack type")
        with path.open("rb") as f:
            end = f.seek(-32, os.SEEK_END)
            footer = f.read(32)
            magic, offset, size, entries, _ = struct.unpack("<8sQQII", footer)
            require(magic == fmt.encode() and offset + size == end and size <= 32 << 20,
                    f"expected valid {fmt} footer")
            f.seek(offset)
            index = bytearray(f.read(size))
            require(path.stem.endswith("-" + hashlib.sha256(index + footer).hexdigest()),
                    "pack name does not match SHA-256 of index and footer")
            count, segments = struct.unpack_from("<II", index)
            require(count == entries and 0 < segments <= (size - 8) // 41, "bad segment count")
            f.seek(0)
            layout = hashlib.sha256()
            for pos in range(8, 8 + 41 * segments, 41):
                n = struct.unpack_from("<I", index, pos + 1)[0] & 0x7fffffff
                require(0 < n <= 65536 and f.tell() + n <= offset, "bad segment length")
                data = f.read(n)
                is_sha = hashlib.sha256(data).digest() == index[pos+9:pos+41]
                require(is_sha == (fmt == "ZWDBAT03"), "unexpected segment check")
                layout.update(data)
                index[pos+9:pos+41] = bytes(32)
            require(f.tell() == offset, "stored bytes do not end at index")
            layout.update(index)
            layout.update(footer[8:])
            fingerprints[(path.name[:34], layout.digest())] += 1
    require(fingerprints, "no batch packs")
    return fingerprints


def negative_checks(folder, reject):
    """Redirect only a scratch packs directory, then corrupt its private copies."""
    outside = folder.parents[4] / "outside"
    folder.rename(outside)
    before = inventory(outside)
    linked = False
    try:
        try:
            folder.symlink_to(outside, target_is_directory=True)
        except OSError:
            if os.name != "nt":
                raise
        else:
            linked = True
            reject()
            require(folder.is_symlink() and inventory(outside) == before, "followed packs link")
    finally:
        if folder.is_symlink():
            folder.unlink()
        outside.rename(folder)
    for path in folder.glob("*.zwb"):
        require(path.stat().st_nlink == 1, "expected private temporary pack")
        with path.open("r+b") as stream:
            byte = stream.read(1)[0]
            stream.seek(0)
            stream.write(bytes([byte ^ 1]))
    damaged = inventory(folder)
    reject()
    require(inventory(folder) == damaged, "migration changed a damaged pack")
    return dict(corrupt_preserved=True, symlink_preserved=linked)


def round_trip(candidate, baseline, root, folder, receipt, export, before, layout):
    """Only migrate may change the visible store. Reverse writes must recover exact bytes."""
    def migrate(src, dst, count, implicit=False):
        params = () if implicit else ("--to", dst)
        reply = invoke(candidate, root, "migrate", *params)
        require(type(reply["migrated"]) is int and reply["migrated"] == count,
                f"unexpected migration count to {dst}")
        if count:
            require((reply["from"], reply["to"]) == (src, dst), "wrong migration direction")
        return reply["migrated"]

    def contents(files, suffix=".zwb"):
        return {k: v[0] for k, v in files.items() if k.endswith(suffix)}

    def verify_backup(files, source, suffix):
        expected = {name + suffix: sha for name, sha in contents(source).items()}
        require(contents(files, ".zwb" + suffix) == expected, f"incorrect {suffix} backups")

    progress = invoke(candidate, root, "sweep-progress", receipt["binary_id"], receipt["sweep_id"])
    require(progress["binary_id"] == receipt["binary_id"] and progress["sweep_id"] == receipt["sweep_id"]
            and progress["pending"] == 0, "startup changed sweep progress")
    require(inventory(folder) == before, "startup modified old packs")
    export(candidate, False, replay=True)
    require(inventory(folder) == before, "replay modified old packs")

    n = len(before)
    receipt["migrated"] = migrate("03", "04", n, implicit=True)
    require(inspect(folder, "ZWDBAT04") == layout, "migration changed stored bytes or layout")
    after = inventory(folder)
    verify_backup(after, before, ".v3")
    receipt["repeat"] = migrate("04", "04", 0)
    export(candidate, False, replay=True)
    require(inventory(folder) == after, "repeat migration or replay modified packs")

    receipt["downgraded"] = migrate("04", "03", n)
    restored = inventory(folder)
    verify_backup(restored, after, ".v4")
    require(contents(restored) == contents(before), "downgrade did not restore original packs")
    export(baseline, False, replay=True)
    require(inventory(folder) == restored, "legacy replay changed restored packs")
    receipt["upgraded_again"] = migrate("03", "04", n)
    again = inventory(folder)
    verify_backup(again, before, ".v3")
    require(contents(again) == contents(after), "re-upgrade changed pack bytes")
    export(candidate, False, replay=True)
    require(inventory(folder) == again, "re-upgraded replay changed packs")
    receipt.update(startup_unchanged=True, idempotent=True, zero_work_replays=4)


def exercise(baseline, candidate, row, check_writers):
    receipt = dict(label=row["label"], sha256=row["sha256"], fresh={})
    modes = [("baseline", baseline, "ZWDBAT03")]
    if check_writers:
        modes.extend([("optout", candidate, "ZWDBAT03"), ("default", candidate, "ZWDBAT04")])
    for mode, exe, fmt in modes:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "state").mkdir(mode=0o700)
            setup = (("firmware", "select", row["path"], "--arch", "cortex-m",
                      "--base", str(row["base"])) if "base" in row else ("import", row["path"]))
            bid = invoke(exe, root, *setup, legacy=mode == "optout")["binary_id"]
            require(re.fullmatch("[0-9a-f]{64}", bid) and ("base" in row or bid == row["sha256"]),
                    "invalid binary identity")
            folder = root / "store" / "objects" / bid[:2] / bid / "packs"

            def export(engine, legacy, replay=False):
                path = root / "rows.tsv"
                reply = invoke(engine, root, "sweep-export", bid, "--workers", "4",
                               "--output", path, legacy=legacy)
                output = dict(export_digest(path), bytes_sha256=digest(path))
                path.unlink()
                rows = output["rows"]
                require(reply["binary_id"] == bid and reply["candidate_count"] == reply["exported"] == rows
                        and not reply["sweep"]["progress"]["pending"]
                        and set(output["counts"]) <= {"complete", "partial"}, "incomplete export")
                if replay:
                    check_replay(reply, receipt["sweep_id"])
                else:
                    require(reply["prepared_pending"] == reply["sweep"]["published"] == rows,
                            "expected fresh analysis")
                for key, value in (("binary_id", bid), ("sweep_id", reply["sweep_id"]), ("output", output)):
                    require(receipt.setdefault(key, value) == value, f"{mode} changed {key}")

            export(exe, mode == "optout")
            old = inspect(folder, fmt)
            before = inventory(folder)
            require(len(before) == old.total(), "unexpected backups in fresh store")
            receipt["fresh"][mode] = dict(format=fmt, packs=len(before))
            if mode == "optout":
                receipt.update(negative_checks(folder, lambda: invoke(candidate, root, "migrate", reject=True)))
            elif mode == "baseline":
                round_trip(candidate, baseline, root, folder, receipt, export, before, old)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("manifest", type=Path, nargs="?")
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--all", action="store_true", help="Run every manifest row")
    args = parser.parse_args()
    os.umask(0o077)
    engines = [p.resolve(strict=True) for p in (args.baseline, args.candidate)]
    builds = list(map(version_info, engines))
    for info, version in zip(builds, ("0.2.6", "0.3.0-rc.1")):
        require(info["version"].split()[:2] == ["zword", version], f"expected zword {version}")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "state").mkdir(mode=0o700)
        for legacy, fmt in ((False, "ZWDBAT04"), (True, "ZWDBAT03")):
            info = invoke(engines[1], root, "hash-info", legacy=legacy)
            require(info["batch_sections"]["write_format"] == fmt, "wrong writer diagnostic")
    if args.manifest:
        rows = validate_inputs(args.manifest)
    else:
        image = Path("/bin/true").resolve(strict=True)
        rows = [dict(label="true", path=image, sha256=digest(image))]
    tests = []
    for i, row in enumerate(rows if args.all else rows[:1]):
        tests.append(exercise(*engines, row, i == 0))
        print(row["label"], tests[-1]["migrated"], "packs verified", flush=True)
    require(list(map(version_info, engines)) == builds, "executables changed")
    with args.receipt.open("x") as out:
        json.dump(dict(baseline=builds[0], candidate=builds[1], tests=tests,
                       migrated=sum(test["migrated"] for test in tests)), out, indent=2)
        print(file=out)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, struct.error, subprocess.SubprocessError) as error:
        raise SystemExit(f"migration test failed ({type(error).__name__})") from None
