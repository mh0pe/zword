"""Run with ZWORD=/path/to/zword python3 test_ordered_export.py."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from compare_native import digest, export_digest


def later_text_byte(packs):
    """Find a later pseudocode segment, leaving the index and footer intact."""
    # Container names start with the first address. Prefer a late group.
    for pack in sorted(packs.glob("*.zwb"), reverse=True):
        if pack.is_symlink() or pack.stat().st_nlink != 1:
            raise AssertionError("expected an unshared test pack")
        with pack.open("rb") as stream:
            stream.seek(-32, os.SEEK_END)
            magic, index = struct.unpack("<8sQ", stream.read(16))
            if magic not in (b"ZWDBAT03", b"ZWDBAT04"):
                raise AssertionError("unexpected batch format")
            stream.seek(index)
            _, count = struct.unpack("<II", stream.read(8))
            offset = 0
            target = None
            for _ in range(count):
                # See batch_pack::encode_index. The high bit flags raw bytes.
                column, code = struct.unpack("<BI36x", stream.read(41))
                size = code & 0x7fffffff
                if column == 2 and offset > 0:  # COLUMN_TEXT
                    target = offset + size // 2
                offset += size
            if offset != index:
                raise AssertionError("invalid segment sizes")
            if target is not None:
                return pack, target, magic
    raise AssertionError("no later text segment in the completed sweep")


@unittest.skipUnless(os.environ.get("ZWORD"), "set ZWORD to a built CLI")
class OrderedExportTest(unittest.TestCase):
    def test_replay_and_recovery(self):
        engine = Path(shutil.which(os.environ["ZWORD"]) or os.environ["ZWORD"]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            state = root / "state"
            state.mkdir(mode=0o700)
            output = root / "exports"
            output.mkdir(mode=0o700)
            store = root / "store"
            env = {k: v for k, v in os.environ.items() if not k.startswith("ZWORD_")}
            env["ZWORD_STATE_DIR"] = str(state)

            def call(*args, expected=0):
                proc = subprocess.run(
                    [engine, *args, "--store", store], cwd=root, env=env, timeout=300,
                    stdin=subprocess.DEVNULL, capture_output=True, text=True)
                self.assertEqual(proc.returncode, expected, proc.stdout + proc.stderr[-2000:])
                return json.loads(proc.stdout)

            # Prepare separately to exercise the ordinary on-disk batch reader.
            # Bound the fixture and include a final short page on larger images.
            limits = ("--max-candidates", "513")
            for image in (Path("/usr/bin/tar"), Path("/usr/bin/python3")):
                if image.is_file():
                    image = image.resolve()
                    prep = call("sweep-prepare", image, *limits)
                    if prep["candidate_count"] > 128:
                        break
            else:
                self.fail("need a system tar or Python executable with over 128 candidates")
            bid, sid, rows = prep["binary_id"], prep["sweep_id"], prep["candidate_count"]
            self.assertEqual(bid, digest(image))
            done = call("sweep-run", bid, sid, "--all", "--workers", "2")
            self.assertEqual(done["published"], rows)
            self.assertEqual(done["progress"]["pending"], 0)
            path = output / "rows.tsv"

            def export(workers, expected=0):
                return call("sweep-export", bid, *limits, "--workers", str(workers),
                            "--output", path, expected=expected)

            def replay(workers):
                report = export(workers)
                self.assertEqual(report["sweep_id"], sid)
                self.assertEqual(report["prepared_pending"], 0)
                self.assertEqual(report["sweep"]["published"], 0)
                self.assertEqual(report["sweep"]["workers"], workers)
                self.assertEqual(report["exported"], rows)
                self.assertEqual(export_digest(path)["rows"], rows)
                with path.open("rb") as stream:
                    addresses = [int(line.split(b"\t", 1)[0], 16) for line in stream]
                self.assertEqual(addresses, sorted(set(addresses)))
                fingerprint = digest(path)
                path.unlink()
                self.assertEqual(list(output.iterdir()), [])
                return fingerprint

            serial = replay(1)
            for workers in (2, 4, 8):
                self.assertEqual(replay(workers), serial, f"{workers} readers")

            packs = store / "objects" / bid[:2] / bid / "packs"
            self.assertTrue(packs.resolve(strict=True).is_relative_to(store))
            pack, offset, magic = later_text_byte(packs)
            info = json.loads(subprocess.check_output([engine, "hash-info"]))
            self.assertEqual(magic.decode(), info.get("batch_sections", {}).get("write_format", "ZWDBAT03"))
            algorithm = "BLAKE3" if magic == b"ZWDBAT04" else "SHA-256"
            with pack.open("r+b") as stream:
                stream.seek(offset)
                saved = stream.read(1)
                stream.seek(offset)
                stream.write(bytes([saved[0] ^ 1]))
            try:
                failure = export(8, expected=1)
                self.assertEqual(list(output.iterdir()), [])
                self.assertEqual(failure["status"], "error")
                self.assertIn("exporting candidate", failure["message"])
                self.assertIn(f"batch container section failed {algorithm}", failure["message"])
            finally:
                with pack.open("r+b") as stream:
                    stream.seek(offset)
                    stream.write(saved)
            self.assertEqual(replay(8), serial)


if __name__ == "__main__":
    unittest.main()
