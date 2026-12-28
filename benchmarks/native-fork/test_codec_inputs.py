"""Offline synthetic section and CLI contract checks for codecs/read_sections.py."""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

# The directory is named "codecs", also a Python standard library module.
script = Path(__file__).resolve().parent / "codecs" / "read_sections.py"
spec = importlib.util.spec_from_file_location("read_sections", script)
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)


def varint(n):
    result = bytearray()
    while n >= 128:
        result.append(128 | (n & 127))
        n >>= 7
    result.append(n)
    return bytes(result)


def deflate(data):
    enc = zlib.compressobj(level=2, wbits=-15)
    return enc.compress(data) + enc.flush()


MANIFEST = b"{}"
PAYLOAD = b"repeated text\n" * 200
STORED = deflate(PAYLOAD)


def pack(directory, *, payload=STORED, raw=len(PAYLOAD), compressed=True,
         magic=b"ZWDBAT03", bound=65536, entries=1, count=1, segments=2,
         column=2, extra=b"", tail=b"", part_size=None):
    """Independent 03 writer for a single semantic entry at address 1."""
    encode = lambda data: hashlib.sha256(data).digest()
    index = struct.pack("<II", count, segments)
    index += struct.pack("<BII32s", 0, 0x80000002, 2, encode(MANIFEST))
    code = len(payload) if compressed else 0x80000000 | len(payload)
    index += struct.pack("<BII32s", column, code, raw, encode(payload))
    index += bytes([2, 2, 0]) + encode(MANIFEST)[:4] + bytes([2, 1, column])
    index += varint(raw if part_size is None else part_size) + tail
    data = MANIFEST + payload + extra
    footer = struct.pack("<8sQQII", magic, len(data), len(index), entries, bound)
    name = "0000000000000001-0000000000000001-" + encode(index + footer).hex() + ".zwb"
    path = directory / name
    path.write_bytes(data + index + footer)
    return path


class CodecInputs(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)

    def reject(self, path):
        with self.assertRaises(ValueError):
            reader.unpack(path, io.BytesIO(), [])

    def test_compressed_and_raw_preserve_boundaries_and_stored_lengths(self):
        for compressed, stored in [(False, PAYLOAD), (True, STORED)]:
            with self.subTest(compressed=compressed):
                path = pack(self.root, payload=stored, compressed=compressed)
                stream, sizes = io.BytesIO(), []
                reader.unpack(path, stream, sizes)
                self.assertEqual(sizes, [2, len(stored)])
                self.assertEqual(stream.getvalue(), struct.pack("<I", 2) + MANIFEST
                                 + struct.pack("<I", len(PAYLOAD)) + PAYLOAD)

    def test_checks_even_when_index_digest_matches(self):
        for invalid in [
            dict(magic=b"ZWDBAT04"), dict(entries=0), dict(entries=2), dict(count=0),
            dict(segments=1000), dict(column=11), dict(bound=1), dict(bound=1 << 21),
            dict(raw=65537), dict(raw=0), dict(compressed=False), dict(extra=b"x"),
            dict(tail=b"x"), dict(part_size=2), dict(payload=STORED + b"x"),
            dict(payload=STORED[:-1]), dict(payload=b"invalid deflate"),
            dict(raw=len(PAYLOAD) - 1), dict(raw=len(PAYLOAD) + 1),
        ]:
            with self.subTest(invalid=invalid):
                self.reject(pack(self.root, **invalid))

    def test_tampering_truncation_and_unexpected_files(self):
        path = pack(self.root)
        original = path.read_bytes()
        for at in [0, len(MANIFEST), len(MANIFEST) + len(STORED) + 8, -4]:
            data = bytearray(original)
            data[at] ^= 1
            path.write_bytes(data)
            self.reject(path)
        for end in [0, 31, len(original) - 1]:
            path.write_bytes(original[:end])
            self.reject(path)
        path.write_bytes(original)
        wrong_name = self.root / ("0" + "1" + path.name[2:])
        wrong_name.write_bytes(original)
        self.reject(wrong_name)
        wrong_name.unlink()
        wrong_name.symlink_to(path)
        self.reject(wrong_name)

    def test_cli_stream_and_receipt(self):
        output = self.root / "report.csv"
        inputs = self.root / "inputs.json"
        programs = [self.root / name for name in ("zword", "bench", "control")]
        for program in programs:
            program.write_bytes(program.name.encode())
        inputs.write_text(json.dumps([dict(label="tiny", path="bench",
                                          sha256=reader.digest(programs[1]))]))
        calls = []

        def timed(argv, directory, phase):
            self.assertEqual(os.environ["ZWORD_BATCH_FORMAT"], "03")
            if phase == "prep":
                self.assertEqual(argv[1], "import")
                return {"binary_id": "test"}, {}
            self.assertEqual(argv[1:6], ["sweep-export", "test", "--workers", "4", "--output"])
            argv[6].write_bytes(b"row\n")
            argv[-1].mkdir()
            pack(argv[-1])
            return dict(exported=1, candidate_count=1, sweep={"progress": {"pending": 0}}), {}

        def run(argv, stdout, check):
            self.assertTrue(check)
            self.assertEqual(argv[:3], ["taskset", "-c", "3"])
            self.assertEqual(argv[-1].read_bytes(), struct.pack("<I", 2) + MANIFEST
                             + struct.pack("<I", len(PAYLOAD)) + PAYLOAD + bytes(4))
            calls.append(argv[-2])
            print(argv[-2].name, file=stdout)

        argv = [script, programs[0], inputs, *programs[1:], output]
        with (patch.object(sys, "argv", list(map(str, argv))), patch.dict(os.environ),
              patch.object(reader, "timed", timed), patch.object(reader.subprocess, "run", run),
              patch.object(os, "sched_getaffinity", return_value={7, 3}),
              patch.object(os, "umask"), patch.object(sys, "stdout", io.StringIO())):
            reader.main()
            with self.assertRaises(FileExistsError):
                reader.main()
        self.assertEqual(calls, programs[1:])
        self.assertEqual(output.read_text(), "bench\ncontrol\n")
        data = json.loads(output.with_suffix(".json").read_text())
        self.assertEqual(set(data), {"inputs", "exe", "bench", "control"})
        self.assertEqual(data["inputs"]["tiny"], dict(
            packs=1, rows=1, tsv_sha256=hashlib.sha256(b"row\n").hexdigest(),
            segments=2, total_bytes=2 + len(STORED), median_size=(2 + len(STORED)) / 2,
            small=2, small_bytes=2 + len(STORED),
        ))


if __name__ == "__main__":
    unittest.main()
