#!/usr/bin/env python3
"""Feed decoded ZWDBAT03 sections to two pinned CPU codec benchmarks.

Usage: read_sections.py ZWORD INPUTS_JSON BENCH CONTROL OUTPUT_CSV

The benchmark sees the original section boundaries in physical file order.
The JSON sidecar reports stored section lengths before decompression. The
temporary stream contains private data and is removed when this process exits.
"""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import statistics
import struct
import subprocess
import sys
import tempfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from compare_native import digest, timed, validate_inputs

# Match src/batch_pack.rs. The on-disk digest in 03 covers the stored bytes.
NAME = re.compile(r"([0-9a-f]{16})-([0-9a-f]{16})-([0-9a-f]{64})\.zwb")
FOOTER = struct.Struct("<8sQQII")
COUNTS = struct.Struct("<II")
SECTION = struct.Struct("<BII32s")
LENGTH = struct.Struct("<I")
RAW = 1 << 31
COLUMNS = 11
MAX_INDEX_BYTES = 32 << 20
MAX_ENTRIES = 16 << 10
MAX_SEGMENTS = MAX_PARTS = 1 << 18


def read_exact(source, size):
    data = source.read(size)
    if len(data) != size:
        raise ValueError("truncated batch container")
    return data


def varint(source):
    value = 0
    for shift in range(0, 64, 7):
        byte = read_exact(source, 1)[0]
        if shift == 63 and byte > 1:
            raise ValueError("batch index varint overflow")
        value |= (byte & 127) << shift
        if byte < 128:
            return value
    raise ValueError("unterminated batch index varint")


def check_entries(table, count, name, column_sizes):
    """Verify all section data belongs to exactly one manifest or payload part."""
    used = [0] * COLUMNS
    address = 0
    keys = set()
    parts_left = MAX_PARTS
    for _ in range(count):
        delta = varint(table)
        # Signed zigzag deltas wrap in the 64-bit address space.
        address = (address + ((delta >> 1) ^ -(delta & 1))) % (1 << 64)
        kind, flags, prefix = struct.unpack("<BB4s", read_exact(table, 6))
        manifest_size = varint(table)
        parts = varint(table)
        if kind not in (1, 2) or flags > 1 or manifest_size < (64 if flags else 1):
            raise ValueError("invalid batch entry")
        keys.add((address, kind, prefix))
        used[0] += manifest_size
        if parts > parts_left:
            raise ValueError("too many batch payload parts")
        parts_left -= parts
        for _ in range(parts):
            column = read_exact(table, 1)[0]
            size = varint(table)
            if not 0 < column < COLUMNS or not size:
                raise ValueError("invalid batch payload part")
            used[column] += size

    if table.read(1) or used != column_sizes:
        raise ValueError("batch index does not account for all columns")
    if (len(keys) != count or min(keys)[0] != int(name[1], 16)
            or max(keys)[0] != int(name[2], 16)):
        raise ValueError("batch entries repeat or do not match address range")


def read_index(source, path):
    name = NAME.fullmatch(path.name)
    if not name:
        raise ValueError("invalid batch container name")
    size = source.seek(0, os.SEEK_END)
    if size < FOOTER.size:
        raise ValueError("truncated batch footer")
    source.seek(-FOOTER.size, os.SEEK_END)
    footer = read_exact(source, FOOTER.size)
    magic, offset, length, entries, bound = FOOTER.unpack(footer)
    if magic != b"ZWDBAT03":
        raise ValueError("expected a SHA-256 ZWDBAT03 batch")
    if (offset + length + FOOTER.size != size or not COUNTS.size <= length <= MAX_INDEX_BYTES
            or not 1 <= entries <= MAX_ENTRIES or not 1 <= bound <= 1 << 20):
        raise ValueError("invalid batch footer bounds")

    source.seek(offset)
    index = read_exact(source, length)
    checksum = hashlib.sha256(index)
    checksum.update(footer)
    if checksum.hexdigest() != name[3]:
        raise ValueError("SHA-256 mismatch in batch index or footer")
    count, segments = COUNTS.unpack_from(index)
    table_end = COUNTS.size + segments * SECTION.size
    if count != entries or not 1 <= segments <= MAX_SEGMENTS or table_end > length:
        raise ValueError("invalid batch index counts")

    rows = memoryview(index)[COUNTS.size:table_end]
    column_sizes = [0] * COLUMNS
    stored = 0
    for column, code, raw, _ in SECTION.iter_unpack(rows):
        size = code & (RAW - 1)
        limit = 16384 if column == 0 else 65536
        if column >= COLUMNS or not 0 < size <= raw <= min(limit, bound):
            raise ValueError("invalid batch section column or length")
        if code & RAW and size != raw:
            raise ValueError("raw batch section size mismatch")
        column_sizes[column] += raw
        stored += size
    if stored != offset:
        raise ValueError("batch sections do not end at the index")
    check_entries(io.BytesIO(index[table_end:]), entries, name, column_sizes)
    return rows


def inflate(section, raw_size):
    decoder = zlib.decompressobj(-zlib.MAX_WBITS)
    try:
        data = decoder.decompress(section, raw_size + 1)
    except zlib.error as exc:
        raise ValueError("invalid DEFLATE section") from exc
    if (len(data) != raw_size or not decoder.eof or decoder.unused_data
            or decoder.unconsumed_tail):
        raise ValueError("DEFLATE section does not match indexed bounds")
    return data


def unpack(path, dest, sizes):
    """Check a freshly exported pack, emitting one length-prefixed block per section."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular batch container")
    with path.open("rb") as source:
        rows = read_index(source, path)
        source.seek(0)
        for _, code, raw_size, checksum in SECTION.iter_unpack(rows):
            section = read_exact(source, code & (RAW - 1))
            if hashlib.sha256(section).digest() != checksum:
                raise ValueError("SHA-256 mismatch in stored batch section")
            data = section if code & RAW else inflate(section, raw_size)
            dest.write(LENGTH.pack(raw_size))
            dest.write(data)
            sizes.append(len(section))


def export(exe, row, directory, dest):
    state = directory / "state"
    state.mkdir(mode=0o700)
    os.environ["ZWORD_STATE_DIR"] = str(state)
    store = directory / "store"
    common = ["--store", store]
    if "base" in row:
        setup = ["firmware", "select", row["path"], "--arch", "cortex-m",
                 "--base", str(row["base"])]
    else:
        setup = ["import", row["path"]]
    result, _ = timed([exe, *setup, *common], directory, "prep")
    tsv = directory / "data.tsv"
    result, _ = timed(
        [exe, "sweep-export", result["binary_id"], "--workers", "4", "--output", tsv, *common],
        directory, "first",
    )
    if result["sweep"]["progress"]["pending"] or result["exported"] != result["candidate_count"]:
        raise ValueError(f"incomplete sweep for {row['label']}")

    sizes = []
    packs = sorted(store.rglob("*.zwb"))
    for path in packs:
        unpack(path, dest, sizes)
    if not sizes:
        raise ValueError(f"no stored sections for {row['label']}")
    return dict(
        packs=len(packs), rows=result["exported"], tsv_sha256=digest(tsv),
        segments=len(sizes), total_bytes=sum(sizes), median_size=statistics.median(sizes),
        small=sum(n <= 1024 for n in sizes), small_bytes=sum(n for n in sizes if n <= 1024),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("exe", "manifest", "bench", "control", "output"):
        parser.add_argument(key, type=lambda value: Path(value).resolve())
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["ZWORD_BATCH_FORMAT"] = "03"
    sidecar = args.output.with_suffix(".json")
    if args.output == sidecar or args.output.exists() or sidecar.exists():
        raise FileExistsError(args.output)

    summary = {}
    with tempfile.TemporaryDirectory(dir=args.output.parent) as work:
        batches = Path(work) / "batches"
        with batches.open("xb") as dest:
            for row in validate_inputs(args.manifest):
                with tempfile.TemporaryDirectory(dir=work) as tmp:
                    report = export(args.exe, row, Path(tmp), dest)
                summary[row["label"]] = report
                print(row["label"], report["packs"], report["segments"],
                      report["total_bytes"], flush=True)
            dest.write(LENGTH.pack(0))

        receipt = dict(inputs=summary, exe=digest(args.exe), bench=digest(args.bench),
                       control=digest(args.control))
        with sidecar.open("x") as out:
            json.dump(receipt, out, indent=2)
        with args.output.open("x") as out:
            for program in (args.bench, args.control):
                cpu = str(min(os.sched_getaffinity(0)))
                subprocess.run(["taskset", "-c", cpu, program, batches], stdout=out, check=True)


if __name__ == "__main__":
    main()
