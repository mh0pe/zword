# Comparing batch section codecs

This Linux experiment reads all sections of fresh SHA-256 stores created
by the CLI, verifies their hashes and exact stream boundaries, and compares
four encoders on the same uncompressed bytes. It does not change a project
or add a codec to the storage format.

## Running the comparison

Use a checkout with the full Zword source and a Rust release build.
The host needs Python 3.11+, a C compiler, the development files for
zlib and Zstandard, liblz4.so.1, and taskset. Allow several times the size
of the uncompressed sample for the comparison buffers. The two programs
require at most 100,000 sections and 1 GiB of input per comparison.
Use a smaller input manifest if necessary.

From the repository root, set MANIFEST to an input JSON as described in
the [native benchmark guide](../README.md) and OUT to a new CSV filename
in an existing private directory. Use a fresh target directory so that the
Rust control links to exactly one flate2 library.

```bash
set -euo pipefail
bench=benchmarks/native-fork/codecs
work=$(mktemp -d)
export CARGO_TARGET_DIR="$work/build"
cargo build --release --locked --features native-sha256 --bin zword
deps="$CARGO_TARGET_DIR/release/deps"
libs=("$deps"/libflate2-*.rlib)
test "${#libs[@]}" -eq 1
rustc --edition 2024 -C opt-level=3 -L "dependency=$deps" \
  --extern "flate2=${libs[0]}" "$bench/deflate.rs" -o "$work/deflate"
cc -O3 -Wall -Wextra -o "$work/compare" "$bench/compare.c" \
  -lz -lzstd -l:liblz4.so.1
python3 -B "$bench/read_sections.py" "$CARGO_TARGET_DIR/release/zword" \
  "$MANIFEST" "$work/compare" "$work/deflate" "$OUT"
```

The driver generates private temporary stores and deletes them and the
uncompressed stream after the run. Keep the CSV and adjacent JSON private.
The JSON identifies the programs and includes the fingerprint of each export.
Verify those fingerprints against a trusted baseline before interpreting times.

## Interpreting the measurements

- `zlib_rs2` is the Rust flate2 control with the CLI's zlib-rs backend,
  level 2 and raw DEFLATE. This is the closest comparison to the current
  section format.
- `deflate2` uses the system's C zlib at level 2. This is a second reference.
- `lz4` uses a block per section. `zstd1` uses a level-1 frame per section.
- All retain an uncompressed copy when compression fails to reduce the size.
  Storage counts include these raw sections and exclude the container index.
- All reported timings are whole passes in nanoseconds on one logical CPU,
  after one warm-up. The C program rotates the three native codecs across
  six passes. The Rust program then runs six passes separately. Each pass
  has a separate verification step that compares every decoded byte.
- The experiment excludes hashing, filesystem reads, partial-page decoding,
  scheduling and output. The C and Rust implementations have different
  buffer management. The results cannot predict the change in complete
  sweep time. Do not write a new codec under a 03 or 04 footer.
