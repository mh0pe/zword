# Profiling a first export

A fresh `sweep-export` runs analysis and stores the resulting rows. A replay reads a completed sweep. Profile the two separately. Compare fresh runs against the same executable settings and use replay to check that stored rows remain readable.

## First-export changes

* The standard AArch64 decoder caches 2,048 successful four-byte words per thread. A hit requires a full word match. Address resolution and extension-specific corrections still run separately.
* SSA construction uses direct slots for canonical ARM and MIPS roots and reuses the list of live preserved registers. Return recovery scans backwards to the last relevant instruction and keeps effect order within that instruction. Vector analysis skips the incomplete-graph summary on complete graphs.
* When unknown values have no value consumers, recounting can omit the reverse graph. Terminator uses, taint and budget charges are preserved.
* Text emission uses stack storage for bounded generated operator names and copies indentation from a space buffer. Ambiguity checks can stop at the second occurrence.
* Compact text storage counts reservations together. It decodes canonical source hex once and sizes uncertain pages independently. Threads can recycle a graph block buffer up to 256 KiB and one compressor at a matching level. Each compressed segment starts a reset stream.
* Completed file exports can retain newly generated raw bodies larger than 64 KiB and up to 1 MiB, using an 8 MiB shared credit budget per sweep. A worker that cannot reserve space retains the committed reference. The spool reuses its 16 KiB read buffer. These bounds exclude the remainder of the process and are not RSS limits.

## Choose a build

Run these commands at the repository root. They use the locked release
profile with BLAKE3 sections and native SHA-256. Neither trains a profile.

| Command | Executable on Linux | Allocator |
| --- | --- | --- |
| `cargo native-cli` | `target/native-cli/release/zword` | mimalloc, fleet default |
| `cargo native-standard` | `target/native-standard/release/zword` | system, lower peak memory |

In a four-worker Linux comparison on seven images, switching to mimalloc
on the same revision reduced median first-export time by 11.7% on AMD
EPYC 7B12 and 12.4% on Intel Xeon 2.20 GHz. The median of per-suite peak
process RSS increased by 31.2 MiB and 27.3 MiB respectively. These figures
cover four rounds per build on each VM with stores in tmpfs. Results on
other workloads may differ.

## Reproduce

Use a fresh output directory each time. The caller supplies a private manifest,
a reference file produced with the stock executable and an empty directory
for each run. Follow the manifest instructions in [README.md](README.md)
and the worker placement guidance in [MULTICORE.md](MULTICORE.md).

```sh
BENCH=benchmarks/native-fork
cargo native-cli
cargo native-standard
FAST="$PWD/target/native-cli/release/zword"
STANDARD="$PWD/target/native-standard/release/zword"
python3 -B "$BENCH/scale.py" "$STANDARD" "$MANIFEST" "$REFERENCE" "$OUT/regular" --workers 4
python3 -B "$BENCH/scale.py" "$FAST" "$MANIFEST" "$REFERENCE" "$OUT/allocator" --workers 4 --reverse
python3 -B "$BENCH/trace_sweep.py" "$FAST" "$MANIFEST" "$REFERENCE" "$OUT/traced" --workers 4
python3 -B "$BENCH/cross_store.py" "$PREVIOUS" "$FAST" "$MANIFEST" "$OUT/cross.jsonl"
```

To isolate source changes, keep the allocator fixed across revisions.
On a checkout that predates the aliases, build the CLI with
`cargo build --locked --release --bin zword --features native-sha256,mimalloc`
for the fast setting or omit `,mimalloc` for the control. Run one CLI process
at a time. Repeat each build with both image orders, inspect CPU activity
flags and keep instrumented traces separate from speed measurements.
