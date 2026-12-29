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

## Native export pipeline

The core path reuses bounded per-thread scratch memory and revisits affected
alias readers after propagation. Wide updates fall back to the full walk.
A straight-line function can bypass general dominator and frontier work
without changing its work limit. Repeated text printing can reuse fragments
of up to 64 bytes with immutable operands. Each printing still reports its
own byte positions, citations and output limits. The native build uses
runtime-dispatched byte scanning and hashing without a host-specific CPU flag.

### Overlap separate images

See [Scaling verified exports](SCALING.md) for simultaneous sweeps,
per-function profiling, first-run cost estimates and native validation.

Run the following from the checkout with the manifest and reference from
the comparison harness. Choose a new output directory for each run.

```sh
cargo native-cli
BIN="$PWD/target/native-cli/release/zword"
python3 -B benchmarks/native-fork/waterfall.py "$BIN" "$MANIFEST" "$OUT/batch" --reference "$REFERENCE" --workers 4
python3 -B benchmarks/native-fork/waterfall.py "$BIN" "$MANIFEST" "$OUT/serial" --reference "$REFERENCE" --workers 4 --serial
```

By default the batch runner imports one image ahead and verifies one behind, with
one full sweep at a time. A slow verifier holds up the following sweep.
A failed command or comparison cancels publication. The output directory
contains verified TSV files and a summary with elapsed seconds for each
stage. Total time includes input hashing, setup and output verification.
It excludes the final receipt write and directory rename. Keep storage
available for all outputs and up to three private workspaces. For a
single-image latency comparison, continue to use scale.py.

### Linux async file writes

```sh
cargo native-async
BIN="$PWD/target/native-async/release/zword"
ZWORD_EXPORT_IO=auto "$BIN" sweep-export "$BINARY_ID" --store "$STORE" --workers 4 --output "$OUT/fresh.tsv"
```

The optional async-export feature attempts to open an io_uring queue for
each private TSV on Linux. Up to four owned 128 KiB buffers can be in
flight. Writes use nonoverlapping offsets so completions may arrive in
any order. The writer drains requests before syncing and publishing the
file. Short writes finish positionally. Storage errors and lost completion
state abort publication. On an unrecoverable transport failure the process
retains any outstanding kernel buffers and disables future rings.

Auto is the default for this build. An unavailable ring or an unsupported
write falls back to positional file writes. Set ZWORD_EXPORT_IO=sync to
force positional writes or ZWORD_EXPORT_IO=required to require the kernel
path for a diagnostic run. The standard native-cli build keeps ordinary
buffered writes. All Unix builds use positional I/O for out-of-order
spilled rows and recheck each row digest on replay. The fleet and batch
runners isolate child environments. Use the CLI directly to force a mode.

### Profile-guided build

```sh
rustup component add llvm-tools-preview
cargo fetch --locked --target x86_64-unknown-linux-gnu
python3 -B benchmarks/native-fork/build_throughput.py "$WORK" --native-sha256 --async-export --thin-lto --workers 4 -j 4
```

Use a new absolute work directory outside the checkout. The Linux x86-64
builder trains on four system executables and two checked-in ELF fixtures.
The profile-use build can enable ThinLTO across crates. The receipt records
the inputs, model and executable hashes. Compare against a regular build
on held-out inputs. For a portable build without the ring omit --async-export.

If LLVM 22 spends excessive time in global value numbering during profile
use, add `--pgo-o2` to the command above. This experimental option selects
opt-level 2, 32 codegen units and reduced inlining, unrolling and memory
optimizations for the second pass. The exact flags are written to the
build receipt. They are LLVM-specific. The training pass and standard
native builds stay unchanged. Recheck output and throughput before
selecting this configuration.

The wall trace now separates CFG, collection, liveness, renaming, call
shapes, simplification, propagation, dead-code elimination, call recovery,
names, summaries, type inference, layout, printing, export waits and TSV
sync. Each inner stage suspends its parent. Compare totals for the whole
group when comparing with older traces.
