# Matched native-export benchmark

This Linux harness uses Python 3.11 or newer and two local Zword executables
built with matching tools and build flags. It takes a private input manifest,
checks the bytes, and starts a fresh Zword store for each build and round.
The host page cache stays in place. Run a pilot first to warm the input files
and catch unsupported formats.

## Native CLI

Run `cargo native-cli` and set `CANDIDATE="$PWD/target/native-cli/release/zword"`
for the fast export build. Use `cargo native-standard` for its system allocator
control. See [first export](FIRST_EXPORT.md) for the matched commands and
peak memory tradeoff. The PGO and SHA-256 experiments below have their
own build settings.

## Input and output

Create a JSON array. Each object must have a unique short `label`, a `path`
(relative to the manifest or absolute) and the input's lowercase `sha256`.
For a raw Cortex-M image, include the start address of its flash bytes as a
`base` string such as `"0x08000000"`. Use the actual address from the source
image. Leave `base` out for imported executables.

Keep the manifest and the entire output directory private. The program creates
its own output directory and refuses to overwrite a previous run. By default
it removes its raw TSV exports and store after each successful trial.
`--keep` retains them for local diagnosis and can require substantial space.
The JSON logs can still contain binary IDs, addresses, search hits, and paths.

## Run

Set the shell variables below to your own local paths. The example reserves no
CPU resources. Use CPUs that are available on the host, and keep other heavy
jobs outside that CPU set.

```sh
python3 -B -m unittest discover -s "$BENCH" -p test_compare_native.py
python3 -B "$BENCH/compare_native.py" --inputs "$MANIFEST" \
  --stock "$STOCK" --output "$PILOT" --rounds 1 --workers 4 --cpus 0,1,2,3
python3 -B "$BENCH/compare_native.py" --inputs "$MANIFEST" \
  --stock "$STOCK" --candidate "$CANDIDATE" --output "$RESULTS" \
  --rounds 3 --workers 4 --cpus 0,1,2,3
```

Only add `--graph-search` for native executables supported by the search
command. Raw firmware views can be swept even when graph search rejects them.

## Query latency and scheduler replay

Run these optional experiments in a private working directory. The query
probe requires GNU readelf and at least two exported ELF functions of 13
through 1299 bytes. It selects up to five addresses, spreading them over the
sorted symbol list. It times a new process for each target, including repeated
calls for pagination, with one store per build and round. It compares the
ordered statuses and artifact identifiers and reports first and later query
latencies separately. The fleet probe requires the [unit manifest](../../tools/zword_fleet/README.md)
for whole images. It runs two shards in separate processes on one host
and verifies collection and exact replay. This measures the scheduler,
including subprocess overhead. It excludes inter-host transport costs.

```sh
python3 -B "$BENCH/compare_queries.py" "$STOCK" "$CANDIDATE" "$ELF" queries.json
python3 -B "$BENCH/compare_fleet.py" "$STOCK" "$CANDIDATE" "$UNITS" fleet-results
```

## Read the results

- Each input runs in both builds before the next input. Build order flips
  between successive rounds and adjacent inputs. A pilot runs only stock.
- `prepare` times `import` or `firmware select`. `cold` times the first
  `sweep-export` on that new store, including discovery, analysis and export.
  `warm` repeats the export using the same store and a new output path. Each
  step launches a separate CLI process. Optional `search` measures a
  stored-graph search for decimal 42 and includes default result pagination.
- `configuration.json` records CPU affinity, hashes, versions and worker
  count. `trials.jsonl` stores the observations and ordered output fingerprints.
  Linux `wait4` gives user and system CPU seconds and maximum resident size in
  KiB per command. Wall seconds include process launch. In-process times
  reported by Zword are saved separately.
- `summary.json` reports medians and the range of paired stock/candidate
  ratios. A wall ratio above one means the candidate was faster. Three rounds
  can expose large regressions but do not establish small gains. Repeat noisy
  comparisons before drawing conclusions.
- The harness checks candidate and export row counts, then hashes the ordered
  sequence of exact address, status and decoded text fields with length prefixes.
  A difference anywhere across builds, rounds or repeated exports fails the run.
  Separate checks compare the raw fourth column and the parsed metadata after
  dropping the graph and decompilation artifact IDs. Inspect any non-pin changes
  before accepting the result. This checks export parity only. It does not
  establish decompiler correctness or compare the optional search output.

## Aggregate and inspect

```sh
python3 -B "$BENCH/rollup.py" "$RESULTS" "$AGGREGATE" --project "$LEAN_PROJECT"
python3 -B "$BENCH/trace_native.py" "$STOCK" "$CANDIDATE" "$ELF" "$TRACE"
```

Use a complete two-build matrix and a new destination for each command.
Omit `--project` for the Python summary alone. The optional project is the
prepared [Lean audit](../../tools/lean-audit/README.md) directory. This
invocation writes `timings.tsv` with a leading `timing` field for the Lean
entry point. Each receipt ends with the nonnegative credited saving in ns.
The receipt gives zero credit for differences in any metadata, failed or
unsupported functions, or regressions. Inspect the signed changes as well.
Suite times are the median of per-round sums. Peak RSS uses the maximum
for each round. A suite row includes the unit rows, so never sum them together.

The optional Linux trace collects operation counts from a separate, two-worker
`sweep-run --all`, then reopens it with `sweep-export` and queries stored
graphs. Use native executables that support `search-const`. Add `--reverse`
to start with the candidate. Search equality compares the raw JSON response
to one query, including the default pagination. Check that the status has
finished. Events absent from the CLI are null. Summed timer values can overlap.
A single trace is diagnostic and is excluded from the matched trial medians.

## Ordered replay and recovery

On Linux, use two equally sized, disjoint CPU sets available to the process.
The following example uses four workers per build. Select fresh directories
on the same filesystem. The manifests follow the input format above.

```sh
ZWORD="$CANDIDATE" python3 -B "$BENCH/test_ordered_export.py"
python3 -B "$BENCH/paired_replay.py" "$BASELINE" "$CANDIDATE" \
  "$MANIFEST" "$PAIRS" --rounds 3 --workers 4 --lanes 0,1,2,3 4,5,6,7 --serial-control
taskset -c 0-3 python3 -B "$BENCH/replay.py" "$STOCK" "$MANIFEST" "$REFERENCE"
```

The regression uses a local tar or Python executable as input data. It
checks ordered output at 1, 2, 4 and 8 workers, then changes one stored
text byte in a temporary fixture. The export must fail without leaving
output. Restoring the byte must reproduce the reference digest.

Each paired round launches the two builds concurrently. Even rounds swap
CPU sets and reverse input order. First export uses a new store per image,
after setup. Repeat and optional single-worker control each start a fresh
process against the completed store. Replays must use the same sweep with
no pending work or new publications. The optional serial control runs in
round one only. Each replay must match the entire first TSV byte stream,
including pins and row metadata. Both builds and all rounds must agree.
Compare a separate stock reference by checking each observation's input
hash, base and output fields against the paired runs.

Keep the results private. Reports include input fingerprints, worker
settings, binary and replay script digests, timing and resource usage.
Temporary stores and exports are discarded. The benchmark requests I/O
counters from builds that provide them. The OS cache stays warm. The
paired comparison shares a host and storage, so compare per-round values
and medians, including CPU and peak RSS. Suite times sum only the export
commands. Setup is recorded separately.

## Throughput build

Use Linux x86-64 with glibc, Python 3.11 or later, the checkout's Rust
toolchain and the native build prerequisites. Run from the repository root.
Pick a new directory outside the checkout, with no whitespace or percent
sign in its path. Allow space for two complete builds.

```sh
rustup component add llvm-tools-preview
cargo fetch --locked
python3 -B benchmarks/native-fork/build_throughput.py ../zword-pgo -j 4
export ZWORD="$PWD/../zword-pgo/optimized/x86_64-unknown-linux-gnu/release/zword"
"$ZWORD" --version
python3 -B -m unittest discover -s benchmarks/native-fork
```

This optional CLI uses the existing mimalloc feature and Rust
profile-guided optimization. It trains a locked release build on first
and repeat exports of the host's /usr/bin/{ls,sed,gzip,tar} and the
repository's ARM64 and MIPS pads ELF fixtures. The default training run
requests four workers. The inputs are read as data. The script checks
that replay reuses completed work and returns identical bytes. It removes
the temporary stores and writes training input, profile and binary digests
to `receipt.json`. Different host programs can produce different profiles.
Keep evaluation images separate.

The ordinary release build still uses its default allocator. The
distribution build and its release checks are independent. Compare
matched ordinary releases to measure code changes and test this CLI
separately to capture allocator and compiler effects. Run the pair
harness with a new output directory and swap CPU lanes over an even
number of rounds. Include peak RSS when choosing the build for a
memory-constrained worker.

## Compare SHA-256 implementations

On a [supported host](../../docs/native-performance.md#sha-256-v1-and-hardware-acceleration), the optional native backend
can be built independently of the allocator and profile-guided optimization.
The example uses Linux CPU affinity and process accounting. Use one checkout
and leave the two target directories separate.

```sh
cargo build --release --locked --bin zword --target-dir target/portable
cargo build --release --locked --bin zword --features native-sha256 --target-dir target/native
portable=target/portable/release/zword
native=target/native/release/zword
"$portable" hash-info
"$native" hash-info
python3 -B benchmarks/native-fork/paired_replay.py "$portable" "$native" private.json hash-pair --rounds 2
python3 -B benchmarks/native-fork/cross_store.py "$portable" "$native" private.json cross.jsonl
```

The cross-store check writes with each executable and reads with the other.
It requires an unchanged sweep ID, zero recomputation and identical export
fingerprints, including the full TSV digest. It creates temporary private
stores and saves only a receipt. When stock 0.2.6 is one of the readers,
set `ZWORD_BATCH_FORMAT=03` for the entire cross-store comparison.

To test the breaking section format and its downgrade, pass a stock
executable and a candidate built with the default features. The second
test needs two different controller images first in the private manifest.

```sh
python3 -B benchmarks/native-fork/test_explicit_migration.py "$stock" "$native" private.json migration.json --all
python3 -B benchmarks/native-fork/test_migration_edges.py "$stock" "$native" private.json recovery.json
```

Both checks create disposable native projects. See the
[project format guide](../../docs/batch-formats.md) before migrating a real store.

For a tuned CLI, add `--native-sha256` to the throughput build command.
It selects the same features for both compilation passes. To isolate the
backend effect, use the same training profile and allocator in both builds.
Report first and repeat times separately.

Distribution notices for feature builds should use the same features as the
build. For native SHA-256, the repository notice generator includes ring's
LICENSE, LICENSE-BoringSSL, LICENSE-other-bits and untrusted's LICENSE.txt.
The ISC allowances in deny.toml apply only to those pinned packages.


## Check the native backend on another host

Use the same feature on each host. The two library tests exercise standard
digest vectors plus streamed, cloned and one-shot states over boundary
sizes. Cross-compilation checks code generation or types depending on the
command. Only execution on the target gives a native performance result.

```sh
cargo test --lib --locked content_hash::
cargo test --lib --locked --features native-sha256 content_hash::
cargo build --locked --release --bin zword --features native-sha256
target/release/zword hash-info
```

For a cross build, install the Rust target and its SDK, set the target C
compiler, then add `--target <triple>` to the build. The executable lands
under `target/<triple>/release` and uses the target's filename convention.
The profile-guided helper above remains specific to Linux x86-64.

## Exclusive wall timing

See [the timing guide](../../docs/wall-timing.md) to trace a single export,
or use `trace_sweep.py` for the complete manifest. Use `wall_trace.py` to
summarize a trace. Keep the performance trials separate from trace collection.

## Dedicated Linux runtime comparison

Use a machine reserved for the comparison. Build and test first. Avoid background
compilation, training, file transfers or other benchmark programs on the same VM.
The runner executes one CLI process at a time and chooses one logical CPU per
reported core. The guest topology alone cannot establish physical host isolation.

Use an existing stock `replay.py` observations file as the reference. The script
checks the input fingerprints and the full ordered TSV digest on both exports.
Use three distinct build labels. Rotate the builds within each input, so every
build sees each position once over the three rounds. Input order reverses for
even rounds. Use `--reverse` for the opposite ordering on a second runtime.

```sh
python3 -B benchmarks/native-fork/isolated.py "$MANIFEST" "$REFERENCE" "$OUTPUT" \
  --build stock "$STOCK" --build current "$CURRENT" --build revised "$REVISED" \
  --workers 4 --rounds 3
```

The default number of rounds equals the number of builds. A round uses a new store
for each build and input, followed by its zero-work replay. Each measured command
starts after import or selection and ends before output verification. Trace and
I/O counters are off. The operating system page cache stays warm. For speed
comparisons use the median of complete round totals. Report first export and
cached replay separately. Compare the two local builds with identical compiler
options and disclose any additional tuning separately.

### Activity checks

The harness records an idle sample before timing and reads Linux CPU ticks at
each command boundary. It rejects excess busy time on the selected CPUs after
deducting child CPU time, busy time on other CPUs, and time stolen by the
hypervisor. The first two limits are each 2% of selected CPU capacity, the last
is 1%. All three include two clock ticks per guest CPU for rounding at the
boundaries. Short measurements have limited sensitivity to interference.
The process wall time itself is never adjusted. A rejected first export or replay
causes a retry of the entire pair in a fresh store. Retain rejected rows and
filter on `accepted` for results. The harness stops after six unsuccessful
attempts. Inspect runtime sessions and the recorded activity before attributing
a timing change to the implementation.

The optional `--lane-guard` mode is for a dedicated guest where other logical
CPUs show activity when an export runs. It also requires a quiet sample on
all guest CPUs before every input group. During each command it applies
the busy-time and steal-time thresholds to the selected CPUs. Both modes
check CPU time of other visible processes present at both boundaries against
the 2% threshold, with the same tick margin. The lane mode records activity
on the remaining logical CPUs for disclosure. Such activity can include
storage and system services or unrelated work. It can affect shared execution
resources. These checks cannot identify short-lived tasks between samples,
measure hypervisor scheduling precisely or establish exclusive physical
cores. Keep runs from different protocols separate.
