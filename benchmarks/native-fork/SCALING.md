# Scaling verified first exports on Linux

Start with a private manifest in the [comparison format](README.md). A first
export uses a new store for every image. The filesystem cache can stay warm.
For an end-to-end measurement time the entire Python command, including startup,
verification and publication. Keep the same worker budget, input order, storage
and verifier when comparing CLI versions.

## First export without training

Run these commands from the repository root. Set MANIFEST to the manifest
path and OUT to an existing private directory. The destination must be new.

```sh
cargo native-async
B=benchmarks/native-fork
cargo build --release --locked --manifest-path "$B/verify-tsv/Cargo.toml" --target-dir "$B/verify-tsv/target"
BIN="$PWD/target/native-async/release/zword"
python3 -B "$B/waterfall.py" "$BIN" "$MANIFEST" "$OUT/fresh" \
  --workers 48 --parallel-images 2 --worker-split 33,15 \
  --estimate-costs --verify native
```

Add `--reference "$REFERENCE"` to require equality with the independent
stock receipts. Omit it when creating new exports. Use `--reverse` if the
most expensive image is last and the second most expensive is next to last.

* **Placement.** The example assumes at least 48 available physical cores
  and two expensive images with roughly a 2 to 1 imbalance. After any reversal,
  positions 1, 3, 5 and 7 use 33 cores and positions 2, 4 and 6 use 15. Each
  lane overlaps one import ahead and one verifier behind. Every child inherits
  its lane's CPU mask. Extra cores can increase contention. Try 22,10 and 24,8 at 32
  cores or 11,5 at 16. Omit the parallel options for a single image.
* **Ordering.** `--estimate-costs` uses the address gap to the next entry,
  capped at 16 KiB with 64 bytes of fixed overhead. This estimates relative
  costs before any function runs. The scheduler ranks prerequisites by the
  longest dependent chain. It preserves the original direction of every
  ordered edge including recursion. Images without a call order keep their
  existing behavior. The direct CLI equivalent is `ZWORD_FUNCTION_SPAN=1`.
* **Validation.** `--verify native` streams the TSV and calculates the full
  file hash and all three ordered content digests. One reader hashes the
  original bytes and validates addresses and statuses. Two workers consume
  the same batches in order. One handles decoded text and the other checks
  metadata and canonicalized details. These threads share the lane's CPU
  mask. Each queue holds at most two batches. A batch ends at the first
  complete line at or beyond 512 KiB, or at EOF. A single large line can
  exceed that target. Keep the same verifier executable and digest across
  every comparison, including controls. Unsupported encodings use
  the Python parser. Check each item's verification field for the actual
  method. The default is the full Python parser. `--verify trusted` requires
  complete trusted reference receipts and first checks every byte by digest.
  Use it only on already validated reference data.
* **Isolation.** Keep a single batch on a benchmark VM at a time. For one
  lane, pin the parent to one hardware thread per allowed physical core with
  taskset. For multiple lanes the runner handles placement. Check the lane
  assignments in summary.json. A batch publishes only after every image
  succeeds. The internal wall_s stops before the final verifier binary check,
  receipt write and publication. Overlapping stage durations cannot be summed.

## Contiguous groups on wide hosts

Use `--lane-sizes` to keep the two largest images on their own lanes
while a third lane handles smaller inputs. Sizes count images after
`--reverse` has been applied. They must be positive, match the number of
lanes and sum to the manifest length. Omitting this option retains the
striped assignment. Receipts preserve the requested order for either
assignment.

For a seven-image manifest with the two most expensive jobs last, start
with the following split on Linux. It requires 90 allowed physical cores.
Each CLI receives at most 64 workers. Reduce the total and the individual
allocations together on smaller hosts. `OUT` must already exist and
`$OUT/grouped` must be new. Use the binaries built above.

```sh
CPUS=$(PYTHONPATH="$B" python3 -B -c 'from waterfall import physical_cpus
cpus = physical_cpus()[:90]
assert len(cpus) == 90
print(",".join(map(str, cpus)))')
time taskset -c "$CPUS" python3 -B "$B/waterfall.py" \
  "$BIN" "$MANIFEST" "$OUT/grouped" --reverse \
  --workers 90 --parallel-images 3 --worker-split 64,22,4 \
  --lane-sizes 1,1,5 --estimate-costs --verify native \
  --reference "$REFERENCE"
```

The native verifier still decodes every row and checks all four
fingerprints. The reference is an independent set of JSON Lines receipts.
The grouped runner hashes the tools concurrently with input checks and
joins all checks before starting the first import. Publication follows
verification of all lanes. Count the entire command when measuring
end-to-end latency. Report worker scaling separately from comparisons
with identical affinity, input order, driver and verifier.

Full sweeps can prepare up to six publication groups on wide machines.
Ordered publication owns links, durability checks and claim release.
The shared lift cache retains an estimated 16 MiB per shared sweep
reader. Ordinary readers retain the 1 MiB estimate. Unix spool replay
can use up to four readers with up to 16 MiB of output buffering.

## Profile individual functions

Build a separate instrumented executable. The following example assumes an
importable image, its label in LABEL and a fresh store. Supply a private
absolute OUT directory and an absolute file path in IMAGE. For raw firmware
use firmware select with the architecture and base from the manifest.

```sh
cargo build --locked --release --bin zword --target-dir target/measured \
  --features native-sha256,async-export,function-profile
PROF="$PWD/target/measured/release/zword"
mkdir -m 700 "$OUT/costs" "$OUT/profile-store" "$OUT/profile-state"
export ZWORD_STATE_DIR="$OUT/profile-state"
ID=$("$PROF" import "$IMAGE" --store "$OUT/profile-store" | python3 -c 'import sys,json; print(json.load(sys.stdin)["binary_id"])')
ZWORD_FUNCTION_PROFILE="$OUT/costs/$LABEL.csv" "$PROF" sweep-export "$ID" \
  --store "$OUT/profile-store" --workers 8 --output "$OUT/profile.tsv"
unset ZWORD_STATE_DIR
```

The trace records attempts between image opening and result handling.
Linux thread CPU nanoseconds and raw user cycles may be missing. Counters
can undercount when multiplexed. Allocation requests include reallocations
and requested bytes are cumulative. Neither measures peak memory. Stage
entries count visits, including nested work. Instrumentation adds overhead.

For a separate uninstrumented run replace `--estimate-costs` with
`--costs "$OUT/costs"`. Pass a directory of LABEL.csv traces. A supplied
file hash records what the runner offered. The CLI accepts only complete,
bounded traces with one matching row per index and address, and otherwise
uses its original order. It prefers CPU time and falls back to elapsed time.
The direct CLI takes one file via ZWORD_FUNCTION_COSTS. Profiles contain
addresses and should stay private. They supply no analysis results.

## Repeat exports

Use [revisions.py](../../tools/zword_fleet/README.md) with a private cache
to skip byte-identical images across releases. It checks the toolchain,
configuration, input digest and base address. Every changed image receives
a fresh sweep. Report cache hits separately from first-export timings.
