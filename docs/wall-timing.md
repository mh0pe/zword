# Exclusive timing for a native sweep

Use a normal release build. The timer is off by default. On a single
`sweep-export` invocation, set `ZWORD_WALL_TRACE` to a fresh file in a
private directory outside the store. Its parent must already exist. The
command opens a new file before doing work and refuses to overwrite an
existing file. The Unix file mode is at most 0600. Avoid a network mount
for the trace file. Keep the trace on a local filesystem with free space.

```sh
mkdir -m 700 results
ZWORD_WALL_TRACE="$PWD/results/first.bin" zword sweep-export "$BINARY_ID" \
  --store "$STORE" --workers 4 --output "$PWD/results/first.tsv"
ZWORD_WALL_TRACE="$PWD/results/repeat.bin" zword sweep-export "$BINARY_ID" \
  --store "$STORE" --workers 4 --output "$PWD/results/repeat.tsv"
python3 benchmarks/native-fork/wall_trace.py results/first.bin results/first.json
python3 benchmarks/native-fork/wall_trace.py results/repeat.bin results/repeat.json
cmp results/first.tsv results/repeat.tsv
```

Use an imported binary whose sweep is still pending for the first
invocation. The second invocation should report zero pending and zero
published candidates. Check both CLI exit statuses. A trace write can fail
after the sweep has already committed its output. A trace without a valid
end record is incomplete. The reader rejects malformed or truncated input.

## Reading the numbers

The CLI records monotonic elapsed time around the command after argument
parsing. A separate timer in the benchmark measures the full subprocess.
Timing a span includes descheduling and blocking inside it. An inner scope
suspends its parent on that thread. Exiting the child resumes the parent,
including during unwinding. Re-entering the same stage does not create a
second charge. Only threads inside a probe are counted.

| Field | Interpretation |
| --- | --- |
| `worker_ns` | Exclusive elapsed nanoseconds summed over threads. Parallel work can exceed elapsed command time. |
| `solo_ns` | Intervals where this was the only observed stage, on one or several threads. |
| `overlapped_ns` | Time with at least two different stages in flight. |
| `unattributed_ns` | No active instrumented thread. Includes setup, some scheduling, waits between scopes, finalization and uninstrumented code. |
| `wall_ns` | Estimated share of elapsed time. A slice of duration d with n active threads assigns d/n to each thread's innermost stage. Final rounding preserves the total. |

The sum of all solo times, overlap and unattributed time equals elapsed time.
The sum of the estimated stage shares plus unattributed time also equals
elapsed time. Use one accounting method per total. Neither method measures
the critical path. A stage's share cannot predict the speedup from removing
that stage. Use untraced A/B runs to establish a change in latency.

## Scope coverage

| Stages | Work included |
| --- | --- |
| Prepare | Sweep runner preparation after selecting the target, excluding automatic capsule paths |
| Analyze | Candidate handling outside the nested probes |
| GraphStore, TextStore | Staging the graph and decompilation for a batch, including fresh text capture |
| ResultIndex, ResultPage | Scanning the batch results directory for ordered export and reading one page of candidates with its verified result records |
| Whole, Refine, Mips | Whole-function analysis, refinement traversals and incremental AArch64 cuts, MIPS delay-slot analysis |
| Decompile, TypedText, Emit, Ssa, Signature | Lifted decompilation pipeline, typed rendering, text emission, SSA construction and callee body signatures |
| Pack, Publish, Sync | Publication preparation, publication groups and prepared waves, instrumented file and directory syncs |
| Replay, Write | Parallel export chunk decode, ordered chunk emission, direct serial row output |
| Manifest, Lookup, Index | Manifest reads, matching batch entries, index acquisition |
| Inflate, Decode | Compressed section decode and line row validation or materialization |
| Sha256 | Content-hash SHA-256 updates of at least 64 bytes and finalization. Short updates remain in their caller. Other hash call sites and BLAKE3 are outside this category. |

Large traces can contain millions of events. The binary stream contains stage
names, anonymous thread numbers and transition times. It contains no source
bytes, addresses or pseudocode. It can reveal timing patterns. Each thread
batches up to 8,192 transitions per packet and flushes on leaving its
outermost scope. A shared command-local clock makes the thread traces
comparable. The offline Python reader merges them in timestamp order and
uses integer nanoseconds with rational shares.

## Reproducing a profile

The [native benchmark](../benchmarks/native-fork/README.md) describes the
private manifest. The following commands use Linux with Python 3.11 or
newer, a stock executable and a build under test. Create new output paths
for every trial. Pin both invocations to the same CPUs on the test host.

```sh
b=benchmarks/native-fork
taskset -c 0-3 python3 "$b/replay.py" "$STOCK" "$MANIFEST" results/baseline
taskset -c 0-3 python3 "$b/trace_sweep.py" "$NEW" "$MANIFEST" \
  results/baseline/observations.jsonl results/profile
ZWORD="$NEW" python3 -B -m unittest discover -s "$b"
```

The runner verifies input hashes and checks every export against the saved
reference, including the full TSV digest. It rejects an empty trace,
abandoned workers and replay recomputation. It discards temporary stores,
exported text and raw transition logs after summarizing them. For speed
comparisons use `replay.py` with the trace variable unset on all builds.
