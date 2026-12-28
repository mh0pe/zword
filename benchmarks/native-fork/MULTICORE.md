# Multicore sweep and export

These changes affect scheduling, transient data and TSV production. They preserve project versions, digests and the existing explicit migration command.

## Scheduling

An explicit `--workers N` still selects the analysis pool size within the CLI limits. Automatic sizing reserves one logical CPU when possible. The coordinator and auxiliary threads share the process's available CPUs. A worker count is not a process-wide limit on active threads.

| ZWORD_CPU_PLACEMENT | Linux behavior |
| --- | --- |
| unset or `cores` | Pick one allowed thread per physical core before using siblings. Keep the automatic worker budget. |
| `physical` | Apply the same placement and cap the automatic count at the number of visible physical cores. Explicit counts still win. |
| `os` | Leave placement to the kernel and keep the automatic budget. |

The Linux picker reads the calling thread's allowed mask and socket/core IDs from sysfs. Worker threads narrow only their own masks. Single-worker runs, missing topology, masks too large for libc, unsupported platforms and failed affinity calls leave CPU assignment to the OS. Separate pools plan independently. On shared machines, use separate CPU sets or select `os`.

For sufficiently large unranked sweeps, workers take a job from their own queue or steal from the opposite end of a nonempty queue. A single lock protects queue ownership, cancellation and wakeups. As soon as the immutable call order becomes available, all pending lanes merge into one ranked queue to preserve dependency ordering. Small and serial sweeps keep a single queue.

## Export pipeline

* Analysis workers can assemble an entire fresh TSV row after the analysis deadline check. Each buffered row has a 64 KiB limit. The publisher checks its identity and status. The normal verifier handles missing and oversized data.
* A replay of at least 128 entries can use up to eight readers. With at least two readers and 256 entries a separate helper can verify one page ahead. A rendezvous channel bounds the unread lookahead and lets the producer exit if the writer fails.
* A reader decodes rows grouped by publication batch. It builds a list of adjacent byte ranges in output order. A single coordinator drains the chunks in dispatch order and streams oversized rows. At most two additional chunks can be in flight beyond the number of readers.
* Chunk size starts at 32 or 64 rows. A completed full-width chunk at least 75% full, or one requiring streaming, halves the target down to four rows. At or below 25% it can grow back. The byte budget is 1 MiB. The coordinator uses ordered feedback and spreads the tail across available readers.
* Concurrent readers share one export-scoped cache. Each of 64 shards holds up to 128 KiB of stored and decoded buffer capacity. Worker-local windows hold up to 2 MiB each. A shared hit requires matching section metadata, sufficient decoded length and a comparison with freshly read stored bytes. Cold inflation is serialized within a shard.
* Each reader recycles uniquely owned allocations for stored bytes, three size classes of raw buffers and a cleared column table. The cache budgets exclude active readers, scratch buffers, metadata, output and operating-system caches. They are not RSS limits.

## Measure scaling on Linux

Use a dedicated host. Record the VM topology and compare one executable at a time. See [the benchmark guide](README.md) for the manifest format. Place the manifest in a private inputs directory with a writable parent for temporary stores. Use Python 3.11 or later with assertions enabled. Linux cgroup v2 must expose `cpu.max`.

```sh
cargo build --locked --release --features native-sha256 --bin zword
python3 -B "$BENCH/replay.py" "$STOCK" "$MANIFEST" "$REFERENCE" --workers 4
python3 -B "$BENCH/scale.py" "$BEFORE" "$MANIFEST" "$REFERENCE/observations.jsonl" "$OUT/before" --workers 4 2 1
python3 -B "$BENCH/scale.py" "$AFTER" "$MANIFEST" "$REFERENCE/observations.jsonl" "$OUT/after" --workers 1 2 4 --reverse
```

For each worker count the runner permits that many logical CPUs, taking physical cores first. Include sibling counts only when available. The runner clears inherited Zword options, uses a fresh store per input, checks the requested worker count and compares each exported file with the stock reference. It checks the semantic digest, pins, metadata, details, row counts and the digest of the exact output bytes. It retains only small receipts. Repeat with new output directories and reversed order to estimate variation. The same invocation can resume completed image pairs from an interrupted run on the same machine.

Read `idle.jsonl` and the activity records in `runs.jsonl`. A preflight failure pauses or aborts the run. A noisy command stays in the receipts with its eligibility flag. Review those flags before drawing conclusions. Report first export and replay separately. Sum the CLI wall times over the same inputs, excluding import and comparisons. CPU seconds divided by elapsed seconds estimates average occupied logical CPUs. Compare with an actual one-worker measurement to calculate speedup.

## Cache and bandwidth probe

```sh
python3 -B "$BENCH/memory_profile.py" --cpu "$CPU" --output "$OUT/memory.json" -- \
  "$AFTER" sweep-export "$ID" --workers 1 --store "$STORE" --output "$NEW_TSV"
python3 -B -m unittest discover -s "$BENCH" -p test_memory_profile.py
```

The profiler pins one invocation to an allowed CPU. It probes available perf events using a separate dummy command. The requested command runs once. The output distinguishes process cache counters, host-wide controller traffic and a separate single-threaded C probe. Controller bandwidth requires explicit byte units, elapsed time and a read/write pair for each selected controller. Unsupported events are marked unavailable. The synthetic probe reports medians of five samples of sequential reads, copy payload throughput and dependent random-load latency across working sets. Those figures cannot establish Zword's cache miss rate or its share of memory bandwidth.
