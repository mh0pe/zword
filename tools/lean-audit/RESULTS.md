# Candidate optimization review

The scan uses [206bbdc](https://github.com/mh0pe/zword/tree/206bbdc707ae5a96c6aeb3348ffef98f14aee7bc). It predates the x86-64 cache reload correction in [c10e3ed](https://github.com/mh0pe/zword/commit/c10e3edd49a1148ff301573eb0d8cbaabbe5b661). The release comparison uses [9375796](https://github.com/mh0pe/zword/tree/937579686aed093085905d69f9b12af4ae47834b), which differs from the scanned Rust tree only in test code. Both CLI binaries displayed the base revision because the fork was built from a patched checkout. The measurement file records their separate executable digests.

The most promising **additional** change from this audit is a faster lookup on large stack frames. A standalone Rust experiment shows a crossover. Its effect on a whole decompilation still needs measurement.

## Replace repeated scans of sorted frame offsets

In `src/decompile/inferred_types/frame.rs`, `named_memory_with` sorts and deduplicates `lets_go`. For each escaping address, its `object_end` helper can search that sorted array again from the start. The two queries have slightly different boundary semantics. The replacement must preserve those semantics and the existing limit calculations.

| Current first matching offset | Index in the same sorted slice |
| --- | --- |
| First value at least `end` | `lets_go.partition_point(\|&x\| x < end)` |
| First value strictly above `offset` | `lets_go.partition_point(\|&x\| x <= offset)` |

Read the index with `.get(i).copied()` and retain the existing handling of missing values. For long slices this reduces the two searches from linear to logarithmic time. The enclosing routine still performs other linear scans. The `firstAfterBoundary` lemma checks the result given an initial prefix that fails the test and a suffix that passes it. It does not prove the Rust library implementation or the full frame analysis.

On two assigned Colab CPUs, the single-threaded `rustc 1.98.1 -O` experiment compared 65,536 synthetic queries per size against the original expression and checked equality on all 720,896 queries. The table gives median time across nine runs, alternating the first method. The machine also had compilation jobs. See [all tested sizes](results/frame.tsv).

| Sorted offsets | Scan, ms | Indexed, ms | Scan / indexed |
| ---: | ---: | ---: | ---: |
| 1 | 1.062 | 1.178 | 0.90× |
| 4 | 1.423 | 1.435 | 0.99× |
| 8 | 1.748 | 1.389 | 1.26× |
| 32 | 2.662 | 1.466 | 1.82× |
| 64 | 3.840 | 1.591 | 2.41× |
| 256 | 12.213 | 1.859 | 6.57× |
| 1,024 | 41.765 | 2.204 | 18.95× |

Before selecting a cutoff, measure the actual distribution of `lets_go.len()` and target offsets. A 16-entry threshold is a reasonable experiment on this host. Report the end-to-end result separately.

## Other source review targets

The [source summary](results/source/summary.json) covers 939 Rust files, including 241 skipped test paths. The parser read all 698 selected files without errors and recorded 19,147 function definitions and 20,919 review sites, including those outside loops. It ranks operation counts inside explicit loops by category. The counts identify code to inspect and do not rank time or allocations. Source digest and parser coverage are in the summary. The full list regenerates as `review.tsv`.

| Target | Observation | Next experiment and guard |
| --- | --- | --- |
| `decompile.rs::render_instructions` | 71 formatting and 23 copy expressions in loops | Measure allocated bytes per rendered instruction. Reuse a line buffer only where the output retains no reference. Compare exact text and provenance. |
| `decompile/emit_text.rs::emit_with` | 23 copy expressions in loops | Count clones by value type and compare borrowed or indexed names. Preserve all annotation and profile variants. |
| `decompile/structure_merge.rs::collect` | Repeated suffix queries per label and six allocation-related calls in loops | Measure the number of visited suffix nodes. Try a bottom-up cache for immutable facts, invalidated on structural edits. |
| `store/block_json.rs::append` | Seven serialization call sites in the instruction loop, including an alternate path | Profile the existing direct writer before changing it. Compare canonical bytes for both ordinary and optional-evidence records. |
| `sweep/complete.rs::run_to_completion_scoped` | Four lock call sites in loops | Instrument queue waits, staged bytes and publisher idle time independently. Preserve durable publication order and recovery behavior. |

## What Lean checked

[TurboLean built the seven-module project](results/build.txt) with Lean 4.37.1. [The dependency audit](results/replay.txt) lists twelve local theorem checks, all using at most standard Lean axioms. The [upstream LeanNative pass](https://github.com/lfglabs-dev/lean-native/blob/9d91d4a3ccfbee0b15dda9d55bc1cd2968b090ea/LeanNative/Transform/WordPeephole.lean) proposed four shifts across 122 supported source sites. These were wrapping multiplication by two in AVR relative addressing, division by four in switch targeting and PowerPC code, and division by eight in PowerPC descriptors. Three fixed-width lemmas cover those arithmetic identities for all 64-bit inputs. [The full source list](results/source/words.tsv) shows the other 118 sites. No source shift is a claimed runtime improvement.

## Supplemental Colab counters

The [raw measurements](results/measure/measurements.json) cover five alternating rounds, two Zword workers and CPU affinity 0 and 1 on Linux. Both builds used `cargo build --release --locked --bin zword` with rustc 1.98.1. The candidate patch was applied to a checkout of stock and checked against `937579686aed093085905d69f9b12af4ae47834b`. Both binaries therefore carry the same Git stamp. Distinguish them by their SHA-256 recorded in the measurements. Each executable analyzed `/usr/bin/tar` by path on a fresh store, then reopened it with a new process. All 20 ordered exports were byte-identical, including artifact IDs. Each contained 955 complete and 83 partial rows. Compilation jobs shared the host. These are diagnostic runs with counters enabled, separate from the primary benchmark.

| Stage | Stock median | Candidate median | Stock / candidate range across pairs | Pairs faster |
| --- | ---: | ---: | ---: | ---: |
| Fresh wall | 5.548 s | 4.773 s | 1.015–1.247× | 5/5 |
| Fresh CPU | 5.894 s | 5.807 s | 0.984–1.068× | 3/5 |
| Reopen wall | 1.113 s | 0.967 s | 0.911–1.381× | 3/5 |
| Reopen CPU | 0.744 s | 0.722 s | 0.892–1.074× | 4/5 |

The [Lean timing check](results/measure/timing-verdicts.tsv) applies the matched-output rule to the wall medians. The spread in paired reopen times makes that gain uncertain. Fresh wall time improved more than CPU time. The counters identify two targets for subsequent experiments.

1. **Retained results.** The median candidate reopen loads 8,795 segments for 1,038 functions. Instrument repeated versus unique segment identifiers before trying a bounded cache of verified decoded segments. There were no recorded summary misses on reopen.
2. **Durability.** Fresh candidate file and directory sync counts were 49 and 41, versus 51 and 43. The two medians of cumulative sync time sum to 0.869 s on the candidate and 1.008 s on stock. They can overlap across threads and cannot explain a specific fraction of the wall change. Time the intervals when workers actually wait on publication before increasing concurrency. Do not remove durability barriers.

Fresh median summary misses were 582 on stock and 584 on the candidate. Hits were 2,787 and 2,810. These counters give no evidence of a lower miss count on this fixture. Measure an ARM case with repeated calls before generalizing.

## LLVM pass

All [16 input modules](results/ir-final/summary.json) completed before the scan. They totaled 1,676,109,752 bytes. This diagnostic IR used optimization level 1. The timed Cargo release build was separate.

LeanNative evaluated **186,311 eligible scalar instructions** through 2,307 distinct opcode, width and literal combinations. **Zero additional rewrites** were proposed. The [location table](results/ir-final/matches.tsv) therefore has a header and no rows. The [grouped results](results/ir-final/audit.tsv) include multiplicity and the two timing checks. The source shifts above are low-priority candidates. This run did not trace the transformations of each source expression through rustc. It does not cover flagged operations, aliasing, control flow, vectorization, interprocedural optimizations or other pass families.

The [top direct call references](results/ir-final/top-calls.tsv) suggest where to profile next. Allocation-related symbols occur at 384 sites in `decompile::emit::build_inner` and 304 in `decompile::emit_text::emit_with`. Copy-related calls occur at 309 sites in `ssa_build::Builder::collect` and 291 in the `stage_output_in_batch` closure. A separate path, `interop::import_parsed`, contains 809 copy-related and 736 codec-related sites. Its presence in the build does not imply a native sweep invokes it. Symbol matching includes helper functions, generic arguments and compiler-generated branches. The counts are not calls per run. Use per-workload allocation and instruction profiles before redesigning these functions.

## Where to instrument repeated exports

In [write_sweep](../../src/sweep/export.rs), Zword holds the containers for
the session. It traverses the address-ordered results page by page. Each
verified row asks [visit_pseudocode_lines](../../src/decomp_store.rs) for a
manifest and the decoded line chunks, then writes base64 text and serializes
metadata. Holding a container open saves opens but still leaves this work.

The [segment reader](../../src/batch_pack.rs) increments `SegmentLoad` after
the active buffer and column-window checks but before reading the stored
bytes and looking up the paged cache. A count can include repeated reads
or a later cache hit. It does not count unique segments or inflations.
Distinguish unique (container, segment) pairs, requested prefix size,
bytes reread, inflate calls, verification time and encoding time. Attribute
wall time separately from the sum of thread timings.

If repeated reads dominate, compare a bounded window of verified decoded
segments against grouping nearby row requests by container. If independent
chunk decoding dominates, compare a bounded pool that decodes within a page
and drains by original address order. Keep eligibility checks, artifact pins,
integrity checks, partial status, output size bounds and atomic publication.
Compare exact export bytes across worker counts, interrupted runs, edits and
corrupt-store tests. Retain the existing path when its safer fallback is needed.
