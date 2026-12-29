# Native performance fork

This fork targets the upstream [v0.2.6](https://github.com/sai2fast/zword/tree/v0.2.6)
analysis profiles. From the checkout root, run `cargo native-cli`.
The [fleet runner](../tools/zword_fleet/README.md) uses the resulting
`target/native-cli/release/zword` by default. This locked release build
uses mimalloc, native SHA-256 on supported targets and the usual BLAKE3
section format. It uses no profile-guided optimization.

For lower peak memory, run `cargo native-standard` and pass
`--zword target/native-standard/release/zword` to the runner. Both builds
can coexist. Use a separate private store per build for
[matched comparisons](../benchmarks/native-fork/FIRST_EXPORT.md).
The Cargo package defaults, MCP server and distribution builds are unchanged.

## Six changes

| Work | When it runs | Correctness boundary |
| --- | --- | --- |
| Persistent tables | Supported on-demand queries reuse decoded whole-image tables in a local store. See [image_tables.rs](../src/decompile/image_tables.rs). | Lookup checks image, build, table version, fingerprint, framing and applicable trust policy. Misses and malformed tables fall back to recomputation. Coverage depends on architecture and table type. |
| Bottom-up summaries | A [sweep](../src/sweep.rs) uses direct-call order where available. Compatible ARM32, AArch64, MIPS32/64 and x86 callees can publish signatures for later callers through the existing shared cache. | Control-flow hints guide work order. Reuse still requires the selected profile, mode and budget. Recursive and unresolved calls can require fresh analysis. |
| Compact intermediate representation | [SSA construction](../src/decompile/ssa_build.rs) packs phi definitions in one contiguous vector with 32-bit end offsets. Graph renumbering moves target lists and builds a single adjacency table. | Existing limits bound offsets. Sorted placement preserves block and variable order. Other IR structures keep their existing ownership. |
| Concurrent serialization | For eligible grouped plans with over 512 candidates and multiple workers, [sweep-run --all and sweep-export](../src/sweep/complete.rs) can prepare packs concurrently. Three or more workers allow two preparers. | A single publisher preserves ordering and durability. Group size is capped at eight batches, with existing byte limits and fallback paths. |
| Incremental revisions | The [POSIX runner](../tools/zword_fleet/README.md) keys exact results on native bytes, dependency closure, build and settings. It can reuse a library after a container repack. | For changed files, selected function reuse with `--delta` needs a supplied byte and dependency map and stays provisional. Exact mode refreshes it. |
| Distributed jobs | The same runner schedules whole inputs and strongly connected groups. Use independent static shards or a trusted shared filesystem with coherent locking. | Pin a common plan on every host. Collection checks coverage and payloads. Each native CLI process uses its own local store. |

## Upstream changes

- [#125](https://github.com/sai2fast/zword/pull/125) contributes faster hashing,
  alias processing and call scheduling. The merge retains 0.2.6 memory-order checks.
- [#162](https://github.com/sai2fast/zword/pull/162) includes #125 and changes
  analysis policy as well as execution. The main branch carries over call ordering,
  batching, stored deflate blocks and grouped sync with 0.2.6 profile definitions.
  The older branch assigns different meanings to profile bits 60 and 89.
  [compat/profile-207](https://github.com/mh0pe/zword/tree/compat/profile-207)
  preserves that alternate discovery and semantic behavior on its original base.
  Keep its stores separate. The default benchmark targets 0.2.6.
- [#171](https://github.com/sai2fast/zword/pull/171) adds persistent image
  tables. Cached evidence can shorten the first analysis in a later process.
  Reopening a completed export exercises a different path.
- [#200](https://github.com/sai2fast/zword/pull/200) retains eligible open
  containers during graph reads. Test stored-graph queries separately from export.

## Validation

Run the library tests, then check the runner against the built CLI.

```sh
cargo test --lib --locked
cargo native-cli
export ZWORD="$PWD/target/native-cli/release/zword"
python3 -B -m unittest discover -s tools/zword_fleet
python3 -B -m unittest discover -s benchmarks/native-fork
```

The [matched benchmark](../benchmarks/native-fork/README.md) separates first export,
reopen, individual queries, and exact scheduler replay. Compare ordered addresses,
statuses, text and provenance before interpreting times. A match with stock can
include partial analyses. Kernel caches, host contention and workload size affect
these timings. Keep input manifests, stores and exported artifacts private.

## Follow-up analysis

The [optimization audit](../tools/lean-audit/RESULTS.md) links the source and LLVM
inventories, arithmetic checks, proof dependencies and an independent public
executable experiment. The [reproduction steps](../tools/lean-audit/README.md)
explain how to regenerate the complete lists with the same parser.

## Native sweep and replay changes

1. The CLI passes the worker count to the exporter. At 128 or more
   candidates, up to eight readers pull work from a bounded queue across
   page boundaries. Within each 32 or 64 row chunk, a publication batch
   hint puts related lookups together. The hint never supplies an identity.
   One coordinator checks addresses in order and writes consecutive byte
   ranges in the requested order. The queue holds at most two extra chunks
   beyond the active reader count. Each chunk buffers up to 1 MiB of encoded
   rows. The coordinator streams unencoded rows using the same verifier.
   These bounds exclude the input rows, indexes and ordinary file buffers.
2. Each scoped reader holds up to 32 verified sections with a combined
   payload capacity of 2 MiB. A weak reference table lets concurrent readers
   share a live inflation. The first worker can decompress the full section.
   A partial request can still fall back to decoding the required prefix.
   Reuse across readers requires an exact match on the freshly read stored
   bytes and section metadata. A hit saves decompression and still incurs
   I/O. Each window ends with its reader. Interactive reads retain the
   shorter prefix path.
3. Stack-frame queries scan short offset lists. Starting at 16 offsets, they
   use a binary partition with the original strict or inclusive boundary.
4. SSA assembly borrows immutable inputs, emission reuses known successors,
   and short headers avoid rebuilding their text and formatting runs.
5. The per-image cache retains successful top-level argument masks. A key
   includes the entry, convention, analysis profile, stub handling and
   caller options. Recursive subqueries have different budgets and bypass
   this cache. Publishing one signature avoids temporary grouping vectors.
6. Result records use in-place stored-block framing and smaller scratch
   buffers. On non-macOS targets, a sync group uses at most four lanes.
   Publication still waits for successful synchronization. The existing
   macOS group commit path is unchanged.

7. For eligible MIPS32 and MIPS64 images, direct calls and jumps inform
   scheduling. The analyzer records delay-pair and split-block limits so
   that the existing signature cache can check whether a result fits the
   caller's budget. The other delay-slot architectures remain conservative.
8. For an owned, reusable AArch64 ELF snapshot without dispatch tables,
   a refinement that only removes paths can reuse the decoded rows.
   It recomputes reachability, leaders, calls and diagnostics. Uncertain
   cases, including path-dependent decoding, fall back to a fresh traversal.
9. The batch index stays available to other readers during file admission.
   A pinned semantic lookup moves the checked manifest into its decoder.
   Local artifacts still take precedence. Callers must supply a full pin,
   and a reader lacking 04 support still reports unsupported containers.
10. The line decoder validates the text column once and checks every split
    for UTF-8 boundaries. It uses a fixed-size token tuple, a fast path for
    short varints and a retained scratch buffer for each export reader.
11. Large pipelined runs without a time budget or cancellation flag can
    stage up to four times the previous 1 MiB group threshold. The pending
    threshold, publication order, maximum batch count, progress timer and
    durable file and directory barriers stay in effect. Staged sizes are
    flush triggers. Rows already claimed or queued can exceed them.

For the separate compression experiment, see the
[section benchmark](../benchmarks/native-fork/codecs/README.md).
Both [existing writable formats](batch-formats.md) retain their codec.
Only the explicit migration command changes a project's section hash.

Use `--workers 1` to isolate serial replay. Requested workers and the sweep
report's worker count can both exceed the number of export readers. Set
`ZWORD_IO_STATS` to a fresh private file to distinguish segment reads
(`segment_load`), verified reuse (`segment_hit`), decoder attempts
(`segment_inflate`) and raw copies on misses (`segment_raw`).

## Sweep throughput

The default CLI includes these changes for first export and replay.

* The emitter uses one layout plan in the normal case. A retry discards
  appended temporaries and pending folds before assigning the next layout.
  Small register groups stay inline. Spelling and octal escapes avoid
  temporary strings.
* A join with d incoming edges sorts phi operands in O(d log d) worst-case
  time. The predecessor lists already use increasing block IDs, so each
  comparison uses the predecessor ID directly. The fixed-point pass
  compacts its worklist in place.
* The batch writer recognizes a key above the high-water mark without
  searching old rows. Inserting 512 strictly increasing keys used to
  inspect 130,816 earlier entries. Equal and out-of-order keys keep the
  artifact identity check.
* Empty diagnostics use the same serialized bytes and digest without
  creating a new serializer buffer. Other diagnostics use the general
  encoding path.
* Compact text export validates the line and token streams before
  visiting borrowed strings. It avoids allocating display annotations
  and populating the interactive page cache for a text scan. Existing
  pack integrity checks, full-line reads and older formats remain available.

The [throughput build](../benchmarks/native-fork/README.md#throughput-build)
adds two optional changes for Linux batch jobs. Compare peak resident memory
as well as elapsed and CPU times before adopting it. Keep the default build
for a comparison of source changes alone.

## Project format selection

See [batch formats and explicit migration](batch-formats.md). New projects
use BLAKE3 section checks. A project's existing section format takes
precedence over the environment. The index and content IDs use SHA-256.

## SHA-256 v1 and hardware acceleration

`zword hash-info` reports the content digest algorithm and version, digest
length, bulk sweep backend, host architecture and whether the host advertises
dedicated SHA-256 instructions. It opens no store. The flag for instructions
is a CPU capability. A processor without those instructions can still use
optimized vector code.

All existing untagged SHA-256 identities in these paths are implicitly
`sha256-v1`. The same inputs, ordering, digest length, binary pins and
lowercase hexadecimal spelling apply across both backends. The analyzer
version, pack framing version and hash scheme are separate. The scheme and
backend report live outside the hashed bytes. Old stores therefore need no
rewriting. Existing versioned checksum formats retain their original readers.

Both native CLI commands enable `native-sha256`. Plain Cargo builds use RustCrypto. The `native-sha256`
feature uses ring on the little-endian targets below for SHA-256 section checks,
result batches, spools and page hashing. It also covers streaming and
whole-buffer calls in these paths. Other targets keep RustCrypto. APIs
with typed digest outputs can still use their original implementation.

| Host | Native SHA-256 options |
| --- | --- |
| x86-64 Linux, macOS, Windows and Android | SHA extensions when available, with Intel AVX, SSSE3 and generic fallbacks selected by ring |
| ARM64 Linux and Android | ARMv8 SHA2 when advertised by the operating system, with a portable fallback |
| ARM64 macOS and iOS | Apple Silicon SHA2 |
| ARM64 Windows | ARMv8 crypto capability check through Windows, with a portable fallback |
| 32-bit ARM Linux and Android | NEON when available, with a portable fallback |

These are backend targets. Platform support for the rest of Zword,
particularly the CLI and store, is a separate check. A feature-detection
result in `hash-info` is the host capability exposed by Rust. It does not
instrument the backend to identify an individual instruction. A null
value means this probe has no detector for that architecture.

Use the platform’s Rust target, C toolchain and SDK. See the upstream
[ring build notes](https://github.com/briansmith/ring/blob/2723abbca9e83347d82b056d5b239c6604f786df/BUILDING.md).
For Windows ARM64 use the ARM64 C++ tools and Clang. For Apple targets use
the applicable Xcode SDK. For Android use the appropriate NDK compiler.
Leave the CPU baseline generic for distributable artifacts. Do not force
SHA instructions globally. The backend will choose a supported path.

Compare on the target machine. Small inputs are sensitive to startup
cost, and a machine already using SHA instructions may see little gain.

When a batch manifest is first read, the reader retains the full 32-byte
digest alongside its immutable bytes. Subsequent full-pin comparisons
reuse that exact digest. A matching index prefix alone is insufficient.
Derived recipes keep their recorded ID and still require validation when
materialized. A cached segment retains the verified bytes for comparison
against later reads. The cache does not waive file reads or damage checks.

The footer identifies each section algorithm. A future change to the
content identity scheme would separately need a wire-format identifier,
a v1 reader, new cache keys and cross-version tests.
