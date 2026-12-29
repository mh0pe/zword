# Incremental and distributed native analysis

`fleet.py` is a Python 3.11+ POSIX client of the Zword native CLI. It runs whole binaries or named function groups. Each host stages local snapshots and uses short-lived local Zword stores. Only exported results, receipts and scheduling files need a shared directory. It does not execute an input binary or its pseudocode.

## Run

Run `cargo native-cli` from the repository root before the first run.
The runner locates `target/native-cli/release/zword` relative to its own
checkout, even when started elsewhere. This build uses mimalloc and
native SHA-256. To use the system allocator, run `cargo native-standard`
and pass `--zword target/native-standard/release/zword` consistently to
`plan`, `run` and `collect`. An explicit path always takes precedence.

Generate a new plan after switching builds or updating the runner.
Cached entries stay on disk and are keyed by both executable and runner bytes.

Keep this manifest and all inputs under one private directory. Every path is resolved relative to the manifest. IDs such as `math` are stable labels across releases. The example uses four independent native inputs and one dependency.

```json
{
  "units": {
    "math": {"path": "libmath.so"},
    "app": {
      "path": "release.xapk",
      "members": ["arm64.apk", "lib/arm64-v8a/libapp.so"],
      "depends": ["math"]
    },
    "display": {"path": "display.elf"},
    "controller": {"path": "image.bin", "cortex_m_base": "0x08000000"}
  }
}
```

For an APK use a single literal member name in the array. An XAPK uses one APK name followed by one ELF member name. ZIP support is limited to unencrypted stored or deflated members, at most 1 GiB expanded per member, 512:1 expansion, an 8 MiB directory and no ZIP64. No archive path becomes a filesystem path. For Cortex-M provide the verified address of the vector table at file offset zero. Other inputs must be native images for which Zword analyzes the file itself, including ordinary ELF. Select a thin image before submitting a universal binary.

```sh
umask 077
F=tools/zword_fleet/fleet.py
M=/private/project/manifest.json
CACHE=/private/project/cache
python3 "$F" plan "$M" --workers 2
python3 "$F" run "$M" --cache "$CACHE" --workers 2 --jobs 2
```

The JSON report lists the requested and actual input SHA-256, output path relative to the cache, content digest, engine status and counts for each group. `seconds` is the original group's compute and publication time, including any wait inside the engine. Time the entire command separately for end-to-end comparisons. A sweep stores Zword's original TSV with provenance pins. Discovery or result status may be partial. Failed, unsupported, incomplete and inconsistent exports stop the run. The output includes the pins, but the temporary Zword store is discarded. Keep a separate persistent engine store when you need to query its underlying artifacts later.

Rerun with the same cache for a new app or firmware release. The exact key binds native content, dependency closure, analysis settings, CLI executable and scheduler. A repack with an identical native library can hit even when the archive name or compression changes. Changing a unit invalidates its declared dependents transitively. Each sweep analyzes its binary independently. Declared dependencies govern invalidation and never inject data from one program into another.

## Reuse unchanged native components across releases

Use `revisions.py` for a sequence of firmware releases when each component
is a complete, independently analyzed native image. It accepts the same
JSON array as `benchmarks/native-fork/waterfall.py`. Each row has `label`,
`path` and the lowercase `sha256` of the native bytes. Raw Cortex-M views
also take `base`. An ELF in an APK or XAPK can specify `members` as above.
Paths are relative to the manifest unless absolute. Only use trusted local
manifests. Supply a new destination for every run.

```sh
umask 077
R=tools/zword_fleet/revisions.py
BIN=target/native-async/release/zword
python3 -B "$R" "$BIN" v1/inputs.json out-v1 --cache cache --workers 4
python3 -B "$R" "$BIN" v2/inputs.json out-v2 --cache cache --workers 4
```

Each release snapshots and hashes all images before looking for complete,
verified TSVs. Reordering or renaming identical components preserves hits.
Identical components in one release run only once. The cache binds the
whole input digest, Cortex-M base, CLI, runner and verifier bytes, worker
configuration and verification policy. Changing any image byte invalidates
that entire image. No old pins are substituted into a modified image. If
components need declared dependencies, use `fleet.py` and its `units`
manifest instead. Neither tool treats an unchanged byte range in a changed
image as proof that a function has the same context.

The private `summary.json` records `computed`, `exact` and `duplicate`
counts and the original row statuses, including partial rows. Report these
counts with timings. A cache hit copies and rehashes the complete TSV.
The measured interval includes snapshots, cache reads, sweeps, verification
and cache writes. It excludes the final summary write and directory rename.
Cold speed comparisons should use the uncached waterfall runner.

- `--reference reference.jsonl` compares every output, including hits,
  with that release's expected fingerprints. Verification defaults to
  `--verify full` for misses. The waterfall options `--verify native`,
  `--verifier PATH` and `--verify trusted` are also available. Trusted mode
  requires a validated reference and also binds its fingerprints into the key.
- `--parallel-images 2 --worker-split 3,1` divides a four-worker budget
  between the first two missing images. Fewer misses reduce the number of
  lanes and divide the same total budget among them.
- The default committed payload and receipt budget is 2 GiB. Set
  `--max-cache-bytes N` to change it. Oversized results are published
  without retention. Entries are evicted in least recently used order.
  Allow extra space for snapshots, temporary output and publication.
- Use a dedicated 0700 local POSIX cache with trusted writers. Cache I/O
  uses advisory locks. Concurrent runs may independently compute the same
  miss. Corrupt receipts or data fail closed. Interrupted writes or evictions
  can leave hidden temporary directories outside the committed byte budget.

## Function-level updates

Replace a unit's full sweep with a `functions` map to analyze a fixed selection by virtual address. Supply file offsets, byte lengths and dependencies from a build or an independently checked map. For example, here the first function depends on the second.

```json
{
  "units": {
    "demo": {
      "path": "demo.elf",
      "functions": {
        "start": {"address": "0x401000", "offset": "0x1000", "size": 6, "depends": ["constant"]},
        "constant": {"address": "0x401006", "offset": "0x1006", "size": 6},
        "extra": {"address": "0x40100c", "offset": "0x100c", "size": 6}
      }
    }
  }
}
```

The runner decompiles each selected address with debug, annotation, class and saved-type overlays disabled. It retains full JSON pages in JSONL. A recursive group of mutually dependent functions shares one claim and fingerprint. All unassigned bytes, including headers, data, build IDs and layout information, are shared context. Changing the map or that context invalidates every function group.

Regenerating the same map with hexadecimal or decimal function addresses, offsets or sizes preserves cache hits. Dependency lists represent sets, so repeated entries and ordering have no effect. A change to `--workers` requires a new pinned plan and invalidates whole sweeps and groups that depend on them. Independent function groups can still hit because targeted decompilation never receives that option.

By default each result must match the entire input. For early triage add `--delta` to a subsequent run. This recomputes changed bodies and their transitive dependents. Other groups may reference complete outputs of an earlier binary under the declared dependency model. A `provisional` reference always retains its original input ID and pins. A missed direct, indirect, caller-side or global dependency can invalidate that inference. The runner cannot prove completeness of the supplied map. No cross-version reference satisfies the exact cache. Run again without `--delta` to finish the current revision before relying on it. Only selected functions are covered by this mode.

## Coordinate several hosts

Run `plan` first and use its `plan` value as `--expect-plan` on all hosts. Each host needs the same logical inputs, engine and runner bytes, and `--workers` setting. `--jobs` controls local concurrency. `--workers` controls the thread count inside each native sweep. Targeted decompilations use one CLI call per page. Allow enough disk for local snapshots, temporary stores and exports.

* With a private shared POSIX filesystem, run the same pinned command on participating hosts. Nonblocking advisory locks distribute groups dynamically. A killed process drops its claim. A replacement worker checks the atomic receipt and hashes the payload before reuse. The filesystem must support cross-host `flock`, coherent reads and atomic rename. Use identical trusted user IDs and private 0700 cache directories.
* Without shared locking, run a different `--shard I/N` on each host with its own cache. The deterministic partition assigns the largest remaining group by byte length to the least loaded shard. Return the private cache trees preserving their relative paths, then run `collect` on the combined directory. Never use an eventually consistent mount as a live lock service.

```sh
# Example with two offline workers. Use 1/2 on the other worker.
python3 "$F" run "$M" --cache "$CACHE" --workers 2 --expect-plan "$PLAN" --shard 0/2
# After combining results, check exact coverage without running the engine.
python3 "$F" collect "$M" --cache "$CACHE" --workers 2 --expect-plan "$PLAN"
```

All peers and cache writers must be trusted. Unkeyed checksums detect corruption but cannot authenticate another writer. Keep private data, plans, outputs and receipts outside the repository. An interrupted publish can leave unreferenced files. A completed receipt with a broken binding or corrupt payload fails closed. Recover from a trusted backup or start a fresh cache.

## Checks

```sh
python3 -m unittest discover -s tools/zword_fleet -v
ZWORD="$PWD/target/native-cli/release/zword" python3 -m unittest discover -s tools/zword_fleet -v
```

The second command includes a Linux x86-64 GCC fixture for stock or forked Zword. It changes a single immediate and checks exact, provisional and refreshed counts. Other tests use an isolated CLI double and cover nested archives, dependency cycles, long chains, partial answers, corruption, competing processes and static shards.
