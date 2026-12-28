# Zword optimization audit

The audit enumerates review sites under `src/`, optionally examines emitted Rust LLVM IR, and runs LeanNative's actual `WordPeephole.rewriteOp` on the supported operations. TurboLean builds LeanNative's imported modules and the local proofs. None of these checks establishes equivalence of all Rust code or rules out optimizations outside the modeled subset.

## Run

Use Python 3.11 or later, Lean 4.37.1, Lake and TurboLean. The test run used Linux x86-64, TurboLean 1592ca09, and the LeanNative and LeanSys revisions pinned in `setup.py`. The setup script downloads six upstream modules, checks their digests, and leaves the checkout untouched. Run the commands in this directory, with the Zword checkout two directories above it.

```sh
root=$(cd ../.. && pwd)
work=$(mktemp -d)
python3 -m venv "$work/venv"
. "$work/venv/bin/activate"
python3 -m pip install -r requirements.txt
python3 setup.py "$work/project"
(
  cd "$work/project"
  lake update
  turbo-lean build --no-daemon --telemetry off Audit
  lake env lean Axioms.lean
)
python3 -m unittest -v test_scan
python3 scan.py "$root" "$work/source" --project "$work/project"
```

For an LLVM scan, use a fresh target directory and specify the crate's own emitted files. A build profile, optimization level, feature flags, target architecture and inlining choices all change these counts. Compare like builds.

```sh
(cd "$root" && CARGO_TARGET_DIR="$work/target" cargo rustc --release --lib --locked -- --emit=llvm-ir)
python3 scan.py "$root" "$work/ir" --project "$work/project" \
  --llvm "$work"/target/release/deps/zword*.ll
```

To capture a supplemental instrumented comparison, set `STOCK` and `CANDIDATE` to the two executable paths. The commands below process the local tar executable as data. They do not execute the sample.

```sh
python3 measure.py "$STOCK" "$CANDIDATE" /usr/bin/tar "$work/measure"
python3 scan.py "$root" "$work/paired" --project "$work/project" \
  --timings "$work/measure/timings.tsv"
```

## Interpretation

- `summary.json` records the source tree digest, number of parsed files, function and site counts, any files with parser errors, loop leaders and LeanNative verdict counts. The digest covers each sorted `src/**/*.rs` relative path, a zero byte, and the SHA-256 of its bytes, including skipped test files.
- `review.tsv` lists syntactic calls by file, line, function, loop nesting and class. Loop depth counts enclosing explicit loops. A call in a branch may execute rarely. Some methods such as `clone` on an Arc can be cheap. The parser skips obvious test paths and attributes, does not resolve features, macros or concrete Rust types, and may include inactive branches. For affected files a second parse preserving line numbers handles Rust 2024 `unsafe extern`, borrows of locals called `raw`, and grouping of a range bound starting with an array literal. The original bytes are used for the tree digest. A compatible parse is accepted only if no parse error remains.
- `calls.tsv` counts selected direct call sites in the supplied LLVM modules using symbol and comment hints. Counts include generic and inlined library code. They measure static instruction sites, not runtime cost.
- `words.tsv` maps each selected instruction to its function, line and rule outcome. `input.tsv` groups identical opcode/width/constant triples for Lean evaluation. `audit.tsv` preserves every group, multiplicity and verdict. The parser checks the correspondence of every result row. In source mode a typed unsigned constant or cast is a hypothesis, since operator overloading and other Rust semantics are unresolved. LLVM mode considers single-line, unflagged scalar operations on one register and one literal of widths 8, 16, 32 or 64. The subset covers add, sub, mul, unsigned divide and remainder, bitwise and/or/xor and logical shifts. It excludes signed division, invalid shift counts, zero divisors, and instructions marked with overflow or exactness flags. There is no full LLVM poison model. A detected source simplification may already have been emitted by rustc. A zero remaining count is specific to this rule set.
- `measurements.json` retains per-trial output hashes, coverage, CPU and wall times, event counts and timings from Zword's `ZWORD_IO_STATS`. Each round alternates which build runs first. Each build gets a fresh store and an immediate second export from the same store. Both use a new process. Working directories and stores are temporary. Kernel caches are not flushed. Operation times sum over threads and may overlap. Missing telemetry is recorded as null. The helper rejects missing or failed rows and differences in ordered export content, excluding only the graph and decompilation artifact IDs. It records raw byte equality separately. Partial rows remain partial.
- `timings.tsv` contains four tab-separated columns without a header, in order label, matched flag, stock median ns, candidate median ns. The Lean timing rule gives zero credit for mismatches and regressions. Review raw deltas and trial spread, including slowdowns. Any improvement in a median needs confirmation on additional workloads. The comparison helper supplies the matched flag, which is not a kernel proof of identical external files.

## Frame boundary experiment

`rustc -O frame_boundary.rs -o "$work/boundary" && "$work/boundary"` compares the two first-offset searches in frame inference against an indexed lookup on sorted offsets. For every size it checks equality on 65,536 deterministic strict and inclusive queries, then alternates nine timing rounds. The printed nanoseconds are medians for the full query batch. These synthetic query distributions are independent of the Zword benchmark and cannot establish an end-to-end improvement.

## Proof scope

`Audit.lean` checks sharing a pure answer under equal observations, lossless compact round trips, phi arena slices with adjacent end offsets, ordered group publication, valid persistent hits, conservative dependency invalidation and exact distributed multiset coverage. It also checks the timing rule and three fixed-width strength reductions for all inputs. `Axioms.lean` reports theorem dependencies. These are model obligations. The Rust bridge, hash identity, dependency closure, crash safety and generated code are outside their proof scope. The audit invokes the upstream LeanNative pass directly and does not build its complete proof suite.
