# Matched native-export benchmark

This Linux harness uses Python 3.11 or newer and two local Zword executables
built with matching tools and build flags. It takes a private input manifest,
checks the bytes, and starts a fresh Zword store for each build and round.
The host page cache stays in place. Run a pilot first to warm the input files
and catch unsupported formats.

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
  --stock "$STOCK" --output "$PILOT" --rounds 1 --workers 4 --cpus 0,1,2,3 \
  --graph-search
python3 -B "$BENCH/compare_native.py" --inputs "$MANIFEST" \
  --stock "$STOCK" --candidate "$CANDIDATE" --output "$RESULTS" \
  --rounds 3 --workers 4 --cpus 0,1,2,3 --graph-search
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
