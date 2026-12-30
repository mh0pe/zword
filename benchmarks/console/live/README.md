# Console platform branches

The common branch is `feat/console-base`. The platform branches are
`feat/console-gamecube`, `feat/console-wii`, `feat/console-ps2` and
`feat/console-xbox`. They share a parent and do not depend on each other.
Keep shared tools here and platform receipts in the corresponding subdirectory.
The [previous results](../finish/) remain a fixed baseline for comparisons.

## Validation

From the repository root run the following on one platform branch. Choose
`gamecube`, `wii`, `ps2` or `xbox`. Use `all` for the review check in a
checkout that combines all four platform branches.

~~~sh
platform=xbox
b=benchmarks/console
python3 -B "$b/live/test_join.py"
python3 -B "$b/live/join.py" "$platform"
~~~

The checker reconciles the original 281 pending sites by image and address.
An in-image result requires an image-specific edge. Kernel exports, external
loaders and physical transitions have real destinations outside the ordinary
image map. Conditional tests show the behavior of one or more inputs.
Caller-provided callbacks demonstrate dispatch with an external provider.
Neither a controlled operand nor an empty field establishes a game binding.

## Rebuild

Use the [pinned release inputs](../README.md) and a fresh output directory.
Only the branches present in this checkout can add edges. The merge keeps
the existing releases and supplemental entry sets for all four platforms.

~~~sh
export PYTHONPATH="$PWD/$b:$PWD/$b/gameplay:$PWD/$b/closure"
cargo build --locked --bin zword-console
python3 "$b/live/combine.py" "$work/combined"
python3 "$b/corpus.py" target/debug/zword-console "$fixtures" "$work/build" -j 2 \
    --supplemental "$work/combined/supplemental.json" --bindings "$work/combined" --trace-sites
~~~

After a shared change, rebase each independent branch onto the new common
commit and repeat its tests. Regenerate the combined manifests from the
checked-out evidence. Do not carry over merged results from an older build.
