# Neverball callback and import replay

The [site review](review.json) starts from the 163 unbound Xbox sites in the
[prior ledger](../../finish/remaining.csv). The expanded translation has
1,510 indirect sites and 2,850 in-image pairs. Of these sites, 1,351 have at
least one observed game destination. The 30 kernel imports and 129 conditional
cases below stay outside that count.

## New in-image evidence

[Thirteen new pairs](xbox.json) came from eight guest instructions. Four instructions
were in the old ledger. The other four came into view when the first new
audio destination was translated. [The guest probes](check.py) verify the
following paths against the pinned release.

* The SDL converter installs a final sample swap for mono U8 to stereo signed
  16-bit big-endian output. Four big-endian input formats activate the same
  filter earlier. The tests follow the next function for each input and compare
  the stereo output with equivalent little-endian data.
* A partial PNG inflate produces a nonempty window. Keeping its width preserves
  it. Reducing the width invokes the allocator's release method.
* The pre-enumerated controller issues a real input request. Cancelling it,
  signaling the next frame and delivering the deferred interrupt runs the
  installed completion and empties the unlink queue. The previous HCCA test
  did not inspect that per-request field.
* [PNG writer flush](flush.py) supplies three destinations at a single jump, `0xeb88e`. The writer constructor installs the default flush routine. The application's file writer and the library's memory writer replace it. The test runs the actual setter sequences on guest-created writers. It supplies the file handle and object pointers. The instructions in the original image supply all three method addresses. Generated C and Unicorn agree at every step from the lookup through the tail jump. The comparison stops at the callee entry. Ordinary gameplay need not request a flush.

[Observation records](observations.json) give the call instruction, destination,
source and slot. [Trial details](trials.json) also include repeat registrations
and a JPEG storage test. Both virtual array types remain resident when memory
is available. Under a one-byte cap they take the error path without installing
a backing store.

[Whole-path checks](paths.json) compared all five generated C audio filter
chains with Unicorn on the same configured objects. They also exercised
the actual release caller for directory enumeration from open through close.
It returned exactly the configured drive mask for zero, one and four drives.
The three runs executed 38, 83 and 218 guest instructions respectively.

## Optional methods

The [lifetime checks](lifetime.py) examine 38 sites, including the empty reader side of the now-bound flush jump. [The results](lifetime.json) compare short guard paths using generated C and Unicorn on guest-created objects. Each path includes the arrival PC. Integer registers and the local stack window are checked before accepting a skip. Four backing-store methods are checked through the resident and failed allocation paths in Unicorn. The comparison does not claim full decoder equivalence.

The constructor test runs the 35 valid inflate width encodings and repeats the initialization block with a dirty window word. The release clears it before testing it. The Vorbis caller writes a null filter. The font check queries all seven registered modules for the PostScript service and checks all four writing systems. The JPEG tests require the same error unwind and resident row contents as the original probes. Slots outside the tested object lifetimes may need different evidence.

The [registration and cold replay checks](VACANT.md) cover the other 92 optional sites. The original [provider trials](providers.json) stay available as transfer controls, including the PNG reader case where another object supplies valid targets.

## Startup and callback reachability

The [graph walk](roots.py) uses the main module and the [six-file cold replay](cold/README.md) startup module. The [result](roots.json) includes a diagnostic entry-only traversal. That traversal misses asynchronous roots. The second walk adds every one of the 64,899 reference instruction starts, recorded in-image destinations from both modules, trace roots, cold-run targets and status-switch targets. The widest walk adds every four-byte window in each image section that equals a represented PC. The 71,087 starting points reach 395,895 instructions. Ten of the 129 open calls have no path in this widened graph.

Both conditional successors are possible. Calls can return to their successor, including imports. The walk continues linearly through nine additional instructions after the generated XGETBV stop. Unknown method targets are never guessed. The result assumes the retained targets, normal call and return discipline, and the stated entry points. Unrecorded computed jump destinations, different callers or changed external behavior can invalidate an exclusion. It does not show that any of the other 119 instructions execute.

Use the same main build as the site check and the original six-file replay directory containing extra.graph, extra.mod/nodes.bin and executed.bin.

~~~sh
d=benchmarks/console/live/xbox
python3 -B "$d/roots.py" "$xbe" "$build" "$proof" > "$out/roots.json"
cmp "$out/roots.json" "$d/roots.json"
~~~

## Other outcomes

The [provider trials](providers.py) install external stop values in private
test objects, using release-created objects and registrars where available.
The generated C instruction and Unicorn must agree on the destination,
return link and stack for all 128 sites. No provider code executes. Some
tests enter immediately before the load or call, so this checks the dispatch
contract without claiming the game normally reaches it. Two [negative
controls](guards.py) compare executed guest instructions for the fresh inflate
window and the empty release termination list.

The [kernel test](imports.py) reruns the load and call checks for 30 sites
across 13 exports with the model in [xbox.h](../../../../src/console/services/xbox.h).
The service arguments are controlled. Each test checks the actual side effect
or return value and the return address and stack adjustment. The tests execute
the load and call independently of intervening instructions. The prior
fallback and rejection checks also run.

The optional adapters model memory statistics from a configured snapshot,
a synchronous display latch, a bounded preformatted debug message, DOS drive
enumeration and an opaque digest context. The digest test uses OpenSSL EVP
with fresh initialization for each call. It does not verify continuation
after finalization in the release's random-number path. Display state alone
does not validate NV2A rasterization. Device state and guest RAM are private
to the caller. Unconfigured adapters reject requests.

## Reproduction

Use a fresh [expanded build](../) and a new scratch output directory. In addition
to the ordinary console dependencies the profile check needs OpenSSL development
headers and libcrypto. Run these commands from the repository root.

~~~sh
d=benchmarks/console/live/xbox
bash "$d/replay.sh" "$fixtures" "$build" "$out"
python3 -B "$d/test_xbox.py"
python3 -B "$d/../join.py" xbox
~~~

The separate SDL software renderer comparison reproduced the
[prior receipt](../../bindings/render.json) byte for byte on the expanded
module, including all 246 stages and 15 pixel readbacks. To repeat it, use
the same fixture and build paths from above.

~~~sh
python3 -B "$d/../../next/xbox/render_probe.py" \
    "$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe" "$build/xbox.mod" "$out/render.json"
cmp "$out/render.json" "$d/../../bindings/render.json"
~~~
