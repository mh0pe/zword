# Neverball callback and import replay

The [site review](review.json) starts from the 163 unbound Xbox sites in the
[prior ledger](../../finish/remaining.csv). The expanded translation has
1,510 indirect sites and 2,847 in-image pairs. Of these sites, 1,350 have at
least one observed game destination. The 30 kernel imports and 130 conditional
cases below stay outside that count.

## New in-image evidence

[Ten new pairs](xbox.json) came from seven guest instructions. Three instructions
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
