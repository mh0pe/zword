# Xbox SDL and platform callback producers

[The release check](release_sdl.py) reopens both module graphs and the three cold receipts. It checks all 82 optional slots left in this cohort after [the broader root walk](roots.json). The [producer certificate](release_sdl.json) adds zero in-image targets. Its exclusions concern nonzero registered service destinations in the model. An empty method by itself cannot prove that the corresponding call instruction is never reached.

## What was checked

- Video has 45 sites and 28 fields. Named and default driver selection use the same Xbox bootstrap. Both call the constructor at 0x13ec10. On success the guest zero allocator provides one 0x3e4-byte record. Its straight-line initialization installs exactly nine methods. None intersects an optional field. A forward register walk from 127 loads or returns visits 1,753 pointer states and finds every one of the 45 method accesses. The only observed writes through these registers into the first 0x124 bytes set the driver name and three surface methods at offsets 0x88, 0x8c and 0x90.
- Mouse has 19 sites and six fields. A 0x9c-byte initialization clears the state. The walk traces seven calls to the mouse accessor and six hint handlers. Its 231 states expose seven writes, all at or beyond offset 0x60. The six callback offsets lie below that range.
- The procedure examines absolute and indexed displacement writes overlapping the monitored addresses throughout 410,813 instruction starts. It also checks immediate pointers, non-executable data pointers, direct calls and jumps, and tracked indirect callers. The signal and TLS setters receive zero from their sole linked callers. The timer, event-filter and USB callback setters have no linked caller or literal reference. The exit count can only decrement from a nonzero value. The cleanup arrays and read-only terminator are zero. All five USB tables in the earlier ten-transition test remain closed under both registration wrappers.

## Scope

This is a closed registration model for the pinned XBE and its existing destination set. It assumes normal entry and return through the original APIs, cdecl register preservation, zeroed allocator returns, normal object lifetimes, and ownership of the driver fields by the linked SDL implementation. The register walk follows constant displacements, simple copies and direct CFG successors. It does not trace arbitrary aliases through stack spills, callbacks, derived indices, external devices, unregistered code, or overlapping bulk writes. A new registration path or a new object owner requires a new check. Keep the conditional dispatch code intact.

To reproduce, run from this directory with the main build and six-file startup evidence used by roots.py.

~~~sh
python3 -B release_sdl.py "$xbe" "$build" "$proof" > "$out/release_sdl.json"
cmp release_sdl.json "$out/release_sdl.json"
python3 -B test_release_sdl.py
~~~

## Which calls are unreachable

[The path check](sdl_paths.py) verifies all 82 PCs under the linked registration and entry model. [Each site](sdl_paths.json) records its branch addresses and the size of its backward search. The check rebuilds the producer census before applying any branch facts. It includes the union of decoded direct edges, fixed and guarded destinations, cold selector and dispatch edges, call continuations, normal fallthrough, trace roots and the XBE entry. It rejects an alternate source into the guarded region. It retains every generated callback and fallback.

| Count or PC | Reason the transfer cannot execute in this model |
| ---: | --- |
| 79 | The backward walk intersects a branch that requires a nonzero field, table entry or count. Register definitions are traced through every incoming path to the test. This includes both event-filter loads at 0xfbaf0 and 0xfbb21, and both mouse guards at 0x101f52 and 0x101f59. |
| 0xf9c3d | The only linked caller needs a live window equal to the current GL window. The latter starts null. Its sole tracked store at 0xf9c4f follows successful return from this very call. Thus there can be no first call. The physical caller at 0xfa06e is in a separate routine at 0xfa040 with no linked caller or literal address. |
| 0x101e76 | The direct null check can be bypassed while disabling relative mode. Both status words start at zero. Enabling with an absent native method commits an enabled and emulated pair. Disabling an emulated mode clears both words and skips the native call. The four Boolean state and request combinations preserve this invariant at API boundaries. |
| 0x147b76 | Both active-list tests require a nonempty timer queue. The pending and active lists start empty. The only external enqueue at 0x147dff is in the unlinked registration routine. Promotion requires a pending item, removal requires an active one and reinsertion follows the callback. Neither list can acquire a first item. |

The state arguments additionally assume live non-null window objects, serialized Boolean mouse-mode transitions, the linked timer worker operating on its own initialized queue and standard bounds for SDL and platform tables. A callback found by a new trace or linked through another driver invalidates the corresponding exclusion. These results do not establish completion of gameplay or arbitrary guest execution.

~~~sh
python3 -B sdl_paths.py "$xbe" "$build" "$proof" > "$out/sdl_paths.json"
cmp sdl_paths.json "$out/sdl_paths.json"
python3 -B -m unittest test_release_sdl test_sdl_paths
~~~
