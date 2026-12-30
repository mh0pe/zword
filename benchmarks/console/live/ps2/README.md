# PS2 callback contracts and matched frame boundaries

The release's only application reader is `stbi_load_from_memory`. It disables callback refill. The two public image APIs accept an external reader, the two audio registrations have no application caller, and the SDK exit list starts empty. The [prior audit](../../bindings/ps2/) checks these facts against the original ELF and pinned source. There is no observed game-supplied destination for any of the 48 sites in this set.

[All 96 dispatch trials](callers.json) passed. The [header check](reader.json) and [decoder check](decode.json) matched the pinned source on 745 cases across all 45 image callback sites, for 2,626 callback events. These are tests with caller-supplied streams. The release retains its memory reader.

The [release-entry check](COLD.md) extends the mixed execution comparison below to the entire ELF text range, including startup, image loading, SDK routines and draw commands. It also tests the optional calls against the full recorded graph.

## Testing enabled paths

[callers.py](callers.py) compares the generated C module against Unicorn using two distinct sets of test inputs. It checks paths in execution order, all 32 integer register low words, the taken target, the delay slot, the return link and relevant arguments. The initial and final hashes cover the original file. Each engine must also preserve the loaded text. No callback code is placed in the game. Aligned values outside the executable are stop points in these tests. These test inputs contribute zero bindings to the game graph.

| Sites | Entry conditions and checks |
|---:|---|
| 2 | Start at each public callback API. Let the original load and store pairs copy all three reader slots. Check the first read request, including its 128-byte limit and actual stack buffer. |
| 43 | Enter each decoder slice at its guard or preceding exhausted-buffer branch. Reuse the reader fields copied by the game. Follow the enabled branch through its actual pointer load, including read, skip and EOF cases. |
| 2 | Call both SDK sound registrars. For fill-buffer, stop at the IOP request and resume separately with failed and successful return codes. Only success installs the handler. The event handlers must load the original user argument in the delay slot. |
| 1 | Supply a one-element exit list and run the SDK shutdown routine through its first dispatch. The application does not register this test entry. |

The `get8` check also resumes the guest after a two-byte refill, consumes the second byte from its buffer, returns zero on an empty read and checks that another read takes the disabled path.

## Reader comparison against source

[reader.py](reader.py) invokes the complete public image information API with a caller-provided stream. It tests 15 TGA headers, five PNG headers and four JPEG headers with 17 short-read limits each, including rejected zero widths and invalid depth values. The host C reference compiles the pinned image library with the same decoder switches and substitutes four fixed-width typedefs for the PS2 SDK types. Generated C and Unicorn execute the same guest entry and must agree with each other on the ordered sites. The Unicorn runner selects the MIPS64 Release 2 CPU for conditional moves. It interprets the EE three-register multiply extension separately and records those PCs in `ee_mult`. The earlier 48 dispatch checks use unmodified Unicorn semantics. Both guest tests must match the source on status, dimensions, channels, read sizes, skips and EOF events. All 408 metadata cases agreed, including 289 accepted and 119 rejected inputs. The input streams produced 1,507 callbacks across 11 sites.

[decode.py](decode.py) exercises another 337 cases against the source, with 1,119 callbacks across 39 sites. It calls the public loader 49 times. It also enters each of the TGA probe, metadata and load routines 96 times to vary the buffer state independently of the public loader's format test. For the exhausted buffer test, the source consumes a one-byte prefix and the guest starts with that prefix already consumed. The tests include raw, indexed and run-length-encoded TGA data plus a one-block grayscale JPEG with padding before its end marker. The source and generated C must agree on returned dimensions, channels and decoded pixel bytes for the 145 loads. They must also agree on the ordered stream calls. A bounded, 128-byte-aligned guest scratch allocator handles the two application allocation routines in these tests. The decoder runs in guest code. This second comparison uses native source and generated C only.

## Comparing completed draws

[boundary.py](boundary.py) observes the guest at `0x125278`, the return from `gRenderer.endFrame` in the main loop. It records each indirect transfer as a site, destination and guest update number. The host records the texture counter when the original 780 frontend iterations finish, then allows up to three more frontend calls for the emulated CPU to complete draw 779. The comparison ends at that guest boundary. The harness fails if it cannot reach it. It checks the ordered trace against the independently counted transfers in both engines and compares the two traces directly. The earlier player, framebuffer, text integrity and registration checks remain enabled.

The [fresh comparisons](boundary.json) matched all 68,499 ordered transfers, including 47,523 in generated code, 208 player samples and eight framebuffers. Neither input activated any of the 48 optional calls in the application. The earlier seven-jump difference at `0x12abb4` disappeared at equal guest boundaries. Both engines continued to execute texture transfers after the frontend iteration limit. No guest jumps were inserted or dropped.

| Input | Draw jumps when the frontend returned, C / Play! | Draw jumps after 779 completed draws, C / Play! | Ordered transfers |
|---|---:|---:|---:|
| Attack | 5,120 / 5,118 | 5,131 / 5,131 | 34,225 |
| Idle | 5,207 / 5,195 | 5,207 / 5,207 | 34,274 |

The module was linked from the new build's PS2 objects with GCC 13.3 before the rest of the console build finished. Its digest is in each receipt. This is still mixed Play! and generated C execution.

## Reproduction

Build the [generated module](../../finish/) and obtain the [pinned emulator inputs](../../gameplay/play/). Start in a fresh directory containing the matching Play! source checkout `src`, `play_libretro.so` and `libretro.h`. Use absolute paths for the console benchmarks, fixture root and build outputs. The callback test uses Unicorn 2.1.4 and the ordinary C compiler. The gameplay comparison uses the same emulator bridge, input sequences and diagnostics as the [previous PS2 comparison](../../bindings/ps2/).

~~~sh
elf="$fixtures/ps2/source/demos/bin/dungeon_game.elf"
python3 -B "$here/callers.py" "$elf" "$build/ps2.mod" --console "$console" > callers.json
python3 -B "$here/reader.py" "$elf" "$build/ps2.mod" "$source" --console "$console" > reader.json
python3 -B "$here/decode.py" "$elf" "$build/ps2.mod" "$source" --console "$console" > decode.json
python3 -B "$here/boundary.py" "$elf" "$build/ps2.mod" --console "$console" > boundary.json
python3 -B "$here/test_ps2.py"
~~~

Here `$source` points to [the pinned source tree](https://github.com/glampert/ps2-homebrew/tree/602441a6877a3136709d6320664340d52e3027a1), and `$here` is the absolute path to this directory. The offline tests read the committed evidence. Use `--check-only` on the boundary script to recheck private logs from a prior run. Extra emulator iterations and the number of texture transfers completed when the frontend returns can vary with scheduling.
