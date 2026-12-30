# Generated C cold play test

This test starts both CPU processes at 0x1dd010 with fresh RAM from the pinned Neverball NXDK v0.2.0-alpha.2 XBE. One process uses Unicorn configured as a Pentium III. The second executes C emitted by Zword. Both use the original [cold host](../README.md), modeled kernel services, an event clock and Xermu's NV2A device on offscreen Vulkan. They share no live game state. The reference supplies instruction addresses for translating additional code. Generated C chooses each branch from its own guest state.

## Result

Both profiles started from the release entry and entered active gameplay on frame 16. The 15 play frames cover 0.233 seconds of guest time. Each profile logged 20 calls from 0x4ca81 to 0x4e930, 15 distinct nonuniform play images and 14 horizontal ball positions. Each ended with a zero CPU fault. This demonstrates a short playable sequence, without a level-completion or real-time performance claim.

| Paired measurement | [14 files](play.json) | [269 files](play-expanded.json) |
|---|---:|---:|
| Ordered indirect transfers, all matched | 181,753 | 253,915 |
| Distinct sites | 262 | 343 |
| Distinct site and destination pairs | 503 | 598 |
| Identical frame hashes | 23 of 30 | 23 of 30 |
| Identical play frame hashes | 8 of 15 | 8 of 15 |
| Generated C steps | 555,949,507 | 1,066,007,552 |
| Unicorn steps | 556,018,640 | 1,066,076,742 |
| First differing service call, one-based | 783,091 | 1,636,423 |

**Strict equivalence failed in both runs.** Frame hashes diverge at frames 24 through 30. At the same point in the sequence, Unicorn issued one additional NtWriteFile from 0x1175d9. Removing that one call from the comparison aligns the remaining service log. The comparison did not change either CPU run. Sampled velocity components differ from frame 25 onward, by at most 1.35 × 10⁻⁷ in the printed values. All sampled ball positions, game times, states, input events and file requests agree. These comparisons do not establish the cause of the difference.

All six additional destination pairs came from sites with previous bindings. Four are game state dispatches and two are selector destinations. These are supplementary trace observations. Neither run exercised a previously unbound callback. No changes to the historical binding counts are implied.

The expanded volume includes the basic ball, item and geometry meshes and the level textures. The application still logged missing textures for default, mtrl/default, png/clouds1 through 3, png/contrail and png/hills1 through 3. This profile is a curated subset of the release, with no audio. The diagnostic comparison is against an independent x86 CPU using the same modeled graphics device.

## Input and evidence

The host posts Enter, Up and Left key events through the guest's SDL_PushEvent entry (0xfbae0) at vblank. The game maps Enter to its A-button handler. The host saves and restores the waiting CPU, writes the event and its call stack in scratch RAM and checks SDL's result. A log entry for phase 3 identifies this call. Only phases 1 and 2 are GPU interrupt and deferred work. The host reads the current mode to schedule presses. No call goes directly to a level loader, mode transition, physics routine or game input handler. This exercise covers the guest SDL keyboard path. The separate Cxbx USB controller test is still necessary for hardware input.

The [comparison](compare.py) rejects channel mismatches in strict mode. Use `--diagnostics` to retain a comparison record when service calls, pixels or floating-point samples differ. It records these differences, including the first mismatched service, and leaves `exact_channels` false. Ordered transfers, menu transitions, drawn state, file requests, input events, game times and gameplay checks must still pass. The reporting mode does not convert a failed exact comparison into a pass.

The verifier checks every ordered in-image transfer, service log line, file request, key and queue result, mode and sampled ball state, plus the RGBA digest of every frame. It requires a clean stop during drawn play (0x211390), advancing game time, two directions, changing horizontal coordinates and multiple distinct nonuniform play frames. Every generated transfer is checked against the 129 historically unbound Xbox sites. A newly executed site in that group invalidates the result. Equal samples do not prove instruction-by-instruction equivalence or renderer fidelity to a console.

The guest sees a fixed set of read-only paths, an in-memory replay file and in-memory logs. Directory listing is limited. Missing assets stay missing. The no-audio marker is present. The modeled 16 MiB contiguous heap retains its address range and allocation policy. A scratch copy of the host header raises its 128-record cap to at most one record per page, and the expanded run also provides 512 kernel handles. The original XBE and production kernel sources stay unchanged. The source-built Easy 1 SOL has a different digest from the earlier packaged physics fixture. This test does not assert equivalence of those data files.

## Translation details

For the recorded runs the two CPU jobs ran concurrently. The generated runner loaded supplementary Zword shards for newly encountered PCs during execution. It retried the pending instruction only after compiling its guest code. The reproduction script instead runs Unicorn first and translates all the needed instruction starts up front, using the existing startup supplement and the complete execution bitmap. Both runs required the same list of 102 additional PCs beyond the main graph and the earlier startup roots. The host checks each module's CPU ABI and image identity.

An earlier per-write reference run matched the batched reference through 22 frames and 179,327 transfers on the smaller volume. The corresponding generated runs matched one another through nine frames and 168,182 transfers. These prefix checks leave full per-write replay unverified.

## Reproduction

Use the [Vulkan bridge](../bridge/), the Cxbx device library, the 410,151-node module, its adjacent xbox.graph, and a completed six-asset cold run with the startup supplement in its output folder. The source ZIP digest is `be9781bdcaf88d5af049ff60455ae2e607d3cf2d0c04dbe1041ff246f6e825d0`. The source root below is a private unpacked copy of the matching port source archive. Build only in that scratch copy. The 14-file profile requires the Easy 1 map alone. The 269-file profile also uses the following meshes and source textures. Keep game inputs, generated code, logs and images private.

~~~sh
set -e
d="$PWD/benchmarks/console/live/xbox/cold"
z="$PWD/target/debug/zword-console"
(
    cd "$source_root"
    make -j2 mapc
    for m in data/map-easy/easy.map data/ball/basic-ball/*.map data/geom/*/*.map data/item/*/*.map data/map-back/clouds.map
    do
        ./mapc "$m" data
    done
)
(
    cd "$v"
    . ./env.sh
    export XERMU_PUSHER=cpu XERMU_VK_STATE_SLOTS=1 ZXVK_TRACE_TRAPS=1 LP_NUM_THREADS=2
    python3 -B "$d/play/run.py" "$xbe" "$z" "$build/xbox.mod" "$device" "$v" \
        "$source_root/xbox/neverballrc" "$source_root/data" "$scratch/media" "$scratch/play" \
        --batch --diagnostics > "$scratch/play.json"
)
python3 -B "$d/play/test_play.py"
~~~

Use a fresh output directory for each run. Add `--expanded` for the larger volume. The optional `--batch` switch coalesces contiguous ordinary command packets after startup. It submits before register observation except the CPU write-combine barrier, at software methods, at discontinuities and at the batch limit. It changes host scheduling. Compare it with the default per-write policy separately before making any timing or GPU equivalence claim.
