# Xbox entry, graphics interrupts and scanout

The [paired test](trial.py) starts at the original release entry in two fresh processes. One uses generated C, the other uses Unicorn configured as a Pentium III. Both use the same modeled kernel, memory, file namespace, cooperative scheduling, NV2A setup and Cxbx OHCI device. Neither uses a saved CPU state, game API shortcut or warmed level. The input executable is hashed before and after. The graphics model reads the initial jump and packets from guest memory and dispatches the registered guest ISR and deferred callback. The default model pauses at the first clear command. The Vulkan option delegates MMIO, command execution and display to the Xermu GPU library.

The [first clear comparison](receipt.json) covers 2,123 ordered indirect transfers, 11,407 service calls, 60 file requests, two thread starts, the USB register summary and 23 interrupts. Of 316 submitted packets, the first 315 were consumed. The final packet requires a renderer. Both CPUs reach that boundary at PC 0x10acac. The test compares ordered call sites, service names and stack positions, paths, command data and device summaries. It does not compare every register, service argument or RAM byte. The counters differ by 148 steps. Instruction equality is unproven.

The kernel model has one configuration file, writable in-memory logs, empty data directories, the no-audio marker, a synthetic timing profile and limited thread and device support. USB initialization does not establish controller delivery. See the separate [controller and physics test](../../../next/xbox/) and [Cxbx hardware run](../hardware/). No gameplay is claimed for this cold runner.

A separate [selector test](table.py) checks all 32 valid indices of the status table at 0x7ce82 and two out-of-range controls. It uses the actual loaded destination and compares the resulting PC and stack. These observations are supplemental to the [expanded graph](../graph.json).

## Replay

Use Linux x86-64, glibc with memfd_create, a C compiler, OpenSSL development headers, Python and Unicorn 2.1.4. Use a [fresh expanded module](../../), a [Cxbx USB device build](../../../gaps/xid/DEVICE.md) and the unchanged release v0.2.0-alpha.2. Put the matching xbox/neverballrc file beside the new output directory. The test verifies its digest. Run from the repository root with absolute paths for the inputs and a private scratch directory.

~~~sh
d=benchmarks/console/live/xbox/cold
cc -std=c11 -O2 -Wall -Wextra -Isrc/console "$d/test_objects.c" -lm -o "$scratch/test-objects"
"$scratch/test-objects"
cc -std=c11 -O2 -Wall -Wextra "$d/test_video.c" -o "$scratch/test-video"
"$scratch/test-video"
python3 -B "$d/trial.py" target/debug/zword-console "$xbe" "$build/xbox.mod" "$device" "$scratch/boot" >"$scratch/receipt.json"
cmp "$scratch/receipt.json" "$d/receipt.json"
~~~

The reference records a bitmap of executed instruction addresses. Missing entry shards are compiled by Zword against the same image identity. The generated runner receives compiled code only. It selects its own branches with fresh RAM, stacks, threads and devices. The reference never supplies branch results, register contents or memory snapshots. A missing instruction stops the run. Keep generated guest sources, libraries, inputs and logs private.

## Offscreen Vulkan

Follow the [isolated GPU bridge build](bridge/). The Xermu instance runs only the graphics device. Both x86 CPU processes attach their private RAM with a reserved 1 MiB PRAMIN aperture. Guest mode changes set AV parameters. DAC writes, FIFO submissions, graphics method notifications, vblank IRQ 3, deferred callbacks and the guest's own pulse of the waiting kernel event drive capture. The bridge uses Mesa software Vulkan. The L4 hardware receipts come from Cxbx and are separate.

~~~sh
root="$PWD"
d="$root/benchmarks/console/live/xbox/cold"
v="$d/bridge"
cd "$v"
. ./env.sh
export XERMU_PUSHER=cpu XERMU_VK_STATE_SLOTS=1 ZXVK_TRACE_TRAPS=1
cd "$root"
python3 -B "$d/trial.py" target/debug/zword-console "$xbe" "$build/xbox.mod" "$device" "$scratch/vk" --vulkan "$v" >"$scratch/vulkan.json"
cmp "$scratch/vulkan.json" "$d/vulkan.json"
~~~

The minimal configuration has no graphics assets. The first vblank returns a 640×480 black frame, with the same RGBA hash for the independent CPU and generated C. The receipt records zero lit pixels and is a negative control. A correct interrupt sequence and an equal hash do not establish visible output.

The device can prefetch several methods before the guest acknowledges the first interrupt. GET can reach PUT during that stall. Multiple software notifications may be acknowledged inside one deferred callback. The one-packet-at-a-time trace model therefore uses different interrupt counts. Compare CPU results only within the same device profile.

## Six-file comparison

The additional media test binds just the port's five PNGs and its existing font. Use the original release source ZIP as the final input. The level meshes, classic theme, full menu and game data are not mounted. Input media and rendered frames stay local. Run from the same environment as the Vulkan comparison.

~~~sh
python3 -B "$d/trial.py" target/debug/zword-console "$xbe" "$build/xbox.mod" "$device" "$scratch/media" --vulkan "$v" --assets "$source_zip" >"$scratch/media.json"
~~~

Two clock profiles distinguish timing effects from changes in the dispatch trace.

* The [instruction-clock run](timing.json) charges eight cycles per counted instruction. To reproduce it add --instruction-clock with a fresh output directory. This deliberately fails the strict ordered comparison. The first 152,408 transfers matched. Unicorn polled the timer 58 more times in one interval and generated C polled once more in a later interval. The games reached the same addresses and the same four all-black screen hashes. The 367 synchronization, interrupt, pulse and scanout records matched. No transfer was removed or merged to pass this test.
* The event clock counts about one microsecond at each service reaching the timing path. It advances to the next 60 Hz boundary on a blocking vblank wait. During a timed sleep the thread scheduler advances to the next wake if all runnable threads have yielded. This is a deterministic external timing fixture. It has no claim to Xbox hardware timing, frame rate or instruction equivalence. The full ordered comparison remains enabled.

Run python3 -B test_receipts.py from this directory for offline consistency checks.

The [event-clock result](media.json) matched all 152,220 transfers, 31,300 service calls, 63 file requests, the order of device synchronizations, and both RGBA digests. The second frame had 1,092 nonblack pixels out of 307,200. The display test does not recognize the image content. It stops at the first nonuniform frame. No level was loaded. Generated C counted 257,268,535 steps and Unicorn counted 257,327,898. The comparison checks the explicit boundary observations above and leaves the instruction-count discrepancy open.
