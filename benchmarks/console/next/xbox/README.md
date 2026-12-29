# Xbox gameplay at the game API

The release is Neverball for nxdk v0.2.0-alpha.2. The three cases start with the original XBE sections in fresh memory. No emulator CPU snapshot, ball trajectory, controller state, generated game source or executable image is distributed here.

## Execution boundary

The driver initializes the kernel profile and TLS and runs the original runtime initializers, config, server initialization, play-state selection, SDL events and joystick initialization through the generated dispatch interface. It loads the immutable geometry of the easy level into the guest's warm level cache. The game allocates its own ball, registers the USB interrupt and DPC callbacks and polls the SDL event queue. The test supplies a pre-enumerated device. The compiled Cxbx OHCI and Duke sources deliver the input data by DMA. The game consumes the interrupts and rearms the pipe. There is no default controller state injected into the game loop.

Each direction starts with one centered report. A further 30 reports and 30 server ticks exercise neutral, positive or negative stick input. The comparison checks the complete ordered indirect transfer traces for setup, gameplay and the server-step subset, plus kernel service counts, descriptor addresses, controller payloads, DMA and MMIO counts. It compares each of the seven 32-bit floating-point values at all 31 sample points per run, including signed zero. The instruction budget includes the runtime initializers. Service and edge observations start after the six runtime setup calls. The reference runs x86 through Unicorn and shares the OS profile, level loader and Cxbx USB implementation. That comparison isolates the CPU translation and dispatch.

The C guest here runs headless from the game API. It does not boot the dashboard, navigate the frontend or run the 3D client. The separate Cxbx session tests real menu selection, drawing and controller delivery. Its timings are independent of this benchmark.

## Replay

Set the repository root as the current directory. Use the [device build](../../gaps/xid/DEVICE.md) and the [four-system build](../README.md). Use absolute paths for the fixture directory, module directory, device library and matching release level. Use a new private working directory for scratch data.

```sh
set -eu
x="$PWD/benchmarks/console/next/xbox"
image="$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe"
module="$scratch/build/xbox.mod"
python3 "$x/reference.py" "$device" "$image" "$level" "$scratch/trace"
python3 "$x/play.py" "$image" "$level" "$module" "$device" "$scratch/trace" "$scratch/play.json"
python3 "$x/timing.py" "$image" "$level" "$module" "$device" "$scratch/trace" "$scratch/timing.json"
python3 "$x/tune.py" "$image" "$level" "$module" "$device" "$scratch/trace" "$scratch/tuning"
python3 "$x/render_probe.py" "$image" "$module" "$scratch/render.json"
python3 "$x/check_slices.py" "$image" "$scratch/build"
```

The timing comparison alternates dispatchers with the same compiled instruction objects. The tuning trial instruments a private copy of the dispatcher to count executions by object. It recompiles up to 32 hot objects for a target of 98 percent of observed steps using `-O2 -ffp-contract=off`. It then compares the original indexed build and the tuned build on three triplets each. Every trial must reproduce the same ordered traces and physics as the independent run. The measurements cover the API calls and controller service work and exclude compilation, initial module loading, checksumming and construction of the CPU object. They are single-host observations subject to contention.

## Conditional targets

- `switches.py` executes direct table jumps with real bounds where a preceding comparison and branch were recovered. The remaining rows test only index zero. The 13 ordinal loads, register transfers and links are independently verified against the XBE. External kernel ordinals are kept out of the text manifests.
- `indirect.py` also runs the store, subtract, unsigned branch, reload, target load and register jump used for spilled selectors. The first rejected index must take the default branch.
- `decoder.py` uses original JPEG objects, including error and refill callbacks, instantiated by the guest loader using small generated images. An error callback probe establishes the conditional destination without asserting that the decoder reaches that error on the game level.
- `codec_tables.py` exercises the shipped floor, residue and mapping function tables. Only the descriptor selection and call preparation execute. These tests use scratch arguments and do not decode or render music.
- `capture.py` samples named XBE slots from the dedicated Wine instance while the [Cxbx test](../render/README.md) runs. Run `python3 capture.py output.json /absolute/path/to/run --seconds 200` alongside the emulator. The captured registrations are in `registrations.json`. `registered.py` replays those slots using the original guest dispatch instructions. The copied video object uses a relocated scratch base. These are conditional calls, separate from a sampled gameplay trace.

The manifests record observed targets for a pinned XBE. A hit establishes one destination for that instruction. It cannot prove that every possible path or selector was exercised.

The [blitter tests](blit.py) recover the width-selected jump at 28 sites. Each uses all eight low-bit values with positive widths, checks the original table bytes, runs the guest selector and checks the live branch operand, transfer and resulting PC. Four are second-row latches. For those the harness runs the first jump and the next-row setup in two separate slices, keeping the original spill slot. It skips the body that processes the pixels between them.

## Software renderer control

Run `python3 "$x/render_probe.py" "$image" "$module" "$scratch/render.json"` after the build. This separate differential test uses the prior [SDL drawing suite](../../gaps/renderer/README.md). The Unicorn instance selects a Pentium III processor before memory mapping. A modern CPUID would advertise XGETBV, an instruction the console processor cannot execute. The generated C run answers only CPUID queries seen in the independent reference. It can load missing API entries through the existing same-image Zword module resolver. The gameplay driver has this resolver disabled.

The [result](render.json) compares 246 stages, 15 pixel readbacks, 5,311 transfers, 99 sites, 225 distinct pairs and service counts. The test verifies every recorded pixel hash against a fresh reference and keeps the original executable bytes intact. This is a software rendering test with known colors and shapes. The NV2A scene is measured separately.
