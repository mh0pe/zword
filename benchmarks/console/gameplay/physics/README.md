# Neverball physics in the original Xbox executable

This headless test exercises the game server in the released Neverball NXDK v0.2.0-alpha.2 XBE. Unicorn executes the original x86 instructions. The driver calls game APIs with controlled input and a cached copy of the supplied Easy 1 level. This test covers gameplay physics and callback dispatch. It does not boot the Xbox dashboard, emulate a USB controller, display graphics, or run generated C.

## Reproduce

Run from the Zword repository root with Python 3, a C compiler, Unicorn 2.1.4 and Capstone 5.0.9. In the example, `probe` is the folder containing this script and `release` contains the locally supplied release. Only the standalone XBE and the binary level file `Neverball/map-easy/easy.sol` are needed from the release. Use that exact file as the second argument. The harness reads no other asset files. Audio, textures, replays, a dashboard, firmware and the rest of the game directory are unnecessary. Digests for the executable and level are checked before execution. The script reuses `benchmarks/console/uc_xbox.py` and the Xbox service implementation under `src/console`.

```sh
python3 probe/xbox_physics.py \
  release/neverball-nxdk-v0.2.0-alpha.2.xbe \
  release/Neverball/map-easy/easy.sol \
  results --bench benchmarks/console
```

The output `physics.json` reports all three runs in order of idle, +0.75, and -0.75. Each `samples` array contains the initial state and the state after each of the 30 steps, with position, velocity and measured tilt. The report also gives service counts, stepped guest instructions and executed transfers by stage. The output `xbox.json` is the digest-bound manifest for Zword. No executable or level data is included here.

## What the harness supplies

* The existing Xbox CPU fixture maps a 32 MiB test address space, copies XBE sections, protects the text pages against writes and initializes TLS, stream handles, synchronization and heap services. This is a function-level working set, separate from the RAM required for full console gameplay.
* The test decodes the shipped version 9 SOL file into the immutable `s_base` layout at `0x24c7f0`, with the data and cache key in scratch memory starting at `0x400000`. The game's normal `game_base_load` cache check then succeeds. The parser is restricted to this level. It supplies no ball state, physics results or callback addresses.
* Calls use a cdecl argument frame at `0x1fff000` with a zero return sentinel. The guest runs `config_init` at `0x2fc60`, reads its default 250 ms joystick response, and runs `game_server_init` at `0x4dcf0` with time argument 6000 and goal disabled. The executable allocates the mutable world, initializes the view and creates the ball. Configuration uses built-in defaults.
* Each condition begins in a separate emulator. The harness passes one normalized axis value to `game_set_x` at `0x4e3c0`, then calls `game_server_step` at `0x4e2d0` 30 times with the original lockstep period read from `0x210e6c`. The guest handles input smoothing, gravity, collisions and command queuing. No client drains the queue during these short trials.
* Setup uses the Xbox profile's InterlockedExchange, KeGetCurrentIrql, KeQuerySystemTime and NtAllocateVirtualMemory. After setup only InterlockedExchange was called. There is no replacement for any game routine. The harness verifies the loaded text still matches the original and accepts only normal function returns.

## Measured response

The initial ball position was (1, 0.250500, -1) in every trial. After 30 simulation ticks at 90 Hz the outcomes were as follows.

| Axis X | Tilt in degrees | Ball Z | Z velocity | Step instructions |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | -1.000000 | 0 | 12,511,357 |
| +0.75 | -11.164964 | -0.948174 | +0.397475 | 12,251,450 |
| -0.75 | +11.164964 | -1.051826 | -0.397475 | 12,977,416 |

The driver samples the ball pointer at `0x24c8ec`, then reads its float position and velocity vectors at offsets 36 and 48. It checks equal initial samples, finite values and opposite signed displacement relative to idle.

Unicorn records dynamically executed near indirect calls and jumps in the XBE, pairing each instruction with its next executed guest PC. The script checks both addresses against executable memory and decodes the opcode again. Every condition observed 30 lockstep calls from `0x4ca81` to `0x4e930` and 45 simulation command callbacks from `0x6ad44` to `0x508b0`. The two other manifest pairs were jumps observed in initialization. Neither the driver nor the level loader assigns any of these destinations.

## Optional private replay fixture

Append `--snapshot private-replay` to generate separate snapshots immediately before the first server step of each run. Keep these files local because they include game data and emulated memory.

| Axis X | Data | Registers | First result |
| ---: | --- | --- | --- |
| 0 | `idle.data` | `idle.json` | `idle-after1.json` |
| +0.75 | `tilt.data` | `tilt.json` | `after1.json` |
| -0.75 | `negative.data` | `negative.json` | `negative-after1.json` |

A separate runner can load the original XBE text, then load the selected data file at the indicated `data_base` through the end of the 32 MiB space. The metadata includes entry, stack pointer, FS base, flags, x87 control word, position and velocity addresses. The register array is ordered EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI. The data includes the first call's stack frame, with return sentinel zero and the period as a single-precision argument. The corresponding first result file gives the expected return. Its `state` array contains the ball pointer, six position and velocity floats, radius, X tilt and Z tilt. Service counts there are cumulative through the first step. The snapshot does not serialize a complete emulator or kernel.
