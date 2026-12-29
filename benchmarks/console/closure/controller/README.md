# Xbox controller to game state

The unmodified Neverball NXDK v0.2.0-alpha.2 executable ran a headless level simulation with a virtual gamepad. Input travels through the guest's USB interrupt handling, SDL queue and Neverball event loop. The script does not call the game's axis setters or choose values for the ball position, velocity or tilt.

## Reproduce

Run from the Zword repository root. In this example `runner` contains `xbox_controller.py`, `physics` contains the companion `xbox_physics.py`, and `release` contains the local XBE and the original non-audio Easy 1 level. Use Python 3, a C compiler, Unicorn 2.1.4, Capstone 5.0.9 and a Linux SDL2 library with virtual joystick support. No other game assets or firmware are required.

```sh
python3 runner/xbox_controller.py \
  release/neverball-nxdk-v0.2.0-alpha.2.xbe \
  release/Neverball/map-easy/easy.sol \
  results --physics physics --bench benchmarks/console
```

`controller.json` records XID report counts and bytes, initial state, all 30 ticks for each condition, kernel service counts and per-pair counts. `xbox.json` contains observed guest transfers, tied to the checked XBE digest.

## Measured response

| SDL left Y | Ball Z at tick 30 | Z velocity | Tilt in degrees |
| ---: | ---: | ---: | ---: |
| 0 | -1.000000 | 0 | 0 |
| +24575 | -0.948174 | +0.397471 | -11.164849 |
| -24576 | -1.051826 | -0.397475 | +11.164964 |

Each fresh run begins at the same position. A centered report calibrates SDL, then each tick reads Linux SDL's virtual joystick and encodes the measured axes as a 20-byte Xbox input report. The host SDL test uses scripted axes. No physical joystick or USB peripheral was attached.

* The emulator consumes the guest driver's periodic OHCI schedule. It moves the report to the DMA buffer specified by a pending endpoint 2 IN transfer, completes that transfer, updates the done queue and signals the registered ISR. It then dispatches the deferred routine queued by that ISR.
* The XBE's deferred routine made 31 indirect calls per run from `0x1db552` to the XID completion routine at `0x14b1a0`. The guest rearmed the interrupt pipe 31 times per run via `0x17e6c9` to `0x1dc170`.
* Neverball's own loop at `0x69b70` called SDL_PollEvent. The Xbox joystick update ran through `0xfeecc` to `0x14ae80`. Each active run dispatched two stick events through `0x3262e` to `play_loop_stick` at `0x610e0`. The guest applied its own axis scaling, smoothing and collision calculations.
* The harness calls `game_server_step` at the original 90 Hz lockstep interval. The measured response covers a third of a second of game time. It makes no real-time speed claim.

## Scope and assumptions

This test starts at the gameplay state. It reuses the verified level cache loader from the physics probe and calls `init_state` with the existing play-loop state table. The emulator supplies a pre-enumerated controller with its Xbox descriptor, endpoint, device ID and a reference to the XBE's original OHCI interface table. It models the MMIO registers, contiguous-memory alias, read-only hardware-flags page and interrupt services needed by this path. The guest itself initializes SDL, opens the controller, builds the transfer descriptors and selects callbacks. Unicorn runs the timing instruction used by SDL.

The harness does not simulate USB hotplug or bus enumeration, boot a console dashboard, render a display, or run generated C. Only the emulated controller data, descriptor structures, service state and harness input are supplied. The executable text is protected against writes and compared with the original after every run. Guest transfer pairs come from an executed indirect branch and its next executed PC. Host entries to the registered interrupt and deferred routine are excluded.
