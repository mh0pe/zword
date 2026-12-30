# Neverball API replay

The latest linked module runs the original Neverball game server, joystick and event code. It starts with cached Easy 1 geometry and a pre-enumerated controller. The [compiled Cxbx OHCI and Duke device](../../gaps/xid/DEVICE.md) delivers the input to the guest. The reference runs the same original XBE in Unicorn with the same platform services and input schedule. Both release file digests are pinned, including the level. No music, level data, guest binaries or emulator images are included.

The [ordinary](play.json) and [tuned](tuned.json) modules each ran 44,681,840 guest instructions over three inputs. All 93 DMA reports and all 93 physics samples matched, as did service counts, interrupt registrations and ordered transfer digests. Each direction starts centered and receives 30 further reports. The test exercises control and simulation. It excludes dashboard and menu navigation and the 3D renderer. See the separate [software rendering test](../render.json) and [Cxbx scene diagnostics](../../next/render/README.md).

## Timings

Each sample measures all three inputs together. The [dispatch experiment](timing.json) alternated two dispatchers with the same unoptimized guest objects. Four samples per dispatcher gave medians of 4.755 s for binary search and 3.156 s for indexed dispatch, a 1.51× speedup.

The [compilation experiment](performance.json) profiled the current module, selected 11 of 532 translation units accounting for 98.04% of measured dispatch hits, and rebuilt those units plus the dispatcher at -O2. Compilation and linking took 14.90 s. Median API time across three samples per configuration went from 3.122 s to 1.434 s, a 2.18× speedup. The host was shared. These are independent comparisons on this build. Compilation, module load and checksum work are excluded from the replay timings. They do not measure a rendering frame rate.

## Reproduction

Follow the [Xbox replay instructions](../../next/xbox/README.md) with the [new build](../README.md) in the module argument. Reference generation requires the exact shipped Neverball/map-easy/easy.sol file. Use the same input files for play.py, timing.py and tune.py. Copy tuning/performance.json and tuning/tuned.json alongside play.json and timing.json. Timing values and module digests can vary by host. The offline test checks all non-timing result fields against the [previous run](../../next/xbox/play.json), as well as the medians and selected fraction.
