# PS2 gameplay and indirect transfers in Play!

The unmodified Dungeon Game ELF reached a visible 3D dungeon. Directional input moved the player and Cross initiated an attack. The narrow emulator compatibility settings are specific to the pinned ELF. These results test original guest execution in Play!. They do not measure execution of translated C or certify hardware accuracy.

## Reproduce

The runner uses Linux x86-64, Python 3.10+, GCC/G++, surfaceless EGL and Mesa llvmpipe. Keep these scripts together. Use a fresh scratch directory as the current working directory. In this example `runner` is the directory containing these scripts, and `dungeon_game.elf` is the original homebrew executable.

* Supply `play_libretro.so` from [the official Linux build](https://buildbot.libretro.com/nightly/linux/x86_64/latest/play_libretro.so.zip). This nightly changes. The tested build is Play! 0.77-22-gfcca0c4, SHA-256 `6007922142bfd538ae761d7307aad41d73333912a67bf964967919025ccf61f7`.
* Place [libretro.h](https://raw.githubusercontent.com/libretro/libretro-common/master/include/libretro.h) alongside it. Tested SHA-256 `c514c89581056191046860cba32d5a2ec61d694c7d054f08041cf0720a3c55f9`.
* The runner checks the core digest, Play! source commit and ELF SHA-256 `25faee2f98483f7f86d0dd7043e7b506c998728989347c8a38ae8af49c0a1af4`. No console firmware is required.

```sh
git clone https://github.com/jpd002/Play-.git src
git -C src checkout fcca0c4ad8dc6cbc4f182194a067247a9c564f7c
git -C src submodule update --init --recursive
python3 runner/play_ee.py dungeon_game.elf baseline hblank title idle input attack global
```

Omitting the mode arguments runs only `input` and `idle`. Each mode creates its own directory containing the instrumented driver, `events.log`, sampled raw RGBA buffers, `evidence.json` and `ps2.json`. Use a new directory to repeat. For visual inspection of a locally produced buffer, run the following command.

```sh
ffplay -f rawvideo -pixel_format rgba -video_size 640x448 -vf vflip -loop 0 input/f0720.640x448.rgba
```

## Emulator changes

The harness rebuilds selected methods from matching Play! sources and links them against the checked core. It never rewrites any guest code, register target or GIF payload.

1. The baseline stops after 55 million EE blocks while polling `draw_wait_finish` at `0x12ab00`. In all other modes, an existing GS FINISH write starts a two-horizontal-blank countdown and delivery sets the original event bit and calls the emulator notification method. Further writes reset a pending countdown. This coalesces events and is a compatibility setting.
2. With just the timing change, the level loads, then the guest polls GIF DMA at `0x128bc8`. The guest function `draw_prim_end` uses floating-point division and multiplication to count vertices. With truncation, one observed 2,880-byte list declared 119 vertices despite containing 120 records of 24 bytes. The leftover data was interpreted as another GIF tag. In the narrow configuration the emulator JIT sets `ROUND_NEAREST` only in the EE block beginning at `0x12c468`, then restores Play!'s default `ROUND_TRUNCATE`. The global control applies nearest to every EE block. Both configurations produced exactly the same indirect pairs. The narrow setting limits changes to unrelated guest calculations.

## Results

| Mode | Input and configuration | Transfers | Pairs | Sites |
| --- | --- | ---: | ---: | ---: |
| baseline | Stock timing and rounding, 55 million block cap | 21,025 | 38 | 18 |
| hblank | Timing only, 85 million block cap | 29,310 | 48 | 28 |
| title | No controller input, stayed on level selection | 31,931 | 38 | 18 |
| idle | Cross selected The Dungeons, no movement | 34,274 | 48 | 28 |
| input | Cross, Up and Left | 34,212 | 52 | 32 |
| attack | Same movement, then Cross | 34,208 | 52 | 32 |
| global | Same movement with nearest on every EE block | 34,216 | 52 | 32 |

The last five modes each completed 780 libretro iterations and 781 video callbacks. The frame buffers at callback 720 showed the title menu without input and a 3D room with a warrior, skeleton, stone walls, floor, lights and health bar after Cross. Images and guest files remain outside this report.

The runner sends Cross on iterations 5–10, Up on 605–650 and Left on 680–709 for the movement run. It samples the actual player position at `GameWorld::updateGameLogic` entry, using the world pointer in register a0, player offset `0x440` and position offsets `0x10` through `0x18`. The idle control kept X/Z at 30/10. In the input run, X/Z changed from 30/10 at update 600 to 30.547365/7.182595 at 660 and 28.790191/7.711908 at 720. Four additional indirect sites in `PlayerEntity::gamePadInput` reached the third-person camera's eye position getter and setter. The attack run also sent Cross on 725–733. The executed branch at `0x11fb24` selected animation 2, and the player's attack flag rose at update 734. This verifies the input and attack transition, without establishing enemy damage.

## Evidence

The EE logger captures the destination register just before each in-scope JR or JALR excluding register 31. It checks the destination against both the next executed EE block and the live guest PC. Each recorded site is decoded again from the pinned ELF and both addresses must lie in its executable text section. No destination checks failed. The completed runs had no pending transfers. The two capped runs stop at a diagnostic block count.

* `ps2.json` is the digest-bound manifest from the movement run. The global control and attack run produced byte-identical manifests.
* `observations.tsv` gives per-pair counts by mode, with source and target symbols. Zword accepted all 52 pairs across 32 sites. These are observed targets only.
* `evidence.json` records run totals, selected player state, hit PCs, framebuffer hashes and center color counts. The attack-state probe was added after the initial movement and idle runs. Exact counts, motion and framebuffer hashes can vary with timing and rendering.
