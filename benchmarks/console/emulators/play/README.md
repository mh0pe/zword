# Play! checks for Dungeon Game

The Linux x86-64 runner uses a libretro build of Play! 0.77-22-gfcca0c4, Mesa llvmpipe and a surfaceless EGL context. No console BIOS, game patch, host audio playback or fabricated guest targets. The ELF must match the checked digest. Use a fresh working directory. Supply these files first.

* Extract `play_libretro.so` from [the official Linux build](https://buildbot.libretro.com/nightly/linux/x86_64/latest/play_libretro.so.zip). The nightly changes. This check requires the SO with SHA-256 `6007922142bfd538ae761d7307aad41d73333912a67bf964967919025ccf61f7` and will refuse other builds.
* Place [libretro.h](https://raw.githubusercontent.com/libretro/libretro-common/master/include/libretro.h) in that same directory. Tested SHA-256 `c514c89581056191046860cba32d5a2ec61d694c7d054f08041cf0720a3c55f9`.
* The source must match the core. The runner rebuilds the EE basic block emission method with a logger. A second configuration also adjusts the graphics event schedule. Local program, frame and memory outputs stay in scratch.

```sh
git clone https://github.com/jpd002/Play-.git src
git -C src checkout fcca0c4ad8dc6cbc4f182194a067247a9c564f7c
git -C src submodule update --init --recursive
python3 /path/to/play_ee.py /path/to/dungeon_game.elf
```

For each in-scope JR or JALR excluding the return register, the logger reads the destination before the instruction. It compares it with the next executed EE basic block and the live PC. The manifest records only agreements. Counts in `events.log` include repeats.

* With the normal GS schedule, startup reached main, the frame loop and the visible level selection menu, followed by repeated polling at `0x12ab00` in `draw_wait_finish`. The stop at 55 million blocks is a harness limit. The trace confirmed 21,025 transfers across 38 pairs at 18 sites.
* In the timing experiment the emulator queues each existing FINISH notification until the second horizontal blank, coalescing pending events. This is a sensitivity test, with no claim of cycle accuracy. The input sequence presses Cross on iterations 5–10, Up on 290–340 and Left on 360–389. The run completed 480 iterations. The game reached level logic and camera dispatch. HUD graphics appeared against a black scene, so gameplay rendering remains unverified. The trace confirmed 45 pairs at 25 sites and 29,015 transfers on the first extended run.

The two manifests are separate to retain the distinction between the original and modified event schedules. Neither manifest proves exhaustive static dispatch.
