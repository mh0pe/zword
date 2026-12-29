# GameCube Wiicross 1.01 on Dolphin 5.0-17995

The tested image has SHA-256
`ea9d0577523c1b476bcd3be98dcb4e1612c5d689e7617ecd27cd69cc042c2e30`.
Both modes reached playable boards. The console emulator ran the original DOL.
This test measures observed guest control flow and controller response. It
does not establish an end-to-end run of generated C, puzzle completion or
correct SD storage behavior.

| Run | Confirmed steps | Distinct sites | Call pairs | Jump pairs | Last observed milestone |
|---|---:|---:|---:|---:|---|
| Stock | 317 | 20 | 20 | 20 | All 15 frames black, third device probe |
| Normal | 661 | 38 | 30 | 36 | First puzzle, removed and added X marks, filled a square |
| Free | 998 | 38 | 30 | 43 | Second puzzle, two filled squares and one X |

The free-mode manifest includes every pair from the other two runs. The 73
pairs are a lower bound. Each of the three logs had zero rejected samples.
The debugger checked the instruction in guest memory against the file,
read LR or CTR, single-stepped and accepted an edge only if the next PC
matched the register-derived target and fell inside DOL text. The debugger
used Dolphin's own breakpoint facility. Neither the image nor guest registers
or memory were edited by the measurement harness.

## Startup failure

The stock build last stepped `0x80010310 -> 0x800264bc`. In Dolphin's EXI
channel control handler a null device returned early with TSTART still set.
The guest generates SD clock pulses with every chip select deasserted.
The host-only patch completes these immediate transfers, reports an idle
high bus on reads and signals transfer completion. Selected devices and
DMA are unchanged. The first 12 sampled transfers in both working runs
were channel 2, four-byte writes. After the formerly blocked call, the
tracer observed `0x80010558 -> 0x80013510` and then
`0x80010310 -> 0x800216e4`. The patch has no guest-specific addresses.
This test only exercised the write path for the sampled idle clocks.

## Build

Use x86-64 Debian 12 with the distribution build dependencies for
`dolphin-emu`, CMake, Ninja and patch. Obtain the original source tarball
and the Debian revision from the Debian pool for `dolphin-emu`. Work in
an empty build directory. The helper checks both archive digests.

```bash
scripts=/absolute/path/to/these/scripts
bash "$scripts/rebuild_gc.sh" /path/to/dolphin-emu_5.0-17995.orig.tar.xz \
    /path/to/dolphin-emu_5.0-17995-1.debian.tar.xz
export DOLPHIN="$PWD/b/Binaries/dolphin-emu-nogui"
```

The recorded build used GCC 13 and Debian 12 packages extracted under an
isolated prefix on Linux. CMake, pkg-config, the C++ include path, linker
and runtime loader were given that prefix. Those paths are unnecessary
with distribution dependencies installed. The distribution patch series
is applied before the EXI fix. A local constant in the Ethernet adapter
was renamed to avoid a glibc macro collision. The build uses the bundled
source tree and a no-GUI target, X11, software GL, single CPU thread and
JIT execution. The standalone helper's archive extraction and patch
application were rechecked against the built EXI source. The complete
build and execution used the isolated prefix described above.

## Replay

Use an isolated X11 display with Python 3, Pillow with XCB support, Xvfb,
xauth and libXtst. Use a short fresh output path for the Unix-domain socket.
The second positional argument is retained for the existing trace harness.
The script scans all 248 eligible branch sites from DOL text independently
of the graph.

```bash
dol=/path/to/gamecube.dol
graph=/path/to/gamecube.graph
xvfb-run -a -s '-screen 0 800x600x24 -nolisten tcp -noreset' \
  bash "$scripts/run_free.sh" "$dol" "$graph" ./free-run
python3 "$scripts/verify_gc.py" "$dol" free-run/steps.log free-run/gamecube.json
```

For normal mode, substitute `run_gc.sh` and a fresh output directory.
The harness binds Return to A, BackSpace to B and arrow keys to the D-pad.
The normal-mode run continued with five extra Right presses, Return, a
one-second wait, s and a final one-second wait. The additional actions
were entered using `keys.py` on the same display after the scripted
sequence finished. They confirm the positive fill at row 2 column 8.
The free-mode sequence is fully scripted. Inspect the captured frames on
machines with different emulation speeds since the input schedule uses
wall time. The emulator may spend up to three minutes waiting for a final
breakpoint after the last action.

The normal and stock runs limited each site to 24 steps. Free mode used
32 steps per site, extended to 1024 for `0x8000d4f4`, an eight-way
indirect jump. All eight targets were confirmed. The seven additional
jumps reflect both a changed input sequence and a higher observation cap.

## Evidence

`gamecube.json` and `gamecube.steps` are the free-mode manifest and log.
`normal` and `stock` provide the two comparisons. `verify_gc.py`
recounts each recorded log against the original DOL. `receipt.json`
contains file hashes, sampled EXI records, input actions, screenshots'
hashes and before/after RGB values at changed cell centers. The screenshots
themselves, game data and emulator binaries are excluded.
