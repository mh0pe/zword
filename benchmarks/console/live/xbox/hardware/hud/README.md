# Neverball NXDK font staging for Cxbx

In a fresh [hardware test directory](../), prepare the emulator, prefix and Wine as usual. Keep the original non-audio guest outside the test directory. The staging command accepts the folder containing default.xbe. It requires the pinned executable and font, a no-audio marker, and vsync disabled. Use a new destination under an existing parent. Keep the staging directory and captures private.

~~~sh
h=/absolute/path/to/benchmarks/console/live/xbox/hardware
python3 -B "$h/hud/stage.py" /absolute/path/to/source/guest "$PWD/guest"
env -u DISPLAY XID_DISPLAY=:97 RUN_SECONDS=112 bash "$h/run.sh" /absolute/path/to/clock.zip >run.json
~~~

The copy replaces only the loose font with a stored member of Neverball/fonts.zip. Its relative path and bytes are identical. The game searches loose files first, so leaving the loose copy in place would defeat this test. The source tree stays unchanged. ZIP metadata can vary with the source timestamp and host.

## Diagnosis

The [port's filesystem](https://github.com/ZacharyLeahan/neverball-nxdk/blob/v0.2.0-alpha.2/share/fs_common.c) checks the length before reading a loose font. Wine file tracing resolved the correct path twice but reported `NtQueryFullAttributesFile L"" not found (c0000022)`. No corresponding font read followed. [Cxbx's I/O implementation](https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/blob/585c49a50af1255ab155099e06f24505f9c5a800/src/core/kernel/exports/EmuKrnlIo.cpp#L1235-L1254) performs the query with an empty name relative to a handle. Archive lookup avoids that loose-file length query. This isolates a likely Cxbx/Wine compatibility problem. It leaves the underlying API behavior unresolved.

## Evidence

The [measurements](evidence.json) summarize three private 640×480 captures. Tesseract with `--psm 11` found neither `Coins` nor `Goal` in the loose-file control, and both labels in each archive trial. Only label presence is scored. The color counts in the bottom 70 rows provide a secondary check. They include any scene content in that strip. The captures do not show identical game states.

The first archive trial failed the title sampling gate and counts only as a visual diagnostic. The repeat used the same archived font and extra host tracing. It passed [hardware verification](../verify_gpu.py) over 130 consecutive scanouts and the coin counter rose from zero to seven. The observation lasted 68 seconds with a private capture at 52 seconds. The command above uses the standard longer run and does not collect a private screenshot. Both observations concern the emulator. They do not establish menu coverage, correct numeric values, full graphics equivalence or generated C gameplay.

A subsequent [112-second repeat](l4.json) used the published run.sh wrapper and stage.py. It passed 309 consecutive scanouts (25 to 333 inclusive), with 19 distinct play-screen hashes, one coin and 4.195 frames per host second over 73.664 seconds of active play. The guest clock advanced 73.453 seconds. This repeat checks the wrapper and the hardware display path. The two separate diagnostic captures above establish label visibility.
