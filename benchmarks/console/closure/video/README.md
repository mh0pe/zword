# Neverball XBE display under Cxbx

The adapter opens a 640×480 X11 window from Cxbx's actual GL draws. The pinned XBE booted, rotated its title camera and played its packaged `Replays/demo2.nbr` recording on `map-easy/easy.sol`. The adapter never loads a scene, replay, picture or texture file itself. The original XBE hash matched before and after execution.

## Measured result

The prior default Cxbx window stayed black. With the adapter, 55 X11 samples covered the title, fades and replay in the measured interval. The 11 replay samples were all distinct. They contained 2,269 to 21,396 RGB colors, with 231,516 to 296,277 changed pixels between adjacent replay samples. The guest ball's Z coordinate moved from −1 to −14.99445. The course, ball and coins became visible. The menus and text rendered incorrectly and some materials and shading appear wrong.

`display.json` contains the image digests, counts and corresponding guest observations. State and screen measurements are sampled asynchronously. A completed guest swap is not an exact synchronization point for this GPU. The observer checks the X11 region every 25 samples, nominally once per 3.75 host seconds. The recorded diagnostics were sampled from the same window region using a version of the adapter with additional private graphics readbacks. No game images or graphics dumps are included.

## Run

Use a fresh working directory containing the previously configured, writable Xbox fixture. It needs Wine 12.0-rc2 AMD64 WoW64 in `wine/`, Cxbx-Reloaded CI-585c49a in `cx/`, the pinned `guest/default.xbe` and the matching non-audio `guest/Neverball/` files. The existing profile uses `/devkit`, an empty `no-audio` marker, `vsync 0`, `background 0`, `textures 2` and `mipmap 0`. The two supplied `gui/demo*.nbr` recordings must already be in `Replays/`. The game chooses a replay at random. The runner checks the image and existing configuration. It does not stage or edit the game.

The tested host was x86-64 Linux, Mesa llvmpipe OpenGL 4.5 and a 1024×768 Xvfb display. Dependencies include a C compiler, EGL and GL headers, X11 development libraries, Xvfb, Python 3, Pillow, python-xlib, procps and GDB. Use a dedicated X11 display, with no other windows obscuring the output. With no DISPLAY set the runner starts Xvfb on :89. An isolated Wine prefix should already be initialized.

```sh
bash /path/to/replay.sh >samples.csv
```

The default 340-second run includes hardware timing probes. GDB needs permission to observe this launched Wine process. The timer probes affect scheduling and help the guest accumulate accepted time steps. They make this unsuitable for throughput comparisons. Set `TRACE_TIMERS=0` to omit them or `RUN_SECONDS` to change duration. Output includes a display hash and guest motion samples in CSV plus private emulator diagnostics in `display-results/`. Some starts exited early at joystick initialization. Check for the title state, changing nonblack output and `SCANOUT` entries before interpreting a run.

## Scope

* The host EGL library forwards core calls and handles the subset of NV2A packets seen in this release. It reads the guest push buffer through a read-only descriptor, resolves the actual Xbox RAM alias and unswizzles 1, 2 or 4 byte texture data. The recorded Cxbx uploads contained zeros despite nonzero guest data.
* Streaming UVs on unit 3 sometimes left a stale texture modulating the entire scene through a constant coordinate on unit 0. For the observed inactive UV0 case the adapter uses neutral modulation and restores host GL state after each draw. This is a fixture-specific approximation. The adapter also retains actual color pixels across same-size host attachment reallocations between clears.
* The renderer uses Cxbx's own geometry, shaders and draw order. It is tailored to this XBE, one linear push buffer and a fixed resolution. There is no guest reconstruction from source, guest code patch or synthetic control input. Cxbx's default runtime RDTSC interception remains enabled.
* Playback is autonomous. At inspection the guest's XID list was empty and the OHCI periodic schedule contained only six skipped endpoint-zero placeholders. A separate Unicorn device experiment does not establish live control in this Cxbx session. These measurements do not test generated C.
