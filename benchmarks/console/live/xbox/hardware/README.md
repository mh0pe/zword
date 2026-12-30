# Hardware rendering for the pinned Cxbx Xbox test

The [USB-enabled clock build](../../../next/render/) ran the unchanged Neverball NXDK alpha.2 executable on an NVIDIA L4. The adapter chooses an EGL device for the GL context and a 640×480 pbuffer for Wine. Xvfb handles input and presentation. Wine obtains EGL functions through eglGetProcAddress. The adapter intercepts that lookup so the renderer used by the game is the device renderer. Checking a separate EGL program can miss a software fallback in Wine.

| Trial | Active time (host) | Guest seconds | Frames per second | Consecutive nonempty scanouts | Coins |
| --- | ---: | ---: | ---: | ---: | ---: |
| [WGL tracing enabled](l4-trace.json) | 71.559 | 71.482 | 4.43 | 317 | 7 |
| [Tracing off](l4.json) | 73.376 | 73.342 | 4.55 | 334 | 4 |

The trace-off run reached active play in 38.625 seconds. The previous calibrated software run measured 2.064 frames per second. The observed L4 rate was 2.21 times as high. These runs used different hosts and timings, so the ratio includes other changes. The game clock advanced at 99.95% of real time. The low frame rate is still visible. The ball moved on both axes and the camera changed. A private frame showed the ball, course, rails and collectibles. The HUD was missing and background was disabled, as in the baseline.

[Verification](verify_gpu.py) applies the existing controller and display gates, reads the GL identity at the first guest color clear, and checks every scanout index in the active interval, including those between observer samples. The final swap may be pending and is excluded. Asynchronous screen samples cannot establish pixel equivalence to an Xbox. These results are for Cxbx. The generated C CPU runner has a separate test.

[Field sampling](slots.py) checks 88 conditional call sites, some sharing a slot, selected from the pinned [provider probes](../providers.json). The [second run](l4-fields.json) found no nonzero values in the sampled fields over 288 stable play samples. The first exit-list entry and the specific cleanup and signal slots are samples of those arrays. An empty class descriptor also counts as absent. Each sample checks the frame, device and state before and after the reads. A callback installed and cleared between samples can go undetected. The result adds no in-image targets.

## Reproduce

Use a new, writable copy of the [non-audio fixture](../../../closure/video/) on an isolated NVIDIA host with libEGL, the NVIDIA EGL implementation, OpenGL direct state access, X11, Xvfb, patch, unzip, development headers, Python, Pillow and python-xlib. Use the configured WoW64 prefix as wowprefix, an unpacked Wine 12.0-rc2 installation as wine, the extracted clock build as cx and the [controller profile](../../../gaps/xid/settings.ini) as cx/settings.ini. Keep the original game and emulator archives separate. Select an unused X display.

~~~sh
h=/absolute/path/to/benchmarks/console/live/xbox/hardware
python3 -B "$h/test_gpu.py"
env -u DISPLAY XID_DISPLAY=:89 RUN_SECONDS=112 bash "$h/run.sh" /absolute/path/to/clock.zip >run.json
~~~

Set LD_LIBRARY_PATH to include the host NVIDIA libraries when installed outside normal search paths. Set CPATH and EGL_HEADER for headers outside the system include tree. The first run used WINEDEBUG=+wgl and 110 seconds without the field observer. Both measured runs used an already-running private Xvfb and the same build, drive and observation scripts. The wrapper starts its own Xvfb. Run it with a fresh directory. Keep private captures, vendor files, game files and raw logs out of Git.
