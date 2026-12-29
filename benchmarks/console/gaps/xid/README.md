# Xbox gameplay with Cxbx USB report delivery

The Windows builds use Cxbx-Reloaded [585c49a](https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/tree/585c49a50af1255ab155099e06f24505f9c5a800) and the [pinned Neverball release](https://github.com/ZacharyLeahan/neverball-nxdk/releases/tag/v0.2.0-alpha.2). The [release and fork search](history.json) found no verified prebuilt release with this input handler active. The [workflow](../../../../.github/workflows/console-xid.yml) builds Win32 Release on Windows 2022. Its binary artifact expires after three days. The pinned source and build transforms remain reproducible.

## Evidence

| Run | Change | Result |
|---|---|---|
| [Control](https://github.com/mh0pe/zword/actions/runs/52487550714) | Compiled report delivery and attached a Duke, before the power-cycle fix | [No XID](negative.json) in 1,753 samples despite 345 sampled title frames. |
| [Reconnect](https://github.com/mh0pe/zword/actions/runs/52489385375) | Reasserted the root-port connection after a guest power cycle | [Active play](windows.json) at frame 42. The observer sampled 215 distinct active frame indices and 49 different screen hashes. Ball coordinates moved from (1, 0.2505, −1) to (0.88378, 0.25048, −0.35620). |
| [Renderer cleanup](https://github.com/mh0pe/zword/actions/runs/52492366164) | Released superseded uncached shader objects and bindings | [Active play](windows-gl.json) at frame 33. In 244 sampled gameplay frames the observer saw 63 distinct screen hashes. Ball coordinates changed from (1, 0.2505, −1) to (0.79277, 0.25063, −0.25902). |

All three launches used the same [keyboard-to-Duke mapping](settings.ini) and the [existing scanout adapter](../../closure/video/README.md). The adapter runs on Linux with Wine, Xvfb, Mesa software rendering and an isolated display. The observer samples guest memory read-only, checks the guest image and records state transitions, frame counts, ball coordinates and X11 digests. Each result includes the workflow archive and DLL hashes, guest digest before and after, and input profile digest. Only numeric metrics and hashes are retained. Sampling is asynchronous, so a display hash can lag a guest state transition.

The [input driver](drive.py) focuses the visible Cxbx window and sends ordinary press and release events through XTEST. It watches the menu state to select Play, Easy, level 01 and Start and to skip the countdown. It then presses I, J, D and S for both directions of both left-stick axes. No call is made to a game routine by the Windows input driver. The original XBE and non-audio assets remain unchanged. Host input is scripted. A physical controller has not been tested.

[The USB transform](enable_xid.py) turns on low-level USB with `CXBXR_XID_PORT1=1`. It attaches the port 1 controller directly to the emulated root hub, polls the input manager, services control reads and endpoint 2 interrupt IN and restores attachment on power-up. The [separate device and DMA tests](DEVICE.md) exercise descriptors, short reads, rejected transactions and recovery. The cold Windows runs do not instrument each USB transaction. The exact 93-report count comes from the headless, pre-enumerated guest run. There the guest's three axis conditions drove different physics outcomes and generated C reproduced [630 float values](../../closure/controller/frame-checks.json).

## Rendering and pacing

The observed window contained the level, ball, rails and coins. Menus, text and materials remain visually imperfect. The display adapter is specific to this fixture. These runs provide visible gameplay under emulation. The final run advanced 1.509 game seconds over 283.842 host seconds of active play, approximately 0.0053× real time. Host software rendering, timing emulation and shared load are all potential contributors. This is unsuitable for a real-time playability or generated C performance claim.

The initial configuration log says GPU LLE is disabled, followed by a fallback to LLE GPU. The pinned renderer creates shaders and a program repeatedly with the cache disabled. The [cleanup transform](release_gl_programs.py) marks attached stages for deferred deletion, retires the replaced program and its binding after switching and releases the last one at teardown. It leaves cache-owned bindings alone.

| Approximate guest frame | Reconnect build RSS in KiB | Cleanup build RSS in KiB |
|---|---:|---:|
| 149 | 13,342,552 | 864,076 |
| 168 | 14,998,336 | 907,448 |
| 237 | 20,961,964 | 1,082,424 |

These are process snapshots from Linux ps and [VmRSS samples](memory.csv) taken alongside the nearest frame observations. At frame 237 the measured RSS fell by about 95%. Memory still rose during the trial. Long-session stability remains unverified. An earlier attempt paused at the level screen before the next A press. The host was under memory pressure, but the available evidence cannot assign that pause to a particular cause.

## Reproduction

Use a fresh private working directory with the [Wine and game fixture](../../closure/video/README.md) and a working XTEST extension. Unpack the specified workflow archive into the configured `cx/` directory and install `settings.ini` there. Keep the matching archive outside this directory. Start with DISPLAY unset. Supply a free Xvfb display through XID_DISPLAY if necessary. The wrapper checks the profile and game digests, runs the driver and observer and verifies the sampled result. Captures and diagnostic logs should stay private.

```sh
xid=/absolute/path/to/benchmarks/console/gaps/xid
archive=/absolute/path/to/cxbx-xid-585c49a.zip
sha=6831183c9c9471fcf08c7bacad6d0497cac5db0a753a93706fdeb865b2dd1534
printf '%s  %s\n' "$sha" "$archive" | sha256sum -c -
unzip -qo "$archive" -d cx
cp "$xid/settings.ini" cx/settings.ini
env -u DISPLAY XID_DISPLAY=:98 bash "$xid/run.sh" "$archive" "$sha" >result.json
```

A local rebuild has its own artifact digest. Supply its independently verified digest instead. The measured runs used the equivalent launch steps with a prebuilt display library and separate input driver. The first successful session was stopped after input completion. The acceptance check requires guest enumeration, title through play transitions, paired key events, changing nonblack output and motion on both axes. The driver records host events at the most recent sample time. Its wall-clock intervals do not define a deterministic physics test.
