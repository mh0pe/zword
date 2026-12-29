# Neverball on the Cxbx software renderer

This is the Windows emulator comparison for the original [NXDK alpha.2 XBE](https://github.com/ZacharyLeahan/neverball-nxdk/releases/tag/v0.2.0-alpha.2). It is separate from the generated C runs. The executable on disk matched the pinned hash before and after execution. The existing Wine fixture uses non-audio assets, `vsync 0`, `background 0`, `mipmap 0` and `textures 2`. No guest files are installed or patched by the runner. The emulator retains its normal in-memory RDTSC interception.

## What changed

* [Program and surface reuse](reuse_nv2a.py) follows the [XID and lifetime fixes](../../gaps/xid/README.md) on Cxbx 585c49a. `CXBXR_NV2A_REUSE=1` enables a 128-entry cache scoped to the sole GPU context. It matches shader state byte for byte, avoids evicting the active binding and cleans up at teardown. For this GPU-rendered title it also removes a forced CPU upload of unchanged, already allocated, linear 640×480, four-byte surfaces. This can include depth surfaces. CPU writers to a reused surface would require separate dirty tracking.
* [The EGL patch](display.patch) retains the [version-specific scanout adapter](../../closure/video/README.md) and reads the color buffer on detach or before the next clear. A diagnostic play frame with 78 draws needed one adapter readback. It also interprets every texture offset and format payload in consecutive-register and repeated-register packets. An inactive texture unit no longer gets a redundant upload when its modulation is neutralized. The adapter checks for aliases so this neutralization cannot change the streamed texture itself. The host still uses the emulator's GL geometry, shader code, draw order and the game's actual guest texture bytes.
* `CXBXR_XBOX_CLOCK=1` reports the stock 5.5× multiplier via CPU MSR 0x2A and an 8:1 front-side bus ratio via the PCI host bridge register at bus 0, slot 0x60, offset 0x6C. [NXDK profiling](https://github.com/XboxDev/nxdk/blob/master/lib/winapi/profiling.c) uses these to calibrate its performance timer. The emulator was counting at 733,333,333 Hz while SDL divided by 83,333,333. [The game's main loop](https://github.com/ZacharyLeahan/neverball-nxdk/blob/v0.2.0-alpha.2/ball/main.c) rejects deltas of 1000 ms or more. At that mismatch it can reject frames taking just over 114 ms of host time. The new calibration leaves the TSC rate and the game's update rule intact.

## Comparison

The [earlier run](../../gaps/xid/windows-gl.json) advanced 243 frames and 1.509 game seconds in 283.842 seconds of active play. [Run B](qb0.json) and [run C](qc0.json) used the [reuse build](https://github.com/mh0pe/zword/actions/runs/52607010919) with delayed readback, plus diagnostic texture logging on four selected clears, before adding the payload and timer changes. Run B delivered 3.12 frames per host second and run C delivered 3.53. Both advanced at only 1.25% of host time.

The [calibrated build](clock.json) reached active play after 32.323 host seconds. The observer saw the ball move from (1, 0.2505, −1) to (1.65843, 0.25057, −13.20337) and the coin counter rose from 0 to 5. Both timer fields reported 733,333,333 Hz. The game advanced 82.367 seconds during 102.730 host seconds of continuous active play. Its clock ran at 80.18% of real time, 150.81× the earlier rate. The frame counter advanced 212 times, or 2.064 frames per host second, 2.41× the earlier rate. Motion remains visibly choppy.

The observer sampled 213 play frame indices and 23 distinct X11 screen digests. All 212 completed matching scanouts contained 294,076 to 307,133 nonblack pixels out of 307,200. The final swap remained queued. Of 6,806 parsed texture offset and format words, none required the additional-payload fix in this run. There were 14,003 unit-three uploads and no missed BEGINs, invalid ring reads, unsupported formats or mismatched dimensions in the measured play frames.

The moving course, camera, ball, rails and coins were visible. Text and HUD elements were missing and shading and background shapes remained visibly incorrect. The level preview showed up even though the surrounding labels were absent. Some early menu fade frames were black. Disabling host culling on depth-disabled passes in a separate diagnostic launch did not restore text and is omitted.

## Visual controls

Setting `background 1` in a separate working copy of `guest/Neverball/neverballrc` restored the menu stars, sky, clouds and hills. The original fixture and the timed comparison both kept `background 0`. To inspect the scenery, choose the enabled setting in a fresh copy before running. Some black corner wedges, stretched textures near the floor and missing HUD elements remained with either setting. A separate host GL depth clamp trial did not resolve them.

For a corner check, a private observer captured the 640×480 X11 region on the first available sample per 12-frame group in play. It reduced each capture to 336×252 in Pillow, saved at JPEG quality 64, skipped the first group to avoid the transition and counted luminance values below 12 in each 20×20 top corner. The control recorded 6,107 dark pixels across 13,600 inspected. The depth clamp trial recorded 5,297 of 9,600. The background-enabled trial recorded 3,452 of 10,400. The captures vary with camera orientation and position. Their counts establish that dark corner pixels persisted. They are unsuitable for direct pixel comparisons across runs. These diagnostics are separate from the raw X11 SHA-256 digests and full-frame nonblack counts in the timed receipts.

The background-enabled trial reached play and moved along Z, but X stayed at 1.0. It failed the two-axis input check and supplies visual evidence only. Its CSV digest was `a828043de032d2e0a8b2fac81035216b855d3dab3f7517adb44da45a1e1c42ec`. The before and after XBE hashes matched the original for this trial too.

## Validation

The XTEST driver waits for XID enumeration and the guest menu state. It presses A to select the first course and level and uses I, J, D, S for both directions on both axes. The timer-corrected build uses short pulses with at least one observed swap before release. The old clock runs used longer holds. They differ in start times, load, elapsed play and controller timing. The ratios compare measured runs on a shared host. They do not isolate individual optimization costs.

The [verification code](verify.py) first runs the XID receipt checks. It then measures the longest continuous play interval with a controller and ball. It checks every sampled frame before the last one for a nonempty matching scanout, and requires distinct screen digests and camera motion. The observer hashes the 640×480 X11 window region every 25 async samples. Guest and display samples are not synchronized. Scanout indices pair nearby observations and cannot prove per-frame rendering equivalence. The packet statistics count parsed words and successful texture uploads at matching indices. They do not establish that all guest graphics operations have correct semantics.

## Reproduce

Use the dedicated writable [Wine fixture](../../closure/video/README.md), its already configured non-audio game, an isolated X11 display and the [keyboard-to-Duke profile](../../gaps/xid/settings.ini). Install the same dependencies plus GNU patch. Use the [clock build](https://github.com/mh0pe/zword/actions/runs/52611316046) or rebuild with the [pinned Windows workflow](../../../../.github/workflows/console-xid.yml). Supply the verified digest for a local rebuild. Use a clean working copy for each launch. Example commands assume the current directory is that copy.

```sh
console=/absolute/path/to/benchmarks/console
archive=/absolute/path/to/cxbx-xid-585c49a.zip
digest=2ef2853f69c0eb8addbc8acf5df873d9c59bfa708288bed6226620eaa93e0b58
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -
unzip -qo "$archive" -d cx
cp "$console/gaps/xid/settings.ini" cx/settings.ini
env -u DISPLAY XID_DISPLAY=:99 bash "$console/next/render/run.sh" "$archive" "$digest" >result.json
```

The measured launches used the same steps with the EGL library compiled beforehand. The runner checks input and image hashes, allows 135 host seconds by default and runs without timing breakpoints. Some launches still exit during controller initialization. An early exit is a failed trial and requires a fresh working directory. Keep game media, private logs and screen captures out of version control.

## Optional scenery run

For the same visual control, start from the configured source fixture directory with the clock build already unpacked, with `console`, `archive` and `digest` set as above. This creates a private working copy and refuses to change the configuration through a symlink or a hard link to the original. Only the copy's text setting changes. The original XBE and the input profile are left alone.

```sh
set -eu
copy=$(mktemp -d)
cp -a cx guest home prefix wine "$copy/"
python3 - "$copy" <<'PYTHON'
from pathlib import Path
import re, sys
base = Path(sys.argv[1]).resolve()
relative = Path("guest/Neverball/neverballrc")
cfg = base / relative
if cfg.resolve() != cfg or cfg.samefile(relative):
    raise ValueError("Expected a separate regular configuration file")
new, count = re.subn(rb"(?m)^(background[ \t]+)0([ \t\r]*$)", rb"\g<1>1\2", cfg.read_bytes())
if count != 1:
    raise ValueError("Expected background 0")
cfg.write_bytes(new)
PYTHON
cd "$copy"
env -u DISPLAY XID_DISPLAY=:94 RUN_SECONDS=110 bash "$console/next/render/run.sh" "$archive" "$digest" >result.json
```
