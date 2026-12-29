"""Observe only the launched, version-checked Neverball XBE in Cxbx/Wine."""

import csv
import hashlib
import os
import signal
from pathlib import Path
import struct
import subprocess
import sys
import time

from PIL import Image
from Xlib import X, display


SHA256 = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
GAME = Path("guest/default.xbe").resolve()
BUILD = Path("cx").resolve()
CURR_STATE = 0x320d0


def launch_pid(guest, log):
    # WoW64 start.exe spawns the emulated process in a separate PID.
    pids = subprocess.run(["pgrep", "-x", "cxbxr-ldr.exe"],
                          capture_output=True, text=True).stdout.split()
    for pid in pids:
        proc = Path("/proc") / pid
        try:
            if ((proc / "cwd").resolve() == BUILD
                    and guest.encode() in (proc / "cmdline").read_bytes().split(b"\0")
                    and (proc / "fd/1").resolve() == log.resolve()):
                return proc
        except OSError:
            continue
    raise FileNotFoundError("Waiting for the launched XBE")


def debugger(proc, script, output):
    args = ["gdb", "-nx", "-nh", "-q", "-batch",
            "-iex", "set auto-load off", "-iex", "set debuginfod enabled off",
            "-p", proc.name, "-x", str(Path(__file__).with_name(script))]
    with (output / "private-gdb.log").open("ab") as log:
        return subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)


def sample(fd):
    def read(address, fmt):
        return struct.unpack("<" + fmt, os.pread(fd, struct.calcsize("<" + fmt), address))

    state, seconds, drawn = read(0x23b614, "IfI")
    frame, = read(0x26889c, "I")
    swap, = read(0x211f80, "I")
    mode, title_time = read(0x2671ec, "If")
    # ball/game_client.c game_client_fly at 0x4dc90 passes gl.view[CURR].
    camera = read(0x24c71c, "6f")
    # gd.vary at 0x24c4ac, count and pointer from share/solid_vary.h.
    count, = read(0x24c4d0, "I")
    balls, = read(0x24c4f4, "I")
    position = ("", "", "")
    if count == 1 and 0x8000000 <= balls < 0x40000000:
        position = read(balls + 36, "3f")
    return [hex(state), drawn, frame, swap, mode, title_time, seconds,
            *camera, count, *position, read(0x2132e8, "Q")[0],
            read(0x274f60, "Q")[0], os.pread(fd, 2, 0x1477b2).hex(),
            bool(read(0x276088, "I")[0]), read(0x24c3f0, "I")[0]]


def main():
    data = GAME.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("Wrong image")
    signature = data[CURR_STATE - 0x10000:CURR_STATE - 0x10000 + 10]
    output = Path("display-results")
    output.mkdir(exist_ok=True)
    timeout = int(sys.argv[1])
    driver = str(Path("display-driver").resolve())
    os.environ["LD_LIBRARY_PATH"] = os.pathsep.join(filter(None, (driver, os.getenv("LD_LIBRARY_PATH"))))
    log = output / "emu.log"
    guest = subprocess.check_output(["winepath", "-w", str(GAME)], text=True).strip()
    connection = display.Display(os.environ["DISPLAY"])
    root = connection.screen().root
    with log.open("wb") as fp:
        launcher = subprocess.Popen(
            ["wine", "./cxbxr-ldr.exe", "/load", guest, "/devkit"],
            cwd=BUILD, stdout=fp, stderr=subprocess.STDOUT)
    start = time.monotonic()
    tick = 0
    child = None
    trace_timers = os.getenv("TRACE_TIMERS", "1") == "1"
    writer = csv.writer(sys.stdout)
    writer.writerow("elapsed,state,drawn,frames,swap_interval,mode,title_time,state_time,"
                    "cx,cy,cz,px,py,pz,ball_count,bx,by,bz,qpf,sdl_freq,rdtsc,"
                    "xid_present,coins,display_sha256".split(","))
    try:
        while time.monotonic() - start < timeout and launcher.poll() is None:
            time.sleep(0.15)
            try:
                proc = launch_pid(guest, log)
                with (proc / "mem").open("rb", buffering=0) as fd:
                    if os.pread(fd.fileno(), 10, CURR_STATE) != signature:
                        continue
                    row = sample(fd.fileno())
            except (OSError, struct.error):
                continue
            if (child is None and trace_timers and row[0] == "0x211474"
                    and row[1] == 1):
                child = debugger(proc, "timers.gdb", output)
            digest = ""
            if tick % 25 == 0:
                raw = root.get_image(192, 144, 640, 480, X.ZPixmap, 0xffffffff)
                img = Image.frombytes("RGB", (640, 480), raw.data, "raw", "BGRX")
                digest = hashlib.sha256(img.tobytes()).hexdigest()
            writer.writerow([round(time.monotonic() - start, 3), *row, digest])
            sys.stdout.flush()
            tick += 1
    finally:
        if child and child.poll() is None:
            child.terminate()
            child.wait()
        # WoW64 start.exe may outlive or detach its guest. Stop only
        # this launch, verified by the image path, cwd and private log.
        try:
            active = launch_pid(guest, log)
            pidfd = os.pidfd_open(int(active.name))
            try:
                if active == launch_pid(guest, log):
                    signal.pidfd_send_signal(pidfd, signal.SIGTERM)
            finally:
                os.close(pidfd)
        except (FileNotFoundError, ProcessLookupError):
            pass
        try:
            launcher.wait(5)
        except subprocess.TimeoutExpired:
            launcher.kill()
            launcher.wait()
    if tick == 0:
        raise RuntimeError("No validated guest samples")


if __name__ == "__main__":
    main()
