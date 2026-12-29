#!/usr/bin/env python3
"""Compile a Linux Cxbx Duke USB device test library from a pinned clean tree."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
REVISION = "585c49a50af1255ab155099e06f24505f9c5a800"
# Hashes with CRLF converted to LF.
PINS = {
    "devices/usb/XidGamepad.cpp": "d85852c1821acb3e14bc00e2ee2266600da5a4a588f596ddf12c242589fdf634",
    "devices/usb/USBDevice.cpp": "ef3927d7b774505891fcb78f8e4767aeed480f872da80688b2057d88ba18dc9f",
    "devices/usb/USBDevice.h": "93474fe3951ebc34306e5875e906a9eddcf51fe774cf28653356ccf8bbb167c0",
    "devices/usb/XidGamepad.h": "dae424b57f81e9ca90b7e0b3fb452c904601ce1b39e723508bfdadd840728b2c",
    "devices/usb/UsbCommon.h": "b1b7821ca3c8192e270f5deb452272ea4eeab429a37b6becf1d91d74179fa213",
    "devices/usb/OHCI.cpp": "a8e2d01ac40813c54069a7b7809442986c088a3923f275254350f85946a7b185",
    "devices/usb/OHCI.h": "1a2008a121ccf65e53966cc4522d76257784ebb25d021754cecc2d9fa268f5af",
    "common/input/InputManager.h": "00e5c08768695ab6e6518be9d887a32638e5faa8b3a0734f8ee45d43c44d1a5e",
    "common/util/CxbxUtil.h": "fd682d8bb1d57c1af17caaa6f1180cbb39711ba0c181132f9f297bbed19c3b71",
    "common/util/CxbxUtil.cpp": "0a83b4569ac69be8fd1c1a36050e25e517294064a5c11a6713c664f0103eb461",
    "devices/video/queue.h": "83ff25a744b543c166ef1c8f3c2d34211f9394f9618b4f13d8508fdac124ffd3",
    "core/kernel/init/CxbxKrnl.cpp": "998667dfdec7258e7a40d17eda49dca24d904cb85b8171bf30d409a81e15e3ea"
}


def section(s, start, end):
    offset = s.index(start)
    return s[offset:s.index(end, offset)]


def build(checkout, patch, dest, scratch):
    src = scratch / "src"
    for name, digest in PINS.items():
        data = (checkout / "src" / name).read_bytes().replace(b"\r\n", b"\n")
        if sha256(data).hexdigest() != digest:
            raise ValueError(f"{name} differs from {REVISION}")
        path = src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    subprocess.run([os.sys.executable, patch, scratch], check=True)

    def read(name):
        return (src / name).read_text(encoding="latin1")

    # Build an amalgamation to avoid Windows PCH, platform dependency headers,
    # case-insensitive includes and backslashes in #include paths.
    pieces = []
    def emit(name, body):
        pieces.append(f'\n#line 1 "{name}"\n' + body + "\n")

    emit("queue.h", read("devices/video/queue.h"))
    util = read("common/util/CxbxUtil.h")
    emit("CxbxUtil.h", section(util, "struct IoVec", "bool WriteDwords") +
         section(util, "#define GET_WORD_LOW", "/*! round"))
    emit("CxbxUtil.cpp", section(read("common/util/CxbxUtil.cpp"),
                                "#ifndef MIN", "// Read an array of DWORDs"))
    emit("InputManager.h", section(read("common/input/InputManager.h"),
                                    "#pragma pack(1)", "struct LightGunData"))
    emit("platform", '#include "platform.hpp"')
    emit("CxbxUtil.cpp", section(read("common/util/CxbxUtil.cpp"),
                                "bool GetDwords", "bool Memory_R("))
    for name in ("UsbCommon.h", "USBDevice.h", "XidGamepad.h",
                 "OHCI.h", "USBDevice.cpp", "OHCI.cpp", "XidGamepad.cpp"):
        body = read("devices/usb/" + name)
        emit(name, re.sub(r"^#(?:include |define LOG_PREFIX ).*$", "", body, flags=re.M))
    (scratch / "device.inc").write_text("".join(pieces))
    cxx = os.environ.get("CXX", "c++")
    subprocess.run([cxx, "-std=c++20", "-shared", "-fPIC", "-fvisibility=hidden",
                    "-O2", "-pthread", "-Wl,-z,defs", "-I", scratch, "-I", HERE,
                    HERE / "device.cpp", "-o", dest], check=True)
    print(json.dumps({
        "revision": REVISION,
        "compiler": subprocess.check_output([cxx, "--version"], text=True).splitlines()[0],
        "patched_gamepad_sha256": sha256((src/"devices/usb/XidGamepad.cpp").read_bytes()).hexdigest(),
        "patched_ohci_sha256": sha256((src/"devices/usb/OHCI.cpp").read_bytes()).hexdigest(),
        "patch_script_sha256": sha256(patch.read_bytes()).hexdigest(),
        "so_sha256": sha256(dest.read_bytes()).hexdigest()
    }, sort_keys=True))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("checkout", type=Path)
    ap.add_argument("--patch", type=Path, default=HERE / "enable_xid.py")
    ap.add_argument("-o", type=Path, default=Path("libcxbx_xid.so"))
    args = ap.parse_args()
    with TemporaryDirectory(dir=args.o.resolve().parent) as temp:
        build(args.checkout, args.patch, args.o, Path(temp))
