#!/usr/bin/env python3
"""Validate the Cxbx Duke USB and OHCI path without a console executable."""
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import shutil
import tempfile


def check(cond, msg):
    if not cond:
        raise RuntimeError(msg)


def reconnect(path):
    # Match the guest's power cycle without touching any guest memory.
    with tempfile.TemporaryDirectory() as tmp:
        lib = C.CDLL(shutil.copyfile(path, Path(tmp) / "power.so"))
    memory = (C.c_uint8 * (32 * 1024 * 1024))()
    lib.xid_bind.argtypes = (C.c_void_p, C.c_uint32)
    check(lib.xid_bind(memory, C.sizeof(memory)) == 0, "bind")
    check(lib.xid_connect() == 0, "attach")
    check(lib.xid_write(8, 1) == 0, "host controller reset")
    states = [lib.xid_read_mmio(0x54)]
    for offset, value in [(0x50, 3), (0x50, 0x10000), (0x54, 0x10)]:
        check(lib.xid_write(offset, value) == 0, "port write")
        states.append(lib.xid_read_mmio(0x54))
    check([s & 3 for s in states] == [1, 0, 1, 3], states)
    return [hex(s) for s in states]


def run(path):
    lib = C.CDLL(str(path.resolve()))
    result = {"so_sha256": sha256(path.read_bytes()).hexdigest(), "init": lib.xid_init()}
    check(result["init"] == 0, result)
    result["port_before_off_on_reset"] = reconnect(path)
    result.update(enumeration_frames=lib.xid_frames(), port=1, address=1, configuration=1)
    buf = C.create_string_buffer(64)
    descriptors = result["descriptors"] = {}
    for key, method, expected in [
        ("device", 1, "12011001000000405e040202000101020301"),
        ("configuration", 2, "0902200001010080320904000002584200000705820320000407050203200004"),
        ("xid", None, "1042000101011406ffffffffffffffff"),
        ("capabilities", 4, "0014" + "ff" * 18),
    ]:
        data = bytes.fromhex(expected)
        n = lib.xid_descriptor(buf) if method is None else lib.xid_read(buf, method, len(data))
        descriptors[key] = buf.raw[:max(0, n)].hex()
        check(n == len(data) and buf.raw[:n] == data, descriptors)
    rows = result["samples"] = {}
    for key, buttons, a, lx, ly in [
        ("idle", 0, 0, 0, 0),
        ("positive", 0, 0, 32767, 16384),
        ("negative", 0, 0, -32768, -16384),
        ("start_and_A", 0x10, 255, 0, 0),
        ("release", 0, 0, 0, 0),
    ]:
        sample = struct.pack("<BBHB7xhhhh", 0, 20, buttons, a, lx, ly, 0, 0)
        frame = lib.xid_frames()
        n = lib.xid_roundtrip(sample, buf)
        rows[key] = {"length": n, "interrupt_in": buf.raw[:max(n, 0)].hex(),
                     "frame": lib.xid_frames()}
        check(n == 20 and buf.raw[:n] == sample and lib.xid_frames() == frame + 1, rows)
        C.memset(buf, 0xcc, 64)
        check(lib.xid_poll(buf, 2, 32) == 20 and buf.raw[:20] == sample and
              buf.raw[20:32] == b"\xcc" * 12, key + " cached")
        C.memset(buf, 0xcc, 64)
        check(lib.xid_read(buf, 3, 20) == 20 and buf.raw[:20] == sample, key + " GET_REPORT")
    checks = result["length_or_usb_error"] = {}
    for label, fn, args, expected in [
        ("short_interrupt", lib.xid_poll, (2, 8), 8),
        ("short_control", lib.xid_read, (3, 8), 8),
        ("oversize_control", lib.xid_read, (3, 21), -3),
        ("wrong_endpoint", lib.xid_poll, (1, 20), -3),
        ("zero_interrupt", lib.xid_poll, (2, 0), -3),
        ("recovered", lib.xid_poll, (2, 20), 20),
    ]:
        C.memset(buf, 0xcc, 64)
        n = fn(buf, *args)
        checks[label] = n
        end = max(0, n)
        check(n == expected and buf.raw[:end] == sample[:end] and
              buf.raw[end:] == b"\xcc" * (64 - end), checks)
    result["frames"] = lib.xid_frames()
    result["host_polls"] = lib.xid_host_polls()
    check(result["host_polls"] == 18, result["host_polls"])
    return result


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1])), indent=2))
