"""Compare mount and unmount paths on the pinned XBE against Unicorn."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import unicorn as uc
from unicorn import x86_const as x

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import corpus
from services import HASHES

SP = 0x1fff000
DEVICE = b"\\Device\\Harddisk0\\Partition1"
LINK = b"\\??\\E:"


def require(value, message):
    if not value:
        raise ValueError(message)


def reference(ram):
    u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
    u.mem_map(0, len(ram))
    u.mem_write(0, bytes(ram))
    u.mem_map(0x80000000, 4096)
    blank = u.context_save()
    trace, imports = [], []
    mounted = {}

    def word(p):
        return struct.unpack("<I", u.mem_read(p, 4))[0]

    def string(p):
        n, cap, buf = struct.unpack("<HHI", u.mem_read(p, 8))
        require(0 < n <= cap < 256, "bad ANSI descriptor")
        return bytes(u.mem_read(buf, n))

    def instruction(machine, pc, size, data):
        if pc < 0x80000000:
            trace.append(pc)
            return
        ordinal = pc - 0x80000000
        sp = machine.reg_read(x.UC_X86_REG_ESP)
        resume, arg = word(sp), word(sp+4)
        imports.append([hex(trace[-1]), ordinal])
        if ordinal == 289:
            buf = word(sp+8)
            n = bytes(machine.mem_read(buf, 256)).index(0)
            machine.mem_write(arg, struct.pack("<HHI", n, n+1, buf))
        elif ordinal == 67:
            name, device = string(arg), string(word(sp+8))
            require(not mounted and name == LINK and device == DEVICE, "mount arguments")
            mounted[name] = device
            machine.reg_write(x.UC_X86_REG_EAX, 0)
        elif ordinal == 69:
            require(mounted.pop(string(arg)) == DEVICE, "delete argument")
            machine.reg_write(x.UC_X86_REG_EAX, 0)
        else:
            raise ValueError(("unexpected import", ordinal))
        machine.reg_write(x.UC_X86_REG_ESP, sp + (8 if ordinal == 69 else 12))
        machine.reg_write(x.UC_X86_REG_EIP, resume)

    u.hook_add(uc.UC_HOOK_CODE, instruction)
    counts = []
    for start, end in [(0x807d4,0x807ea),(0xd7db0,0xd7e00)]:
        u.context_restore(blank)
        u.reg_write(x.UC_X86_REG_ESP, SP)
        if counts:
            u.mem_write(SP, struct.pack("<II",0,ord("E")))
        before = len(trace)
        u.emu_start(start, end, count=65536)
        require(u.reg_read(x.UC_X86_REG_EIP) == end and u.reg_read(x.UC_X86_REG_AL) == 1
                and u.reg_read(x.UC_X86_REG_ESP) == SP, ("guest return", hex(start)))
        counts.append(len(trace)-before)
    require(not mounted and [n for _,n in imports]==[289,289,67,289,69], "service order")
    return trace, counts, imports


def run(xbe, module):
    digest = HASHES["xbox"]
    require(hashlib.sha256(xbe.read_bytes()).hexdigest() == digest, "wrong XBE")
    ram = bytearray(32 << 20)
    for a, buf in corpus.segments("xbox", xbe):
        ram[a:a+len(buf)] = buf
    trace, counts, imports = reference(ram)
    with tempfile.TemporaryDirectory() as temp:
        program = Path(temp)/"test"
        subprocess.run(["cc","-std=c11","-O2","-I",module,HERE/"drive.c",module/"guest.so",
                        "-lm","-o",program],check=True)
        result = subprocess.run([program],input=ram,stdout=subprocess.PIPE,check=True)
    pcs = [int(line,16) for line in result.stdout.splitlines()]
    require(trace == pcs, ("PC trace mismatch",len(trace),len(pcs),
            next(((hex(a),hex(b)) for a,b in zip(trace,pcs) if a!=b),None)))
    require(hashlib.sha256(xbe.read_bytes()).hexdigest() == digest, "XBE mutated")
    print(json.dumps(dict(sha256=digest, mount=counts[0], unmount=counts[1],
                          identical_guest_pcs=len(trace), imports=imports,
                          link=LINK.decode(), target=DEVICE.decode()),indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xbe", type=Path)
    parser.add_argument("module", type=Path)
    args = parser.parse_args()
    run(args.xbe,args.module.resolve())
