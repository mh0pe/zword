"""Route one transfer at a time using Capstone, independent of Zword's IR.

The harness initializes all GPRs to INITIAL and supplies the destination.
These cases test dispatch semantics, not the targets selected by a game.
"""
from pathlib import Path
import re
import struct

import capstone as cs
from capstone import x86_const as x86

INITIAL = 0x200000
RAM = 32 << 20
GPR = {reg: n for n, reg in enumerate((
    x86.X86_REG_EAX, x86.X86_REG_ECX, x86.X86_REG_EDX, x86.X86_REG_EBX,
    x86.X86_REG_ESP, x86.X86_REG_EBP, x86.X86_REG_ESI, x86.X86_REG_EDI))}
MASK = (1 << 32) - 1


class Xbe:
    def __init__(self, path):
        data = path.read_bytes()
        if data[:4] != b"XBEH":
            raise ValueError("expected XBE")
        base, = struct.unpack_from("<I", data, 0x104)
        count, table = struct.unpack_from("<II", data, 0x11C)
        if not 0 < count <= 1024 or table < base:
            raise ValueError("invalid XBE section table")
        self.sections = []
        for i in range(count):
            flags, va, size, raw, n = struct.unpack_from(
                "<5I", data, table - base + i * 56)
            if raw+n > len(data) or va+size > 1 << 32:
                raise ValueError("invalid XBE section range")
            self.sections.append((va, data[raw:raw+min(n, size)], flags))
        self.decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
        self.decoder.detail = True

    def read(self, va, n, code=False):
        rows = [buf[va-start:va-start+n] for start, buf, flags in self.sections
                if start <= va < start+len(buf) and (not code or flags & 4)]
        if len(rows) != 1:
            raise ValueError(f"ambiguous or absent XBE address {va:#x}")
        return rows[0]

    def transfer(self, pc):
        ins = next(self.decoder.disasm(self.read(pc, 15, True), pc, 1), None)
        if (ins is None or ins.id not in (x86.X86_INS_CALL, x86.X86_INS_JMP)
                or len(ins.operands) != 1 or ins.operands[0].size != 4):
            raise ValueError(f"not a near 32-bit transfer at {pc:#x}")
        return ins


def _route(ins):
    op = ins.operands[0]
    if op.type == x86.X86_OP_REG:
        return f"s->r[{GPR[op.reg]}]=dst;"
    if op.type != x86.X86_OP_MEM or ins.addr_size != 4:
        raise ValueError(f"not a 32-bit indirect operand at {ins.address:#x}")
    m = op.mem
    if m.segment in (x86.X86_REG_FS, x86.X86_REG_GS):
        raise ValueError(f"segment base required at {ins.address:#x}")
    weights = {}
    for reg, weight in ((m.base, 1), (m.index, m.scale)):
        if reg:
            k = GPR[reg]
            weights[k] = weights.get(k, 0) + weight
    addr = (m.disp + INITIAL * sum(weights.values())) & MASK
    setup = ""
    if addr > RAM-4:
        # A large signed displacement can put the default slot outside RAM.
        # Move one register, accounting for aliases such as [eax+eax*4].
        for k, weight in weights.items():
            value = (INITIAL + (INITIAL-addr)//weight) & MASK
            adjusted = (addr + weight * (value-INITIAL)) & MASK
            if adjusted <= RAM-4 and (k != 4 or 4 <= value <= RAM):
                addr = adjusted
                setup = f"s->r[{k}]={value}u;"
                break
        else:
            raise ValueError(f"unmappable operand at {ins.address:#x}")
    return setup + f"wr32(s,{addr}u,dst);"


def cases(image: Path, graph: dict) -> list[tuple[int, str]]:
    xbe = Xbe(image)
    sites = graph["indirect_sites"]
    if len(set(sites)) != len(sites):
        raise ValueError("duplicate indirect site")
    return [(pc, _route(xbe.transfer(pc))) for pc in sites]


def kernels(image: Path, graph: dict) -> list[tuple[int, str, int, int]]:
    xbe = Xbe(image)
    rows = []
    for key, name in graph["services"].items():
        if not name.startswith("xboxkrnl!"):
            continue
        pc = int(key)
        ins = xbe.transfer(pc)
        op = ins.operands[0]
        if (ins.size != 6 or op.type != x86.X86_OP_MEM
                or op.mem.base or op.mem.index or op.mem.segment):
            raise ValueError(f"not an absolute kernel transfer at {pc:#x}")
        slot = op.mem.disp & MASK
        match = re.fullmatch(
            r"xboxkrnl!([0-9]+):[A-Za-z_0-9]+:(cdecl|stdcall|fastcall):([0-9]+|-)", name)
        if not match:
            raise ValueError(f"invalid service name {name!r}")
        ordinal, abi, amount = match.groups()
        observed, = struct.unpack("<I", xbe.read(slot, 4))
        if observed != (int(ordinal) | 0x80000000):
            raise ValueError(f"ordinal mismatch at {slot:#x}")
        if abi == "cdecl":
            cleanup = 0
        else:
            cleanup = int(amount)
            if cleanup % 4:
                raise ValueError(f"unaligned signature at {slot:#x}")
            if abi == "fastcall":
                cleanup = max(0, cleanup - 8)
        # Excludes the 4-byte return PC popped separately by RET.
        rows.append((pc, name, slot, cleanup))
    return rows


def imports(image: Path, graph: dict):
    """Check the observed slot load independently and bind real XBE tokens."""
    xbe = Xbe(image)
    for key, (load, slot, token, name) in graph.get("guarded_imports",{}).items():
        pc = int(key)
        i = xbe.transfer(pc)
        mov = next(xbe.decoder.disasm(xbe.read(load,15,True),load,1))
        assert mov.id == x86.X86_INS_MOV and mov.operands[1].type == x86.X86_OP_MEM
        assert mov.operands[0].reg == i.operands[0].reg
        assert mov.operands[1].mem.disp & MASK == slot
        assert struct.unpack("<I",xbe.read(slot,4))[0] == token
        assert token == 0x80000000 | int(name.split(":")[0].split("!")[1])
        _,abi,n = name.split(":")[1:]
        amount = 0 if abi == "cdecl" else int(n)
        cleanup = max(0,amount-8) if abi == "fastcall" else amount
        yield pc,name,slot,cleanup,GPR[i.operands[0].reg],token
