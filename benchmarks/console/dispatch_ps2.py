"""Prepare one-step EE dispatch replays directly from ELF instruction bytes.

The harness supplies a fresh CPU, zeroed 32 MiB RAM and a word-aligned dst.
Only the incoming jump register and independent slot memory bases are seeded.
The guest still performs the link write and executes the actual delay slot.
"""
from pathlib import Path
from struct import unpack_from


def _reader(image: Path):
    data = image.read_bytes()
    if (len(data) < 52 or data[:7] != b"\x7fELF\x01\x01\x01"
            or unpack_from("<HH", data, 16) != (2, 8)
            or unpack_from("<I", data, 36)[0] & 0xff0000 != 0x920000):
        raise ValueError("expected an ELF32 little-endian R5900 executable")
    table, = unpack_from("<I", data, 28)
    stride, count = unpack_from("<HH", data, 42)
    if stride < 32 or count > 4096 or table + stride * count > len(data):
        raise ValueError("invalid program headers")
    loads = []
    for i in range(count):
        kind, off, va, _, size, mem = unpack_from("<6I", data, table + i * stride)
        if kind != 1 or not size:
            continue
        if size > mem or off + size > len(data) or va + size > 1 << 32:
            raise ValueError("invalid PT_LOAD")
        if any(va < hi and lo < va + size for lo, hi, _ in loads):
            raise ValueError("overlapping PT_LOAD segments")
        loads.append((va, va + size, off))

    def word(pc):
        for lo, hi, off in loads:
            if lo <= pc and pc + 4 <= hi:
                return unpack_from("<I", data, off + pc - lo)[0]
        raise ValueError(f"unmapped instruction at {pc:#x}")

    return word


# Include unaligned merge operations. An aligned address also works for them.
_MEMORY = {26, 27, 30, 31, *range(32, 47), 49, 54, 55, 57, 62, 63}


def cases(image: Path, graph: dict) -> list[tuple[int, str]]:
    word = _reader(image)
    seen = set()
    result = []
    for pc in graph["indirect_sites"]:
        if type(pc) is not int or not 0 <= pc <= 0xfffffff7 or pc & 3 or pc in seen:
            raise ValueError(f"invalid or duplicate EE indirect PC {pc!r}")
        seen.add(pc)
        jump, slot = word(pc), word(pc + 4)
        rs = (jump >> 21) & 31
        form = jump & ~(31 << 21)
        # JR ra is a return. JALR rd=0 has no link, including when rs=ra.
        if (form not in (8, 9, (31 << 11) | 9) or rs == 0
                or (rs == 31 and form != 9)):
            raise ValueError(f"invalid indirect JR/JALR {jump:#010x} at {pc:#x}")
        init = f"s->r[{rs}] = dst;"
        op, base, rt = slot >> 26, (slot >> 21) & 31, (slot >> 16) & 31
        if op in _MEMORY:
            offset = (slot & 0x7fff) - (slot & 0x8000)
            if base == 0 and offset < 0:
                raise ValueError(f"slot at {pc + 4:#x} addresses outside RAM")
            # Never overwrite the target register or the guest-produced link.
            if base not in (0, rs) and not (base == 31 and form == 0xf809):
                init += f" s->r[{base}] = {0x200000 - offset:#x}u;"
        elif (op in (2, 3, 4, 5, 6, 7, 20, 21, 22, 23, 47)
              or op == 0 and slot & 63 in (8, 9, 12, 13)
              or op == 1 and rt in (0, 1, 2, 3, 16, 17, 18, 19)
              or op in (16, 17, 18) and base == 8):
            raise ValueError(f"non-replayable delay slot {slot:#010x} at {pc + 4:#x}")
        result.append((pc, init))
    return result
