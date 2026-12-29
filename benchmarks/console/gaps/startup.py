"""Derive release-specific entry context independently of Zword's generated C."""
import struct

import unicorn as uc
from unicorn import mips_const as m, ppc_const as p, x86_const as x

import corpus


def take(k, image, pc, length):
    code, = (data[pc-a:pc-a+length] for a, data in corpus.segments(k, image)
             if a <= pc and pc+length <= a+len(data))
    return code


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def bases(k, image):
    data = image.read_bytes()
    if k == "ps2":
        entry, = struct.unpack_from("<I", data, 24)
        pc = entry + 0x2c
        code = take(k, image, pc, 44)
        require(pc == 0x100104 and code[-4:] == bytes.fromhex("2de08000"), "gp source")
        core = uc.Uc(uc.UC_ARCH_MIPS, uc.UC_MODE_MIPS64 | uc.UC_MODE_LITTLE_ENDIAN)
        core.mem_map(pc & ~4095, 4096)
        core.mem_write(pc, code)
        core.emu_start(pc, pc + len(code), count=11)
        gp = core.reg_read(m.UC_MIPS_REG_28)
        table, = struct.unpack_from("<I", data, 32)
        stride, count = struct.unpack_from("<HH", data, 46)
        info, = [struct.unpack_from("<10I", data, table + j*stride) for j in range(count)
                 if struct.unpack_from("<I", data, table + j*stride + 4)[0] == 0x70000006]
        require(info[5] == 24 and gp == struct.unpack_from("<I", data, info[4] + 20)[0],
                "ELF .reginfo disagrees with CRT")
        return {"GP": gp}
    entry, = struct.unpack_from(">I", data, 0xe0)
    pc = entry + 0x108
    code = take(k, image, pc, 16)
    require(struct.unpack(">8H", code)[::2] == (0x3c40, 0x6042, 0x3da0, 0x61ad),
            "unexpected SDA startup sequence")
    core = uc.Uc(uc.UC_ARCH_PPC, uc.UC_MODE_PPC32 | uc.UC_MODE_BIG_ENDIAN)
    core.mem_map(pc & ~4095, 4096)
    core.mem_write(pc, code)
    core.emu_start(pc, pc+16, count=4)
    return {"R2": core.reg_read(p.UC_PPC_REG_2), "R13": core.reg_read(p.UC_PPC_REG_13)}


def cpu_rows():
    core = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
    core.ctl_set_cpu_model(x.UC_CPU_X86_PENTIUM3)
    core.mem_map(0x1000, 4096)
    core.mem_write(0x1000, bytes.fromhex("0fa2"))
    for leaf in (0, 1, 2, 0x80000000, 0x80000001):
        core.reg_write(x.UC_X86_REG_EAX, leaf)
        core.reg_write(x.UC_X86_REG_ECX, 0)
        core.emu_start(0x1000, 0x1002, count=1)
        yield (leaf, 0, *(core.reg_read(r) for r in
                          (x.UC_X86_REG_EAX, x.UC_X86_REG_EBX, x.UC_X86_REG_ECX, x.UC_X86_REG_EDX)))


def configuration(k, image):
    if k != "xbox":
        return "".join(f"#define STARTUP_{name} {value:#x}u\n" for name,value in bases(k,image).items())
    assignments = []
    for i,row in enumerate(cpu_rows()):
        assignments.append(f"state.cpuid[{i}].valid=true;")
        for key, value in zip(("leaf","subleaf","eax","ebx","ecx","edx"), row, strict=True):
            assignments.append(f"state.cpuid[{i}].{key}={value:#x}u;")
    return "#define STARTUP_CPUID " + "".join(assignments) + "\n"
