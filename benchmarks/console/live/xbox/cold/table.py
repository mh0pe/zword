"""Compare the release status switch with an independent Pentium III."""
from pathlib import Path
import struct
import subprocess

import unicorn as uc
from unicorn import x86_const as x


def check(module, ram, out):
    exe=out/"table"
    subprocess.run(["cc","-std=c11","-O2","-I",module,Path(__file__).with_name("table.c"),
                    module/"guest.so","-lm","-o",exe],check=True)
    table=subprocess.check_output([exe],input=ram).splitlines()
    if len(table)!=34:
        raise ValueError("missing selector")
    m=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
    m.ctl_set_cpu_model(x.UC_CPU_X86_PENTIUM3)
    m.mem_map(0,len(ram))
    m.mem_write(0,bytes(ram))
    m.mem_protect(0x11000,0x1cd000,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
    base=m.context_save()
    edges=[]
    for row,line in enumerate(table):
        arg = 0xffffffff if row==33 else row
        m.context_restore(base)
        m.reg_write(x.UC_X86_REG_ESP,0x2ff000)
        m.mem_write(0x2ff004,struct.pack("<I",arg))
        sel=row<32
        dst=struct.unpack_from("<I",ram,0x1df518+row*4)[0] if sel else 0x7d023
        m.emu_start(0x7ce60,0x7ce82 if sel else dst,count=20)
        if sel:
            if m.reg_read(x.UC_X86_REG_EIP)!=0x7ce82 or m.reg_read(x.UC_X86_REG_EAX)!=dst:
                raise ValueError("target load failed")
            m.emu_start(0x7ce82,dst,count=1)
            edges.append(dict(site="0x7ce82",target=hex(dst),selector=row))
        if (m.reg_read(x.UC_X86_REG_EIP)!=dst or m.reg_read(x.UC_X86_REG_ESP)!=0x2feff4 or
                [int(i,16) for i in line.split()]!=[arg,dst,int(sel)]):
            raise ValueError(f"selector {arg:#x} differs")
    return edges
