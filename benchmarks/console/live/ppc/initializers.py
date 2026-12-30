"""Replay callback owner setup before reading fields at conditional dispatch."""
import struct

import unicorn as uc
from unicorn import ppc_const as reg

BASE = 0x80000000


def check(cond, detail):
    if not cond:
        raise ValueError(detail)


def replay(guest):
    cpu = guest.mapped()
    trace = []
    stop = None
    def hook(m, a, size, ctx):
        if a == stop:
            m.emu_stop()
        else:
            trace.append(a)
    cpu.hook_add(uc.UC_HOOK_CODE,hook)

    def run(start, end):
        nonlocal stop
        stop = BASE + end
        cpu.emu_start(BASE+start,0,count=10000)
        check(cpu.reg_read(reg.UC_PPC_REG_PC)==stop,(hex(start),hex(end),hex(trace[-1])))

    def put(n, value):
        check(not guest.code(value), "no host callback")
        cpu.reg_write(reg.UC_PPC_REG_0+n,value)

    def get(n):
        return cpu.reg_read(reg.UC_PPC_REG_0+n)

    def read(a):
        return struct.unpack(">I",cpu.mem_read(a,4))[0]

    def clear():
        trace.clear()
        for i in range(32):
            put(i,0)
        for r in (reg.UC_PPC_REG_LR,reg.UC_PPC_REG_CTR,reg.UC_PPC_REG_CR):
            cpu.reg_write(r,0)
        cpu.mem_write(0x1600000,bytes(0x20000))
        put(1,0x161f000)
        put(13,sd)

    def empty_field(a, n):
        check(read(a+n)==0,("nonempty callback",hex(n)))

    out = []
    def guard(site,owner,field,start,end,r,producer,case):
        empty_field(owner,field)
        put(r,owner)
        run(start,end)
        check(BASE+site not in trace and guest.word(BASE+site) in (0x4e800420,0x4e800421),
              "unexpected transfer")
        out.append(dict(site=hex(BASE+site), producer=hex(BASE+producer), case=case, field=hex(field),
                        start=hex(BASE+start), next_pc=hex(BASE+end), guard=hex(trace[-1]),
                        steps=len(trace)))

    sd = 0x1615000
    buf = 0x1601000
    gc = guest.g == "gamecube"
    if not gc:
        # Both 80-byte channel allocations. Use the result of the pool
        # allocator as the only supplied input, starting from nonzero bytes.
        for init, stop_at, regno in [(0x2717c,0x271ac,31),(0x27fbc,0x27ff0,17)]:
            for start,site,end,r,off in ((0x27cd8,0x27cf8,0x27cfc,17,0x3c),
                                         (0x28368,0x28388,0x27cfc,17,0x34),
                                         (0x28b00,0x28b20,0x28b24,17,0x34),
                                         (0x29504,0x29538,0x295b8,31,0x34)):
                clear()
                cpu.mem_write(buf,b"\xff"*0x50)
                put(3,buf)
                run(init,stop_at)
                check(get(regno)==buf and read(buf+0x28)==0xffffffff and
                      cpu.mem_read(buf+0x30,1)==b"\x1e", "channel initialization")
                # On the allocated channel the original setters write to
                # +0x44 and +0x4c, not +0x34 and +0x3c.
                put(30,buf)
                run(0x22e60,0x22e80)
                check(read(buf+0x44)==BASE+0x23228 and read(buf+0x4c)==BASE+0x22f64,
                      "adjacent registrations")
                guard(site,buf,off,start,end,r,init,"channel after adjacent registrations")

        # Reproduce the two parallel USB owner initializers. Let the
        # program establish both completion functions in sequence. Supply
        # a normal 0-device reply for the first completion.
        for init,slot,submit in [(0x3b034,0x3f4,0x3b0a0),(0x3b118,0x3f0,0x3b1ac)]:
            clear()
            cpu.mem_write(buf,b"\xff"*0x308)
            put(31,3)
            put(3,buf)
            run(init,init+32)
            check(read(sd+slot)==buf and read(buf+0x300)==3,"USB owner")
            run(submit,0x3675c)
            check(get(9)==BASE+0x395e0 and get(10)==buf and get(7)==buf,"enumeration request")
            put(4,get(10))
            put(3,0)
            run(0x395e0,0x3675c)
            check(get(9)==BASE+0x3973c and get(10)==buf,"USB completion")
            put(3,0)
            guard(0x39790,buf,0x304,0x3973c,0x397ac,4,init,"USB after empty enumeration")

        # The control-channel constructor clears the queue head. On the
        # disconnect and submit paths execution never enters the per-item loop.
        for site, start, end, r in [(0x22d98,0x22d08,0x22dd4,3),
                                    (0x23330,0x23300,0x2337c,31)]:
            clear()
            cpu.mem_write(buf,b"\xff"*0x34)
            put(3,buf)
            run(0x24720,0x24740)
            check(get(31)==buf and read(buf+4)==0xffffffff,"control object")
            guard(site,buf,0xc,start,end,r,0x24720,"control object with empty outbound queue")

        # A normal input report is a separate class from a queued
        # transaction. Use the original class check and stop at its handler.
        clear()
        cpu.mem_write(buf,b"\xff"*0x34)
        put(3,buf)
        run(0x24720,0x24740)
        put(3,buf)
        put(4,buf+0x200)
        run(0x24790,0x247e0)
        put(5,buf+0x100)
        cpu.mem_write(buf+0x104,guest.pack(buf+0x200))
        cpu.mem_write(buf+0x108,b"\x00\x04")
        cpu.mem_write(buf+0x200,b"\xa1\x30\x00\x00")
        guard(0x23004,buf,0xc,0x22f64,0x2303c,3,0x24720,"normal HID data report, no queued completion")

    # Both releases clear a 0xc28-byte audio object before installing
    # defaults. Begin with nonzero bytes so a missing clear fails.
    init,site=(0x16d64,0x185f4) if gc else (0x19404,0x1ac94)
    clear()
    cpu.mem_write(buf,b"\xff"*0xc28)
    put(3,buf)
    run(init,init+0x40)
    check(get(31)==buf and cpu.mem_read(buf+0xc1c,2)==b"\x40\x40","audio defaults")
    guard(site,buf,0xc18,site-0x30,site+0xc,31,init,"audio object after default initialization")
    return out
