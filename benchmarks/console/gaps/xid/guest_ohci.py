"""Bind the controller test's OHCI MMIO aperture to the Cxbx shared object."""
import ctypes as C
import shutil
import struct
import tempfile
from pathlib import Path


def attach_controller(module, path, audit=None):
    require = module.require
    class GuestOHCI(module.OHCI):
        def __init__(self, m, uid):
            # Device objects are singletons in Cxbx. Give each scenario a new image.
            with tempfile.TemporaryDirectory() as temp:
                lib = C.CDLL(shutil.copyfile(path, Path(temp)/"device.so"))
            self.cx = lib
            self.metrics = dict(uid=uid, frames=0, reports=0, mmio_reads=0, mmio_writes=0,
                                done_consumed=0, dma_verified=0)
            if audit is not None:
                audit.append(self.metrics)
            lib.xid_read_mmio.restype = C.c_uint32
            lib.xid_bind.argtypes = (C.c_void_p, C.c_uint32)
            lib.xid_write.argtypes = (C.c_uint32, C.c_uint32)
            lib.xid_frame.argtypes = (C.c_void_p,)
            require(lib.xid_bind(C.addressof(m.buf), C.sizeof(m.buf)) == 0,
                    ("Cxbx DMA", C.sizeof(m.buf)))
            super().__init__(m, uid)

        def read(self, u, offset, size, context):
            self.metrics["mmio_reads"] += 1
            return self.cx.xid_read_mmio(offset)

        def write(self, u, offset, size, value, context):
            self.metrics["mmio_writes"] += 1
            require(self.cx.xid_write(offset, value) == 0, "OHCI MMIO")

        def complete(self, report):
            m, cx = self.m, self.cx
            hcca = cx.xid_read_mmio(24)
            if not self.completed:
                require(cx.xid_connect() == 0, "Cxbx attach")
                require(cx.xid_write(0x54, 0x1f0000) == 0, "ack port changes")
                require(cx.xid_write(0x0c, 0x40) == 0, "ack root hub change")
            _, ed, head = self.next_read(hcca)
            td = head & ~15
            flags, addr, following, end = struct.unpack_from("<4I", m.ram, td)
            if not self.completed:
                self.metrics.update(hcca=hex(hcca), first_ed=hex(ed), first_td=hex(td),
                                    buffer=hex(addr), ed_flags=hex(m.word(ed)),
                                    td_flags=hex(flags), port_status=hex(cx.xid_read_mmio(0x54)))
            require(len(report) == 20 and cx.xid_address() == (m.word(ed) & 127), "XID pipe")
            require((flags >> 19) & 3 == 2 and (flags >> 28) == 15, "fresh IN TD")
            require(0x1000000 <= addr <= end < 0x1400000 and len(report) <= end - addr + 1,
                    "invalid guest DMA destination")
            require(m.word(hcca + 132) == 0 and cx.xid_read_mmio(16) & 0x80000002 == 0x80000002,
                    "done queue or interrupt mask")
            polls = 0
            for frame in range(40):
                n = cx.xid_frame(report if not frame else None)
                require(n >= 0, ("Cxbx USB failure", n))
                polls += n
                if cx.xid_read_mmio(12) & 2:
                    break
            self.metrics["frames"] += frame + 1
            require(cx.xid_irq() == 1 and cx.xid_read_mmio(12) & 2, "IRQ and WDH")
            require(polls == 1 and (m.word(hcca + 132) & ~15) == td,
                    ("Cxbx TD retirement", polls, hex(m.word(hcca + 132)), hex(m.word(td)), hex(td)))
            require(m.word(td) >> 28 == 0 and bytes(m.ram[addr:addr+20]) == report, "Cxbx DMA")
            self.metrics["dma_verified"] += 1
            m.lib.deliver()
            require(m.word(hcca + 132) == 0, "guest did not consume report")
            self.metrics["done_consumed"] += 1
            self.completed += 1
            self.metrics["reports"] = self.completed
            require(cx.xid_host_polls() == self.completed, "host poll accounting")
            self.tds.add(td)

    return GuestOHCI
