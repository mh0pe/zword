"""Start a fresh generated C guest at the Neverball game API, with Cxbx USB."""
import argparse
import ctypes as C
from collections import Counter
from hashlib import sha256
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[1]
sys.path[:0] = [str(BENCH / path) for path in
                (".", "closure/controller", "gameplay/physics", "gaps/xid")]
import uc_xbox as U
import xbox_controller as pad
import xbox_physics as P
from guest_ohci import attach_controller

from reference import digest

P.U = pad.U = U
pad.P = P
require = pad.require

u32 = C.c_uint32
words = C.POINTER(u32)
Sys = C.CFUNCTYPE(C.c_int, C.c_char_p, words, u32)
Bus = C.CFUNCTYPE(C.c_int, C.c_int, u32, u32, words)
Edge = C.CFUNCTYPE(None, u32, u32, C.c_int)


class Machine:
    """Never creates a Unicorn CPU. Reuse the loader and kernel ABI."""
    word = U.Guest.word
    put = U.Guest.put
    init = U.Guest.init
    close = U.Guest.close

    def __init__(self, image, kernel, bridge):
        self.image = image
        self.lib = pad.Interrupts(kernel)
        self.lib.m = self
        self.ram = mmap.mmap(-1, U.RAM)
        self.buf = (C.c_ubyte * U.RAM).from_buffer(self.ram)
        for address, data, _ in image.sections:
            self.ram[address:address+len(data)] = data
        self.lib.begin(self.buf, U.RAM)
        self.put(U.FS+4, U.TLS)
        self.initial = None
        self.edges = []
        self.calls = Counter()
        self.registrations = []
        self.u = self
        self.native = C.CDLL(str(bridge))
        self.native.start_c.argtypes = [C.c_void_p, u32, Sys, Bus, Edge]
        self.native.run_c.argtypes = [u32, u32, u32, words]
        self.result = (u32 * 12)()
        self.error = None
        self.instructions = 0
        self.mmio = None
        self.callbacks = (Sys(self.service), Bus(self.io), Edge(self.transfer))
        self.context_restore(None)

    def context_restore(self, saved):
        require(saved is None, "only clean CPU resets are allowed")
        require(not self.native.start_c(self.buf, U.RAM, *self.callbacks), "CPU start")

    def reg_read(self, reg):
        return self.result[4+U.REG.index(reg)]

    def mmio_map(self, start, size, read, unused, write, opaque):
        require((start,size) == (0xfed00000, 0x1000), "OHCI aperture")
        self.mmio = (read, write)

    def mem_map(self, start, size, prot):
        require((start,size,prot)==(0x80000000,4096,U.uc.UC_PROT_READ), "info page")

    def mem_map_ptr(self, start, size, prot, ptr):
        require((start,size,prot,ptr)==(0x81000000, 0x400000, 3,
                                        C.addressof(self.buf)+0x1000000), "alias")

    def io(self, write, offset, size, value):
        try:
            if write:
                self.mmio[1](self, offset, size, value[0], None)
            else:
                value[0] = self.mmio[0](self, offset, size, None)
            return 0
        except Exception as exc:
            self.error = exc
            return 1

    def service(self, name, regs, pc):
        try:
            require(b"!" in name, ("unexpected service",name,hex(pc)))
            ordinal = int(name.split(b"!")[1].split(b":")[0])
            self.calls[ordinal] += 1
            if ordinal in (107,109):
                self.registrations.append([ordinal, pc, self.word(regs[4]+8)])
            return self.lib.invoke(name, regs, pc)
        except Exception as exc:
            self.error = exc
            return 1

    def transfer(self, pc, dest, call):
        self.edges.append((pc, "call" if call else "jump", dest))

    def execute(self, entry, budget, sp):
        rc = self.native.run_c(entry, sp, budget, self.result)
        if self.error is not None:
            raise self.error
        self.instructions += self.result[1]
        if rc:
            raise RuntimeError((hex(entry), rc, list(map(hex,self.result))))
        return dict(reason="return", count=self.result[1])


def run(m, ohci_type, raw, stick, axis):
    m.init()
    P.call(m, P.CONFIG_INIT)
    path = P.cache_level(m, raw)
    P.call(m, P.SERVER_INIT, path, 6000, 0)
    require(m.reg_read(U.REG[0]) == 1, "game_server_init")
    P.call(m, 0x32100, 0x211390)
    P.call(m, 0xfda50, 0x4000)
    device = ohci_type(m, stick.uid)
    m.put(U.SP, 0)
    m.execute(0x39ed0, 3700000, U.SP)
    require(m.word(0x23bf84) and m.word(0x2109f4) == stick.uid, "joy_init")
    boot, m.edges = m.edges, []
    steps = []
    start_loop = time.perf_counter()
    dt, = struct.unpack_from("<f",m.ram,0x210e6c)
    samples = [P.sample(m,0)]
    packets = Counter()
    for tick in range(31):
        value, report = stick.read(axis if tick else 0)
        device.complete(report)
        packets[(value,report.hex())] += 1
        P.call(m, 0x69b70)
        require(m.reg_read(U.REG[0]) == 1 and m.word(0x23b614)==0x211390, "play loop")
        if tick:
            first = len(m.edges)
            P.call(m, P.SERVER_STEP, dt)
            steps.extend(m.edges[first:])
            samples.append(P.sample(m,tick))
    loop_time = time.perf_counter()-start_loop
    text = m.image.read(P.TEXT_START, P.TEXT_END-P.TEXT_START)
    require(len(text) == 0x1cc800 and
            m.ram[P.TEXT_START:P.TEXT_END] == text.ljust(P.TEXT_END-P.TEXT_START, b"\0"),
            "code or padding changed")
    return dict(axis_y=axis, reports=device.completed, samples=samples,
                report_counts=[dict(value=v,xid=b,count=n) for (v,b),n in packets.items()],
                services=dict(m.calls), setup_transfers=P.edge_rows(boot),
                traces=list(map(digest, (steps,boot,m.edges))), loop_time=loop_time,
                dt=dt, descriptor_addresses=sorted(device.tds),
                registrations=m.registrations, step_transfers=P.edge_rows(steps),
                game_transfers=P.edge_rows(m.edges), instructions=m.instructions)


def validate(obs, ref, dma, expected, order):
    # Include signed zero in the physics comparison.
    def samples(r):
        return b"".join(struct.pack("<I7f",s["tick"],*s["xyz"],*s["velocity"],
                                   s["tilt_degrees"]) for s in r["samples"])

    require(len(obs["samples"])==31 and samples(obs)==samples(ref),"trajectory")
    require(obs["reports"]==dma["dma_verified"]==dma["done_consumed"]==31, "DMA count")
    for field in ("axis_y","reports","dt","report_counts","descriptor_addresses","services",
                  "setup_transfers","game_transfers","step_transfers"):
        require(obs[field]==ref[field],(obs["axis_y"],field))
    require(dict(dma,axis_y=obs["axis_y"],final=obs["samples"][-1])==expected,"device trace")
    for key in ("registrations","traces"):
        require(obs[key]==order[key],(key,obs[key],order[key]))
    require({(i,pc) for i,_,pc in obs["registrations"]} ==
            {(109,0x1db260),(107,0x1db280)}, "unexpected callbacks")
    counts = {k:sum(e["count"] for e in obs[k+"_transfers"]) for k in ("step","setup","game")}
    return dict(axis=obs["axis_y"], guest_steps=obs["instructions"], loop_seconds=obs["loop_time"],
                bit_exact_samples=31, samples_sha256=sha256(samples(obs)).hexdigest(),
                final=obs["samples"][-1], dma=dma, calls=obs["services"],
                registrations=obs["registrations"], transfers=counts,
                order_sha256=dict(zip(("step","setup","game"),obs["traces"])))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("image", "level", "module", "device", "reference", "output"):
        parser.add_argument(arg,type=Path)
    opts = parser.parse_args()
    raw = opts.level.read_bytes()
    reference = json.loads((opts.reference/"controller.json").read_text())
    ref_dma = json.loads((opts.reference/"dma.json").read_text())
    orders = json.loads((opts.reference/"order.json").read_text())
    require(sha256(opts.device.read_bytes()).hexdigest()==ref_dma["so_sha256"],"different OHCI")
    require(sha256(opts.image.read_bytes()).hexdigest() == P.IMAGE == reference["xbe_sha256"],"XBE")
    require(sha256(raw).hexdigest() == P.LEVEL == reference["level_sha256"], "level")
    image = U.Xbe(opts.image)
    results = []
    audit = []
    ohci = attach_controller(pad, opts.device, audit)
    stick = pad.VirtualStick()
    try:
        with tempfile.TemporaryDirectory() as folder:
            d = Path(folder)
            kernel = U.kernel(d, BENCH.parents[1]/"src/console")[0]
            bridge = d/"play.so"
            subprocess.run(["cc","-fPIC","-O2","-shared","-I",opts.module,HERE/"bridge.c",
                            opts.module.resolve()/"guest.so","-lm","-o",bridge],check=True)
            for axis, ref, expected, order in zip((0,24575,-24576),reference["runs"],
                                                  ref_dma["runs"],orders,strict=True):
                m = Machine(image,kernel,bridge)
                try:
                    start = time.perf_counter()
                    obs = run(m,ohci,raw,stick,axis)
                    duration = time.perf_counter()-start
                    result = validate(json.loads(json.dumps(obs)),ref,audit[-1],expected,order)
                    result["run_seconds"] = duration
                    print(axis,obs["instructions"],obs["samples"][-1],duration,flush=True)
                    results.append(result)
                finally:
                    m.close()
    finally:
        stick.finish()
    idle,plus,minus = (r["final"]["xyz"][2] for r in results)
    require(plus > idle + .001 and minus < idle - .001, "movement")
    require(sha256(opts.image.read_bytes()).hexdigest()==P.IMAGE,"file changed")
    report = dict(image=P.IMAGE,level=P.LEVEL,device=ref_dma["so_sha256"],
                  module=sha256((opts.module/"guest.so").read_bytes()).hexdigest(),
                  pre_enumerated=True,results=results)
    opts.output.write_text(json.dumps(report,indent=2)+"\n")


if __name__ == "__main__":
    main()
