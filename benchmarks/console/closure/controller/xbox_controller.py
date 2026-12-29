"""Exercise stock Neverball XBE gameplay via Linux SDL2, OHCI DMA, and Xbox XID."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

import ctypes as C
import ctypes.util, struct, collections, hashlib
class VirtualStick:
    """Linux SDL2 virtual gamepad, controlled through SDL's public joystick API."""
    def __init__(self):
        self.lib = C.CDLL(ctypes.util.find_library("SDL2-2.0") or "libSDL2-2.0.so.0")
        def api(name, out, *args):
            fn = getattr(self.lib, "SDL_" + name)
            fn.argtypes = list(args)
            fn.restype = out
            return fn
        i, p, s = C.c_int, C.c_void_p, C.c_int16
        self.error = api("GetError", C.c_char_p)
        self.exit = api("QuitSubSystem", None, C.c_uint32)
        self.open = api("JoystickOpen", p, i)
        self.close = api("JoystickClose", None, p)
        self.detach = api("JoystickDetachVirtual", i, i)
        self.set_axis = api("JoystickSetVirtualAxis", i, p, i, s)
        self.get_axis = api("JoystickGetAxis", s, p, i)
        self.update = api("JoystickUpdate", None)
        self.instance = api("JoystickInstanceID", i, p)
        self.attached = api("JoystickGetAttached", i, p)
        self.flag = 0x200
        if api("InitSubSystem", i, C.c_uint32)(self.flag):
            raise RuntimeError(self.error())
        self.index = api("JoystickAttachVirtual", i, i, i, i)(1, 6, 10, 1)
        if self.index < 0 or not api("JoystickIsVirtual", i, i)(self.index):
            raise RuntimeError(self.error())
        self.pad = self.open(self.index)
        if not self.pad:
            raise RuntimeError(self.error())
        self.uid = self.instance(self.pad)
        if self.uid < 0:
            raise RuntimeError(self.error())

    def read(self, axis_y):
        if self.set_axis(self.pad, 1, axis_y):
            raise RuntimeError(self.error())
        self.update()
        if not self.attached(self.pad):
            raise RuntimeError("virtual joystick disconnected")
        x, y, rx, ry = (self.get_axis(self.pad, a) for a in (0, 1, 2, 3))
        if y != axis_y:
            raise RuntimeError("SDL did not deliver virtual axis")
        # Encode signed Y in Xbox stick convention. The guest decodes the report.
        return y, struct.pack("<BBH8Bhhhh", 0, 20, 0, *([0] * 8), x, ~y, rx, ~ry)

    def finish(self):
        self.close(self.pad)
        self.detach(self.index)
        self.exit(self.flag)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class Interrupts:
    """Preserve the Xbox service profile and model interrupt registration for one device."""
    def __init__(self, backend):
        self.backend = backend
        self.pending = []
        self.connected = False

    def __getattr__(self, name):
        return getattr(self.backend, name)

    def invoke(self, name, regs, pc):
        ordinal = int(name.split(b"!")[1].split(b":")[0])
        argc = {44: 2, 109: 7, 107: 3, 98: 1, 119: 3, 173: 1}.get(ordinal)
        if not argc:
            rc = self.backend.invoke(name, regs, pc)
            if ordinal == 166 and not rc:
                require(0x1000000 <= regs[0] < 0x1400000, "contiguous allocation")
                regs[0] |= 0x80000000
            return rc
        args = [self.m.word(regs[4] + 4 + 4 * i) for i in range(argc)]
        if ordinal == 44:
            self.m.ram[args[1]] = 25
            regs[0] = args[0] + 48
        elif ordinal == 109:
            self.interrupt, self.isr, self.context = args[:3]
        elif ordinal == 107:
            self.token, self.dpc, self.dpc_context = args
        elif ordinal == 98:
            self.connected = args[0] == self.interrupt
            regs[0] = int(self.connected)
        elif ordinal == 119:
            require(self.connected and args[0] == self.token, "wrong DPC")
            self.pending.append(args)
            regs[0] = 1
        elif ordinal == 173:
            require(0x81000000 <= args[0] < 0x81400000, "physical alias")
            regs[0] = args[0] & 0x7fffffff
        regs[4] += (argc + 1) * 4
        return 0

    def deliver(self):
        def enter(pc, *args):
            self.m.put(U.SP, 0)
            for i, value in enumerate(args):
                self.m.put(U.SP + 4 + 4 * i, value)
            ret = self.m.execute(pc, 100000, U.SP)
            require(ret["reason"] == "return", ret)
            sp = self.m.u.reg_read(U.x.UC_X86_REG_ESP)
            require(sp == U.SP + 4 + 4 * len(args), "interrupt stack")
        require(self.connected and not self.pending, "interrupt delivery")
        enter(self.isr, self.interrupt, self.context)
        require(len(self.pending) == 1, "missing deferred call")
        token, a, b = self.pending.pop()
        enter(self.dpc, token, self.dpc_context, a, b)


class KernelData:
    """Allow read-only Xbox hardware information on the non-executable ordinal page."""
    def __init__(self, cpu):
        self.cpu = cpu

    def __getattr__(self, name):
        return getattr(self.cpu, name)

    def emu_start(self, *args, **kwargs):
        try:
            self.cpu.emu_start(*args, **kwargs)
        except U.uc.UcError as error:
            ip = self.cpu.reg_read(U.x.UC_X86_REG_EIP)
            if error.errno == U.uc.UC_ERR_FETCH_PROT and 0x80000000 < ip < 0x80000200:
                # Route kernel calls through the existing Xbox profile.
                raise U.uc.UcError(U.uc.UC_ERR_FETCH_UNMAPPED) from error
            raise


class OHCI:
    """A single pre-enumerated controller with one periodic interrupt-IN endpoint."""
    def __init__(self, m, uid):
        self.m = m
        self.regs = {0x48: 4}
        self.completed = 0
        self.tds = set()
        p = 0x480000
        iface, udev, alt, desc = (p + n for n in (0x100, 0x200, 0x300, 0x400))
        m.put(0x276088, p)
        m.put(p, 0x0202045e)
        m.ram[p + 8] = 1
        m.put(p + 36, iface)
        m.put(p + 40, uid)
        m.put(iface, udev)
        m.put(iface + 8, alt)
        m.put(alt, desc)
        m.ram[desc + 4] = 1
        m.ram[alt + 4:alt + 10] = bytes([0x82, 3, 4, 0, 32, 0])
        m.ram[udev + 0x18] = 1
        # Same unaltered OHCI driver table used by the XBE's port enumerator.
        m.put(udev + 0x30, m.word(0x1dca90))
        m.u.mmio_map(0xfed00000, 0x1000, self.read, None, self.write, None)
        m.u.mem_map(0x80000000, 0x1000, U.uc.UC_PROT_READ)
        m.u.mem_map_ptr(0x81000000, 0x400000, U.uc.UC_PROT_READ | U.uc.UC_PROT_WRITE,
                        C.addressof(m.buf) + 0x1000000)
        m.u = KernelData(m.u)

    def read(self, u, offset, size, context):
        if 0x54 <= offset < 0x64:
            return 0
        return self.regs.get(offset, 0)

    def write(self, u, offset, size, value, context):
        if offset == 8:
            self.regs[offset] = value & ~1
        elif offset == 12:
            self.regs[offset] = self.regs.get(offset, 0) & ~value
        elif offset == 16:
            self.regs[16] = self.regs.get(16, 0) | value
        elif offset == 20:
            self.regs[16] = self.regs.get(16, 0) & ~value
        elif not 0x54 <= offset < 0x64:
            self.regs[offset] = value

    def next_read(self, hcca):
        m = self.m
        frame = m.word(hcca + 128) & 65535
        for offset in range(1, 33):
            f = (frame + offset) & 65535
            ed = m.word(hcca + 4 * (f & 31)) & ~15
            for _ in range(64):
                if not ed:
                    break
                flags, tail, head, nxt = struct.unpack_from("<4I", m.ram, ed)
                if not (flags & 0x4000) and (head & ~15) != tail and (flags >> 7) & 15 == 2:
                    return f, ed, head
                ed = nxt & ~15
        raise RuntimeError("no pending controller read")

    def complete(self, report):
        m = self.m
        hcca = self.regs[24]
        frame, ed, head = self.next_read(hcca)
        td = head & ~15
        flags, addr, following, end = struct.unpack_from("<4I", m.ram, td)
        require((flags >> 19) & 3 == 2 and (flags >> 28) == 15, "expected a fresh IN TD")
        require(0x1000000 <= addr <= end < 0x1400000 and len(report) <= end - addr + 1,
                "invalid guest DMA destination")
        require(m.word(hcca + 132) == 0 and self.regs[16] & 0x80000002 == 0x80000002,
                "done queue or interrupt mask")
        # Consume the guest's head TD and post it on the OHCI done queue.
        m.ram[addr:addr + len(report)] = report
        m.put(td, flags & 0x0fffffff)
        m.put(td + 4, 0 if len(report) == end - addr + 1 else addr + len(report))
        m.put(td + 8, 0)
        m.put(ed + 8, following | ((head ^ 2) & 2))
        m.put(hcca + 128, frame)
        m.put(hcca + 132, td)
        self.regs[12] = self.regs.get(12, 0) | 2
        m.lib.deliver()
        require(m.word(hcca + 132) == 0, "guest did not consume the completed report")
        self.completed += 1
        self.tds.add(td)


def test(image, adapter, raw, pad, axis, private=None):
    class PadGuest(U.Guest):
        def observe(self, u, pc, size, unused):
            if self.buf[pc] == 15 and self.buf[pc + 1] == 0x31:
                # Permit Unicorn's RDTSC for SDL timing.
                require(self.last is None, "indirect call into RDTSC")
                self.count += 1
                self.end_return = False
                return
            super().observe(u, pc, size, unused)

    irq = Interrupts(adapter[0])
    names = dict(adapter[1])
    names[119] = "xboxkrnl!119:KeInsertQueueDpc:stdcall:12"
    m = PadGuest(image, (irq, names))
    irq.m = m
    try:
        m.init()
        P.call(m, P.CONFIG_INIT)
        path = P.cache_level(m, raw)
        P.call(m, P.SERVER_INIT, path, 6000, 0)
        require(m.u.reg_read(U.x.UC_X86_REG_EAX) == 1, "server startup")
        P.call(m, 0x32100, 0x211390)  # init_state(&st_play_loop)
        P.call(m, 0xfda50, 0x4000)    # SDL_InitSubSystem(SDL_INIT_EVENTS)
        ohci = OHCI(m, pad.uid)
        m.put(U.SP, 0)
        ret = m.execute(0x39ed0, 3700000, U.SP)  # joy_init
        require(ret["reason"] == "return" and m.word(0x23bf84) != 0, "joy_init")
        require(m.word(0x2109f4) == pad.uid, "Neverball did not select our controller")
        boot = list(m.edges)
        m.edges.clear()
        dt, = struct.unpack_from("<f", m.ram, 0x210e6c)
        samples = [P.sample(m, 0)]
        reports = []
        calls = collections.Counter()
        steps = []
        instructions = 0
        # Center once to establish the guest SDL axis baseline.
        for tick in range(31):
            value, report = pad.read(axis if tick else 0)
            ohci.complete(report)
            P.call(m, 0x69b70)  # Neverball's loop, including SDL_PollEvent
            require(m.u.reg_read(U.x.UC_X86_REG_EAX) == 1, "guest loop exited")
            reports.append((value, report.hex()))
            if tick:
                if tick == 1 and private is not None:
                    P.snapshot(m, private, {0:"idle",24575:"tilt",-24576:"negative"}[axis])
                before = m.calls.copy()
                first = len(m.edges)
                instructions += P.call(m, P.SERVER_STEP, dt)
                calls.update(m.calls - before)
                steps.extend(m.edges[first:])
                samples.append(P.sample(m, tick))
        edges = list(m.edges)
        for pc, kind, dest in boot + edges:
            require(P.TEXT_START <= pc < P.TEXT_END and P.TEXT_START <= dest < P.TEXT_END,
                    "non-text event")
            require(image.transfer(pc).mnemonic == ("call" if kind == "call" else "jmp"),
                    "indirect opcode")
        text = image.read(P.TEXT_START, P.TEXT_END - P.TEXT_START)
        require(m.ram[P.TEXT_START:P.TEXT_START + len(text)] == text, "text changed")
        counts = collections.Counter(edges)
        require(counts[(0x1db552, "call", 0x14b1a0)] == 31, "XID interrupt count")
        require(counts[(0x17e6c9, "jump", 0x1dc170)] == 31, "OHCI rearm count")
        require(counts[(0xfeecc, "call", 0x14ae80)] >= 31, "SDL driver updates")
        require(counts[(0x4ca81, "call", 0x4e930)] == 30, "server iterations")
        if axis:
            require(counts[(0x3262e, "call", 0x610e0)] > 0, "no play_loop_stick event")
        return dict(axis_y=axis, uid=pad.uid, reports=ohci.completed, dt=dt, samples=samples,
                    descriptor_addresses=sorted(ohci.tds), steps_guest_instructions=instructions,
                    report_counts=[dict(value=v, xid=b, count=n) for (v,b),n in
                                   collections.Counter(reports).items()],
                    step_services=dict(calls), step_transfers=P.edge_rows(steps), ticks=30,
                    services=dict(m.calls), setup_transfers=P.edge_rows(boot),
                    game_transfers=P.edge_rows(edges))
    finally:
        m.close()


def main():
    global U, P
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("level", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--bench", type=Path, default=Path("benchmarks/console"))
    parser.add_argument("--physics", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--snapshot", type=Path, help="Private replay directory for generated C")
    args = parser.parse_args()
    bench = args.bench.resolve()
    sys.path[:0] = [str(args.physics.resolve()), str(bench)]
    import uc_xbox as U
    import xbox_physics as P
    P.U = U
    raw = args.level.read_bytes()
    require(hashlib.sha256(args.image.read_bytes()).hexdigest() == P.IMAGE, "wrong XBE")
    require(hashlib.sha256(raw).hexdigest() == P.LEVEL, "wrong level")
    image = U.Xbe(args.image)
    runs = []
    host = VirtualStick()
    try:
        with tempfile.TemporaryDirectory() as temp:
            adapter = U.kernel(Path(temp), bench.parents[1] / "src/console")
            for value in (0, 24575, -24576):
                run = test(image, adapter, raw, host, value, args.snapshot)
                print(value, run["samples"][-1], len(run["game_transfers"]), flush=True)
                runs.append(run)
    finally:
        host.finish()
    require(all(r["samples"][0] == runs[0]["samples"][0] for r in runs), "initial states")
    idle, plus, minus = [r["samples"][-1]["xyz"][2] for r in runs]
    require(plus > idle + 0.001 and minus < idle - 0.001, "opposite directions")
    pairs = {(e["site"], e["kind"], e["target"]) for r in runs
             for e in r["setup_transfers"] + r["game_transfers"]}
    edges = [dict(site=pc, target=dest, kind=kind) for pc,kind,dest in sorted(pairs)]
    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in [
        ("xbox.json", dict(version=1, platform="xbox", sha256=P.IMAGE, edges=edges)),
        ("controller.json", dict(xbe_sha256=P.IMAGE, level_sha256=P.LEVEL, runs=runs))]:
        (args.out / name).write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    main()
