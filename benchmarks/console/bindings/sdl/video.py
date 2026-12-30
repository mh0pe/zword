"""Check original SDL video dispatch and its optional callbacks in Neverball."""
import argparse
import json
import struct
import sys
import tempfile
from pathlib import Path

BENCH = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(BENCH / "next/xbox"), str(BENCH), str(BENCH / "closure")]
from switches import U, X, x, SP, GPR, save, check, HASHES, hashlib
from capture import VIDEO

FLAGS = 0x20
EVENT_FILTER = 0x27412c


class VideoGuest(U.Guest):
    def observe(self, u, pc, size, unused):
        if self.buf[pc] == 15 and self.buf[pc + 1] in (0x31, 0xa2):
            check(self.last is None, "unexpected transfer")
            self.count += 1
            self.end_return = False
            return
        super().observe(u, pc, size, unused)

    def invoke(self, pc, *args):
        self.u.context_restore(self.initial)
        self.put(SP, 0)
        for i, a in enumerate(args):
            self.put(SP + 4 * (i + 1), a)
        status = self.execute(pc, 2000000, SP)
        check(status["reason"] == "return", (hex(pc), status))
        check(self.u.reg_read(x.UC_X86_REG_ESP) == SP + 4, "stack link")
        return self.u.reg_read(x.UC_X86_REG_EAX)


def sequence(image, nodes, pc):
    end = image.transfer(pc)
    check(end.mnemonic == "call", "opcode")
    arg = end.operands[0]
    if arg.type == X.X86_OP_MEM:
        return end, []
    for addr in range(pc - 1, pc - 128, -1):
        if addr not in nodes:
            continue
        first = next(image.decoder.disasm(image.read(addr, 15, True), addr, count=1))
        if first.mnemonic != "mov":
            continue
        dst, src = first.operands
        if (dst.type != X.X86_OP_REG or dst.reg != arg.reg or src.type != X.X86_OP_MEM
                or src.mem.index or src.mem.segment):
            continue
        seq = list(image.decoder.disasm(image.read(addr, pc - addr, True), addr))
        if len(seq) < 3 or seq[1].mnemonic != "test" or seq[2].mnemonic != "je":
            continue
        check(all(q.type == X.X86_OP_REG and q.reg == arg.reg for q in seq[1].operands),
              "wrong test")
        check(all(i.address in nodes for i in seq[:3]), "missing code")
        return end, seq
    raise ValueError(hex(pc))


def check_sites(m, nodes, sites, snapshots):
    u, image = m.u, m.image
    dev = m.word(VIDEO)
    check(0x1de000 <= dev < len(m.ram) - 0x130, "SDL device")
    results, pairs = {}, set()
    for pc in sites:
        end, seq = sequence(image, nodes, pc)
        arg = end.operands[0]
        op = seq[0].operands[1] if seq else arg
        offset = op.mem.disp
        event = pc == 0xfbb31
        if event:
            check(offset == EVENT_FILTER and not op.mem.base, "event filter")
            ptr = EVENT_FILTER
        else:
            check(op.mem.base and offset in range(0, 0x124, 4), "video method")
            ptr = dev + offset
        value = m.word(ptr)
        rec = results[hex(pc)] = dict(slot=hex(offset), object="events" if event else "video",
                                      value=hex(value))
        if not event and offset < 0x120:
            for s in snapshots:
                check(s["video_slots"].get(hex(offset), 0) == value, ("Cxbx", hex(offset)))
            rec["cxbx_states"] = len(snapshots)
        u.context_restore(m.initial)
        u.reg_write(x.UC_X86_REG_ESP, SP)
        m.last = None
        if op.mem.base:
            u.reg_write(U.REG[GPR[op.mem.base]], dev)
        if seq:
            start = seq[0].address
            rec["load"] = hex(start)
            guard = seq[2]
            rec["guard"] = hex(guard.address)
            u.emu_start(start, 0, count=3)
            dest = u.reg_read(x.UC_X86_REG_EIP)
            check(u.reg_read(U.REG[GPR[arg.reg]]) == value, "loaded slot")
            check(m.last is None, "unexpected indirect")
            if not value:
                check(dest == guard.operands[0].imm and not start <= dest <= pc,
                      (hex(pc), "guard did not skip"))
                rec.update(result="skipped", next_pc=hex(dest))
                continue
            check(dest == guard.address + guard.size, "nonnull path")
            for step in seq[3:]:
                actual = u.reg_read(x.UC_X86_REG_EIP)
                check(actual == step.address, (hex(actual), hex(step.address), "argument path"))
                u.emu_start(actual, 0, count=1)
            check(u.reg_read(x.UC_X86_REG_EIP) == pc and u.reg_read(U.REG[GPR[arg.reg]]) == value,
                  ("register at call", hex(pc), hex(u.reg_read(x.UC_X86_REG_EIP)), hex(u.reg_read(U.REG[GPR[arg.reg]])), hex(value)))
        else:
            if not value:
                rec["result"] = "empty-slot"
                guards = {0xf6f87: (0xf6f2b, 0xf6f32, 0xf6f9a),
                          0xf939b: (0xf930b, 0xf930f, 0xf93a6)}
                if pc in guards:
                    cmp_at, guard, dest = guards[pc]
                    check({cmp_at, guard, dest} <= nodes, "missing guard")
                    seq = list(image.decoder.disasm(image.read(cmp_at, 16, True), cmp_at, count=2))
                    compare, branch = seq
                    left, zero = compare.operands
                    check(compare.mnemonic == "cmp" and left.type == X.X86_OP_MEM
                          and left.mem.disp == offset and left.mem.base == op.mem.base
                          and not left.mem.index and not left.mem.segment
                          and zero.type == X.X86_OP_IMM and zero.imm == 0, "method guard")
                    check(branch.address == guard and branch.mnemonic == "je"
                          and branch.operands[0].imm == dest, "branch")
                    u.emu_start(cmp_at, 0, count=2)
                    check(u.reg_read(x.UC_X86_REG_EIP) == dest, "optional method")
                    rec.update(result="skipped", guard=hex(guard), next_pc=hex(dest))
                else:
                    check(pc == 0xf9c3d and offset == 0xb8, "expected an empty GL slot")
                continue
            rec["result"] = "other-probe"
            continue
        image.read(value, 1, True)
        sp = u.reg_read(x.UC_X86_REG_ESP)
        check(m.word(sp) == dev, ("device argument", hex(pc)))
        u.emu_start(pc, 0, count=1)
        check(m.last == (pc, "call") and u.reg_read(x.UC_X86_REG_EIP) == value, "destination")
        check(u.reg_read(x.UC_X86_REG_ESP) == sp-4 and m.word(sp-4) == pc+end.size, "return link")
        m.last = None
        rec.update(result="call")
        pairs.add((pc, value, "call"))
    return results, pairs


def main(xbe, build, output):
    digest = hashlib.sha256(xbe.read_bytes()).hexdigest()
    check(digest == HASHES["xbox"], "release")
    image = U.Xbe(xbe)
    nodes = {i for i, in struct.iter_unpack("<I", (build/"xbox.mod/nodes.bin").read_bytes())}
    missing = json.loads((BENCH/"next/checks.json").read_text())["xbox"]["all_missing_pcs"]
    sites = sorted(pc for pc in map(lambda s: int(s, 0), missing) if 0xf5000 <= pc < 0xfd000)
    check(len(sites) == 58 and set(sites) <= nodes, "SDL cohort")
    snapshots = [r for r in json.loads((BENCH/"next/xbox/registrations.json").read_text())
                 if r["state"]]
    check(len(snapshots) == 8 and all(r["image"] == digest for r in snapshots), "Cxbx samples")
    with tempfile.TemporaryDirectory() as d:
        m = VideoGuest(image, U.kernel(Path(d), BENCH.parents[1]/"src/console"))
        try:
            m.init()
            struct.pack_into("<4I", m.ram, 0x2738a0, 640, 480, 32, 60)
            check(m.invoke(0xfdbc0, FLAGS) == 0, "SDL_Init")
            before = check_sites(m, nodes, sites, snapshots)
            m.ram[0x400000:0x400006] = b"title\0"
            window = m.invoke(0xf6fa0, 0x400000, 0, 0, 640, 480, 4)
            check(0x1de000 <= window < len(m.ram), "SDL_CreateWindow")
            records, pairs = check_sites(m, nodes, sites, snapshots)
            check(before == (records, pairs), "callback table changed")
            # The GL method has no adjacent NULL test. Check the window
            # flag on the context-binding path, leaving the detach case open.
            check(m.word(window) == m.word(VIDEO)+0x13c and not m.word(window+0x30) & 2,
                  "window ownership and flags")
            m.u.context_restore(m.initial)
            m.u.reg_write(x.UC_X86_REG_ESI, window)
            m.u.emu_start(0xf9c9b, 0, count=2)
            check(m.u.reg_read(x.UC_X86_REG_EIP) == 0xf9ca1, "non-GL window")
            records["0xf9c3d"].update(window_check="0xf9c9b", window_rejected="0xf9ca1")
            m.invoke(0xf7630, window)
            m.invoke(0xfdda0)
            for base, text, flags in image.sections:
                if flags & 4:
                    check(m.ram[base:base + len(text)] == text, "changed text")
        finally:
            m.close()
    check(pairs == {(0xf7dda, 0x13ede0, "call"), (0xf90da, 0x17bf50, "call")},
          "unexpected new calls")
    check(sum(r["result"] == "skipped" for r in records.values()) == 52, "guard count")
    check({p for p, r in records.items() if r["result"] == "other-probe"}
          == {"0xf91c5", "0xfb9db", "0xfba64"}, "memory sites")
    output.mkdir(parents=True, exist_ok=True)
    save(output/"xbox.json", digest, pairs)
    (output/"video.json").write_text(json.dumps(dict(image=digest, sites=records), indent=2)+"\n")
    print(len(sites), len(pairs))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("xbe", "build", "output"):
        parser.add_argument(name, type=Path)
    main(**vars(parser.parse_args()))
