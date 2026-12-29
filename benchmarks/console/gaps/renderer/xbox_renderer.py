"""Exercise the release's SDL software renderer in an emulated Xbox CPU."""
from collections import Counter
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

DIGEST = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"

def check(value, message):
    if not value:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()



def run(U, image, kernel):
    class VideoGuest(U.Guest):
        def observe(self, u, pc, size, opaque):
            if self.buf[pc] == 15 and self.buf[pc + 1] in (0x31, 0xa2):
                # Permit Unicorn to execute RDTSC and CPUID as part of SDL init.
                check(self.last is None, "unexpected transfer")
                self.count += 1
                self.end_return = False
                return
            super().observe(u, pc, size, opaque)

    m = VideoGuest(image, kernel)
    cases = []

    def invoke(label, pc, *args):
        begin = len(m.edges)
        m.put(U.SP, 0)
        for i, value in enumerate(args):
            m.put(U.SP + (i + 1) * 4, value)
        ret = m.execute(pc, 2000000, U.SP)
        check(ret["reason"] == "return" and m.u.reg_read(U.x.UC_X86_REG_ESP) == U.SP + 4,
              (hex(pc), ret))
        events = m.edges[begin:]
        cases.append(dict(label=label, pc=pc, instructions=ret["count"],
                          transfers=len(events), pairs=len(set(events))))
        return m.u.reg_read(U.x.UC_X86_REG_EAX)

    def ok(label, pc, *args):
        check(invoke(label, pc, *args) == 0, label)

    def obj(label, pc, *args):
        ptr = invoke(label, pc, *args)
        check(0x1de000 <= ptr < len(m.ram), label)
        return ptr

    def ramp(x, y):
        return 0xff668833 + x * 256 + y

    def capture(label):
        ok("RenderReadPixels", 0x144e90, renderer, 0, fmt, readback, 256)
        pixels = m.ram[readback:readback + 12288]
        check(pixels == m.ram[frame:frame + 12288], "readback mismatch")
        counts = Counter(struct.unpack("<3072I", pixels))
        receipts.append(dict(label=label, colors=len(counts), sha256=sha(pixels)))

    try:
        m.init()
        data, readback, source = 0x400000, 0x401000, 0x405000
        fmt, receipts = 0x16362004, []
        surface = obj("CreateRGBSurface", 0xf37e0, 0, 64, 48, 32,
                      0xff0000, 0xff00, 0xff, 0xff000000)
        frame = m.word(surface + 20)
        check(m.word(surface + 16) == 256 and frame and frame + 12288 < U.RAM, "surface")
        renderer = obj("CreateSoftwareRenderer", 0x13fcc0, surface)
        ok("GetRendererOutputSize", 0x13fd50, renderer, data, data + 4)
        check((m.word(data), m.word(data + 4)) == (64, 48), "size")
        texture = obj("CreateTexture streaming", 0x13fe50, renderer, fmt, 1, 8, 8)
        ok("SetRenderDrawColor", 0x142590, renderer, 18, 52, 86, 255)
        ok("RenderClear", 0x1426f0, renderer)
        check(m.ram[frame:frame + 12288] == struct.pack("<I", 0xff123456) * 3072, "clear")
        capture("clear")

        ok("SetRenderDrawColor", 0x142590, renderer, 189, 18, 84, 255)
        for layout, points, lines, fills in [
                ("i", 0x142d80, 0x143820, 0x144550), ("f", 0x1428a0, 0x143300, 0x1441a0)]:
            struct.pack_into("<8" + layout, m.ram, data, 1, 2, 7, 9, 13, 13, 14, 12)
            ok("RenderDrawPoints " + layout, points, renderer, data, 2)
            ok("RenderDrawLines " + layout, lines, renderer, data, 2)
            ok("RenderFillRects " + layout, fills, renderer, data, 2)
        check(m.word(frame + 256 * 3 + 8) == 0xffbd1254, "rectangle")
        capture("primitives")

        ok("LockTexture", 0x141040, texture, 0, data + 40, data + 44)
        ptr, pitch = m.word(data + 40), m.word(data + 44)
        check(0x1de000 <= ptr and pitch == 32 and ptr + pitch * 8 < U.RAM, "lock")
        for y in range(8):
            for x in range(8):
                m.put(ptr + y * pitch + 4 * x, ramp(x, y))
                m.put(source + y * pitch + 4 * x, ramp(x, y))
        invoke("UnlockTexture", 0x141270, texture)
        struct.pack_into("<4f", m.ram, data, 33, 29, 8, 8)
        ok("RenderCopyF", 0x1448d0, renderer, texture, 0, data)
        ok("UpdateTexture", 0x1406d0, texture, 0, source, pitch)
        struct.pack_into("<4f", m.ram, data, 46, 29, 8, 8)
        ok("RenderCopyExF horizontal flip", 0x144bc0, renderer, texture, 0, data, 0, 0, 0, 1)
        for y in range(8):
            for x in range(8):
                row = frame + 256 * (29 + y)
                check(m.word(row + 4 * (33 + x)) == ramp(x, y), "identity")
                check(m.word(row + 4 * (46 + x)) == ramp(7 - x, y), "flip")
        capture("normal and flipped ramp")

        target = obj("CreateTexture target", 0x13fe50, renderer, fmt, 2, 8, 8)
        ok("SetRenderTarget", 0x141410, renderer, target)
        ok("RenderClear", 0x1426f0, renderer)
        ok("RenderReadPixels target", 0x144e90, renderer, 0, fmt, readback, 32)
        check(m.ram[readback:readback + 256] == struct.pack("<I", 0xffbd1254) * 64, "target")
        ok("SetRenderTarget default", 0x141410, renderer, 0)
        invoke("DestroyTexture target", 0x140150, target)
        # Scaling turns individual points and lines into rectangle batches.
        ok("RenderSetScale 2x", 0x141bc0, renderer, 0x40000000, 0x40000000)
        struct.pack_into("<8f", m.ram, data, 1, 2, 7, 2, 7, 9, 18, 19)
        ok("SetRenderDrawColor", 0x142590, renderer, 80, 200, 60, 160)
        for mode in (1, 2, 4):
            ok("SetRenderDrawBlendMode", 0x142650, renderer, mode)
            ok("RenderDrawPointsF", 0x1428a0, renderer, data, 4)
            ok("RenderDrawLinesF", 0x143300, renderer, data, 4)
            ok("RenderFillRectsF", 0x1441a0, renderer, data, 1)
            capture("double scale, blend mode " + str(mode))
        ok("RenderSetScale 1x", 0x141bc0, renderer, 0x3f800000, 0x3f800000)
        ok("SetRenderDrawBlendMode", 0x142650, renderer, 0)
        invoke("RenderPresent", 0x145090, renderer)
        invoke("DestroyTexture", 0x140150, texture)
        invoke("DestroyRenderer", 0x145180, renderer)
        invoke("FreeSurface", 0xf35d0, surface)

        # Format-specific command queues and scalar tail counts in the software driver.
        formats = (("RGB555", 15, 0x7c00, 0x3e0, 0x1f, 0),
                   ("RGB565", 16, 0xf800, 0x7e0, 0x1f, 0),
                   ("BGR565", 16, 0x1f, 0x7e0, 0xf800, 0),
                   ("ARGB8888", 32, 0xff0000, 0xff00, 0xff, 0xff000000),
                   ("RGB888", 32, 0xff0000, 0xff00, 0xff, 0),
                   ("BGR888", 32, 0xff, 0xff00, 0xff0000, 0),
                   ("ARGB1555", 16, 0x7c00, 0x3e0, 0x1f, 0x8000),
                   ("ABGR8888", 32, 0xff, 0xff00, 0xff0000, 0xff000000),
                   ("RGBA4444", 16, 0xf000, 0xf00, 0xf0, 0xf))
        for name, depth, red, green, blue, alpha in formats:
            s = obj("CreateRGBSurface " + name, 0xf37e0, 0, 32, 12, depth, red, green, blue, alpha)
            r = obj("CreateSoftwareRenderer " + name, 0x13fcc0, s)
            ok("SetRenderDrawColor", 0x142590, r, 60, 80, 100, 255)
            ok("RenderClear", 0x1426f0, r)
            ok("SetRenderDrawColor", 0x142590, r, 80, 200, 60, 160)
            for i, mode in enumerate((1, 2, 4)):
                ok("SetRenderDrawBlendMode", 0x142650, r, mode)
                for j in range(4):
                    struct.pack_into("<4i", m.ram, data + 16 * j, j * 8, i * 4, 4 + j, 3)
                ok("RenderFillRects", 0x144550, r, data, 4)
                ok("RenderDrawPoints", 0x142d80, r, data, 2)
                ok("RenderDrawLines", 0x143820, r, data, 2)
            # The queue takes a fast path for opaque fills. Call the same linked
            # surface helper directly to exercise its unblended operation.
            if name not in ("ARGB1555", "RGBA4444"):
                ok("BlendFillRects none " + name, 0x1ce9e0, s, data, 4, 0, 30, 200, 40, 255)
            invoke("RenderPresent", 0x145090, r)
            ok("RenderReadPixels " + name, 0x144e90, r, 0, fmt, readback, 128)
            pixels = m.ram[readback:readback + 1536]
            colors = len(set(struct.unpack("<384I", pixels)))
            check(colors >= 3, name)
            receipts.append(dict(label=name, colors=colors, sha256=sha(pixels)))
            invoke("DestroyRenderer", 0x145180, r)
            invoke("FreeSurface", 0xf35d0, s)

        for base, text, flags in image.sections:
            if flags & 4:
                check(m.ram[base:base + len(text)] == text, "guest text changed")
        rows = []
        for (site, kind, dest), hits in sorted(Counter(m.edges).items()):
            check(image.transfer(site).mnemonic == ("call" if kind == "call" else "jmp"),
                  "opcode")
            check(image.read(dest, 1, True), "outside guest text")
            rows.append(dict(site=site, kind=kind, target=dest, count=hits))
        check(sum(r["transfers"] for r in cases) == len(m.edges), "missing events")
        return dict(xbe_sha256=DIGEST, frames=receipts, samples=cases, transfers=len(m.edges), pairs=len(rows),
                    sites=len(set(a for a, _, _ in m.edges)), services=dict(m.calls),
                    instructions=sum(c["instructions"] for c in cases), observations=rows)
    finally:
        m.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--bench", type=Path, default=Path("benchmarks/console"))
    args = parser.parse_args()
    bench = args.bench.resolve()
    sys.path.insert(0, str(bench))
    import uc_xbox as U
    check(sha(args.image.read_bytes()) == DIGEST, "wrong executable")
    with tempfile.TemporaryDirectory() as temp:
        kernel = U.kernel(Path(temp), bench.parents[1] / "src/console")
        result = run(U, U.Xbe(args.image), kernel)
    edges = [dict(site=r["site"], target=r["target"], kind=r["kind"])
             for r in result["observations"]]
    manifest = dict(version=1, platform="xbox", sha256=DIGEST, edges=edges)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "xbox.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (args.out / "renderer.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
