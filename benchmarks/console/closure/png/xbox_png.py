"""Execute the pinned Neverball XBE's PNG readers and writers on generated data only."""
import argparse
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import zlib
from PIL import Image

DIGEST = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
HANDLE, NAME, INFO = 0x400000, 0x400080, 0x400100
SOURCE, ENCODED, DECODED = 0x401000, 0x410000, 0x430000
W, H = 17, 13


def check(value, message):
    if not value:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def chunk(tag, data):
    return (struct.pack(">I", len(data)) + tag + data +
            struct.pack(">I", zlib.crc32(tag + data)))


def fixture(color, bits, interlace, compression):
    """Generate a color ramp, a packed palette or grayscale. Use PNG filter None."""
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color]
    header = struct.pack(">IIBBBBB", W, H, bits, color, 0, 0, interlace)
    prefix = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
    if color == 3:
        prefix += chunk(b"PLTE", bytes((23 * i + k * 71) % 256
                                        for i in range(1 << bits) for k in range(3)))
        prefix += chunk(b"tRNS", bytes((47 * i + 1) % 256 for i in range(1 << bits)))
    passes = [(0, 0, 1, 1)] if not interlace else [
        (0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
        (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)]
    raw, expected = bytearray(), bytearray(W * H * channels)
    for x0, y0, sx, sy in passes:
        for y in range(y0, H, sy):
            row, width = 0, 0
            for x in range(x0, W, sx):
                for c in range(channels):
                    v = (7 * x + 29 * y + 67 * c + 5) % (1 << min(bits, 8))
                    if bits == 16:
                        v = (v << 8) | ((x + 9 * y) % 256)
                    expected[(y * W + x) * channels + c] = (
                        v >> 8 if bits == 16 else v * 255 // ((1 << bits) - 1))
                    row = (row << bits) | v
                    width += bits
            raw.append(0)
            raw += (row << (-width % 8)).to_bytes((width + 7) // 8, "big")
    packed = zlib.compress(raw, compression)
    png = (prefix + chunk(b"IDAT", packed[:len(packed)//2]) +
           chunk(b"IDAT", packed[len(packed)//2:]) + chunk(b"IEND", b""))
    mode = {0: "L", 2: "RGB", 3: "RGBA", 4: "LA", 6: "RGBA"}[color]
    if color == 3:
        expected = Image.open(io.BytesIO(png)).convert(mode).tobytes()
    if bits < 16:
        check(bytes(expected) == Image.open(io.BytesIO(png)).convert(mode).tobytes(), "fixture")
    return png, Image.frombytes(mode, (W, H), bytes(expected))


def run(U, image, kernel):
    class FileGuest(U.Guest):
        """Provide a single memory-backed file. Keep all compression in the guest."""
        def observe(self, u, pc, size, opaque):
            super().observe(u, pc, size, opaque)
            if pc not in (0x6e440, 0x6e5b0, 0x6e700, 0x6e8b0, 0x6e970, 0x6e9c0):
                return
            sp = u.reg_read(U.x.UC_X86_REG_ESP)
            arg = self.word(sp + 4)
            if pc in (0x6e440, 0x6e5b0):
                check(arg == NAME and not self.opened, "unexpected file")
                self.opened = True
                self.writing = pc == 0x6e5b0
                self.cursor = 0
                if self.writing:
                    self.data = bytearray()
                value = HANDLE
            elif pc in (0x6e8b0, 0x6e970):
                length = self.word(sp + 8)
                check(self.opened and self.word(sp + 12) == HANDLE, "unexpected handle")
                check(self.writing == (pc == 0x6e970) and
                      0x1de000 <= arg <= len(self.ram) - length, "file data")
                if self.writing:
                    self.data += self.ram[arg:arg + length]
                    value = length
                else:
                    part = self.data[self.cursor:self.cursor + length]
                    value = len(part)
                    self.ram[arg:arg + value] = part
                self.cursor += value
            else:
                check(arg == HANDLE and self.opened, "flush or close")
                if pc == 0x6e700:
                    self.opened = False
                value = 0
            u.reg_write(U.x.UC_X86_REG_EAX, value)
            u.reg_write(U.x.UC_X86_REG_ESP, sp + 4)
            u.reg_write(U.x.UC_X86_REG_EIP, self.word(sp))

    m = FileGuest(image, kernel)
    m.opened = False
    cases = []

    def invoke(pc, *args):
        m.put(U.SP, 0)
        for i, value in enumerate(args):
            m.put(U.SP + (i + 1) * 4, value)
        ret = m.execute(pc, 4000000, U.SP)
        check(ret["reason"] == "return" and m.u.reg_read(U.x.UC_X86_REG_ESP) == U.SP + 4,
              (hex(pc), ret))
        return m.u.reg_read(U.x.UC_X86_REG_EAX), ret["count"]

    def record(label, begin, instructions, png, pixels):
        events = m.edges[begin:]
        cases.append(dict(label=label, instructions=instructions, transfers=len(events),
                          pairs=len(set(events)), png_sha256=sha(png), pixel_sha256=sha(pixels)))
        print(label, instructions, len(set(m.edges)), flush=True)

    def load(label, png, expected):
        start = len(m.edges)
        m.data = png
        address, count = invoke(0x15a80, NAME, INFO, INFO + 4, INFO + 8)
        check(address and not m.opened and m.cursor == len(png), (label, "incomplete input"))
        check(struct.unpack_from("<3I", m.ram, INFO) == (W, H, len(expected.getbands())),
              (label, "metadata"))
        pixels = expected.transpose(Image.Transpose.FLIP_TOP_BOTTOM).tobytes()
        check(m.ram[address:address + len(pixels)] == pixels, (label, "pixel mismatch"))
        _, extra = invoke(0xccdf0, address)
        record(label, start, count + extra, png, pixels)

    try:
        m.init()
        m.ram[NAME:NAME + 9] = b"test.png\0"
        for color, bits in [(0, 1), (0, 2), (0, 4), (0, 8), (0, 16), (2, 8), (2, 16),
                            (3, 2), (3, 4), (4, 8), (6, 8), (6, 16)]:
            interlace = int(bits in (2, 16))
            level = 0 if bits == 1 else 9
            png, expected = fixture(color, bits, interlace, level)
            load(f"image_load type={color} depth={bits} Adam7={interlace}", png, expected)

        rgba = fixture(6, 8, 0, 9)[1]
        pixels = rgba.tobytes()
        m.ram[SOURCE:SOURCE + len(pixels)] = pixels
        start = len(m.edges)
        ok, instructions = invoke(0x16670, NAME, SOURCE, W, H)
        check(ok and not m.opened and len(m.data), "image_save_png")
        encoded = bytes(m.data)
        saved = Image.open(io.BytesIO(encoded))
        flipped = rgba.transpose(Image.Transpose.FLIP_TOP_BOTTOM).convert("RGB")
        check(saved.mode == "RGB" and saved.tobytes() == flipped.tobytes(), "saved pixels")
        record("image_save_png RGB", start, instructions, encoded, pixels)
        load("image_load game round trip", encoded, saved)

        for fmt, mode in enumerate(("L", "LA", "RGB", "RGBA")):
            pixels = rgba.convert(mode).tobytes()
            m.ram[SOURCE:SOURCE + len(pixels)] = pixels
            m.ram[INFO:INFO + 128] = bytes(128)
            struct.pack_into("<5I", m.ram, INFO, 0, 1, W, H, fmt)
            length = INFO + 0x100
            m.put(length, 65536)
            start = len(m.edges)
            ok, count = invoke(0xe1550, INFO, ENCODED, length, 0, SOURCE, 0, 0)
            n = m.word(length)
            check(ok and 0 < n <= 65536, "png_image_write_to_memory")
            png = bytes(m.ram[ENCODED:ENCODED + n])
            check(Image.open(io.BytesIO(png)).tobytes() == pixels, "memory encode")
            m.ram[INFO:INFO + 128] = bytes(128)
            m.put(INFO + 4, 1)
            ok, c1 = invoke(0xdd090, INFO, ENCODED, n)
            check(ok and (m.word(INFO + 8), m.word(INFO + 12)) == (W, H), "header")
            m.put(INFO + 16, fmt)
            ok, c2 = invoke(0xdd170, INFO, 0, DECODED, 0, 0)
            check(ok and m.ram[DECODED:DECODED + len(pixels)] == pixels, "memory decode")
            record("libpng memory round trip " + mode, start, count + c1 + c2, png, pixels)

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
        return dict(xbe_sha256=DIGEST, samples=cases, transfers=len(m.edges), pairs=len(rows),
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
    (args.out / "png.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
