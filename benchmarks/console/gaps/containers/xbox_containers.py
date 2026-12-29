"""Exercise the release's FreeType container readers in an emulated Xbox CPU."""
from collections import Counter
import argparse
import hashlib
import io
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



from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
def tiny():
    fb = FontBuilder(1000,isTTF=True)
    fb.setupGlyphOrder([".notdef", "A"])
    fb.setupCharacterMap({65: "A"})
    blank = TTGlyphPen(None).glyph()
    pen = TTGlyphPen(None)
    pen.moveTo((80, 0))
    pen.lineTo((310, 700))
    pen.lineTo((540, 0))
    pen.closePath()
    fb.setupGlyf({".notdef": blank, "A": pen.glyph()})
    fb.setupHorizontalMetrics({".notdef": (600, 0), "A": (600, 80)})
    fb.setupHorizontalHeader(ascent=800, descent=-200)
    fb.setupNameTable(dict(familyName="Test", styleName="Regular", psName="Test-Regular"))
    fb.setupOS2(sTypoAscender=800,sTypoDescender=-200,usWinAscent=800,usWinDescent=200)
    fb.setupPost()
    fb.setupMaxp()
    fb.font["head"].created = fb.font["head"].modified = 3600000000
    fb.font.recalcTimestamp = False
    stream = io.BytesIO()
    fb.save(stream)
    return stream.getvalue()


def resource_fork(font):
    data = struct.pack(">I", len(font)) + font
    header = struct.pack(">IIII", 256, 256 + len(data), len(data), 50)
    refs = struct.pack(">HHH4sHHhhII", 28, 50, 0, b"sfnt", 0, 10, 128, -1, 0, 0)
    return header + bytes(240) + data + header + bytes(8) + refs


def apple(fork, single=False):
    magic = 0x00051600 if single else 0x00051607
    return struct.pack(">II16sHIII", magic, 0x00020000, bytes(16), 1, 2, 38, len(fork)) + fork


def macbinary(fork):
    header = bytearray(128)
    header[1:3] = b"\x01X"
    struct.pack_into(">I", header, 87, len(fork))
    return bytes(header) + fork + bytes(-len(fork) % 128)


def run(U, image, kernel):
    services = {0xd24b0: "fopen", 0xd2160: "fclose", 0xd2830: "fseek",
                0xd28c0: "ftell", 0xd2660: "fread"}

    class FaceGuest(U.Guest):
        def observe(self, u, pc, size, opaque):
            super().observe(u, pc, size, opaque)
            if pc not in services:
                return
            sp = u.reg_read(U.x.UC_X86_REG_ESP)
            a, b, c, d = struct.unpack_from("<4I", self.ram, sp + 4)
            label = services[pc]
            self.stdio[label] += 1
            value = 0
            if label == "fopen":
                path = bytes(self.ram[a:a + 90]).split(b"\0")[0].decode()
                self.paths.append(path)
                check(self.ram[b:b + 2] == b"rb", "open mode")
                if path in self.files:
                    value = 0x500000 + len(self.paths) * 32
                    self.handles[value] = io.BytesIO(self.files[path])
            elif label == "fclose":
                self.handles.pop(a).close()
            elif label == "fseek":
                delta, = struct.unpack("<i", struct.pack("<I", b))
                self.handles[a].seek(delta, c)
            elif label == "ftell":
                value = self.handles[a].tell()
            elif b and c:
                chunk = self.handles[d].read(b * c)
                check(0x1de000 <= a and a + len(chunk) <= U.RAM, "read bounds")
                self.ram[a:a + len(chunk)] = chunk
                value = len(chunk) // b
            u.reg_write(U.x.UC_X86_REG_EAX, value)
            u.reg_write(U.x.UC_X86_REG_ESP, sp + 4)
            u.reg_write(U.x.UC_X86_REG_EIP, self.word(sp))

    m = FaceGuest(image, kernel)
    m.stdio, m.handles = Counter(), {}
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

    font = tiny()
    fork = resource_fork(font)
    inputs = [
        ("TrueType", "x.ttf", {"x.ttf": font}),
        ("data fork", "x.dfont", {"x.dfont": fork}),
        ("unsupported", "x.rsrc", {"x.rsrc": bytes(60)}),
        ("AppleDouble", "x.rsrc", {"x.rsrc": bytes(60), "._x.rsrc": apple(fork)}),
        ("MacBinary", "x.bin", {"x.bin": macbinary(fork)}),
        ("AppleSingle", "x.as", {"x.as": apple(fork, single=True)}),
        ("percent sidecar", "a/demo", {"a/demo": b"hello", "a/%demo": apple(fork)}),
        ("nested sidecar", "a/demo", {"a/demo": b"hello", "a/.AppleDouble/demo": apple(fork)}),
        ("resource directory", "a/demo", {"a/demo": b"hello", "a/resource.frk/demo": fork}),
    ]
    runs = []
    try:
        m.init()
        check(invoke("FT_Init_FreeType", 0x14b500, 0x400000) == 0, "initialization")
        lib = m.word(0x400000)
        check(lib, "library handle")
        for label, path, files in inputs:
            m.files, m.paths = files, []
            m.ram[0x400100:0x400101 + len(path)] = path.encode() + b"\0"
            status = invoke("FT_New_Face " + label, 0x14dd00, lib, 0x400100, 0, 0x400004)
            receipt = dict(label=label, opened=m.paths, status=status)
            if label == "unsupported":
                check(status == 2, "expected unknown format")
            else:
                check(status == 0, label)
                face = m.word(0x400004)
                check(face and m.word(face) == 1 and m.word(face + 16) == 2, "glyph count")
                family = m.word(face + 20)
                check(family and m.ram[family:family + 5] == b"Test\0", "family")
                receipt.update(family="Test", glyphs=2)
                check(invoke("FT_Done_Face", 0x14edd0, face) == 0, "dispose font")
            check(not m.handles, "open files")
            runs.append(receipt)
        check(invoke("FT_Done_FreeType", 0x14b5a0, lib) == 0, "library disposal")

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
        return dict(xbe_sha256=DIGEST, samples=cases, stdio=dict(m.stdio),
                    font_sha256=sha(font), fork_sha256=sha(fork), inputs=runs, transfers=len(m.edges), pairs=len(rows),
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
    (args.out / "containers.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
