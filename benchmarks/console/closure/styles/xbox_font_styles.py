"""Exercise font rejection, styled solid and shaded rendering in the original Neverball NXDK XBE."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

IMAGE = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
FONT = "e6476c1b80502924294eed40894c5b18e06c181444ca953e5334262df9c27724"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def exports(image):
    # The pinned XBE retains the original PE export directory and name table.
    rva_base = 0x10000
    def at(offset, size):
        return image.read(rva_base + offset, size)
    def word(offset):
        return struct.unpack("<I", at(offset, 4))[0]
    count, funcs, names, ordinals = struct.unpack("<4I", image.read(0x277018, 16))
    result = {}
    for index in range(count):
        name = at(word(names + 4 * index), 64).split(b"\0", 1)[0].decode()
        ordinal, = struct.unpack("<H", at(ordinals + 2 * index, 2))
        result[name] = rva_base + word(funcs + ordinal * 4)
    return result


def probe(U, image, adapter, font):
    class FontGuest(U.Guest):
        def observe(self, u, pc, size, unused):
            # Allow the original library to query the emulator's CPU features.
            if self.buf[pc] == 15 and self.buf[pc + 1] in (0x31, 0xa2):
                require(self.last is None, "unchecked destination")
                self.count += 1
                self.end_return = False
                return
            super().observe(u, pc, size, unused)

    m = FontGuest(image, adapter)
    functions = exports(image)
    # Resolve SDL calls also made by the XBE's font_load and make_image_from_font.
    functions.update(SDL_RWFromConstMem=0x100050, SDL_FreeSurface=0xf35d0,
                     SDL_ConvertSurface=0xf4760)
    stages, samples = [], []

    def invoke(label, *args):
        pc = functions[label]
        m.put(U.SP, 0)
        for i, value in enumerate(args):
            m.put(U.SP + 4 * (1 + i), value)
        start = len(m.edges)
        ret = m.execute(pc, 15000000, U.SP)
        sp = m.u.reg_read(U.x.UC_X86_REG_ESP)
        require(ret["reason"] == "return" and sp == U.SP + 4, (label, ret, sp))
        stages.append(dict(name=label, pc=pc, instructions=ret["count"],
                           transfers=len(m.edges)-start))
        return m.u.reg_read(U.x.UC_X86_REG_EAX)

    try:
        m.init()
        require(invoke("TTF_Init") == 0, "TTF_Init")
        src, label_ptr, width, height, fmt = 0x400000, 0x600000, 0x600100, 0x600104, 0x600200
        # This build has no bitmap font driver. Exercise its unsupported-format cleanup.
        bdf = b"""STARTFONT 2.1
FONT -test-plain-medium-r-normal--8-80-72-72-c-80-iso10646-1
SIZE 8 72 72
FONTBOUNDINGBOX 8 8 0 0
STARTPROPERTIES 2
FONT_ASCENT 8
FONT_DESCENT 0
ENDPROPERTIES
CHARS 1
STARTCHAR A
ENCODING 65
SWIDTH 1000 0
DWIDTH 8 0
BBX 8 8 0 0
BITMAP
18
24
42
42
7E
42
42
00
ENDCHAR
ENDFONT
"""
        m.ram[src:src + len(bdf)] = bdf
        rw = invoke("SDL_RWFromConstMem", src, len(bdf))
        require(rw, "BDF stream")
        require(invoke("TTF_OpenFontRW", rw, 1, 22) == 0, "expected BDF rejection")
        m.ram[src:src + len(font)] = font
        rw = invoke("SDL_RWFromConstMem", src, len(font))
        require(rw, "TrueType stream")
        face = invoke("TTF_OpenFontRW", rw, 1, 22)
        require(face, "TTF_OpenFontRW")
        for label, style, outline, hint in [("A", 15, 2, 0), ("Å", 0, 1, 2)]:
            data = label.encode("utf-8") + b"\0"
            m.ram[label_ptr:label_ptr + len(data)] = data
            invoke("TTF_SetFontHinting", face, hint)
            invoke("TTF_SetFontOutline", face, outline)
            invoke("TTF_SetFontStyle", face, style)
            for mode in ("Solid", "Shaded"):
                args = [face, label_ptr, 0xffd8a877]
                if mode == "Shaded":
                    args.append(0xff201810)
                surface = invoke("TTF_RenderUTF8_" + mode, *args)
                require(surface, "null surface")
                w, h, stride, ptr = struct.unpack_from("<4I", m.ram, surface + 8)
                require(0 < w <= stride < 512 and 0 < h < 256 and ptr and
                        ptr + stride * h <= U.RAM, "surface bounds")
                require(m.ram[m.word(surface + 4) + 9] == 1, "indexed pixels")
                pixels = b"".join(m.ram[ptr + i * stride:ptr + i * stride + w] for i in range(h))
                require(0 < sum(map(bool, pixels)) < w * h, "uniform bitmap")
                samples.append(dict(text=label, mode=mode, style=style, outline=outline, hint=hint,
                                    width=w, height=h, unique_indices=len(set(pixels)),
                                    pixels_sha256=hashlib.sha256(pixels).hexdigest()))
                invoke("SDL_FreeSurface", surface)

        invoke("TTF_CloseFont", face)
        invoke("TTF_Quit")
        text = image.read(0x11000, 0x1cd000)
        require(m.ram[0x11000:0x11000 + len(text)] == text, "text changed")
        require(m.ram[src:src + len(font)] == font, "font changed")
        observations = []
        for (site, kind, target), count in sorted(Counter(m.edges).items()):
            inst = image.transfer(site)
            require(inst.mnemonic == ("call" if kind == "call" else "jmp"), "bad opcode")
            require(image.read(target, 1, True), "destination outside executable text")
            observations.append(dict(site=site, kind=kind, target=target, count=count))
        require(sum(stage["transfers"] for stage in stages) == len(m.edges), "trace length")
        return dict(xbe_sha256=IMAGE, font_sha256=FONT, samples=samples, stages=stages,
                    instructions=sum(stage["instructions"] for stage in stages),
                    sites=len(set(a for a, _, _ in m.edges)), pairs=len(observations),
                    transfers=len(m.edges), services=dict(m.calls), observations=observations)
    finally:
        m.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("font", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--bench", type=Path, default=Path("benchmarks/console"))
    args = parser.parse_args()
    bench = args.bench.resolve()
    sys.path.insert(0, str(bench))
    import uc_xbox as U
    font = args.font.read_bytes()
    require(hashlib.sha256(args.image.read_bytes()).hexdigest() == IMAGE, "wrong XBE")
    require(hashlib.sha256(font).hexdigest() == FONT, "wrong font")
    with tempfile.TemporaryDirectory() as temp:
        adapter = U.kernel(Path(temp), bench.parents[1] / "src/console")
        results = probe(U, U.Xbe(args.image), adapter, font)
    edges = [dict(site=e["site"], target=e["target"], kind=e["kind"])
             for e in results["observations"]]
    manifest = dict(version=1, platform="xbox", sha256=IMAGE, edges=edges)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "xbox.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (args.out / "font_styles.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
