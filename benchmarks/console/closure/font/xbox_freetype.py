"""Trace SDL_ttf and FreeType in the original Neverball NXDK XBE."""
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
        m.ram[src:src + len(font)] = font
        rw = invoke("SDL_RWFromConstMem", src, len(font))
        require(rw, "SDL_RWFromConstMem")
        face = invoke("TTF_OpenFontRW", rw, 1, 28)
        require(face, "TTF_OpenFontRW")

        for label in ("Play", "Replay", "Level 01", "98.5%", "Étage", "ΩЖ", "abcXYZ"):
            data = label.encode("utf-8") + b"\0"
            m.ram[label_ptr:label_ptr + len(data)] = data
            require(invoke("TTF_SizeUTF8", face, label_ptr, width, height) == 0, "size")
            w, h = m.word(width), m.word(height)
            require(0 < w <= 2048 and 0 < h <= 256, "font metrics")
            surface = invoke("TTF_RenderUTF8_Blended", face, label_ptr, 0xffffffff)
            require(surface and m.word(surface + 8) == w and m.word(surface + 12) == h,
                    "size and surface disagree")
            # Use the same masks as Neverball's share/image.c for SDL conversion.
            original = m.word(surface + 4)
            m.ram[fmt:fmt + 44] = m.ram[original:original + 44]
            struct.pack_into("<4I", m.ram, fmt + 12, 255, 65280, 16711680, 4278190080)
            rgba = invoke("SDL_ConvertSurface", surface, fmt, m.word(surface))
            require(rgba and m.word(rgba + 8) == w and m.word(rgba + 12) == h, "conversion")
            stride, pixels = m.word(rgba + 16), m.word(rgba + 20)
            require(4 * w <= stride < 65536 and pixels and pixels + stride * h <= U.RAM,
                    "unexpected SDL surface")
            visible = sum(bool(m.ram[pixels + y * stride + x * 4 + 3])
                          for y in range(h) for x in range(w))
            require(0 < visible < w * h, "empty or opaque rectangle")
            samples.append(dict(text=label, width=w, height=h, nonzero_alpha_pixels=visible))
            invoke("SDL_FreeSurface", rgba)
            invoke("SDL_FreeSurface", surface)
            print(samples[-1], "pairs", len(set(m.edges)), flush=True)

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
    (args.out / "freetype.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
