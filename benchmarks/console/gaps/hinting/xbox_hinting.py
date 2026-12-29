"""Exercise the release's TrueType hinting and variation routines in an emulated Xbox CPU."""
from collections import Counter
import argparse
import hashlib
import io
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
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
from fontTools.ttLib import newTable
from fontTools.ttLib.tables.ttProgram import Program
import array
from fontTools.ttLib.tables.TupleVariation import TupleVariation
def tinyhint(ops):
    fb = FontBuilder(1000, isTTF=True)
    fb.setupGlyphOrder([".notdef", "A"])
    fb.setupCharacterMap({65: "A"})
    blank = TTGlyphPen(None).glyph()
    pen = TTGlyphPen(None)
    pen.moveTo((80, 0))
    pen.lineTo((310, 700))
    pen.lineTo((540, 0))
    pen.closePath()
    glyph = pen.glyph()
    glyph.program = Program()
    glyph.program.fromAssembly(ops)
    fb.setupGlyf({".notdef": blank, "A": glyph})
    cvt = newTable("cvt ")
    cvt.values = array.array("h", [600, 200])
    fb.font["cvt "] = cvt
    fb.setupHorizontalMetrics({".notdef": (600, 0), "A": (600, 80)})
    fb.setupHorizontalHeader(ascent=800, descent=-200)
    fb.setupNameTable(dict(familyName="Test", styleName="Regular", psName="Test-Regular"))
    fb.setupOS2(sTypoAscender=800,sTypoDescender=-200,usWinAscent=800,usWinDescent=200)
    fb.setupPost()
    fb.setupFvar([("wght", 100, 400, 900, "Weight")],
                 [{"location": {"wght": 750}, "stylename": "Bold"}])
    fb.setupGvar({".notdef": [], "A": [TupleVariation({"wght": (0.0, 1.0, 1.0)},
                                                       [(0, 0), (0, 50), (10, 0)] + [(0, 0)] * 4)]})
    fb.setupMaxp()
    fb.font["maxp"].maxZones = 2
    fb.font["maxp"].maxTwilightPoints = 2
    fb.font["maxp"].maxStackElements = 64
    fb.font["maxp"].maxSizeOfInstructions = len(glyph.program.getBytecode())
    fb.font["head"].created = fb.font["head"].modified = 3600000000
    fb.font.recalcTimestamp = False
    stream = io.BytesIO()
    fb.save(stream)
    return stream.getvalue()


# Point measurements, alignment, grid fitting, scaling and rounding for one
# synthetic triangular glyph. The last block also uses a twilight-zone point.
HINTS = """
SVTCA[1]
PUSHB[ ] 0
MDAP[1]
PUSHB[ ] 56
ODD[ ]
POP[ ]
PUSHB[ ] 39
EVEN[ ]
POP[ ]
PUSHB[ ] 1 2
ALIGNPTS[ ]
PUSHB[ ] 1
GC[0]
POP[ ]
PUSHB[ ] 1
GC[1]
POP[ ]
PUSHB[ ] 1 2
MD[0]
POP[ ]
PUSHB[ ] 1 2
MD[1]
POP[ ]
PUSHB[ ] 1 64
SCFS[ ]
PUSHB[ ] 1 32
SHPIX[ ]
PUSHB[ ] 2 128
MSIRP[1]
PUSHB[ ] 0
ALIGNRP[ ]
PUSHB[ ] 2
SHP[0]
PUSHB[ ] 0
SHC[1]
PUSHB[ ] 1
SHZ[0]
PUSHB[ ] 1
IP[ ]
IUP[1]
PUSHB[ ] 0 1
SPVTL[0]
PUSHB[ ] 0 1
SFVTL[0]
PUSHB[ ] 1 2
SDPVTL[1]
PUSHB[ ] 1
MDRP[01100]
SVTCA[0]
PUSHB[ ] 1 0
MIAP[1]
PUSHB[ ] 2 0
MIRP[01100]
PUSHB[ ] 0 37
WCVTP[ ]
PUSHB[ ] 0
RCVT[ ]
POP[ ]
PUSHB[ ] 0 48
WCVTF[ ]
PUSHB[ ] 38
ROUND[00]
POP[ ]
PUSHB[ ] 38
NROUND[00]
POP[ ]
PUSHB[ ] 1
MDAP[1]
PUSHB[ ] 64
SROUND[ ]
PUSHB[ ] 34
ROUND[01]
POP[ ]
PUSHB[ ] 64
S45ROUND[ ]
PUSHB[ ] 34
ROUND[10]
POP[ ]
PUSHB[ ] 24 1 1
DELTAP1[ ]
PUSHB[ ] 24 0 1
DELTAC1[ ]
PUSHB[ ] 24 0 1
DELTAC1[ ]
PUSHB[ ] 1
MDAP[0]
PUSHB[ ] 1 0
MIAP[0]
PUSHB[ ] 1 0
MIRP[00000]
PUSHB[ ] 0
MDRP[00000]
SVTCA[1]
PUSHB[ ] 0
SZP1[ ]
PUSHB[ ] 0 64
MSIRP[0]
PUSHB[ ] 0 0
MD[1]
POP[ ]
PUSHB[ ] 0 0
MD[0]
POP[ ]
PUSHB[ ] 1
SZP1[ ]
"""


def run(U, image, kernel, font=None, decoder_log=None):
    class VideoGuest(U.Guest):
        def observe(self, u, pc, size, opaque):
            if decoder_log is not None:
                if pc in (0x18daf0, 0x18dc50):
                    stream = u.reg_read(U.x.UC_X86_REG_ECX)
                    cursor = self.word(stream + 0x20)
                    limit = self.word(stream + 0x24)
                    decoder_log.append(dict(kind="points" if pc == 0x18daf0 else "deltas",
                                            remaining=limit - cursor,
                                            first=self.ram[cursor]))
                if pc in (0x18f5a0, 0x18f5ad):
                    ptr = u.reg_read(U.x.UC_X86_REG_EAX)
                    decoder_log[-1]["signed_deltas"] = list(struct.unpack_from("<7h", self.ram, ptr))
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

    def outline():
        ok("FT_Load_Glyph unscaled", 0x14b8d0, face, index, 1)
        slot = m.word(face + 0x54)
        check(slot and m.word(slot + 0x6c) == 0x30001, "one triangular contour")
        base = m.word(slot + 0x70)
        return [list(struct.unpack_from("<ii", m.ram, base + 8 * i)) for i in range(3)]

    try:
        m.init()
        if font is None:
            font = tinyhint(HINTS)
        source = 0x400000
        m.ram[source:source + len(font)] = font
        ok("TTF_Init", 0x103930)
        rw = invoke("SDL_RWFromConstMem", 0x100050, source, len(font))
        check(rw, "font stream")
        label = invoke("TTF_OpenFontIndexRW", 0x103980, rw, 1, 10, 0)
        check(label, "font handle")
        face = m.word(label)
        index = invoke("FT_Get_Char_Index", 0x14dcd0, face, 65)
        check(index == 1, "character index")
        ok("FT_Load_Glyph pedantic", 0x14b8d0, face, index, 0x80)
        ok("FT_Set_Pixel_Sizes", 0x14fd40, face, 10, 15)
        ok("FT_Load_Glyph pedantic rectangular pixels", 0x14b8d0, face, index, 0x80)
        before = outline()
        check(before == [[80, 0], [310, 700], [540, 0]], "default outline")

        # The executable includes a TrueType driver service record under
        # multi-masters. Invoke two of its full routines as harness entries.
        mm = m.word(0x1fc2c8)
        discover, select = m.word(mm + 12), m.word(mm + 16)
        check((discover, select) == (0x18ce70, 0x18d2c0), "driver services")
        m.put(0x600000, 750 << 16)
        ok("driver get_mm_var", discover, face, 0)
        ok("driver set_var_design", select, face, 1, 0x600000)
        ok("FT_Load_Glyph changed weight", 0x14b8d0, face, index, 0x80)
        after = outline()
        check(before != after, "no response to weight selection")
        ref = instantiateVariableFont(TTFont(io.BytesIO(font)), {"wght": 750})
        reference = [[round(x), round(y)] for x, y in
                     ref["glyf"]["A"].getCoordinates(ref["glyf"])[0]]
        glyph = dict(font_sha256=sha(font), default=before, weight_750=after,
                     fonttools_750=reference, matches_fonttools=reference == after)

        surface = invoke("TTF_RenderGlyph_Solid", 0x105660, label, 65, 0xff776677)
        check(surface, "render glyph")
        w, h, pitch, ptr = struct.unpack_from("<4I", m.ram, surface + 8)
        check(0 < w <= pitch < 512 and 0 < h < 256 and ptr and
              ptr + pitch * h <= U.RAM, "invalid surface")
        pixels = b"".join(m.ram[ptr + i * pitch:ptr + i * pitch + w] for i in range(h))
        check(set(pixels) == {0, 1}, "missing solid glyph")
        glyph.update(width=w, height=h, visible=pixels.count(1), bitmap_sha256=sha(pixels))
        invoke("SDL_FreeSurface", 0xf35d0, surface)
        invoke("TTF_CloseFont", 0x103d50, label)
        invoke("TTF_Quit", 0x1075c0)
        check(m.ram[source:source + len(font)] == font, "font modified")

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
        return dict(xbe_sha256=DIGEST, samples=cases, glyph=glyph, transfers=len(m.edges), pairs=len(rows),
                    sites=len(set(a for a, _, _ in m.edges)), services=dict(m.calls),
                    instructions=sum(c["instructions"] for c in cases), observations=rows)
    finally:
        m.close()


def private_points(original):
    """Give the single variation tuple a private copy of the same point list."""
    from fontTools.ttLib.tables.DefaultTable import DefaultTable
    from fontTools.ttLib.tables.TupleVariation import compileTupleVariationStore

    tt = TTFont(io.BytesIO(original), recalcTimestamp=False)
    raw = tt.getTableData("gvar")
    check(len(raw) == 46 and raw[26:28] == b"\x80\x01", "fixture gvar layout")
    count, header, data = compileTupleVariationStore(
        tt["gvar"].variations["A"], 7, ["wght"], {}, useSharedPoints=False)
    record = struct.pack(">HH", count, 4 + len(header)) + header + data
    record += bytes(len(record) % 2)
    check(len(record) == len(raw) - 26 and record[10:] == raw[36:], "changed delta bytes")
    table = DefaultTable("gvar")
    table.data = raw[:26] + record
    tt["gvar"] = table
    result = io.BytesIO()
    tt.save(result)
    return result.getvalue()


def verify_gvar(U, image, kernel):
    original = tinyhint(HINTS)
    alternate = private_points(original)
    a = TTFont(io.BytesIO(original))
    b = TTFont(io.BytesIO(alternate))
    check(a.keys() == b.keys(), "table order")
    for tag in a.keys():
        if tag in ("GlyphOrder", "gvar"):
            continue
        left, right = a.getTableData(tag), b.getTableData(tag)
        if tag == "head":  # Only the global font checksum may change.
            left, right = left[:8] + left[12:], right[:8] + right[12:]
        check(left == right, tag)
    check(a["gvar"].variations["A"] == b["gvar"].variations["A"], "variation data")
    ref = [[80, 0], [310, 735], [547, 0]]
    logs = {}
    results = []
    for label, font in (("shared", original), ("private", alternate)):
        events = []
        result = run(U, image, kernel, font, events)
        results.append(result)
        glyph = result["glyph"]
        check(glyph["fonttools_750"] == ref, "independent reference")
        check(len(events) >= 3 and len(events) % 3 == 0, "decode passes")
        check(all(item == events[i % 3] for i, item in enumerate(events)), "unstable decode")
        points, x, y = events[:3]
        check([e["kind"] for e in events[:3]] == ["points", "deltas", "deltas"], "order")
        check(points["remaining"] == 10 and points["first"] == 0, "all points")
        if label == "private":
            check(x["remaining"] == 9 and x["first"] == 0x81, "private cursor")
            check(x["signed_deltas"] == [0, 0, 10, 0, 0, 0, 0], "private x")
            check(y["signed_deltas"] == [0, 50, 0, 0, 0, 0, 0], "private y")
            check(glyph["matches_fonttools"] and glyph["weight_750"] == ref, "private mismatch")
        else:
            # The original XBE's behavior is a documented discrepancy.
            check(x["remaining"] == 10 and x["first"] == 0, "shared cursor")
            check(x["signed_deltas"] == [-127, 10, 0, 0, 0, 0, 0], "shared x")
            check(y["signed_deltas"] == [50, 0, 0, 0, 0, 0, 0], "shared y")
            check(not glyph["matches_fonttools"] and
                  glyph["weight_750"] == [[-9, 35], [317, 700], [540, 0]], "shared discrepancy")
        logs[label] = dict(glyph=glyph, passes=len(events) // 3, decoder=events[:3],
                           instructions=result["instructions"], transfers=result["transfers"])
    def pairs(report):
        return {(e["kind"], e["site"], e["target"]) for e in report["observations"]}
    check(pairs(results[0]) == pairs(results[1]), "changed manifest")
    return results[0], dict(xbe_sha256=DIGEST, same_pairs=True, pairs=len(pairs(results[0])),
                            cases=logs)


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
        result, comparison = verify_gvar(U, U.Xbe(args.image), kernel)
    edges = [dict(site=r["site"], target=r["target"], kind=r["kind"])
             for r in result["observations"]]
    manifest = dict(version=1, platform="xbox", sha256=DIGEST, edges=edges)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "xbox.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (args.out / "gvar.json").write_text(json.dumps(comparison, indent=2) + "\n")
    (args.out / "hinting.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
