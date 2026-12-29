#!/usr/bin/env python3
"""Piero's Wiicross 1.01 (GameCube + Wii), release DOL vs source replay.

python3 benchmarks/console/power.py --bin target/debug/zword-console --cache /tmp/power

No ROMs, game assets, or generated game code are included. Downloads only
the public release archives and source references on a cache miss. Verifies
each extracted input before use. DOLs have no symbols. Entry addresses are
manual identifications from the operations and constants in the two builds,
not symbol matches. The two frame-counter sites are inlined blocks, bounded
by exactly eight PPC steps. The puzzle checks stop at either decision edge. They are not scored as complete functions.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.request
import zipfile

RELEASE = "https://github.com/gameblabla/wiicross/releases/download/1.01/"
RAW = "https://raw.githubusercontent.com/"
GAME = RAW + "gameblabla/wiicross/6a2d01bb71cdfac1aacb1ccd02e6ca04c05a3f88/source/"
FAT = RAW + "devkitPro/libfat/154f7829d43421754085877d533d66743d42619a/source/"
INPUTS = {
    "libscognito.c": (GAME + "libscognito.c",
        "4e59cdf6ef1366a5914c2f23a5fdb049ac8b6a6c30931205c955de3ac4d94de4", None),
    "main.c": (GAME + "main.c",
        "243fe08eb0f07f041c690581970396332535480e00ede83f2ba238752f97376f", None),
    "bit_ops.h": (FAT + "bit_ops.h",
        "0e35b6adc404c5a9c93130fe6db8203c89d5f20f51878d0f3b639b3dfc317c15", None),
    "gamecube.dol": (RELEASE + "Wiicross_Gamecube_build.zip",
        "ea9d0577523c1b476bcd3be98dcb4e1612c5d689e7617ecd27cd69cc042c2e30", "wiicross_gc.dol"),
    "wii.dol": (RELEASE + "Wiicross_Wii_build.zip",
        "c1787aa5410f0a66d03bd2eee3e20375d4eb5d755267ec05ebc97d5a18d8c57b", "wiicross/boot.dol"),
}


def pinned(cache, name):
    path = cache / name
    url, expected, member = INPUTS[name]
    if path.is_file():
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read(64 * 1024 * 1024)
        if member:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                with z.open(member) as handle:
                    data = handle.read(8 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("digest mismatch for " + name)
    if not path.exists():
        path.write_bytes(data)
    return path


def function(source, signature):
    text = source.read_text(encoding="latin1")
    start = text.index(signature)
    return text[start:text.index("\n}", start) + 2] + "\n"


# Compare unmodified upstream functions as compiled by the selected host compiler.
# This measures behavior of a particular build, not a C-language equivalence proof.
RGB = r"""
u8 stack[128]={0};
s.mem=stack; s.size=sizeof(stack); s.base=0x81000000;
s.r[1]=s.base+sizeof(stack);
for (int i=29;i<32;i++) s.r[i]=i+0x300;
for (int i=0;i<6;++i) s.r[3+i]=n<65536 ? (i<3?n>>8:n&255) : random32()>>24;
u32 expected=CvtRGB(s.r[3],s.r[4],s.r[5],s.r[6],s.r[7],s.r[8]);
if(zrun(&s,256) || s.r[3]!=expected || s.r[1]!=s.base+sizeof(stack)) return 1;
for (int i=29;i<32;i++) if (s.r[i]!=i+0x300u) return 2;
"""

FRAME = r"""
u8 mem[4]={0};
s.mem=mem; s.size=4; s.base=0x81000ae4;
s.r[REG]=0x81000000;
game.frames=(int)n;
wr32(&s,s.base,n);
updateFrames();
if(zrun(&s,9) || s.fault || s.pc!=NEXT_PC) return 3;
if(rd32(&s,s.base)!=(u32)game.frames || s.fault) return 4;
"""


# This loop is inlined. r7 holds the limit after the 15 columns. r10
# denotes the first tile on GC and points 1800 bytes past it on Wii.
# The decision is observable in the exit PC before display/sound code runs.
PUZZLE = r"""
u8 buf[15*15*8]={0};
s.mem=buf; s.size=sizeof(buf); s.base=0x81000000;
s.r[10]=s.base+START_OFFSET; s.r[7]=s.base+120+START_OFFSET;
for (unsigned i=0;i<225;i++) {
    unsigned val=(random32()>>31);
    unsigned state=val?2u:random32()>>31;
    if(n<450 && i==(n%225)) {
        val=n<225;
        state=val?0u:2u;
    } else if(n>=2250 && (random32()>>26)==0) {
        state=val?1u:2u;
    }
    matrix.currentLevel[i/15][i%15].value=val;
    matrix.currentLevel[i/15][i%15].state=state;
    wr32(&s,s.base+8*i,val);
    wr32(&s,s.base+8*i+4,state);
}
u32 expected=checkLevelFinishedModeFree()?YES_PC:NO_PC;
if(zrun(&s,4096) || s.pc!=expected) return 6;
"""

PUZZLE_DEFS = r"""
#define ROWLEN 15
#define TILE_DRAWN 2
static struct { struct { int value,state; } currentLevel[15][15]; } matrix;
"""

MEMORY = r"""
u8 buf[32], original[32];
for(unsigned i=0;i<sizeof(buf);++i) original[i]=buf[i]=random32()>>24;
s.mem=buf; s.size=sizeof(buf); s.base=0x81000000; s.r[3]=s.base;
s.r[4]=n%29; s.r[5]=random32();
if (STORE) u32_to_u8array(original,s.r[4],s.r[5]);
u32 expected=u8array_to_u32(original,s.r[4]);
if(zrun(&s,64) || memcmp(buf,original,sizeof(buf)) || (!STORE && s.r[3]!=expected)) return 5;
"""

HARNESS = r"""
static u32 seed=0x14582640u;
static u32 random32(void) {
    seed=1664525u*seed+1013904223u;
    return seed;
}
int main(void) {
    for(u32 n=0;n<CASES;n++) {
        CPU s={0};
        TEST_BODY
    }
    return 0;
}
"""

CASES = {
    "gamecube": (0x800032A0, 0x80010658, 0x80010688, 0x80008A50, 0x8000E398,
                 0x8000E898, 0x8000EC70, 0x8000E8DC),
    "wii": (0x800041A0, 0x80012CF8, 0x80012D28, 0x8000A8C8, 0x80010D64,
            0x80011304, 0x80011380, 0x80011348),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", type=Path, default=Path("target/debug/zword-console"))
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--linked", action="store_true",help="also build the complete routines together and test via zrun_at")
    args = ap.parse_args()
    cache = args.cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    rgb = function(pinned(cache, "libscognito.c"), "u32 CvtRGB (")
    frames = "static struct { int frames; } game;\n" + function(pinned(cache, "main.c"), "void updateFrames(){")
    board = PUZZLE_DEFS + function(pinned(cache, "main.c"), "bool checkLevelFinishedModeFree(){")
    fat = pinned(cache, "bit_ops.h").read_text(encoding="latin1")
    cc = os.environ.get("CC", "cc")
    compiler = subprocess.check_output([cc, "--version"], text=True).splitlines()[0]
    with tempfile.TemporaryDirectory() as tmp:
        for name, (color, read, write, draw, play, puzzle, yes, no) in CASES.items():
            check = PUZZLE.replace("START_OFFSET", "0" if name == "gamecube" else "1800")
            check = check.replace("YES_PC", hex(yes) + "u").replace("NO_PC", hex(no) + "u")
            image = pinned(cache, name + ".dol")
            if args.linked:
                from linked import Linked
                group = Linked(tmp,args.bin,name,image,[color,read,write])
            for routine, pc, reference, body, n, source in [
                ("CvtRGB", color, rgb, RGB, 131072, "game"),
                ("u8array_to_u32", read, fat, MEMORY.replace("STORE", "0"), 8192, "library"),
                ("u32_to_u8array", write, fat, MEMORY.replace("STORE", "1"), 8192, "library"),
                ("updateFrames_draw", draw, frames, FRAME.replace("REG", "27"), 590, "inline"),
                ("updateFrames_play", play, frames, FRAME.replace("REG", "25"), 590, "inline"),
                ("checkLevelFinishedModeFree", puzzle, board, check, 4096, "inline"),
            ]:
                flags = ["--strict"]
                if source == "inline":
                    stops = (yes, no) if pc == puzzle else (pc + 32,)
                    for stop in stops:
                        flags.extend(["--stop-at", hex(stop)])
                start = time.perf_counter()
                run = subprocess.run([args.bin, name, image, hex(pc), *flags],
                                     capture_output=True, text=True)
                translated = time.perf_counter()
                if run.returncode:
                    raise RuntimeError(run.stderr)
                report = json.loads(run.stderr)
                test = HARNESS.replace("CASES", str(n)).replace("TEST_BODY", body)
                test = test.replace("NEXT_PC", hex(pc + 32) + "u")
                c_file = Path(tmp) / "check.c"
                exe = Path(tmp) / "check"
                shared = args.linked and source != "inline"
                code = group.harness(pc) if shared else run.stdout
                c_file.write_text(code + "\n" + reference + "\n" + test)
                subprocess.run([cc, "-std=c11", "-O2", "-fwrapv", c_file, *([group.lib] if shared else []), "-lm", "-o", exe], check=True)
                compiled = time.perf_counter()
                subprocess.run([exe], check=True)
                end = time.perf_counter()
                print(json.dumps(dict(platform=name, game="Piero's Wiicross 1.01",
                    routine=routine, kind=source, entry=hex(pc), passed=n, compiler=compiler,
                    binary_sha256=INPUTS[name + ".dol"][1],
                    linked=shared,generated_sha256=hashlib.sha256(code.encode()).hexdigest(),
                    lift_ms=round((translated-start)*1000, 3),
                    compile_ms=round((compiled-translated)*1000, 3),
                    test_ms=round((end-compiled)*1000, 3),
                    report=report), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
