"""Request nonidentity PNG conversions and record actual guest transfers."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def run(xbe, evidence):
    bench = evidence.parents[1]
    sys.path[:0] = [str(bench/k) for k in (".", "closure", "bindings/memory", "closure/png", "gaps/hinting")]
    import uc_xbox as U
    import memory as M
    from xbox_png import fixture
    from codec import FileGuest, fixture as jpg, trials

    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "XBE")
    image = U.Xbe(xbe)
    trace = json.loads((evidence/"lifetime.json").read_bytes())
    watch = {int(k,0) for k in trace["sites"]} - {0xeb88e}
    guards = {int(r["path"][-2],0):int(r["path"][-1],0)
              for k,r in trace["sites"].items() if k != "0xeb88e" and "path" in r}
    hits, calls = Counter(), Counter()
    rows = {}
    last = None

    def observe(u, pc, size, machine):
        nonlocal last
        if last is not None:
            if pc != guards[last]:
                calls[hex(last)] += 1
            hits[hex(last)] += 1
        last = pc if pc in guards else None

    def attach(m):
        m.u.hook_add(U.uc.UC_HOOK_CODE, observe, m)

    def finish(m):
        nonlocal last
        last = None
        for s, k, t in m.edges:
            if s in watch:
                rows.setdefault(hex(s), Counter())[hex(t)] += 1
        check(all(m.ram[p:p+len(b)] == b for p,b,f in image.sections if f & 4), "text")
        m.close()

    with tempfile.TemporaryDirectory() as td:
        adapter = U.kernel(Path(td), bench.parents[1]/"src/console")
        m = M.emulation(U, image, adapter)
        attach(m)
        info, src, dst, bg, palette = 0x450000, 0x460000, 0x470000, 0x480000, 0x490000
        png_results = {}
        try:
            for color, bits in ((6,8),(4,8),(2,8),(3,4),(6,16)):
                data, expected = fixture(color, bits, 0, 9)
                m.ram[src:src+len(data)] = data
                m.ram[bg:bg+3] = bytes([73,157,239])
                for fmt in (0,1,2,3,4,5,6,7,10,11,18,19,35,67):
                    m.ram[info:info+128] = bytes(128)
                    m.put(info+4,1)
                    ok = m.invoke(0xdd090, info, src, len(data))
                    check(ok and (m.word(info+8),m.word(info+12)) == expected.size, "PNG metadata")
                    m.put(info+16, fmt)
                    m.ram[dst:dst+4096] = bytes(4096)
                    m.ram[palette:palette+4096] = bytes(4096)
                    ok = m.invoke(0xdd170, info, bg, dst, 0, palette if fmt & 8 else 0)
                    key = f"{color}/{bits}/{fmt}"
                    png_results[key] = hashlib.sha256(m.ram[dst:dst+4096]).hexdigest() if ok else "rejected"
        finally:
            finish(m)
        jpeg_count = 0
        for mode, progressive, sub in trials():
            m = FileGuest(image, adapter)
            m.init()
            attach(m)
            try:
                data = jpg(mode, progressive, sub)
                check(m.load(data)["reason"] == "return" and m.cursor == len(data), "JPEG")
                check(m.records is not None, "decoder snapshot")
                jpeg_count += 1
            finally:
                finish(m)

        m = M.emulation(U, image, adapter)
        attach(m)
        try:
            face, _, label = M.font(m)
            M.autohint(m,face)
            m.invoke(0x103d50,label)
            m.invoke(0x1075c0)
        finally:
            finish(m)

    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "image changed")
    return dict(sha256=M.DIGEST, hits=hits, nonempty=calls, sites=rows, jpeg=jpeg_count,
                png_cases=len(png_results), rejected=[k for k,v in png_results.items() if v=="rejected"],
                png_digest=hashlib.sha256(json.dumps(png_results, sort_keys=True).encode()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xbe",type=Path)
    parser.add_argument("--evidence",type=Path,default=HERE)
    print(json.dumps(run(**vars(parser.parse_args())),indent=2,sort_keys=True))
