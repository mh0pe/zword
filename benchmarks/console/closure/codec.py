"""Exercise the released XBE image loader with a tiny memory-backed file."""
import argparse
from collections import Counter
from pathlib import Path
import hashlib
import io
import json
import struct
import sys
import tempfile

from PIL import Image
BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
import uc_xbox as U
from uc_xbox import uc, x, SP
from services import HASHES

FILE = 0x400000
NAME = FILE + 128
INFO = FILE + 256
ENTRY = 0x15ed0


def check(value, what):
    if not value:
        raise ValueError(what)


def fixture(mode, progressive, subsampling):
    img = Image.new("RGB", (24, 16))
    img.putdata([((i*5+j)%256, (i+j*9)%256, (i*3+j*7)%256)
                 for j in range(img.height) for i in range(img.width)])
    buf = io.BytesIO()
    img.convert(mode).save(buf, format="JPEG", quality=88,
                           progressive=progressive, subsampling=subsampling)
    return buf.getvalue()


class FileGuest(U.Guest):
    def load(self, data):
        self.records = None
        self.data, self.cursor = data, 0
        self.ram[NAME:NAME+9] = b"test.jpg\0"
        self.put(SP, 0)
        for i, arg in enumerate([NAME, INFO, INFO+4, INFO+8]):
            self.put(SP+4+4*i, arg)
        return self.execute(ENTRY, 4000000, SP)

    def observe(self, u, pc, size, _):
        super().observe(u, pc, size, _)
        if pc == 0x15fff:
            self.desc = u.reg_read(x.UC_X86_REG_ESP)+0xc0
            self.records = self.ram[:]
        if pc not in (0x6e440, 0x6e8b0, 0x6e700):
            return
        sp = u.reg_read(x.UC_X86_REG_ESP)
        a = self.word(sp+4)
        if pc == 0x6e440:
            check(a == NAME, "open")
            result = FILE
        elif pc == 0x6e700:
            check(a == FILE, "close")
            result = 0
        else:
            check(self.word(sp+12) == FILE, "read handle")
            chunk = self.data[self.cursor:self.cursor+self.word(sp+8)]
            check(0x800000 <= a < len(self.ram)-len(chunk), "read buffer")
            self.ram[a:a+len(chunk)] = chunk
            result = len(chunk)
            self.cursor += result
        u.reg_write(x.UC_X86_REG_EAX, result)
        u.reg_write(x.UC_X86_REG_ESP, sp+4)
        u.reg_write(x.UC_X86_REG_EIP, self.word(sp))

def trials():
    for mode in ("RGB", "L", "CMYK"):
        for progressive in (False, True):
            for sub in (range(3) if mode == "RGB" else (0,)):
                yield mode, progressive, sub


def save(p, digest, pairs):
    rows = [dict(site=s, target=t, kind=k) for s,t,k in sorted(pairs)]
    p.write_text(json.dumps(dict(version=1, platform="xbox", sha256=digest, edges=rows), indent=2)+"\n")


def run(path, output):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    check(digest == HASHES["xbox"], "image")
    image = U.Xbe(path)
    output.mkdir(exist_ok=False)
    events = set()
    cases = []
    with tempfile.TemporaryDirectory() as td:
        adapter = U.kernel(Path(td), BENCH.parents[1] / "src/console")
        for mode, prog, sub in trials():
            m = FileGuest(image, adapter)
            try:
                m.init()
                data = fixture(mode, prog, sub)
                reason = m.load(data)
                out = m.u.reg_read(x.UC_X86_REG_EAX)
                w,h,c = struct.unpack_from("<3I", m.ram, INFO)
                check(reason["reason"] == "return" and m.cursor == len(data), reason)
                check(out and (w,h) == (24,16) and c == {"RGB":3, "L":1, "CMYK":4}[mode], (mode,w,h,c,out))
                check(all(m.ram[a:a+len(b)] == b for a,b,f in image.sections if f & 4), "text changed")
                fresh = {(s,t,k) for s,k,t in m.edges}
                for s,t,k in fresh:
                    image.transfer(s)
                    image.read(t, 1, True)
                events.update(fresh)
                cases.append(dict(mode=mode, progressive=prog, subsampling=sub,
                                  instructions=reason["count"], width=w, height=h, channels=c,
                                  input_sha256=hashlib.sha256(data).hexdigest(),
                                  output_sha256=hashlib.sha256(m.ram[out:out+w*h*c]).hexdigest(),
                                  transfers=len(m.edges), pairs=len(fresh)))
                print(mode, prog, sub, reason["count"], len(fresh), flush=True)
            finally:
                m.close()
    save(output/"xbox.json", digest, events)
    (output/"cases.json").write_text(json.dumps(cases, indent=2)+"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("output", type=Path)
    run(**vars(parser.parse_args()))
