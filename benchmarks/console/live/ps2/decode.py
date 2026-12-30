"""Compare callback-driven loads and decoder routines with the pinned source."""
import argparse
from collections import Counter
import ctypes as ct
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from reader import Callbacks, EOF_CHECK, READ, SKIP, SOURCE, TAMTYPES

HERE = Path(__file__).resolve().parent
WRAPPER = """
int decode(int mode, stbi_io_callbacks *cb, unsigned char *out) {
    stbi__context s;
    int x = 0, y = 0, c = 0;
    unsigned char *p;
    if (mode == 0) p = stbi_load_from_callbacks(cb, NULL, &x, &y, &c, 0);
    else {
        stbi__start_callbacks(&s, cb, NULL);
        if (mode < 0) {
            if (stbi__get8(&s) != 42) return 0;
            mode = -mode;
        }
        if (mode == 1) return stbi__tga_test(&s);
        if (mode == 2) return stbi__tga_info(&s, &x, &y, &c) ? (x << 16) | (y << 8) | c : 0;
        p = stbi__tga_load(&s, &x, &y, &c, 0);
    }
    if (!p || x<=0 || x>4 || y<=0 || y>4 || c<=0 || c>4) return 0;
    memcpy(out,p,x*y*c);
    stbi_image_free(p);
    return (x << 16) | (y << 8) | c;
}
"""
PC = [0x102780, 0x104d50, 0x1048d0, 0x105380]


def vectors():
    # Two-by-two test images with a nine-byte image ID and short input chunks.
    for kind in (2,10,1):
        palette = kind == 1
        header = struct.pack('<BBBHHBHHHHBB',9,int(palette),kind,
                             3 if palette else 0,2 if palette else 0,
                             8 if palette else 0,0,0,2,2,8 if palette else 24,32)
        body = {2:bytes(range(12)),10:bytes([131,11,22,33]),
                1:bytes([0,0,0,41,79,0,1,1,0])}[kind]
        data = header+b'123456789'+body
        for mode in range(4):
            # Consume a one-byte prefix first. This leaves a live stream
            # whose first header byte requires an immediate refill.
            if mode:
                yield -mode, b'*'+data, 1
            for limit in range(17 if mode==0 else 1,32):
                yield mode, data, limit

    # One DC-only gray block. Zero fill before EOI exercises the scan tail.
    def seg(tag,payload):
        return bytes([255,tag])+struct.pack('>H',len(payload)+2)+payload
    data = b'\xff\xd8'+seg(219,bytes([0])+bytes([1])*64)
    data += seg(192,bytes([8,0,1,0,1,1,1,17,0]))
    data += seg(196,b''.join(bytes([k,1])+bytes(16) for k in [0,16]))
    data += seg(218,bytes([1,1,0,0,63,0]))+b'\x3f'+bytes(32)+b'\xff\xd9'
    for limit in (17,23,64,128):
        yield 0,data,limit


class Stream:
    def __init__(self,data,limit):
        self.data, self.limit, self.i = data,limit,0
        self.events = []

    def read(self,count):
        # Limit refills only. Bulk reads satisfy the requested byte count.
        size = self.limit if count == 128 else count
        payload = self.data[self.i:self.i+size]
        self.i += len(payload)
        self.events.append(('read',count,len(payload)))
        return payload

    def skip(self,n):
        self.events.append(('skip',n))
        self.i += n

    def eof(self):
        v = int(self.i>=len(self.data))
        self.events.append(('eof',v))
        return v


def native(lib,mode,s):
    @READ
    def read(_,destination,count):
        data = s.read(count)
        ct.memmove(destination,data,len(data))
        return len(data)
    cb = Callbacks(read,SKIP(lambda _,n:s.skip(n)),EOF_CHECK(lambda _:s.eof()))
    buf = ct.create_string_buffer(64)
    n = lib.decode(mode,ct.byref(cb),buf)
    if n<=0:
        raise ValueError(('source failed',mode,s.limit,s.data[:4],s.events))
    return n,buf.raw.hex(),s.events


def guest(z,mode,s):
    table,out,user,ctx = 0x1600000,0x1600010,0x1600020,0x1601000
    read,skip,eof,done = (0x1800000+4*i for i in range(4))
    def copy(a,b):
        if not z.reader_copy(a,b,len(b)):
            raise ValueError('scratch bounds')
    def words(a,*values):
        copy(a,struct.pack('<%dI'%len(values),*values))
    words(table,read,skip,eof)
    words(out,0,0,0)
    exhausted = mode<0
    mode = abs(mode)
    pc = PC[mode]
    z.reader_start(pc)
    if mode:
        data = s.read(128)
        copy(ctx, bytes(0xc0))
        words(ctx+16,read,skip,eof,user,1,128)
        copy(ctx+40,data)
        if exhausted and data != b'*':
            raise ValueError('expected stream prefix')
        words(ctx+168,ctx+40+int(exhausted),ctx+40+len(data),ctx+40)
        args = (ctx,out,out+4,out+8,0)
    else:
        args = (table,user,out,out+4,out+8,0)
    for r,v in enumerate(args,4):
        z.setreg(r,v)
    z.setreg(31,done)
    sites = []
    alloc = 0x1610000
    live = set()
    for _ in range(200000):
        source = pc
        pc = z.step_pc()
        if not pc:
            raise ValueError(('guest fault',hex(source),mode,s.limit))
        if pc == done:
            if z.regval(29)!=0x17e0000:
                raise ValueError('stack mismatch')
            n = z.regval(2)
            if mode == 1:
                return (n,bytes(64).hex(),s.events),sites
            w,h,c = [z.read_word(out+4*i) for i in range(3)]
            pixels = bytes(64)
            if mode != 2:
                if n not in live or w*h*c>64:
                    raise ValueError(('invalid output',mode,s.limit,n,w,h,c,s.events))
                pixels = ct.string_at(z.reader_data(n),w*h*c).ljust(64,b'\0')
            elif n!=1:
                raise ValueError('guest TGA info')
            return ((w<<16)|(h<<8)|c,pixels.hex(),s.events),sites
        if pc not in (read,skip,eof,0x100430,0x100530):
            continue
        result = 0
        if pc in (0x100430,0x100530):
            if pc == 0x100430:
                if not 0<z.regval(5)<=0x8000 or alloc>=0x1700000 or z.regval(6)!=128:
                    raise ValueError(('allocation',z.regval(5),z.regval(6)))
                result=alloc
                live.add(alloc)
                alloc+=0x8000
            elif z.regval(5):
                live.remove(z.regval(5))
        else:
            if z.regval(4)!=user or z.regval(31)!=source+8:
                raise ValueError('callback ABI')
            sites.append(hex(source))
            if pc==read:
                payload = s.read(z.regval(6))
                copy(z.regval(5),payload)
                result = len(payload)
            elif pc==skip:
                s.skip(ct.c_int32(z.regval(5)).value)
            else:
                result = s.eof()
        if not z.reader_return(result):
            raise ValueError('unexpected return depth')
        pc = z.regval(31)
    raise ValueError('step budget')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('elf','module','source'):
        parser.add_argument(name,type=Path)
    parser.add_argument('--console',type=Path,default=HERE.parents[1])
    args=parser.parse_args()
    console=args.console.resolve()
    sys.path[:0]=[str(console/'bindings/ps2'),str(console/'closure/ppc_ee')]
    from source_mode import check_source
    from recover import Guest
    from audit import ELF_SHA
    source=check_source(args.source)
    game=Guest('ps2',args.elf.read_bytes())
    if game.sha!=ELF_SHA:
        raise ValueError('wrong ELF')
    module=args.module.resolve()
    with tempfile.TemporaryDirectory() as d:
        (Path(d)/'tamtypes.h').write_text(TAMTYPES)
        so=Path(d)/'native.so'
        subprocess.run(['cc','-O2','-std=c11','-shared','-fPIC','-x','c','-','-I',d,
                        '-I',args.source/'source/framework/third_party','-o',so,'-lm'],
                       input=SOURCE+WRAPPER,text=True,check=True)
        oracle=ct.CDLL(str(so))
        so=Path(d)/'bridge.so'
        subprocess.run(['cc','-O2','-std=c11','-shared','-fPIC','-I',module,'-I',console/'bindings/ps2',
                        HERE/'callers.c',module/'guest.so','-o',so],check=True)
        z=ct.CDLL(str(so))
    z.reader_data.restype=ct.c_void_p
    lo,hi,_=game.segments[0]
    if not z.load_image(game.raw(lo,hi-lo), hi-lo):
        raise ValueError('module identity')
    cases=Counter()
    calls=Counter()
    digest=hashlib.sha256()
    for mode,data,limit in vectors():
        expected=native(oracle,mode,Stream(data,limit))
        actual,sites=guest(z,mode,Stream(data,limit))
        if actual!=expected:
            raise ValueError((mode,data[:5],limit,expected,actual,sites))
        digest.update(json.dumps([mode,data.hex(),limit,actual,sites]).encode())
        cases[hex(PC[abs(mode)])]+=1
        calls.update(sites)
    code=game.raw(lo,game.text[0][1]-lo)
    if not z.same_text(code,len(code)) or game.data!=args.elf.read_bytes():
        raise ValueError('guest code changed')
    print(json.dumps(dict(sha256=game.sha, source=source['source_manifest_sha256'],
                          module=hashlib.sha256((module/'guest.so').read_bytes()).hexdigest(),
                          cases=cases,sites=calls,trace=digest.hexdigest()),sort_keys=True,indent=2))


if __name__=='__main__':
    main()
