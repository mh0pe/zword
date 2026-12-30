"""Compare the original EE callback API with the pinned C implementation on TGA, PNG and JPEG headers."""
import argparse
import ctypes as ct
import zlib
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from unicorn import Uc, UC_ARCH_MIPS, UC_MODE_MIPS64, UC_MODE_LITTLE_ENDIAN
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.mips_const import UC_MIPS_REG_0, UC_MIPS_REG_PC, UC_MIPS_REG_HI, UC_MIPS_REG_LO
from unicorn.mips_const import UC_CPU_MIPS64_MIPS64R2_GENERIC

HERE = Path(__file__).resolve().parent
CORPUS = [(width, height, bits) for width,height in ((2,3), (17,9), (0,3))
          for bits in (8,16,24,32,7)]
SOURCE = """
#define STB_IMAGE_IMPLEMENTATION
#define STBI_ONLY_JPEG
#define STBI_ONLY_PNG
#define STBI_ONLY_TGA
#define STBI_NO_HDR
#define STBI_NO_LINEAR
#define STBI_NO_STDIO
#define STBI_NO_SIMD
#include "stb_image.h"
"""
TAMTYPES = """
#include <stdint.h>
typedef uint16_t u16;
typedef int16_t s16;
typedef uint32_t u32;
typedef int32_t s32;
"""
READ = ct.CFUNCTYPE(ct.c_int,ct.c_void_p,ct.c_void_p,ct.c_int)
SKIP = ct.CFUNCTYPE(None,ct.c_void_p,ct.c_int)
EOF_CHECK = ct.CFUNCTYPE(ct.c_int,ct.c_void_p)


class Callbacks(ct.Structure):
    _fields_ = [('read',READ),('skip',SKIP),('eof',EOF_CHECK)]


def native(so, data, limit):
    position = 0
    events = []

    @READ
    def read(_, dst, count):
        nonlocal position
        payload = data[position:position+min(count,limit)]
        ct.memmove(dst,payload,len(payload))
        position += len(payload)
        events.append(('read',count,len(payload)))
        return len(payload)

    @SKIP
    def skip(_, n):
        nonlocal position
        events.append(('skip',n))
        position += n

    @EOF_CHECK
    def eof(_):
        events.append(('eof',int(position>=len(data))))
        return int(position>=len(data))

    x,y,c = ct.c_int(), ct.c_int(), ct.c_int()
    ok = so.stbi_info_from_callbacks(ct.byref(Callbacks(read,skip,eof)),None,
                                     ct.byref(x),ct.byref(y),ct.byref(c))
    return (ok,x.value,y.value,c.value),events


class Reference:
    """Use the same host stream for a separate Unicorn execution of the ELF."""
    def __init__(self, game):
        self.u = Uc(UC_ARCH_MIPS, UC_MODE_MIPS64 | UC_MODE_LITTLE_ENDIAN)
        self.u.ctl_set_cpu_model(UC_CPU_MIPS64_MIPS64R2_GENERIC)
        self.u.mem_map(0x100000,0x500000,UC_PROT_READ|UC_PROT_EXEC)
        for a,b,offset in game.segments:
            self.u.mem_write(a, game.data[offset:offset+b-a])
        self.u.mem_map(0x1600000,0x200000,UC_PROT_READ|UC_PROT_WRITE)
        self.multiplies = set()
        self.u.mem_map(0x1800000,0x1000,UC_PROT_READ | UC_PROT_EXEC)
        # The decoder writes its last error string address in the data section.
        self.u.mem_protect(0x4c9000,0x30000,UC_PROT_READ | UC_PROT_WRITE)

    def poke(self,addr,value):
        self.u.mem_write(addr,struct.pack('<I',value))
        return True

    def reader_start(self,pc):
        self.u.reg_write(UC_MIPS_REG_PC,pc)
        for k in range(1,32):
            self.setreg(k,0)
        self.setreg(29,0x17e0000)

    def regval(self,r):
        return self.u.reg_read(UC_MIPS_REG_0+r)&0xffffffff

    def read_word(self,addr):
        return int.from_bytes(self.u.mem_read(addr,4),'little')

    def setreg(self,r,v):
        self.u.reg_write(UC_MIPS_REG_0+r,v)

    def reader_copy(self,addr,payload,n):
        if not 0x1600000<=addr<0x1800000 or addr+n>0x1800000:
            return False
        self.u.mem_write(addr,payload)
        return True

    def reader_return(self,v):
        self.setreg(2,v)
        self.u.reg_write(UC_MIPS_REG_PC,self.regval(31))
        return True

    def step_pc(self):
        pc = self.u.reg_read(UC_MIPS_REG_PC)
        op = self.read_word(pc)
        # Unicorn rejects the EE's extra multiply destination register.
        # Interpret just this variant and record each such PC explicitly.
        if op & 0xfc0007fe == 24 and op & 0xf800:
            a,b = self.regval(op>>21&31),self.regval(op>>16&31)
            if not op & 1:
                a,b = ct.c_int32(a).value,ct.c_int32(b).value
            lo,hi = ct.c_int32(a*b).value,ct.c_int32((a*b)>>32).value
            self.setreg(op>>11&31,lo)
            self.u.reg_write(UC_MIPS_REG_HI,hi)
            self.u.reg_write(UC_MIPS_REG_LO,lo)
            self.u.reg_write(UC_MIPS_REG_PC,pc+4)
            self.multiplies.add(hex(pc))
            return pc+4
        self.u.emu_start(pc,0,count=1)
        return self.u.reg_read(UC_MIPS_REG_PC)


def guest(z,data,limit):
    table,out,user = 0x1600000,0x1600010,0x1600020
    read,skip,eof,done = (0x1800000+4*k for k in range(4))
    for i,word in enumerate((read,skip,eof)):
        if not z.poke(table+4*i,word) or not z.poke(out+4*i,0):
            raise ValueError('bad test address')
    pc = 0x102dc0
    z.reader_start(pc)
    for r,v in [(4,table),(5,user),(6,out),(7,out+4),(8,out+8),(31,done)]:
        z.setreg(r,v)
    position = 0
    events = []
    sites = []
    for _ in range(100000):
        site = pc
        pc = z.step_pc()
        if not pc:
            raise ValueError(f'guest step failed at {site:x}')
        if pc == done:
            if z.regval(29)!=0x17e0000:
                raise ValueError('stack imbalance')
            return ((z.regval(2),*(z.read_word(out+4*i) for i in range(3))),events),sites
        if pc not in (read,skip,eof):
            continue
        if z.regval(4)!=user or z.regval(31)!=site+8:
            raise ValueError('reader ABI')
        sites.append(hex(site))
        result = 0
        if pc==read:
            count = z.regval(6)
            payload = data[position:position+min(count,limit)]
            if not z.reader_copy(z.regval(5),payload,len(payload)):
                raise ValueError('guest buffer range')
            result = len(payload)
            position += result
            events.append(('read',count,result))
        elif pc==skip:
            n = ct.c_int(z.regval(5)).value
            position += n
            events.append(('skip',n))
        else:
            result = int(position>=len(data))
            events.append(('eof',result))
        if not z.reader_return(result):
            raise ValueError('reader return depth')
        pc = z.regval(31)
    raise ValueError('execution bound')


def headers():
    for w,h,b in CORPUS:
        data = struct.pack('<BBB9xHHBB',0,0,3 if b==8 else 2,w,h,b,0)
        yield 'tga', data, (w,h,b//8) if w>0 and b in (8,16,24,32) else None

    def chunk(key,data):
        return struct.pack('>I',len(data))+key+data+struct.pack('>I',zlib.crc32(key+data))
    for color,channels in ((0,1),(2,3),(3,3),(4,2),(6,4)):
        data = b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',3,5,8,color,0,0,0))
        if color==3:
            data += chunk(b'tEXt',b'key\0'+b'x'*31)+chunk(b'PLTE',bytes(3))+chunk(b'IDAT',b'')
        yield 'png', data, (3,5,channels)
    for n in (1,3):
        for marker in (0xc0,0xc2):
            # A comment plus padding exercises skip and EOF before the frame.
            data = b'\xff\xd8\xff\xfe\x00\x18'+bytes(22)+bytes(2)
            data += struct.pack('>BBHBHHB',255,marker,8+n*3,8,7,13,n)
            data += b''.join(bytes([k+1,17,0]) for k in range(n))
            yield 'jpeg', data, (13,7,n)


def run(args):
    console = args.console.resolve()
    sys.path[:0] = [str(console/'bindings/ps2'),str(console/'closure/ppc_ee')]
    from source_mode import check_source
    from recover import Guest
    from audit import ELF_SHA
    source = check_source(args.source)
    game = Guest('ps2',args.elf.read_bytes())
    if game.sha != ELF_SHA:
        raise ValueError('wrong game')
    header = args.source/'source/framework/third_party'
    module = args.module.resolve()
    with tempfile.TemporaryDirectory() as d:
        (Path(d)/'tamtypes.h').write_text(TAMTYPES)
        so = Path(d)/'ref.so'
        subprocess.run(['cc','-O2','-std=c11','-shared','-fPIC','-x','c','-','-I',d,'-I',header,'-o',so,'-lm'],
                       input=SOURCE,text=True,check=True)
        oracle = ct.CDLL(str(so))
        so = Path(d)/'bridge.so'
        subprocess.run(['cc','-O2','-std=c11','-shared','-fPIC','-I',module,'-I',console/'bindings/ps2',
                        HERE/'callers.c',module/'guest.so','-o',so],check=True)
        z = ct.CDLL(str(so))
    lo,hi,_ = game.segments[0]
    if not z.load_image(game.raw(lo,hi-lo), hi-lo):
        raise ValueError('module identity')
    reference = Reference(game)
    records,all_sites = [],set()
    formats = {}
    for fmt,data,dimensions in headers():
        for limit in range(3,20):
            expected = native(oracle,data,limit)
            actual,sites = guest(z,data,limit)
            if (actual,sites) != guest(reference,data,limit):
                raise ValueError(('Unicorn',fmt,dimensions,limit))
            if expected[0][0] != int(bool(dimensions)) or (dimensions and expected[0][1:]!=dimensions):
                raise ValueError(('source result',fmt,dimensions,limit,expected))
            if actual != expected:
                raise ValueError((fmt,dimensions,limit,expected,actual,sites))
            records.append((fmt,data.hex(),limit,actual,sites))
            formats[fmt] = formats.get(fmt,0)+1
            all_sites.update(sites)
    code = game.raw(lo,game.text[0][1]-lo)
    if (not z.same_text(code,len(code)) or game.data!=args.elf.read_bytes()
            or bytes(reference.u.mem_read(lo,len(code)))!=code):
        raise ValueError('guest code changed')
    print(json.dumps(dict(sha256=game.sha, source=source['source_manifest_sha256'],
                      module=hashlib.sha256((module/'guest.so').read_bytes()).hexdigest(),
                      ee_mult=sorted(reference.multiplies), cases=len(records), by_format=formats, accepted=sum(v[3][0][0] for v in records),
                      calls=sum(len(v[4]) for v in records), sites=sorted(all_sites),
                      trace=hashlib.sha256(json.dumps(records).encode()).hexdigest()),indent=2))


if __name__=='__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('elf','module','source'):
        ap.add_argument(name,type=Path)
    ap.add_argument('--console',type=Path,default=HERE.parents[1])
    run(ap.parse_args())
