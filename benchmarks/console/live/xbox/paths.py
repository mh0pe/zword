"""Exercise the drive enumeration caller and release-configured audio chains."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
BENCH=HERE.parents[1]
sys.path[:0]=[str(BENCH),str(BENCH/"bindings/memory")]
import uc_xbox as U
import memory as M
from memory import check


def run(xbe,build):
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"release")
    module=(build/"xbox.mod").resolve()
    image=U.Xbe(xbe)
    summary={"drives":{}, "audio":[]}
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp)
        lib=tmp/"paths.so"
        subprocess.run(["cc","-std=c11","-O2","-fPIC","-shared","-I",module,
                        HERE/"paths.c",module/"guest.so","-lm","-o",lib],check=True)
        guest=C.CDLL(str(lib))
        guest.drives.argtypes=[C.c_void_p,C.c_uint32,C.c_uint32,C.c_void_p]
        guest.audio.argtypes=[C.c_void_p]+[C.c_uint32]*4
        m=M.emulation(U,image,U.kernel(tmp,BENCH.parents[1]/"src/console"))
        try:
            for mask in (0,16,0x02000019):
                results=(C.c_uint32*2)()
                check(guest.drives(m.buf,len(m.ram),mask,results)==0,("drive mask",mask))
                check(results[0]==mask.bit_count()+1,"directory query count")
                summary["drives"][hex(mask)]=dict(queries=results[0],steps=results[1])

            obj=0x4a0000
            buf=obj+0x200
            for fmt,dst in [(8,0x9010),(0x9010,0x8010),(0x9020,0x8010),
                            (0x1010,0x8010),(0x9120,0x8010)]:
                m.ram[obj:obj+0x54]=bytes(0x54)
                check(m.invoke(0x12bf80,obj,fmt,1,44100,dst,2,44100)==1,"converter setup")
                methods=[m.word(obj+i) for i in range(0x28,0x50,4) if m.word(obj+i)]
                data=struct.pack(">2f",.5,-.25) if fmt==0x9120 else bytes((255,192,64,128,0,224,255,7))
                m.put(obj+0x10,buf)
                m.put(obj+0x18,len(data))
                m.put(obj+0x50,0)
                m.ram[buf:buf+len(data)]=data
                before=m.ram[obj:buf+128]
                m.invoke(methods[0],obj,fmt)
                expected=m.ram[obj:buf+128]
                m.ram[obj:buf+128]=before
                check(guest.audio(m.buf,len(m.ram),methods[0],obj,fmt)==0,hex(fmt))
                check(m.ram[obj:buf+128]==expected and m.word(obj+0x50)==len(methods),hex(fmt))
                summary["audio"].append(dict(input=hex(fmt),output=hex(dst),
                    methods=list(map(hex,methods)),output_bytes=m.word(obj+0x18)))
        finally:
            m.close()
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"release changed")
    return summary


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("xbe",type=Path)
    p.add_argument("build",type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2))
