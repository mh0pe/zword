"""Compare both disabled dispatch paths against the original Neverball code."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import unicorn as uc
from unicorn import x86_const as x

HERE=Path(__file__).resolve().parent
BENCH=HERE.parents[1]
sys.path.insert(0,str(BENCH))
from dispatch_xbox import Xbe
from services import HASHES


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def run(xbe, build):
    sha = HASHES["xbox"]
    require(hashlib.sha256(xbe.read_bytes()).hexdigest()==sha, "XBE")
    image = Xbe(xbe)
    module = (build/"xbox.mod").resolve()
    outcomes = {}
    with tempfile.TemporaryDirectory() as tmp:
        lib=Path(tmp)/"guard.so"
        subprocess.run(["cc","-std=c11","-O2","-fPIC","-shared","-I",module,
                        HERE/"provider.c",module/"guest.so","-lm","-o",lib],check=True)
        compare=C.CDLL(str(lib)).check_skip
        compare.argtypes=[C.c_void_p]+[C.c_uint32]*5+[C.c_void_p,C.c_uint32]
        for start,stop,site,owner,field in ((0x1dd1ef,0x1dd215,0x1dd211,0,0x20f5e8),
                                            (0x11bc02,0x11bc1e,0x11bc12,0x8002f8,0x800330)):
            ram=bytearray(32<<20)
            cpu=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
            cpu.mem_map(0,len(ram))
            for addr,data,_ in image.sections:
                cpu.mem_write(addr,data)
                ram[addr:addr+len(data)]=data
            require(ram[field:field+4]==bytes(4),"unexpected callback or window")
            cpu.reg_write(x.UC_X86_REG_EDI,owner)
            cpu.reg_write(x.UC_X86_REG_ESP,0x1c00200)
            pcs=[]
            cpu.hook_add(uc.UC_HOOK_CODE,lambda m,pc,size,v:pcs.append(pc))
            cpu.emu_start(start,stop,count=32)
            require(site not in pcs and cpu.reg_read(x.UC_X86_REG_EIP)==stop,"guard")
            buffer=(C.c_ubyte*len(ram)).from_buffer(ram)
            path=(C.c_uint32*len(pcs))(*pcs)
            require(compare(buffer,len(ram),start,stop,site,owner,path,len(pcs))==0,hex(site))
            outcomes[hex(site)]=dict(path=list(map(hex,pcs)),stop=hex(stop),empty_field=hex(field))
    require(hashlib.sha256(xbe.read_bytes()).hexdigest()==sha,"image changed")
    return outcomes


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xbe",type=Path)
    parser.add_argument("build",type=Path)
    print(json.dumps(run(**vars(parser.parse_args())),indent=2))
