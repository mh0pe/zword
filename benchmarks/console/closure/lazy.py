"""On-demand same-image modules for trusted immutable benchmark programs.

Keep the resolver alive for the duration of a zrun_linked() call. Caches and
the CPU context are private to one run. Guest memory contains no host code
pointers. Unknown, misaligned, unsupported or over-budget targets fail closed.
"""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import corpus
from services import HASHES

Lookup = C.CFUNCTYPE(C.c_void_p,C.c_void_p,C.c_uint32)


class Modules:
    def __init__(self, binary, platform, image, limit=16):
        self.binary=Path(binary).resolve()
        self.platform=platform
        self.image=Path(image).resolve()
        self.expected=HASHES[platform]
        self.verify()
        self.spans=corpus.executable(platform,self.image)
        self.limit=limit
        self.loaded=[]
        self.index={}
        self.last_error=None
        self.callback=Lookup(self.lookup)

    def verify(self):
        if hashlib.sha256(self.image.read_bytes()).hexdigest()!=self.expected:
            raise ValueError("image changed")

    def lookup(self, ctx, pc):
        try:
            if pc in self.index:
                return self.index[pc]
            if (len(self.loaded)>=self.limit or (self.platform!="xbox" and pc%4)
                    or not any(a<=pc<b for a,b in self.spans)):
                return None
            self.verify()
            with tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp)
                dest=d/"code"
                (d/"roots").write_text(hex(pc)+"\n")
                p=sp.run([self.binary,self.platform,self.image,"--entries",d/"roots",
                          "--module-dir",dest],check=True,capture_output=True,timeout=120)
                graph=json.loads(p.stdout)
                nodes={a for a, in struct.iter_unpack("<I",(dest/"nodes.bin").read_bytes())}
                if pc not in nodes or graph["gaps"] or len(nodes)!=graph["instruction_nodes"]:
                    return None
                sp.run([os.getenv("CC","cc"),"-std=c11","-ffp-contract=off","-fPIC","-shared",
                        *sorted(dest.glob("*.c")),"-lm","-o",d/"loaded.so"],
                       check=True,capture_output=True,timeout=180)
                lib=C.CDLL(str(d/"loaded.so"),mode=C.RTLD_LOCAL)
                lib.zmodule.restype=C.c_void_p
                module=lib.zmodule()
                if not module:
                    return None
                self.loaded.append(lib)
                for a in nodes:
                    self.index.setdefault(a,module)
                return module
        except Exception as error:
            # Exceptions crossing a ctypes callback have undefined return values.
            self.last_error=str(error)
            return None
