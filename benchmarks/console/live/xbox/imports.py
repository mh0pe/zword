"""Compare each XBE ordinal and check generated profile effects with test inputs."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[1]
sys.path[:0] = [str(BENCH / "bindings/imports"), str(BENCH)]
import check as imports
from dispatch_xbox import Xbe

def run(xbe, build):
    mod = build.resolve() / "xbox.mod"
    graph = build / "xbox.graph"
    previous = json.loads((BENCH/"bindings/imports/receipt.json").read_bytes())
    # Reproduce all Unicorn, endpoint and mismatch controls before testing services.
    current = imports.run(xbe, graph, mod, BENCH)
    imports.check(current == previous, "import endpoint drift")
    ram = bytearray(imports.RAM)
    image = Xbe(xbe)
    for addr, data, _ in image.sections:
        imports.check(addr+len(data) <= 0x1000000, "scratch overlap")
        ram[addr:addr+len(data)] = data
    buf = (C.c_ubyte*len(ram)).from_buffer(ram)
    sites = {}
    with tempfile.TemporaryDirectory() as tmp:
        lib = Path(tmp)/"services.so"
        subprocess.run(["cc","-std=c11","-O2","-fPIC","-shared","-I",mod,
                        HERE/"services.c",mod/"guest.so","-lcrypto","-lm","-o",lib], check=True)
        fn = C.CDLL(str(lib)).check_import
        fn.argtypes = [C.c_void_p,C.c_uint32,C.POINTER(imports.Probe),C.c_char_p]
        fn.restype = C.c_int
        for pc,row in current["imports"].items():
            reg = next(i for i,r in enumerate(imports.ALIAS) if row["reg"]==r.split()[0])
            start = int(row["load"],0)
            ins = next(image.decoder.disasm(image.read(start,15,True),start))
            probe = imports.Probe(start,start+ins.size,int(pc,0),int(row["resume"],0),
                                  int(row["slot"],0),int(row["target"],0),reg,row["stack_cleanup"])
            imports.check(fn(buf,len(ram),C.byref(probe),row["service"].encode())==0,pc)
            sites[pc] = {k:row[k] for k in ("target","resume","service")}
    for addr,data,_ in image.sections:
        imports.check(ram[addr:addr+len(data)]==data,"image changed")
    imports.check(hashlib.sha256(xbe.read_bytes()).hexdigest()==imports.SHA, "XBE changed")
    return dict(sha256=imports.SHA,profile_calls=len(sites),exports=current["ordinals"],
                rejected=current["rejected_frames_or_services"],fallbacks=current["fallbacks"],sites=sites)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xbe",type=Path)
    parser.add_argument("build",type=Path)
    print(json.dumps(run(**vars(parser.parse_args())),indent=2))
