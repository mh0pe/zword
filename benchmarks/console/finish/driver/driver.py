"""Replay Neverball's SDL audio driver installation and 16 indirect calls."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tempfile

BENCH = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(BENCH / "bindings/memory"), str(BENCH), str(BENCH / "closure")]
import memory as M
from memory import check
import uc_xbox as U

SITES = [0xf2fb7,0xf2fd1,0xf2fdb,0xf3001,0xf301b,0xf3083,0xf31eb,0xf3205,
         0xf3229,0xf325a,0xf3264,0xf327e,0xf32ce,0xf3311,0xf331b,0xf3346]


def run(xbe, build, output):
    check(sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "image")
    image = U.Xbe(xbe)
    nodes = {p for p, in struct.iter_unpack("<I",(build/"xbox.mod/nodes.bin").read_bytes())}
    with tempfile.TemporaryDirectory() as td:
        adapter = U.kernel(Path(td), BENCH.parents[1]/"src/console")
        m = M.emulation(U,image,adapter)
        try:
            M.reset(m,U)
            check(all(m.word(p)==0 for p in range(0x273c5c,0x273ca0,4)), "pre-existing driver")
            M.between(m,U,0xf1417,0xf142d,80)
            check((0xf141c,"call",0x12b620) in m.edges, "backend")
            installed = {p for p in range(0x273c5c,0x273ca0,4) if m.word(p)}
            # Omit the mutex factory and its handle store, then execute
            # the original fallback selection against the installed methods.
            M.between(m,U,0xf1437,0xf150f,160)
            rows = []
            edges = []
            for pc in SITES:
                check(pc in nodes, hex(pc))
                ins = image.transfer(pc)
                op = ins.operands[0].mem
                slot = op.disp
                check(not (op.index or op.base or op.segment) and
                      slot in range(0x273c64,0x273c8c,4), hex(pc))
                target = m.word(slot)
                M.reset(m,U)
                M.step(m,U,pc,target,"backend" if slot in installed else "SDL default",slot)
                rows.append(dict(m.rows.pop(),kind="call"))
                edges.append(dict(site=pc,target=target,kind="call"))
            check(all(m.ram[a:a+len(b)]==b for a,b,f in image.sections if f&4),"guest code")
        finally:
            m.close()
    check(sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"changed XBE")
    manifest = dict(version=1,platform="xbox",sha256=M.DIGEST,edges=edges)
    output.mkdir(parents=True,exist_ok=True)
    for name,content in (("xbox",manifest),("observations",rows)):
        (output/(name+".json")).write_text(json.dumps(content,indent=2)+"\n")
    print(len(edges), "driver calls", sorted({hex(e["target"]) for e in edges}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("xbe","build","output"):
        parser.add_argument(key,type=Path)
    run(**vars(parser.parse_args()))
