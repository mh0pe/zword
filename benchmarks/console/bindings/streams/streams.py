"""Trace the original XBE's Vorbis stream method registration and invocation."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile


def stream(m, M, U):
    check = M.check
    record = 0x2109e4
    raw = m.image.read(record,16)
    methods = struct.unpack("<4I",raw)
    check(methods == (0x33da0,0x33e30,0x33d70,0x33f40), "stream callbacks")
    obj, source = 0x610000, 0x620000
    esp = U.x.UC_X86_REG_ESP
    ebp = U.x.UC_X86_REG_EBP

    def record_call(pc, start, slot, index, args):
        sp = m.u.reg_read(esp)
        check(struct.unpack_from("<%dI"%len(args), m.ram, sp) == args, hex(pc))
        check(m.u.reg_read(U.x.UC_X86_REG_EAX) == methods[index], "method load")
        name = ("read","seek","close","tell")[index]
        M.step(m,U,pc,methods[index],"ov_open_callbacks "+name,slot)
        m.rows[-1].update(start=hex(start), kind="call", field=hex(record+index*4),
                          args=list(map(hex,args)))

    # Use scratch data and a non-null opaque source handle. Follow both guest
    # call frames from the application through the initial seekability test.
    M.reset(m,U)
    bp = m.u.reg_read(ebp)
    m.put(bp-0x14,obj)
    m.put(bp-0x20,source)
    M.between(m,U,0x33233,0xa6b68,200)
    bp = m.u.reg_read(ebp)
    sp = m.u.reg_read(esp)
    check(m.ram[bp-0x1c:bp-0xc] == raw, "stack callbacks")
    record_call(0xa6b68,0x33233,bp-0x18,1,(source,0,0,1))
    # Skip the platform I/O body and status store. Continue in the same
    # frame with the unconditional zeroing, method copy and sync init.
    m.u.reg_write(esp,sp)
    M.between(m,U,0xa6b7f,0xa6be7,5000)
    check(m.word(obj)==source and m.ram[obj+0x2c0:obj+0x2d0]==raw, "installed callbacks")

    for start,pc,index,args in (
        (0xa85d3,0xa8606,1,(source,1,0,0)),
        (0xac0e9,0xac125,1,(source,0,0,2)),
        (0xac127,0xac136,3,(source,)),
        (0xad1d1,0xad1f9,0,None),
        (0xa6a12,0xa6a37,2,(source,))):
        if args is None:
            buf = m.invoke(0xae570,obj+0x18,0x800)
            check(buf and buf==m.word(obj+0x18), "sync buffer")
        M.reset(m,U)
        bp = m.u.reg_read(ebp)
        m.put(bp+8,obj)
        if pc==0xa8606:
            m.put(M.STACK+0x10,1)
        if args is None:
            m.put(bp-8,buf)
            args = (buf,1,0x800,source)
        M.between(m,U,start,pc)
        record_call(pc,start,obj+0x2c0+index*4,index,args)
    check(m.ram[record:record+16]==raw==m.ram[obj+0x2c0:obj+0x2d0],"changed callback record")


def run(xbe, build, output, bench):
    bench = bench.resolve()
    sys.path[:0] = list(map(str, [bench / "bindings/memory", bench]))
    import memory as M
    import uc_xbox as U
    from memory import check
    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "wrong image")
    image = U.Xbe(xbe)
    nodes = {p for p, in struct.iter_unpack("<I", (build/"xbox.mod/nodes.bin").read_bytes())}

    with tempfile.TemporaryDirectory() as td:
        m = M.emulation(U, image, U.kernel(Path(td), bench.parents[1]/"src/console"))
        try:
            stream(m,M,U)
            events = m.rows
            check(all(m.ram[p:p+len(buf)]==buf for p,buf,f in image.sections if f&4),"changed text")
        finally:
            m.close()
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"image changed")
    pairs=sorted({(int(e["pc"],0),int(e["target"],0),e["kind"]) for e in events})
    covered={p for p,t,k in pairs}
    check(len(covered)==len(pairs)==6,"coverage")
    check(covered <= nodes,"unknown site")
    manifest=dict(version=1,platform="xbox",sha256=M.DIGEST,
                  edges=[dict(site=p,target=t,kind=k) for p,t,k in pairs])
    output.mkdir(exist_ok=True,parents=True)
    for name,data in [("xbox",manifest),("observations",events)]:
        (output/(name+".json")).write_text(json.dumps(data,indent=2)+"\n")
    print(len(covered),len(pairs))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("xbe","build","output"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--bench",type=Path,default=Path(__file__).resolve().parents[2])
    run(**vars(parser.parse_args()))
