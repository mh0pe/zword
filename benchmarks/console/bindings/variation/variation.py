"""Exercise the format 14 character map finalizer in the original XBE."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile


def probe(m,M,U):
    import io
    from fontTools.ttLib import TTFont
    from fontTools.ttLib.tables._c_m_a_p import CmapSubtable
    from xbox_hinting import tinyhint,HINTS
    fvar=TTFont(io.BytesIO(tinyhint(HINTS)),recalcTimestamp=False)
    var=CmapSubtable.newSubtable(14)
    var.platformID=0
    var.platEncID=5
    var.language=0
    var.cmap={}
    var.uvsDict={0xfe00:[(65,None)]}
    fvar["cmap"].tables.append(var)
    buf=io.BytesIO()
    fvar.save(buf)
    raw=buf.getvalue()

    m.ram[0x400000:0x400000+len(raw)]=raw
    M.check(m.invoke(0x103930)==0,"TTF_Init")
    rw=m.invoke(0x100050,0x400000,len(raw))
    label=m.invoke(0x103980,rw,1,10,0)
    M.check(rw and label,"open font")
    face=m.word(label)
    M.check(m.word(face+0x24)==3,"map count")
    cmap=m.word(m.word(face+0x28)+4)
    cls=m.word(cmap+12)
    M.check(m.word(cmap)==face and cls==0x1fc8bc and m.word(cls+40)==14,"variation class")
    target=m.word(cls+8)
    M.check(target==0x1957a0,"variation finalizer")
    for start,pc,regs in ((0x14e728,0x14e73e,dict(ESI=face,EBX=1)),
                          (0x15042e,0x15043e,dict(ESI=cmap))):
        M.reset(m,U)
        for name,value in regs.items():
            m.u.reg_write(getattr(U.x,"UC_X86_REG_"+name),value)
        M.between(m,U,start,pc)
        M.check(m.word(M.STACK-4)==cmap,"map argument")
        M.step(m,U,pc,target,"format 14 cmap cleanup",cls+8)
        m.rows[-1].update(start=hex(start),kind="call")
    first=len(m.edges)
    m.invoke(0x103d50,label)
    M.check([(k,t) for p,k,t in m.edges[first:] if p==0x14f182]==[("call",target)],"font close")
    m.rows.append(dict(pc="0x14f182",operand="eax",source="TTF_CloseFont format 14",
                       slot=hex(cls+8),target=hex(target),hits=1,kind="call"))
    m.invoke(0x1075c0)
    M.check(m.ram[0x400000:0x400000+len(raw)]==raw,"modified font")


def run(xbe, build, output, bench):
    bench = bench.resolve()
    sys.path[:0] = list(map(str, [bench / "bindings/memory", bench, bench/"gaps/hinting"]))
    import memory as M
    import uc_xbox as U
    from memory import check
    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "wrong image")
    image = U.Xbe(xbe)
    nodes = {p for p, in struct.iter_unpack("<I", (build/"xbox.mod/nodes.bin").read_bytes())}

    with tempfile.TemporaryDirectory() as td:
        m = M.emulation(U, image, U.kernel(Path(td), bench.parents[1]/"src/console"))
        try:
            probe(m,M,U)
            events = m.rows
            check(all(m.ram[p:p+len(buf)]==buf for p,buf,f in image.sections if f&4),"changed text")
        finally:
            m.close()
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"image changed")
    pairs=sorted({(int(e["pc"],0),int(e["target"],0),e["kind"]) for e in events})
    covered={p for p,t,k in pairs}
    check(len(covered)==len(pairs)==3,"coverage")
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
