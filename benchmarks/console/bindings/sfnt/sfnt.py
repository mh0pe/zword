"""Exercise SFNT method lookups through the guest-created TrueType face."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile


def probe(m,M,U):
    from fontTools.fontBuilder import FontBuilder
    from fontTools.ttLib import TTFont
    from xbox_hinting import tinyhint,HINTS
    import io
    f=TTFont(io.BytesIO(tinyhint(HINTS)),recalcTimestamp=False)
    fb=FontBuilder(font=f)
    fb.setupVerticalMetrics({".notdef":(1000,100),"A":(1100,120)})
    fb.setupVerticalHeader(ascent=800,descent=-200)
    buf=io.BytesIO()
    fb.save(buf)
    raw=buf.getvalue()
    m.ram[0x400000:0x400000+len(raw)]=raw
    M.check(m.invoke(0x103930)==0,"font init")
    rw=m.invoke(0x100050,0x400000,len(raw))
    label=m.invoke(0x103980,rw,1,10,0)
    M.check(rw and label,"font open")
    face=m.word(label)
    sfnt=m.word(face+0x210)
    M.check(sfnt and m.word(face+0x60), "TrueType face")
    M.check(m.ram[face+0x124] and m.word(sfnt+0x70)==0x199460,"vertical metrics")
    first=len(m.edges)
    for flags,width in ((0,600),(16,1100)):
        M.check(m.invoke(0x188100,face,1,1,flags,0x620300)==0,"get advances")
        M.check(m.word(0x620300)==width,("advance",m.word(0x620300)))
    M.check(m.invoke(0x198a10,face,m.word(face+0x68))==142,"bhed table absent")
    for pc,slot,source in ((0x188142,sfnt+0x70,"horizontal advance"),
                           (0x18819f,sfnt+0x70,"vertical advance"),
                           (0x198a23,face+0x1f8,"bhed lookup")):
        target=m.word(slot)
        m.image.read(target,1,True)
        M.check([(k,t) for p,k,t in m.edges[first:] if p==pc]==[("call",target)],hex(pc))
        m.rows.append(dict(pc=hex(pc),operand=m.image.transfer(pc).op_str,source=source,
                           slot=hex(slot),target=hex(target),hits=1,kind="call"))
    size=m.word(face+0x58)
    M.check(size and m.word(size)==face,"size owner")
    M.reset(m,U)
    m.u.reg_write(U.x.UC_X86_REG_EAX,face)
    m.u.reg_write(U.x.UC_X86_REG_ESI,size)
    m.u.reg_write(U.x.UC_X86_REG_ECX,0)
    M.between(m,U,0x188295,0x1882a1)
    M.check(struct.unpack_from("<3I",m.ram,M.STACK-12)==(face,0,size+12),"strike args")
    M.step(m,U,0x1882a1,m.word(sfnt+0x6c),"SFNT strike metrics",sfnt+0x6c)
    m.rows[-1].update(kind="call",start="0x188295")
    M.check(m.ram[0x400000:0x400000+len(raw)]==raw,"font changed")
    m.invoke(0x103d50,label)
    m.invoke(0x1075c0)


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
    check(len(covered)==len(pairs)==4,"coverage")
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
