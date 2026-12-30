"""Trace a TrueType face, its glyphs, and its driver in the original XBE."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile


def run(xbe, build, output, bench):
    bench = bench.resolve()
    sys.path[:0] = list(map(str, [bench / "bindings/memory", bench, bench / "gaps/hinting"]))
    import memory as M
    import uc_xbox as U
    from memory import check
    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "wrong image")
    image = U.Xbe(xbe)
    nodes = {p for p, in struct.iter_unpack("<I", (build/"xbox.mod/nodes.bin").read_bytes())}
    events = []
    absent = {}
    with tempfile.TemporaryDirectory() as td:
        m = M.emulation(U, image, U.kernel(Path(td), bench.parents[1]/"src/console"))
        try:
            face, rw, label = M.font(m)
            driver = m.word(face+0x60)
            cls = m.word(driver+12)
            sfnt = m.word(face+0x210)
            internal = m.word(face+0x80)
            slot = m.word(face+0x54)
            size = m.word(face+0x58)
            check(m.word(driver) == cls and m.word(slot+4) == m.word(size) == face, "object chain")
            check(m.word(cls+8) and m.ram[m.word(cls+8):m.word(cls+8)+9] == b"truetype\0", "driver")

            def observed(first, pc, ptr, source, kind="call"):
                target = m.word(ptr)
                image.read(target, 1, True)
                seen = [(k, t) for a,k,t in m.edges[first:] if a==pc]
                check(seen == [(kind,target)], (hex(pc), hex(target), seen))
                events.append(dict(pc=hex(pc), operand=image.transfer(pc).op_str, kind=kind,
                                   slot=hex(ptr), source=source, target=hex(target), hits=1))

            def slice_call(start, pc, ptr, source, **regs):
                M.reset(m,U)
                for name, value in regs.items():
                    m.u.reg_write(getattr(U.x, "UC_X86_REG_"+name), value)
                M.between(m,U,start,pc)
                M.step(m,U,pc,m.word(ptr),source,ptr)
                events.append(dict(m.rows[-1],kind="call",start=hex(start)))

            def empty(ptr, source, *pcs):
                check(m.word(ptr) == 0, (source, hex(ptr), hex(m.word(ptr))))
                for pc in pcs:
                    absent[hex(pc)] = dict(source=source,slot=hex(ptr),value=0)

            # The game opens memory fonts without a PSNames or incremental provider.
            # These checks apply only to this instance and its two Unicode maps.
            empty(cls+0x44, "driver.done_slot", 0x14d7c9)
            empty(slot+0x14, "glyph.generic.finalizer", 0x14f09e)
            empty(face+0x30, "face.generic.finalizer", 0x14f0cf)
            empty(size+8, "size.generic.finalizer", 0x14f11b)
            empty(face+0x290, "face.extra.finalizer", 0x1873fc)
            empty(internal+0x30, "incremental interface", 0x187fd7,0x18e123,0x18e29c,0x18e3ed,0x18e6b2)
            empty(face+0x214, "PSNames service", 0x198b74,0x198bff)
            check(m.word(face+0x24)==2, "cmap count")
            for index in range(2):
                cmap = m.word(m.word(face+0x28)+4*index)
                check(m.word(cmap)==face, "cmap owner")
                empty(m.word(cmap+12)+8,"cmap.done",0x14e73e,0x14f182,0x15043e)

            first = len(m.edges)
            check(m.invoke(0x14b5d0,face,1,1,0x620300)==0,"FT_Get_Advance")
            check(m.invoke(0x14b7b0,face,0,2,1,0x620400)==0,"FT_Get_Advances")
            check([m.word(q) for q in (0x620300,0x620400,0x620404)] == [600]*3, "font widths")
            observed(first,0x14b624,cls+0x54,"FT_Get_Advance")
            observed(first,0x14b83a,cls+0x54,"FT_Get_Advances")
            # Lookup succeeds. This build returns error 7 for the absent dictionary backend.
            check(m.invoke(0x150990,face,1,0x620000,120)==7 and m.ram[0x620000]==0,"name result")
            observed(first,0x1509e4,cls+0x20,"FT_Get_Glyph_Name lookup")
            observed(first,0x150a0b,m.word(internal+0x24),"FT_Get_Glyph_Name service","jump")

            check(m.invoke(0x156350,slot,0x620100)==0,"FT_Get_Glyph")
            outline = m.word(0x620100)
            m.put(0x620200,64)
            m.put(0x620204,16)
            check(m.invoke(0x156520,0x620100,0,0x620200,0)==0,"FT_Glyph_To_Bitmap")
            bitmap = m.word(0x620100)
            check(m.word(outline+8)==0x6f75746c and m.word(bitmap+8)==0x62697473,"glyph format")
            check(m.word(bitmap+0x1c)>0 and m.word(bitmap+0x20)>0,"empty bitmap")
            observed(first,0x15660f,m.word(outline+4)+0x14,"FT_Glyph_To_Bitmap translate")
            observed(first,0x156680,m.word(outline+4)+0x14,"FT_Glyph_To_Bitmap restore")

            # Load actual destructor slots at the error-handling call sites. These are
            # conditional paths. Do not assert that allocation or rendering failed.
            for obj,name in ((outline,"outline"),(bitmap,"bitmap")):
                destroy = m.word(obj+4)+12
                slice_call(0x1562e6,0x1562f5,destroy,"copy cleanup "+name,EAX=obj)
                slice_call(0x1563fa,0x15640b,destroy,"init cleanup "+name,EBX=obj)
            slice_call(0x1566ae,0x1566bd,m.word(bitmap+4)+12,"bitmap cleanup",ECX=bitmap)
            slice_call(0x14fc05,0x14fc16,cls+0x5c,"driver.select_size",ECX=face,EDX=0)
            slice_call(0x1978dc,0x1978e5,sfnt+0x44,"SFNT table method",EBP=sfnt,ESI=face,EDI=m.word(face+0x68))
            M.reset(m,U)
            m.put(M.STACK,face)
            m.u.reg_write(U.x.UC_X86_REG_EAX,m.word(face+0x9c))
            m.u.reg_write(U.x.UC_X86_REG_EDX,0)
            M.between(m,U,0x19056f,0x19058e)
            M.step(m,U,0x19058e,m.word(face+0x1f8),"SFNT goto_table",face+0x1f8)
            events.append(dict(m.rows[-1],kind="call",start="0x19056f"))

            for obj in (bitmap,outline):
                m.invoke(0x156320,obj)
            M.autohint(m,face)
            finalizer=m.word(face+0x78)
            first=len(m.edges)
            m.invoke(0x103d50,label)
            check([(k,t) for p,k,t in m.edges[first:] if p==0x14f030]==[("call",finalizer)],"face close")
            image.read(finalizer,1,True)
            events.append(dict(pc="0x14f030",target=hex(finalizer),kind="call",slot=hex(face+0x78),
                               source="TTF_CloseFont autohinter",hits=1,operand="eax"))
            m.invoke(0x1075c0)
            check(not any(hex(p) in absent for p,k,t in m.edges),"null slot executed")
            check(all(m.ram[p:p+len(buf)]==buf for p,buf,f in image.sections if f&4),"changed text")
        finally:
            m.close()
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"image changed")
    pairs=sorted({(int(e["pc"],0),int(e["target"],0),e["kind"]) for e in events})
    covered={p for p,t,k in pairs}
    check(len(covered)==13 and len(pairs)==15 and len(absent)==15,"coverage")
    check(covered|set(map(lambda a:int(a,0),absent)) <= nodes,"unknown site")
    manifest=dict(version=1,platform="xbox",sha256=M.DIGEST,
                  edges=[dict(site=p,target=t,kind=k) for p,t,k in pairs])
    output.mkdir(exist_ok=True,parents=True)
    for name,data in [("xbox",manifest),("observations",events),("empty",absent)]:
        (output/(name+".json")).write_text(json.dumps(data,indent=2)+"\n")
    print(len(covered),len(pairs),len(absent))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("xbe","build","output"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--bench",type=Path,default=Path(__file__).resolve().parents[2])
    run(**vars(parser.parse_args()))
