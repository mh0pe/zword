"""Observe conditional Xbox runtime and library transfers on the pinned XBE."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile


def run(xbe,build,output,bench):
    bench=bench.resolve()
    sys.path[:0]=[str(bench/k) for k in (".","closure","closure/png","bindings/memory")]
    import uc_xbox as U
    import memory as M
    from memory import check
    import xbox_png as P
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"wrong image")
    image=U.Xbe(xbe)
    nodes={a for a, in struct.iter_unpack('<I',(build/'xbox.mod/nodes.bin').read_bytes())}
    observations=[]
    skipped={}
    S=M.STACK
    F=S+0x100

    def reg(k):
        return getattr(U.x,'UC_X86_REG_'+k.upper())

    def prepare(**kw):
        M.reset(m,U)
        for k,v in kw.items():
            m.u.reg_write(reg(k),v)

    def play(start,end,limit=64):
        M.between(m,U,start,end,limit)

    def bypass(pc,source,start,end,slot):
        check(pc in nodes and image.transfer(pc).mnemonic in ('call','jmp'),hex(pc))
        check(m.word(slot)==0,(hex(slot),hex(m.word(slot))))
        trace=[]
        listener=m.u.hook_add(U.uc.UC_HOOK_CODE,lambda cpu,a,n,data:trace.append(a))
        try:
            play(start,end)
        finally:
            m.u.hook_del(listener)
        check(trace and pc not in trace and m.last is None and m.word(slot)==0,hex(pc))
        skipped[hex(pc)]=dict(source=source,start=hex(start),next_pc=hex(end),slot=hex(slot),
                              value=0,checks=1,guard=hex(trace[-1]),steps=len(trace))

    def observe(pc,source,start,slot,**facts):
        target=m.word(slot)
        check(pc in nodes and target!=0,(hex(pc),hex(slot)))
        image.read(target,1,True)
        branch=image.transfer(pc)
        kind="call" if branch.mnemonic=="call" else "jump"
        if start != pc: play(start,pc)
        sp=m.u.reg_read(reg("esp"))
        check(m.u.reg_read(reg(branch.op_str))==target,"target register")
        check(m.last is None,"prior transfer")
        m.u.emu_start(pc,0,count=1)
        check(m.last==(pc,kind) and m.u.reg_read(reg("eip"))==target,hex(pc))
        if kind=="call":
            check(m.u.reg_read(reg("esp"))==sp-4 and m.word(sp-4)==pc+branch.size,"link")
        else:
            check(m.u.reg_read(reg("esp"))==sp,"stack")
        m.last=None
        observations.append(dict(pc=hex(pc),kind=kind,operand=branch.op_str,target=hex(target),
                           source=source,start=hex(start),slot=hex(slot),**facts))

    def png():
        raw,expected=P.fixture(6,8,0,9)
        m.ram[P.ENCODED:P.ENCODED+len(raw)]=raw
        m.put(P.INFO+4,1)
        check(m.invoke(0xdd090,P.INFO,P.ENCODED,len(raw))==1,"open image")
        png=m.word(m.word(P.INFO))
        check(png and (m.word(P.INFO+8),m.word(P.INFO+12))==(P.W,P.H),"read header")
        for pc,source,start,end,offset,regs in (
            (0xdc414,"read status",0xdc3fb,0xdc419,0x198,dict(esi=png)),
            (0xe9648,"row transform",0xe9637,0xe964d,0x3c,dict(esi=png)),
            (0xe288a,"free",0xe2880,0xe288c,0x238,dict(ecx=png)),
            (0xe28bf,"allocate",0xe28b3,0xe28ca,0x234,dict(edi=png)),
            (0xe291d,"allocate",0xe2911,0xe292c,0x234,dict(esi=png)),
            (0xe296a,"allocate",0xe2960,0xe296c,0x234,dict(ecx=png)),
            (0xe29b3,"allocate",0xe29a7,0xe29be,0x234,dict(esi=png)),
            (0xe2a4a,"allocate",0xe2a3e,0xe2a51,0x234,dict(edx=png)),
            (0xe2aff,"allocate",0xe2af3,0xe2b0a,0x234,dict(esi=png)),
        ):
            prepare(**regs)
            bypass(pc,"PNG "+source,start,end,png+offset)
        prepare()
        m.put(S+4,png)
        bypass(0xeb88e,"PNG flush",0xeb880,0xeb890,png+0x150)
        for pc,start,field,name in ((0xea84b,0xea83e,0x24,"error"),(0xeab3a,0xeab2f,0x28,"warning")):
            prepare(ecx=png,eax=P.ENCODED,edx=0)
            observe(pc,"PNG "+name,start,png+field,constructor="0xdd090")
        prepare()
        m.put(S+4,png)
        play(0xe2800,0xe2824,10000)
        copy=m.u.reg_read(reg('esp'))
        check(m.ram[copy:copy+0x2e8]==m.ram[png:png+0x2e8],"PNG structure copy")
        bypass(0xe2841,"PNG cleanup",0xe2834,0xe2848,copy+0x238)

    def forwards():
        for entry, call, body, pc, start in (
            (0xab4a0,0xab4d7,0xab4f0,0xab65f,0xab646),
            (0xab790,0xab7c7,0xab4f0,0xab65f,0xab646),
            (0xab7e0,0xab817,0xab4f0,0xab65f,0xab646),
            (0xab830,0xab858,0xab870,0xab9d3,0xab9c0),
            (0xabb10,0xabb38,0xab870,0xab9d3,0xab9c0)):
            prepare()
            m.put(S+4,0x600000)
            play(entry,body+3)
            f=m.u.reg_read(reg('ebp'))
            check(m.word(f+4)==call+5,"direct caller")
            m.u.reg_write(reg("esi"),0x610000)
            m.u.reg_write(reg("esp"),f-0x100)
            observe(pc,"lap seek argument",start,f+0x14,producer=hex(entry),call=hex(call))
        prepare()
        play(0xaabd0,0xaa503)
        f=m.u.reg_read(reg("ebp"))
        check(m.word(f+4)==0xaac41,"filter wrapper")
        bypass(0xaa66d,"no filter via 0xaabd0",0xaa649,0xaa66f,f+0x24)
        prepare()
        bypass(0xd2012,"exit list",0xd2000,0xd201b,0x272bac)

    def packing():
        for entry,call,tail in ((0xaf9b0,0xaf9e9,0xafbb8),(0xafbd0,0xafc06,0xafb96)):
            for pc,bits,offset in ((0xafb12,11,1),(tail,3,0)):
                prepare()
                m.put(S+4,0x600000)
                m.put(S+8,0x620000)
                m.put(S+12,bits)
                m.put(0x620000,0x5a5a)
                struct.pack_into("<5I",m.ram,0x600000,0,offset,0x630000,0x630000,64)
                play(entry,pc,180)
                f=m.u.reg_read(reg("ebp"))
                check(m.word(f+4)==call+5 and m.word(f+0x10)==3,"bit copy")
                observe(pc,"bit copy",pc,f+0x14,producer=hex(entry),call=hex(call),bits=bits,offset=offset)

    def png_write():
        status=[]
        def watch(cpu,pc,n,data):
            obj=cpu.reg_read(reg("esi"))
            status.append((pc,obj,m.word(obj+0x19c)))
        listeners=[m.u.hook_add(U.uc.UC_HOOK_CODE,watch,begin=a,end=a)
                   for a in (0xe0e10,0xe0e29,0xe0e2e)]
        m.ram[P.INFO:P.INFO+128]=bytes(128)
        struct.pack_into("<5I",m.ram,P.INFO,0,1,P.W,P.H,3)
        length=P.INFO+0x100
        m.put(length,65536)
        pixels=P.fixture(6,8,0,9)[1].tobytes()
        m.ram[P.SOURCE:P.SOURCE+len(pixels)]=pixels
        try:
            m.u.ctl_flush_tb()
            ok=m.invoke(0xe1550,P.INFO,P.ENCODED,length,0,P.SOURCE,0,0)
        finally:
            for h in listeners:
                m.u.hook_del(h)
        check(ok and 0<m.word(length)<=65536,"PNG encode")
        check(status and len(status)==2*P.H, len(status))
        obj=status[0][1]
        check(status==[(0xe0e10,obj,0),(0xe0e2e,obj,0)]*P.H,"write status guard")
        skipped["0xe0e29"]=dict(source="PNG write status",start="0xe0e10",next_pc="0xe0e2e",
                                slot=hex(obj+0x19c),value=0,checks=P.H,guard="0xe0e18")

    def png_error():
        raw,_=P.fixture(6,8,0,9)
        m.ram[P.ENCODED:P.ENCODED+8]=raw[:8]
        m.ram[P.INFO:P.INFO+128]=bytes(128)
        m.put(P.INFO+4,1)
        before=len(m.edges)
        check(m.invoke(0xdd090,P.INFO,P.ENCODED,8)==0,"expected PNG read failure")
        edges=m.edges[before:]
        check((0xea84b,"call",0xeb5d0)in edges and (0xd2e3a,"jump",0xeb713)in edges,"guest error path")
        observations.append(dict(pc="0xd2e3a",target="0xeb713",kind="jump",operand="edx",
                         source="PNG signature only",entry="0xdd090",
                         trace=[[hex(a),k,hex(b)]for a,k,b in edges]))

    def deflate():
        # Replay the PNG encoder's real callback setup and init call.
        obj=m.invoke(0xcb390,0x50000)
        check(obj,"compressor allocation")
        prepare()
        m.put(F-0xc,obj)
        m.put(F-0x64,6)
        play(0x72be0,0x72c0f,3000000)
        check(m.word(obj)==0x72850 and m.word(obj+4)==F-0x1c,"output buffer producer")
        # A fixed-size tdefl_output_buffer for one synthetic byte.
        dest=0x640000
        struct.pack_into("<4I",m.ram,F-0x1c,0,4096,dest,0)
        m.put(0x650000,42)
        before=len(m.edges)
        rc=m.invoke(0x72390,obj,0x650000,1,4)
        edges=m.edges[before:]
        check((0x7227b,"call",m.word(obj))in edges,(rc,edges[-5:]))
        check(rc==1,("compress",rc))
        import zlib
        n=m.word(F-0x1c)
        check(n<=4096 and zlib.decompress(m.ram[dest:dest+n])==bytes([42]),"compressed data")
        observations.append(dict(pc="0x7227b",target=hex(m.word(obj)),kind="call",operand="eax",
                         source="PNG deflate output buffer",producer="0x72be0",slot=hex(obj),
                         entry="0x72390",bytes_written=n))

    with tempfile.TemporaryDirectory() as td:
        adapter=U.kernel(Path(td),bench.parents[1]/"src/console")
        m=M.emulation(U,image,adapter)
        try:
            for fn in (png,forwards,packing,png_write,png_error,deflate):
                fn()
            check((len(observations),len(skipped))==(13,14),"cohort count")
            check(all(m.ram[p:p+len(data)]==data for p,data,f in image.sections if f&4),"text")
        finally:
            m.close()
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==M.DIGEST,"input changed")
    pairs=sorted({(int(r["pc"],16),int(r["target"],16),r["kind"])for r in observations})
    check(len(pairs)==13 and len({a for a,b,k in pairs})==9 and {a for a,b,k in pairs}<=nodes,"edges")
    manifest=dict(sha256=M.DIGEST,version=1,platform="xbox",edges=[dict(site=a,target=b,kind=k)for a,b,k in pairs])
    output.mkdir(exist_ok=True,parents=True)
    for name,rows in (("xbox",manifest),("observations",observations),("empty",skipped)):
        (output/(name+".json")).write_text(json.dumps(rows,indent=2)+"\n")
    print(len({a for a,b,k in pairs}),len(pairs),len(skipped),list(skipped))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("xbe","build","output"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--bench",type=Path,default=Path(__file__).resolve().parents[2])
    run(**vars(parser.parse_args()))
