"""Check additional original Xbox dispatches with guest-initialized objects."""
from pathlib import Path
import argparse
import json
import struct
import sys
import tempfile
from hashlib import sha256

BENCH=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BENCH/"next/xbox"),str(BENCH),str(BENCH/"closure")]
from switches import U, x, X, SP, GPR, save, check, HASHES
from codec import FileGuest, fixture

FRAME=0x1c00200
STACK=FRAME-256
OBJECT=0x480000


def code(image,addr):
    return next(image.decoder.disasm(image.read(addr,15,True),addr,count=1))


def reset(m,**regs):
    m.u.context_restore(m.initial)
    m.last=None
    m.ram[STACK:FRAME+128]=bytes(384)
    for reg,val in dict(esp=STACK,ebp=FRAME,**regs).items():
        m.u.reg_write(getattr(x,'UC_X86_REG_'+reg.upper()),val)


def execute(m,start,end,limit=48):
    m.u.ctl_flush_tb()
    m.u.emu_start(start,end,count=limit)
    check(m.u.reg_read(x.UC_X86_REG_EIP)==end,(hex(start),hex(end)))


def transfer(m,pc,target,rows,source,**evidence):
    end=m.image.transfer(pc)
    kind='call' if end.mnemonic=='call' else 'jump'
    if end.operands[0].type==X.X86_OP_REG:
        reg=U.REG[GPR[end.operands[0].reg]]
        check(m.u.reg_read(reg)==target,(hex(pc),hex(target),hex(m.u.reg_read(reg))))
    m.image.read(target,1,True)
    stack=m.u.reg_read(x.UC_X86_REG_ESP)
    m.last=None
    m.u.emu_start(pc,0,count=1)
    check(m.last==(pc,kind) and m.u.reg_read(x.UC_X86_REG_EIP)==target,hex(pc))
    if kind=='call':
        check(m.u.reg_read(x.UC_X86_REG_ESP)==stack-4 and m.word(stack-4)==pc+end.size,"link")
    rows[pc,target,kind]=dict(source=source,**evidence)


def immutable(m):
    check(m.ram[0x11000:0x1dd800]==m.image.read(0x11000,0x1cc800,True),"guest text changed")


def init(xbe,build):
    check(sha256(xbe.read_bytes()).hexdigest()==HASHES['xbox'],'XBE version')
    nodes={p for p, in struct.iter_unpack('<I',(build/'xbox.mod/nodes.bin').read_bytes())}
    return U.Xbe(xbe),nodes


def finish(rows,out):
    out.mkdir(exist_ok=True,parents=True)
    save(out/'xbox.json',HASHES['xbox'],rows)
    data=[dict(pc=hex(p),target=hex(t),kind=k,**rows[p,t,k]) for p,t,k in sorted(rows)]
    (out/'observations.json').write_text(json.dumps(data,indent=2)+'\n')
    print(len({p for p,t,k in rows}),len(rows))


def jpeg(m,nodes,rows):
    # Use the actual decoder and the manager allocated by its memory pool.
    # Replay the release's conditional error, marker and allocation paths.
    check(m.load(fixture("RGB",True,2))['reason']=='return',"image decode")
    check(m.records is not None,"missing JPEG state")
    m.ram[0x1de000:]=m.records[0x1de000:]
    for manager,slot,sites in [
        (4,0,[0x15f4dd,0x16d477]), (4,4,[0x15eb5b,0x160b72]), (4,8,[0x15dc61,0x16c993]),
        (4,28,[0x16ca44]), (0x1a8,4,[0xec463]),
        (0x18,12,[0xedf76,0xedfc9,0xee05c,0x16ebb7,0x1704ed,0x170555]),
        (0,0,[0x12717b,0x127665,0x1276ab,0x127767,0x127808]), (0,12,[0xf0c44]),
        (0,4,[0x170618,0x1707d3]), (0,8,[0xf0be8,0xf0c0f,0x1664f])]:
        for pc in sites:
            # The newly reached callbacks are not in the previous graph.
            # Decode the original dispatch block directly, then require it
            # in the merged graph during the full operand replay.
            errors=(0x12717b,0x127665,0x1276ab,0x127767,0x127808)
            extra=pc-8 if pc in errors else 0xf0c31 if pc==0xf0c44 else None
            check(pc in nodes or extra is not None,hex(pc))
            ptr=m.word(m.desc+manager)
            target=m.word(ptr+slot)
            check(ptr!=0 and target!=0,hex(pc))
            reset(m)
            m.put(FRAME+8,m.desc)
            # The two bitstream helpers receive the decoder in a nested
            # object. Reload its pointer from the argument or a saved local.
            for offset in (-0x28,-0x10,-4):
                m.put(FRAME+offset,ptr if offset!=-0x10 else m.desc)
            if pc==0x1707d3:
                m.put(FRAME+8,OBJECT)
                m.put(OBJECT+0x10,m.desc)
            opts=[]
            for a in range(pc-100,pc):
                if (a!=extra if extra is not None else a not in nodes): continue
                i=code(m.image,a)
                if (i.mnemonic=='mov' and i.operands[0].type==X.X86_OP_REG and
                        i.operands[0].reg==X.X86_REG_EAX and i.operands[1].type==X.X86_OP_MEM and
                        i.operands[1].mem.base==X.X86_REG_EAX and i.operands[1].mem.disp==slot):
                    opts.append(a)
            check(opts,hex(pc))
            start=opts[-1]
            m.u.reg_write(x.UC_X86_REG_EAX,ptr)
            execute(m,start,pc)
            check(m.word(STACK)==m.desc,hex(pc))
            transfer(m,pc,target,rows,'JPEG',load=hex(start),manager=hex(manager),slot=slot)
    reset(m)
    m.put(FRAME+8,m.desc)
    execute(m,0x16c8ef,0x16c8fb)
    target=m.word(m.word(m.desc+4)+16)
    check(m.word(FRAME-20)==target,"JPEG spill")
    execute(m,0x16c921,0x16c955)
    transfer(m,0x16c955,target,rows,"JPEG spill",load="0x16c8ef",resume="0x16c921")
    immutable(m)


def globals_and_args(m,nodes,rows):
    # Run the real caller through the setter store, then use the very
    # same global on each consumer path. Include null guards.
    for a,end,slot,sites in [
        (0x689eb,0x3ca6e,0x23c218,[(0x3cebb,0x3ced2)]),
        (0x5a1d4,0x1207e,0x2141f0,[(0x120ee,0x12106)]),
        (0x63cad,0x508ae,0x24c9c4,[(0x508b9,0x508cd)]),
        (0x5d4e7,0x3422f,0x23b860,[(0x34327,0x3433b),(0x3438d,0x3439f),(0x343db,0x343ed)]),
        (0x659c6,0x3422f,0x23b860,[(0x34327,0x3433b),(0x3438d,0x3439f),(0x343db,0x343ed)])]:
        check(a in nodes and code(m.image,a).mnemonic=='lea',hex(a))
        m.put(slot,0)
        reset(m)
        execute(m,a,end)
        target=m.word(slot)
        check(target==code(m.image,a).operands[1].mem.disp,hex(a))
        for start,pc in sites:
            reset(m)
            execute(m,start,pc)
            transfer(m,pc,target,rows,"global setter",producer=hex(a),load=hex(start),slot=hex(slot))
    reset(m)
    execute(m,0x199f64,0x199f74)
    transfer(m,0x199f74,code(m.image,0x199f64).operands[1].imm,rows,"inline",load="0x199f64")
    # Format writer. Run the caller including the prologue and then the
    # unmodified argument load and call in each flush block.
    for producer in (0xb8e1c,0xb8ea1):
        reset(m)
        execute(m,producer,0xb5020)
        execute(m,0xb5020,0xb5023)
        target=code(m.image,producer).operands[1].mem.disp
        f=m.u.reg_read(x.UC_X86_REG_EBP)
        check(m.word(f+8)==target,"writer")
        for pc in (0xb50fa,0xb76bb,0xb7809,0xb7a94,0xb7be2,0xb7d79,0xb7f20,0xb806c,0xb8231,0xb8356):
            m.u.reg_write(x.UC_X86_REG_ESP,STACK-0x500)
            start=load_before(m.image,nodes,pc,X.X86_REG_EBP,8)
            execute(m,start,pc)
            transfer(m,pc,target,rows,'writer argument',producer=hex(producer),load=hex(start))
    # Two residual vector variants pass distinct functions in argument 5.
    for start in (0x9f452,0x9ff82):
        reset(m,esi=OBJECT+256,edx=OBJECT)
        m.put(OBJECT,OBJECT+32)
        execute(m,start,0x9f49e)
        target=code(m.image,start).operands[1].mem.disp
        check(m.word(m.u.reg_read(x.UC_X86_REG_EBP)+0x18)==target,"residual argument")
        execute(m,0x9f6ef,0x9f721)
        transfer(m,0x9f721,target,rows,"residual argument",producer=hex(start),load="0x9f6ef")
    # The encoder's direct caller lies outside the earlier node list.
    # Decode the caller from the executable and forward argument 6.
    reset(m,esi=OBJECT,edx=1)
    execute(m,0x9f80f,0x9f85b)
    f=m.u.reg_read(x.UC_X86_REG_EBP)
    m.put(f-0x10,0)
    m.put(f-0x43c,0)
    target=code(m.image,0x9f80f).operands[1].mem.disp
    check(m.word(f+0x1c)==target,"encoder argument")
    execute(m,0x9fac7,0x9faf9)
    transfer(m,0x9faf9,target,rows,"encoder argument",producer="0x9f80f",load="0x9fac7")
    # Execute the game's RWFromConstMem caller and constructor with
    # a scratch allocation. The original setup writes all five methods.
    reset(m)
    m.put(FRAME+8,OBJECT)
    m.put(OBJECT+0x58,OBJECT+1024)
    m.put(OBJECT+0x5c,256)
    execute(m,0x2f086,0x100064)
    check(m.word(m.u.reg_read(x.UC_X86_REG_ESP))==36,"RW allocation size")
    rw=OBJECT+128
    m.ram[rw:rw+36]=bytes(36)
    m.u.reg_write(x.UC_X86_REG_EAX,rw)
    execute(m,0x100069,0x2f0e9)
    check(m.word(OBJECT+0x54)==rw and m.word(rw+24)==OBJECT+1024,"RW association")
    transfer(m,0x2f0e9,m.word(rw+4),rows,"RW seek",producer="0x100076",load="0x2f0c1")
    reset(m)
    m.put(FRAME+8,OBJECT)
    execute(m,0x2f1c5,0x2f1d7)
    transfer(m,0x2f1d7,m.word(rw+16),rows,"RW close",producer="0x10008b",load="0x2f1c5")
    # In-memory archive reader. Keep the method and its context
    # pointer, including the compiler's stack spill.
    reset(m,eax=OBJECT)
    m.put(FRAME+8,OBJECT)
    m.put(OBJECT+0x48,OBJECT+1024)
    execute(m,0x770fd,0x75dc0)
    check(m.word(OBJECT+0x44)==OBJECT,"reader context")
    reset(m)
    m.put(FRAME+8,OBJECT)
    execute(m,0x76bab,0x76bf4)
    check(m.word(STACK)==OBJECT,"reader argument")
    transfer(m,0x76bf4,m.word(OBJECT+0x38),rows,"archive reader",producer="0x770fd",load="0x76bab")
    immutable(m)


def load_before(image,nodes,pc,base,disp):
    reg=image.transfer(pc).operands[0].reg
    for addr in range(pc-1,pc-160,-1):
        if addr not in nodes:continue
        i=code(image,addr)
        if i.mnemonic!='mov' or i.operands[0].type!=X.X86_OP_REG or i.operands[0].reg!=reg:continue
        arg=i.operands[1]
        if arg.type==X.X86_OP_MEM and arg.mem.base==base and not arg.mem.index and arg.mem.disp==disp:
            return addr
    raise ValueError(hex(pc))


def slots(m,nodes,rows):
    # Each record runs the original assignment immediately before loading
    # from the corresponding field on a scratch object.
    for producer,offset,sites,source in [
        (0x19d154,20,(0x14df28,0x14e8bc,0x14e93f,0x14e9c3,0x14ea09,0x14ea5c,0x14eab0,0x14eb8d,0x14ebf5,
            0x153334,0x153ffb,0x1543ea,0x15576d,0x1557a6,0x155952,0x15598f,0x1559f6,0x155afe,0x155ed5),'FT file read'),
        (0x19d15b,24,(0x14dfcf,0x14e3fc),'FT file close'),
        (0x15550c,24,(0x1555a5,),'FT memory close'),
        (0x12d459,260,(0x12d2e1,0x12d3b4,0x12d3d1,0x12d4b4),'audio close'),
        (0x12d44f,256,(0x12db5b,),'audio stop'),
        (0xeb538,24,(0xeb58b,),'PNG longjmp')]:
        ins=code(m.image,producer)
        a,b=ins.operands
        check(producer in nodes and a.mem.disp==offset and b.type==X.X86_OP_IMM,hex(producer))
        reset(m)
        m.put(OBJECT+offset,0)
        m.u.reg_write(U.REG[GPR[a.mem.base]],OBJECT)
        execute(m,producer,producer+ins.size)
        target=m.word(OBJECT+offset)
        check(target==b.imm,hex(producer))
        if producer==0xeb538:m.put(OBJECT+28,OBJECT+512)
        for pc in sites:
            reset(m)
            for base in GPR:
                try:
                    start=load_before(m.image,nodes,pc,base,offset)
                    break
                except ValueError:pass
            else:raise ValueError(hex(pc))
            m.u.reg_write(U.REG[GPR[base]],OBJECT)
            if pc==0x14e93f:
                start=0x14e8cd
                m.u.reg_write(x.UC_X86_REG_EBX,OBJECT+0x100)
            execute(m,start,pc)
            transfer(m,pc,target,rows,source,producer=hex(producer),load=hex(start),slot=offset)
    immutable(m)


def archive(m,nodes,rows):
    reset(m)
    m.put(OBJECT+0x2c,0)
    m.put(FRAME+8,OBJECT)
    execute(m,0x75c81,0x75c96)
    target=m.word(OBJECT+0x2c)
    check(target==0x6f2d0,'zip allocator')
    for pc in (0x7a46e,0x7a5c3,0x7a60e,0x7a698,0x7a7c1,0x7a8a6,0x7a8be,0x7c200):
        reset(m)
        m.u.reg_write(x.UC_X86_REG_EAX,OBJECT)
        m.put(FRAME+8,OBJECT)
        m.put(STACK+0x624,OBJECT)
        m.put(STACK+0x628,OBJECT+0x100)
        start=load_before(m.image,nodes,pc,X.X86_REG_EAX,0x2c)
        execute(m,start,pc)
        transfer(m,pc,target,rows,'miniz allocator',producer="0x75c81",load=hex(start),slot=44)
    # 38b50 receives a filter and two directory-management hooks.
    for producer,site,arg,expected in [(0x38f4c,0x38c32,12,0x397c0),
                                        (0x6e2c3,0x38c5c,20,0x6e2f0)]:
        reset(m)
        execute(m,producer,0x38b53)
        target=m.word(m.u.reg_read(x.UC_X86_REG_EBP)+arg)
        check(target==expected,"directory callback")
        start=load_before(m.image,nodes,site,X.X86_REG_EBP,arg)
        execute(m,start,site)
        transfer(m,site,target,rows,'directory',producer=hex(producer),load=hex(start),slot=arg)
    immutable(m)


def game(m,nodes,rows):
    # The same state was selected by the game's caller and seen by Cxbx.
    reset(m)
    execute(m,0x686b4,0x3210e)
    table=m.word(0x23b614)
    snapshots=json.loads((BENCH/'next/xbox/registrations.json').read_text())
    check(all(r['image']==HASHES['xbox'] for r in snapshots),'state image')
    live={r['state'] for r in snapshots}
    check(table in live and table==0x210f44,"initial state")
    for table in sorted(live-{0}):
        m.put(0x23b614,table)
        for pc,offset in ((0x322c9,8),(0x322f9,8),(0x3241d,20),(0x324c5,16)):
            target=m.word(table+offset)
            if not target:continue
            check(target==int.from_bytes(m.image.read(table+offset,4),'little'),"state table")
            reset(m)
            m.put(FRAME-8,OBJECT)
            start=load_before(m.image,nodes,pc,X.X86_REG_EAX,offset)-5
            check(code(m.image,start).op_str=="eax, dword ptr [0x23b614]","state load")
            execute(m,start,pc)
            transfer(m,pc,target,rows,'Cxbx state',table=hex(table),load=hex(start),slot=offset)
    immutable(m)

def additional(m,nodes,rows):
    # The jump index is saved before the range check. The transfer uses
    # the reloaded index even though SUB overwrites the working register.
    for start,pc,table,count in [(0x3cdc4,0x3cddb,0x1dee00,12),(0x5a50e,0x5a525,0x1df0f4,17)]:
        for index in range(count+1):
            reset(m,eax=index+1)
            if index==count:
                guard=next(i for i in m.image.decoder.disasm(m.image.read(start,pc-start,True),start)
                           if i.mnemonic=='ja')
                execute(m,start,guard.operands[0].imm,4)
                continue
            expected,=struct.unpack('<I',m.image.read(table+index*4,4))
            check(expected==m.word(table+index*4),"switch table changed")
            execute(m,start,pc)
            transfer(m,pc,expected,rows,"state switch",start=hex(start),index=index,table=hex(table))
    for i in range(4):
        reset(m,ecx=1<<i)
        execute(m,0x19a5b4,0x19a5c2)
        check(m.u.reg_read(x.UC_X86_REG_ESI)==i,"bit index")
        expected,=struct.unpack("<I",m.image.read(0x1fc6f0+i*4,4))
        transfer(m,0x19a5c2,expected,rows,"bit index",start="0x19a5b4",table="0x1fc6f0",index=i)
    immutable(m)


def main(xbe,build,output):
    image,nodes=init(xbe,build)
    rows={}
    with tempfile.TemporaryDirectory() as tmp:
        adapter=U.kernel(Path(tmp),BENCH.parents[1]/"src/console")
        for test in (jpeg,globals_and_args,slots,archive,game,additional):
            m=FileGuest(image,adapter)
            try:
                m.init()
                test(m,nodes,rows)
                immutable(m)
                print(test.__name__,len(rows))
            finally:
                m.close()
    check(sha256(xbe.read_bytes()).hexdigest()==HASHES['xbox'],'original changed')
    finish(rows,output)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('xbe','build','output'):
        p.add_argument(name,type=Path)
    main(**vars(p.parse_args()))
