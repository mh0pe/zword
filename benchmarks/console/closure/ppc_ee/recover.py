"""Recover static and controlled CPU observations for pinned console homebrew."""
import argparse, collections, hashlib, json, random, struct
from pathlib import Path

DOL_CALLERS = {
    "gamecube": (0x80037aec, 0x8003af98),
    "wii": (0x80071c94, 0x80075140),
}
PS2_CALLER = 0x12454c
MASK = 0xffffffff

class Guest:
    def __init__(self, g, data):
        self.g, self.data = g, data
        self.ps = g=='ps2'
        self.fmt = '<' if self.ps else '>'
        self.sha = hashlib.sha256(data).hexdigest()
        if self.ps:
            h = struct.unpack_from('<16sHHIIIIIHHHHHH',data)
            self.segments = []
            for j in range(h[10]):
                kind,off,vaddr,_,size,msize,flags,align = struct.unpack_from('<8I',data,h[5]+h[9]*j)
                if kind == 1:
                    self.segments.append((vaddr,vaddr+size,off))
            self.text = [(0x100000,0x135de0)]
        else:
            h=struct.unpack_from('>54I',data)
            self.segments=[(h[i+18],h[i+18]+h[i+36],h[i]) for i in range(18) if h[i+36]]
            self.text=[(h[i+18],h[i+18]+h[i+36]) for i in range(7) if h[i+36]]
    def raw(self,pc,n=4):
        for a,b,o in self.segments:
            if a<=pc and pc+n<=b:
                return self.data[o+pc-a:o+pc-a+n]
        raise ValueError(hex(pc))
    def word(self,pc):
        return struct.unpack(self.fmt+'I',self.raw(pc))[0]
    def code(self,pc):
        return pc%4==0 and any(a<=pc<b for a,b in self.text)
    def pack(self,*xs):
        return struct.pack(self.fmt+str(len(xs))+'I',*xs)
    def mapped(self):
        import unicorn as u
        machine=u.Uc(u.UC_ARCH_MIPS,u.UC_MODE_MIPS64 | u.UC_MODE_LITTLE_ENDIAN) if self.ps else u.Uc(u.UC_ARCH_PPC,u.UC_MODE_PPC32|u.UC_MODE_BIG_ENDIAN)
        base=0x100000 if self.ps else 0x80000000
        machine.mem_map(base,0x500000,u.UC_PROT_ALL)
        for a,b,o in self.segments:
            machine.mem_write(a,self.data[o:o+b-a])
        machine.mem_protect(base,0x500000,u.UC_PROT_EXEC | u.UC_PROT_READ)
        machine.mem_map(0x1600000,0x200000,u.UC_PROT_READ | u.UC_PROT_WRITE)
        return machine

def run_sort(img, caller, arrays):
    import unicorn as uc
    from unicorn import ppc_const as pr, mips_const as mr
    m=img.mapped()
    ps=img.ps
    events=collections.Counter()
    delayed=None
    def trace(machine,pc,size,data):
        nonlocal delayed
        if delayed:
            site,expected=delayed
            if ps and pc==site+4:
                return
            if expected!=pc or not img.code(pc):
                raise ValueError((hex(site),hex(expected),hex(pc)))
            events[site,pc,'call']+=1
            delayed=None
        op=img.word(pc)
        if ps and op&0xfc1fffff == 0xf809:
            delayed=pc,machine.reg_read(mr.UC_MIPS_REG_0 + ((op>>21)&31))&MASK
        if not ps and op==0x4e800421:
            delayed=pc,machine.reg_read(pr.UC_PPC_REG_CTR)&0xfffffffc
    m.hook_add(uc.UC_HOOK_CODE,trace)
    pc_reg=mr.UC_MIPS_REG_PC if ps else pr.UC_PPC_REG_PC
    stack=0x17f0000
    base=0x1600000
    objects=base+0x20000
    for values in arrays:
        n=len(values)
        slots=[objects+4*i for i in range(n)]
        m.mem_write(base,img.pack(*slots))
        m.mem_write(objects,img.pack(*values))
        if ps:
            m.reg_write(mr.UC_MIPS_REG_SP,stack)
            m.mem_write(stack,img.pack(base,0,n))
        else:
            m.reg_write(pr.UC_PPC_REG_1,stack)
            if caller==DOL_CALLERS[img.g][0]:
                m.reg_write(pr.UC_PPC_REG_28,base)
                m.reg_write(pr.UC_PPC_REG_24,n)
            else:
                m.reg_write(pr.UC_PPC_REG_30,base)
                m.reg_write(pr.UC_PPC_REG_28,n)
        end=caller+(8 if ps else 4)
        try:
            m.emu_start(caller-20,end,count=300000)
        except uc.UcError as e:
            raise RuntimeError(f'{img.g} {n} failed at {m.reg_read(pc_reg):x}: {e}') from e
        if m.reg_read(pc_reg)!=end or delayed:
            raise ValueError(f'{img.g} wrong return PC')
        got=struct.unpack(img.fmt+str(n)+'I',bytes(m.mem_read(base,4*n)))
        if sorted(got)!=slots or [values[(x-objects)//4] for x in got]!=sorted(values):
            raise ValueError(f'{img.g} failed ordering at {caller:x}, size {n}')
    return events

def vectors():
    rng=random.Random(20270208)
    return [rng.sample(range(n),n) for n in (3,7,17,41,96)]+[[i%7 for i in range(67)],random.Random(43).sample(range(43),43)]

def sext16(word):
    return ((word & 65535)^32768)-32768

def ppc_table(i,pc):
    # slwi -> lwzx -> add -> mtctr -> bctr. PPC DOL tables hold signed deltas.
    if i.word(pc)!=0x4e800420:
        return
    load=i.word(pc-12)
    if load&0xfc0007ff != 0x7c00002e:
        return
    tmp,base,ix=(load>>21)&31,(load>>16)&31,(load>>11)&31
    add=i.word(pc-8)
    out=(add>>21)&31
    assert add&0xfc0007ff==0x7c000214
    assert sorted([(add>>16)&31,(add>>11)&31])==sorted([tmp,base])
    assert i.word(pc-4)==0x7c0903a6|(out<<21)
    at=pc-16
    if i.word(at)>>26==14:
        at-=4
    shift=i.word(at)
    assert shift&0xfc1fffff == 0x5400103a|(ix<<16)
    idx=shift>>21&31
    lo=next(a for a in range(pc-16,pc-2048,-4) if i.word(a)>>16==0x3800|(base<<5)|base)
    hi=next(a for a in range(lo-4,lo-768,-4) if i.word(a)>>16==0x3c00|(base<<5))
    table=((i.word(hi)<<16)+sext16(i.word(lo)))&MASK
    cmp=next(a for a in range(at-4,at-1024,-4) if i.word(a)>>26==10 and (i.word(a)>>16)&31==idx and (pc not in (0x8004f4dc,0x8005621c) or (i.word(a)&65535)==6))
    count=(i.word(cmp)&65535)+1
    cr=(i.word(cmp)>>23)&7
    guard=next(a for a in range(cmp+4,min(at,cmp+16),4) if (i.word(a)>>26==16 and (i.word(a)>>16)&31==4*cr+1))
    if guard+4 < at-4:
        assert guard+((i.word(guard)&0xfffc)^32768)-32768 == at-4
        assert i.word(guard)>>21&30==4
    else:
        assert i.word(guard)>>21&30==12
    assert 1<=count<=256 and table%4==0 and not i.code(table)
    targets=[(table+i.word(table+4*j))&MASK for j in range(count)]
    assert all(i.code(t) for t in targets)
    return dict(site=pc,kind='jump',method='powerpc-relative32',table=table,
                count=count,compare=cmp,guard=guard,hi=hi,lo=lo,scale=at,
                start=min(at,hi) if hi>=at-4 else at,index_register=idx,
                base_register=base,targets=targets)

def ps2_table(i,pc):
    if i.word(pc)&0xfc1fffff!=8:
        return
    jump=i.word(pc)>>21&31
    load,addu,addiu=(i.word(pc-j) for j in (4,8,12))
    assert load>>26==35 and load>>16&31==jump and load&65535==0
    assert addu&0xfc0007ff==0x21 and load>>21&31==addu>>11&31
    assert addiu>>26==9 and addiu>>16&31==addu>>16&31
    lui=next(a for a in (pc-16,pc-20) if i.word(a)>>26==15)
    assert i.word(lui)>>16&31==addiu>>21&31
    table=((i.word(lui)<<16)+sext16(addiu))&MASK
    scale=pc-36-lui+pc
    shift=i.word(scale)
    assert shift&0xffe007ff==0x80 and (shift>>11)&31==(addu>>21)&31
    idx=(shift>>16)&31
    cmp=next(a for a in range(scale-4,pc-64,-4) if i.word(a)>>26==11 and (i.word(a)>>21)&31==idx)
    guard=next(a for a in range(cmp+4,min(lui,scale),4) if i.word(a)>>26 in (4,20) and (i.word(a)>>21)&31==(i.word(cmp)>>16)&31 and (i.word(a)>>16)&31==0)
    count=i.word(cmp)&65535
    assert 1<=count<=256 and table%4==0 and not i.code(table)
    targets=[i.word(table+4*slot) for slot in range(count)]
    assert all(i.code(t) for t in targets)
    return dict(site=pc,kind='jump',method='mips-absolute32',table=table,
                count=count,compare=cmp,guard=guard,hi=lui,lo=pc-12,
                scale=scale,start=min(lui,scale),index_register=idx,targets=targets)

def dispatch_tables(img, tables):
    import unicorn as uc
    from unicorn import mips_const as mr, ppc_const as pr
    m=img.mapped()
    reg0=mr.UC_MIPS_REG_0 if img.ps else pr.UC_PPC_REG_0
    events=collections.Counter()
    def observe(machine,pc,size,data):
        nonlocal pending,actual
        if pending is not None:
            if img.ps and pc==site+4:
                return
            if pending!=pc:
                raise ValueError(f'branch register mismatch at {site:x}')
            actual=pc
            machine.emu_stop()
        elif pc==site:
            if img.ps:
                reg=img.word(pc)>>21&31
                pending=machine.reg_read(reg0+reg)&MASK
            else:
                pending=machine.reg_read(pr.UC_PPC_REG_CTR)&0xfffffffc
    m.hook_add(uc.UC_HOOK_CODE,observe)
    for tb in tables:
        site=tb['site']
        for index,expected in enumerate(tb['targets']):
            pending=actual=None
            if tb['hi']<tb['start']:
                # Reconstruct an inherited base with the two original DOL instructions.
                for addr in (tb['hi'],tb['lo']):
                    m.emu_start(addr,addr+4,count=1)
                assert m.reg_read(reg0+tb['base_register'])==tb['table']
            m.reg_write(reg0+tb['index_register'],index)
            m.emu_start(tb['start'],0,count=14)
            if actual!=expected:
                raise ValueError(f'{site:x} slot {index} landed at {actual}, expected {expected:x}')
            events[site,actual,'jump']+=1
    return events

def ee_sort(img, arrays):
    """Execute only integer EE instructions reached in the original PS2 qsort.
    Includes R5900 three-operand MULT, accumulation and branch delay slots.
    """
    events=collections.Counter()
    mask64=(1<<64)-1
    def s32(x):
        return ((x&MASK)^0x80000000)-0x80000000
    def signed(x):
        return ((x&mask64)^(1<<63))-(1<<63)
    for values in arrays:
        n=len(values)
        ram=bytearray(0x200000)
        base=0x1600000
        objs=base+0x20000
        def mem(a,size,value=None):
            off=(a&MASK)-base
            if off<0 or off+size>len(ram) or off%size:
                raise ValueError(f'EE data address {a:x}')
            if value is None:
                return int.from_bytes(ram[off:off+size],"little")
            ram[off:off+size]=(value&((1<<(8*size))-1)).to_bytes(size,'little')
        r=[0]*32
        r[29]=base+0x1f0000
        slots=[objs+4*j for j in range(n)]
        for j,v in enumerate(values):
            mem(slots[j],4,v)
            mem(base+4*j,4,slots[j])
        mem(r[29],4,base)
        mem(r[29]+8,4,n)
        p=PS2_CALLER-20
        q=p+4
        lo=hi=0
        pending=None
        for _ in range(300000):
            if p==PS2_CALLER+8:
                break
            if not img.code(p):
                raise ValueError(f'EE execute address {p:x}')
            if pending and p!=pending[0]+4:
                site,target=pending
                if p!=target:
                    raise ValueError('EE delay slot target mismatch')
                events[site,p,'call']+=1
                pending=None
            w=img.word(p)
            op,rs,rt,rd,sa,fn=w>>26,(w>>21)&31,(w>>16)&31,(w>>11)&31,(w>>6)&31,w&63
            x,y=r[rs],r[rt]
            imm=sext16(w)
            a,b=q,q+4
            def unknown():
                raise ValueError(f'unsupported EE instruction {w:08x} at {p:x}')
            if op==0:
                if fn==0:r[rd]=s32(y<<sa)
                elif fn==2:r[rd]=s32((y&MASK)>>sa)
                elif fn==60:r[rd]=y<<(32+sa)
                elif fn==62:r[rd]=y>>(32+sa)
                elif fn==33:r[rd]=s32(x+y)
                elif fn==35:r[rd]=s32(x-y)
                elif fn==37:r[rd]=x|y
                elif fn==45:r[rd]=x+y
                elif fn==42:r[rd]=int(signed(x)<signed(y))
                elif fn==43:r[rd]=int(x<y)
                elif fn in (10,11):
                    if (y!=0)==(fn==11):r[rd]=x
                elif fn==24:
                    prod=s32(x)*s32(y)
                    lo,hi=s32(prod),s32(prod>>32)
                    r[rd]=lo
                elif fn==27:
                    lo,hi=map(s32,divmod(x&MASK,y&MASK))
                elif fn==19:lo=x
                elif fn==18:r[rd]=lo
                elif fn in (8,9):
                    b=x&MASK
                    if fn==9:
                        r[rd]=p+8
                        pending=(p,b)
                else:unknown()
                r[rd]&=mask64
            elif op==28 and fn==0:
                prod=((hi&MASK)<<32)+(lo&MASK)+s32(x)*s32(y)
                lo,hi=s32(prod),s32(prod>>32)
                r[rd]=lo&mask64
            elif op==3:
                r[31]=p+8
                b=((p+4)&0xf0000000)|((w&0x3ffffff)<<2)
            elif op in (4,5,6,7,20,21,22,23,1):
                if op==1:
                    if rt not in (0,2):unknown()
                    take=signed(x)<0
                    likely=rt==2
                else:
                    take=(x==y,x!=y,signed(x)<=0,signed(x)>0)[op&3]
                    likely=op>=20
                if take:b=p+4+imm*4
                elif likely:a,b=q+4,q+8
            elif op in (32,35,36,55):
                size={32:1,35:4,36:1,55:8}[op]
                val=mem(x+imm,size)
                r[rt]=(s32(val) if op==35 else (val^128)-128 if op==32 else val)&mask64
            elif op in (40,43,63):
                mem(x+imm,{40:1,43:4,63:8}[op],y)
            elif op==9:r[rt]=s32(x+imm)&mask64
            elif op==25:r[rt]=(x+imm)&mask64
            elif op==15:r[rt]=s32(w<<16)&mask64
            elif op==10:r[rt]=int(signed(x)<imm)
            elif op==11:r[rt]=int(x<(imm&mask64))
            elif op==12:r[rt]=x&(w&65535)
            elif op==14:r[rt]=x^(w&65535)
            else:unknown()
            r[0]=0
            p,q=a,b
        else:
            raise ValueError('EE budget exhausted')
        got=[mem(base+4*j,4) for j in range(n)]
        if pending or sorted(got)!=slots or [mem(a,4) for a in got]!=sorted(values):
            raise ValueError(f'EE ordering failed for {n} elements')
    return events

def add_ps2(img,meta,static,controlled):
    """Execute image-derived callback loads, ending at the callee's first PC."""
    import unicorn as uc
    from unicorn import mips_const as mr
    emu=img.mapped()
    reg0=mr.UC_MIPS_REG_0
    stack,obj=0x17f0000,0x1640000
    emu.reg_write(mr.UC_MIPS_REG_SP,stack)
    witnesses=[]
    def slice_run(addr):
        # A single, non-branch instruction from the original guest.
        op=img.word(addr)
        if op>>26 not in (9,15,35,43):raise ValueError(hex(addr))
        emu.emu_start(addr,addr+4,count=1)
    def call(pc):
        op=img.word(pc)
        assert op&0xfc1fffff==0xf809
        reg=reg0+((op>>21)&31)
        dest=emu.reg_read(reg)&MASK
        if not img.code(dest):
            raise ValueError(f'callback outside .text at {pc:x}: {dest:x}')
        emu.emu_start(pc,dest,count=3)
        if emu.reg_read(mr.UC_MIPS_REG_PC)!=dest or emu.reg_read(mr.UC_MIPS_REG_RA)!=pc+8:
            raise ValueError('bad jalr or delay slot')
        controlled[pc,dest,'call']+=1
        return dest
    def fixed(site,setup,slot=None):
        for addr in setup:slice_run(addr)
        target=call(site)
        if slot is not None:assert img.word(slot)==target
        witnesses.append(dict(site=site,target=target,setup=setup,slot=slot,kind='call'))
        static[site,target,'call']+=1
    emu.reg_write(mr.UC_MIPS_REG_A0,obj)
    fixed(0x1001a8,[0x100198,0x10019c])
    for site,hi in [(0x12897c,0x128974),(0x12ec8c,0x12ec84),(0x12f1a0,0x12f194),(0x12f260,0x12f194),(0x12f49c,0x12f478)]:
        load=img.word(site-4)
        assert img.word(hi)>>26==15 and img.word(hi)>>16&31==load>>21&31
        assert load>>26==35 and (load>>16&31)==(img.word(site)>>21&31)
        slot=((img.word(hi)<<16)+sext16(load))&MASK
        fixed(site,[hi,site-4],slot)
    cameras=(0x11fe3c,0x11fe7c,0x11ff88,0x11ffc8,0x1200d4,
             0x120114,0x120220,0x120260,0x1204ec,0x12052c)
    for name,hi,end,sites in [
            ('ThirdPersonCamera',0x119420,0x1194f0,cameras),
            ('FirstPersonCamera',0x11a320,0x11a3c0,cameras+(0x122f08,)),
            ('EnemyEntity',0x120638,0x1206b0,(0x124158,))]:
        lo=hi+8
        r=(img.word(lo)>>16)&31
        assert img.word(hi)>>26==15 and img.word(lo)>>26==9
        assert img.word(hi)>>16&31 == img.word(lo)>>21&31
        st=next(a for a in range(lo+4,end,4) if img.word(a)==0xac800000|(r<<16))
        vptr=((img.word(hi)<<16)+sext16(img.word(lo)))&MASK
        for pc in sites:
            emu.reg_write(mr.UC_MIPS_REG_A0,obj)
            for a in [hi,lo,st]:slice_run(a)
            assert bytes(emu.mem_read(obj,4))==img.pack(vptr)
            ptr={0x122f08:pc-20,0x124158:pc-16}.get(pc,pc-8)
            ptr_ins=img.word(ptr)
            assert ptr_ins>>26==35 and (ptr_ins>>16)&31==(img.word(pc-4)>>21)&31
            emu.reg_write(reg0+(ptr_ins>>21&31),obj-sext16(ptr_ins))
            slice_run(ptr)
            slice_run(pc-4)
            target=call(pc)
            slot=vptr+sext16(img.word(pc-4))
            assert img.word(slot)==target
            static[pc,target,'call']+=1
            witnesses.append(dict(site=pc,kind='call',target=target,constructor_type=name,
                                  setup=[hi,lo,st,ptr,pc-4],vptr=vptr,slot=slot))
    # vxprintf(a0,...) spills the callback from the guest caller at +0x7c.
    for caller,high,low in ((0x126440,0x126428,0x126430),(0x126560,0x126528,0x126530)):
        assert img.word(caller)==(3<<26)|(0x127450>>2)
        assert img.word(high)==0x3c040013 and img.word(low)>>16==0x2484
        assert img.word(0x127488)==0xafa4007c
        for pc,load in ((0x127844,0x127834),(0x12786c,0x127864),(0x1278e4,0x1278d4),
                        (0x128168,0x128164),(0x1283d4,0x1283d0)):
            assert img.word(load)&0xffe0ffff==0x8fa0007c
            assert img.word(load)>>16&31==img.word(pc)>>21&31
            fixed(pc,[high,low,0x127488,load])
            witnesses[-1]['caller']=caller
    meta['ps2_slices']=witnesses

def add_ppc(img,meta,static,controlled):
    """Dispatch through actual stream initializers and DOL device descriptors."""
    from unicorn import ppc_const as pr
    e=img.mapped()
    reg=pr.UC_PPC_REG_0
    obj=0x1620000
    stack=0x17f0000
    gc=img.g=='gamecube'
    z=0x8005a4d8 if gc else 0x8005ed04
    records=[]
    def single(a):
        e.emu_start(a,a+4,count=1)
    def dispatch(site,load,addr,slot,source):
        assert img.word(site) in (0x4e800420,0x4e800421)
        op=img.word(load)
        assert op>>26==32 and sext16(op)==slot
        rd=(op>>21)&31
        mt=next(a for a in range(load+4,site,4) if img.word(a)==0x7c0903a6|(rd<<21))
        e.reg_write(reg+((op>>16)&31),addr)
        single(load)
        single(mt)
        target=e.reg_read(pr.UC_PPC_REG_CTR)
        assert img.code(target)
        e.emu_start(site,target,count=2)
        assert e.reg_read(pr.UC_PPC_REG_PC)==target
        kind='call' if img.word(site)&1 else 'jump'
        if kind=='call':assert e.reg_read(pr.UC_PPC_REG_LR)==site+4
        records.append(dict(site=site,kind=kind,target=target,load=load,mtctr=mt,offset=slot,source=source))
        controlled[site,target,kind]+=1
        static[site,target,kind]+=1
        return target
    # Deflate's ordinary default initialization writes both function pointers.
    e.reg_write(reg+1,stack)
    e.mem_write(obj+0x100,b'1.2.3\\0')
    for r,val in enumerate([obj,6,8,15,8,0,obj+0x100,56],3):e.reg_write(reg+r,val)
    e.emu_start(z,z+0xec,count=120)
    assert e.reg_read(pr.UC_PPC_REG_PC)==z+0xec
    for offset in (-0xc0,-0xa0,-0x80,-0x60,-0x48,0xec,0x170,0x18c,0x1a8,0x1d0,0x6a8,0x818):
        pc=z+offset
        slot=32 if 0<offset<0x200 else 36
        base=27 if slot==32 else 31
        load=next(a for a in range(pc-4,pc-160,-4) if img.word(a)&0xfc1fffff==0x80000000|(base<<16)|slot)
        # Inflate uses its own matching default free-store block.
        if offset>0x200:
            init=z+0x824
            e.reg_write(reg+31,obj)
            e.emu_start(init,init+12,count=3)
        else:
            init=z+(0x2ac if slot==32 else 0x29c)
        target=dispatch(pc,load,obj,slot,dict(type='stream-default',init=init))
        lo=init+(8 if slot==32 else 4)
        assert target==((img.word(init)<<16)+sext16(img.word(lo)))&MASK
    # Each device getter returns a pointer to a complete DISC_INTERFACE.
    site=0x80010558 if gc else 0x80012bf8
    e.emu_start(site-84,site-76,count=2)
    table=e.reg_read(reg+31)
    assert not img.code(table)
    for row in range(4):
        getter=img.word(table+8*row+4)
        assert img.code(getter) and img.word(getter+8)==0x4e800020
        e.emu_start(getter,getter+8,count=2)
        addr=e.reg_read(reg+3)
        assert img.word(addr) in (0x47435344,0x47434c44,0x57495344,0x57555342)
        fields=[(0x800107b0,20),(0x80010fd4,20),(0x80011118,20)]
        if gc:fields.extend([(0x80010324,12),(0x80011250,16),(0x80011904,20)])
        for orig,slot in fields:
            pc=orig if gc else orig+0x26a0
            load=next(a for a in range(pc-4,pc-68,-4) if img.word(a)&0xfc00ffff==0x80000000|slot and (img.word(a)>>21)&31==9)
            info=dict(type='DISC_INTERFACE',table=table,getter=getter,descriptor=addr,features=img.word(addr+4))
            target=dispatch(pc,load,addr,slot,info)
            assert target==img.word(addr+slot)
    meta['ppc_slices']=records

def check_manifest(img,allowed,events):
    for (pc,dst,kind),hits in events.items():
        if not img.code(pc) or not img.code(dst) or pc not in allowed or not hits:
            raise ValueError(f'unexpected edge {pc:x}->{dst:x}')
        word=img.word(pc)
        if img.ps:
            expected={8:'jump',9:'call'}.get(word&63) if word>>26==0 else None
        else:
            expected={0x4e800420:'jump',0x4e800421:'call'}.get(word)
        if expected!=kind:
            raise ValueError(f'wrong kind at {pc:x}')
    return dict(platform=img.g,version=1,sha256=img.sha,edges=[
        dict(site=pc,target=t,kind=k) for pc,t,k in sorted(events)])

def write(folder,name,data):
    folder.mkdir(exist_ok=True,parents=True)
    (folder/name).write_text(json.dumps(data,sort_keys=True,separators=(',',':'))+'\n')

def run(img,check,out):
    if check['guest_sha256']!=img.sha or not __debug__:
        raise ValueError('wrong input or disabled validation')
    allowed={int(pc,0) for pc in check['unobserved_sites']}
    tables=[]
    for pc in sorted(allowed):
        row=(ps2_table if img.ps else ppc_table)(img,pc)
        if row:tables.append(row)
    static=collections.Counter((tb['site'],t,'jump') for tb in tables for t in tb['targets'])
    controlled=dispatch_tables(img,tables)
    if controlled!=static:raise ValueError('CPU disagrees with jump table')
    meta=dict(tables=tables,sorts=[])
    arrays=vectors()
    for caller in [PS2_CALLER] if img.ps else DOL_CALLERS[img.g]:
        observed=ee_sort(img,arrays) if img.ps else run_sort(img,caller,arrays)
        meta['sorts'].append(dict(
            caller=caller,first_instruction=caller-20,return_pc=caller+(8 if img.ps else 4),
            permutation_checked=True,ordering_checked=True,engine='EE integer subset' if img.ps else 'Unicorn PPC32',
            array_lengths=list(map(len,arrays)),events=[[a,t,n] for (a,t,_),n in sorted(observed.items())]))
        controlled.update({e:h for e,h in observed.items() if e[0] in allowed})
    if img.ps:
        add_ps2(img,meta,static,controlled)
    else:
        add_ppc(img,meta,static,controlled)
    brief={}
    for label,rows in [('static',static),('controlled',controlled)]:
        name=img.g+'.json'
        manifest=check_manifest(img,allowed,rows)
        write(out/label,name,manifest)
        sites={a for a,t,k in rows}
        brief[label]=dict(sites=len(sites),pairs=len(rows),cases=sum(rows.values()),kinds=dict(collections.Counter(k for _,_,k in rows)))
    write(out/'evidence',img.g+'.json',meta)
    covered={a for a,t,k in set(static)|set(controlled)}
    brief.update(initial=len(allowed),covered=len(covered),unresolved_sites=[hex(a) for a in sorted(allowed-covered)])
    return brief

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('fixtures','checks','out'):
        p.add_argument(arg,type=Path)
    args=p.parse_args()
    check=json.loads(args.checks.read_text())
    stats={}
    for g in ('gamecube','wii','ps2'):
        path='ps2/source/demos/bin/dungeon_game.elf' if g=='ps2' else 'ppc/'+g+'.dol'
        i=Guest(g,(args.fixtures/path).read_bytes())
        stats[g]=run(i,check[g],args.out)
        print(g,stats[g]['covered'],stats[g]['controlled'],stats[g]['static'])
    write(args.out,'summary.json',stats)

if __name__=='__main__':
    main()
