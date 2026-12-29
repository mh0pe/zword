"""Additional controlled PowerPC target tests. See README.md for limitations."""
import argparse
import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import ppc_const as p


def require(test, detail):
    if not test:
        raise ValueError(detail)


def run_guest(image, sites):
    """Dispatch only from real code-loaded values, preserving source instructions."""
    m=image.mapped()
    gc=image.g=='gamecube'
    pc_reg=p.UC_PPC_REG_PC
    sp=0x17e0000
    ctx=0x1610000
    stream=ctx+0x2000
    events=[]
    stop=None
    last=None
    def observe(machine,pc,size,context):
        nonlocal last
        last=pc
        if pc==stop:
            machine.emu_stop()
    m.hook_add(uc.UC_HOOK_CODE,observe)

    def run(start,end,budget=2048):
        nonlocal stop,last
        stop=end
        last=None
        m.emu_start(start,0,count=budget)
        require(last==end,f'expected {end:x} after {start:x}, got {last}')
    def one(a):
        run(a,a+4,3)
    def load(addr):
        return struct.unpack('>I',bytes(m.mem_read(addr,4)))[0]
    def put(r,v):
        m.reg_write(p.UC_PPC_REG_0+r,v)
    def read(r):
        return m.reg_read(p.UC_PPC_REG_0+r)
    def branch(pc,proof,reg,expected):
        op=image.word(pc)
        require(op in (0x4e800420,0x4e800421) and pc in sites,hex(pc))
        mt=next(a for a in range(pc-4,pc-120,-4) if image.word(a)==(0x7c0903a6|(reg<<21)))
        require(read(reg)==expected and image.code(expected),f'invalid register at {pc:x}')
        one(mt)
        target=m.reg_read(p.UC_PPC_REG_CTR)
        require(target==expected,'wrong CTR')
        run(pc,target,3)
        if op&1:
            require(m.reg_read(p.UC_PPC_REG_LR)==pc+4,'wrong link')
        events.append(dict(site=pc,target=target,kind='call' if op&1 else 'jump',mtctr=mt,source=proof))
    def dispatch(pc,address,offset,origin,load_pc=None):
        la=load_pc if load_pc is not None else int(sites[pc]['load_pc'],0)
        op=image.word(la)
        require(op>>26==32 and op&65535==offset,f'load shape {pc:x} at {la:x}')
        put((op>>16)&31,address)
        one(la)
        branch(pc,dict(**origin,slot=offset,load=la),(op>>21)&31,load(address+offset))

    # Run newlib's reentrancy setup block, including its call to memset.
    init=0x80062300 if gc else 0x8007dc0c
    put(1,sp)
    put(29,ctx)
    put(31,0)
    m.mem_write(ctx+4,image.pack(stream))
    run(init,init+0xa8)
    require(load(stream+0x1c)==stream and all(image.code(load(stream+j)) for j in (32,36,40,44)), 'bad stream')
    std=dict(type='stdio',initializer=init,stop=init+0xa8)
    for address,field in ((0x80061ba4,60),(0x80061c2c,44),(0x80061e24,40),(0x80061e84,40),
                           (0x80061f8c,36),(0x800632d0,40),(0x80063378,40),(0x800634e4,40),
                           (0x80063804,40),(0x80067d90,60),(0x80067ec4,32),(0x8007550c,36),
                           (0x8007581c,36),(0x800758d8,36)):
        delta=0 if gc else 0x1b90c if address<0x80065000 else 0x1ba4c if address<0x80070000 else 0x1c098
        site=address+delta
        if site not in sites:
            continue
        explicit={0x80061e84:0x80061e3c,0x8007550c:0x800754d4}.get(address)
        if 0x800632d0<=address<=0x80063804:
            explicit=0x80063210
        dispatch(site,ctx if field==60 else stream,field,std,explicit+delta if explicit else None)

    # The FAT mount code copies the template with its actual guest memcpy.
    mount=0x800103b4 if gc else 0x80012a54
    dest=ctx+0x5000
    put(31,dest)
    run(mount,mount+12)
    template=read(4)
    n=read(5)
    require(n==0x70 and image.raw(image.word(template),4)==b'fat\0','unexpected mount')
    run(mount+12,mount+20,4096)
    require(bytes(m.mem_read(dest,n))==image.raw(template,n),'device table copy')
    devices=[(dest,'fat',template)]
    if not gc:
        table=0x8041f59c
        require(image.raw(image.word(table),3)==b'es\0','es table')
        devices.append((table,'es',table))
    calls=([0x8006140c,0x80061540,0x800616cc,0x800618b4,0x8007c708,0x8007c7f0,
            0x8007c8f0,0x8007c9d0,0x8007cae4,0x8007cbc0] if gc else
           [0x8007cfd8,0x8007d1c0,0x80098154,0x80098254,0x80098448,0x80098524])
    for obj,name,src in devices:
        origin=dict(type='devoptab',name=name,template=src)
        if name=='fat':
            origin.update(initializer=mount,stop=mount+20)
        for pc in calls:
            offset=int(sites[pc]['offset'])
            if load(obj+offset):
                dispatch(pc,obj,offset,origin)

    if gc:
        dispatch(0x80061790,dest,0x3c,dict(type='devoptab',name='fat',template=template,initializer=mount,stop=mount+20),0x80061748)

    # Format parser jumps. Exercise every in-range byte at the real bounds check.
    for pc,first,n in ((0x80071e34 if gc else 0x8008decc,65,38),
                       (0x800793e8 if gc else 0x8009524c,43,78)):
        require(image.word(pc-4)==0x7d2903a6 or image.word(pc-4)==0x7d4903a6,'wrong CTR')
        for j in range(n):
            if n==38:
                start=pc-36
                put(15,j+first)
                run(start,pc)
                base=read(8)
            else:
                start=pc-64
                put(21,ctx+0x4000)
                m.mem_write(ctx+0x4000,image.pack(ctx+0x4100))
                m.mem_write(ctx+0x4100,bytes([j+first]))
                run(start,pc)
                base=read(10)
            target=(base+image.word(base+4*j))&0xffffffff
            require(m.reg_read(p.UC_PPC_REG_CTR)==target and image.code(target),'format table mismatch')
            run(pc,target,3)
            events.append(dict(site=pc,target=target,kind='jump',source=dict(type='format-byte',byte=first+j,
                               start=start,table=base,index=j)))

    # Xiph mapping, floor and residue tables. Table counts follow the
    # original unpacker bounds (mapping type zero, floors 0..1, residues 0..2).
    for orig,count in ((0x800341d0,1),(0x80034424,1),(0x80034bd0,1),
                       (0x80034e64,1),(0x80034ebc,2),(0x80034f14,3),
                       (0x800352e8,2),(0x8003536c,3),(0x800353e8,1)):
        pc=orig if gc else orig+0x3a1a8
        off=pc-8
        access=pc-16 if orig==0x800341d0 else pc-12
        op=image.word(access)
        direct=orig==0x800353e8
        if direct:
            hi=pc-56
            lo=access
        else:
            ra=(op>>16)&31
            rb=(op>>11)&31
            expected=27 if orig in (0x800352e8,0x8003536c) else ra
            index=ra if orig in (0x800352e8,0x8003536c) else rb
            lo=next(a for a in range(access-4,pc-200,-4)
                    if image.word(a)>>21==(14<<5)|expected)
            upper=(image.word(lo)>>16)&31
            hi=next(a for a in range(lo-4,lo-150,-4)
                    if image.word(a)>>16==(0x3c00|(upper<<5)))
        for idx in range(count):
            one(hi)
            if direct:
                base=(read(27)+(op&65535)-65536)&0xffffffff
            else:
                one(lo)
                base=read(expected)
                put(index,idx*4)
            one(access)
            entry=read((op>>21)&31)
            require(entry==image.word(base+4*idx),'bad codebook table read')
            slot=image.word(off)&65535
            dispatch(pc,entry,slot,dict(type='codec',count=count,index=idx,table=base,hi=hi,lo=lo,read=access),off)

    # The deflate levels 0..9 form a table of 12-byte policy records.
    pc=0x80059150 if gc else 0x8005d97c
    if pc in sites:
        for level in range(10):
            put(9,level)
            run(pc-32,pc-8)
            obj=read(9)
            dispatch(pc,obj,8,dict(type='deflate',level=level,table=obj-12*level,start=pc-32))

    # libvorbisfile's open wrapper copies four callbacks from read-only DOL data.
    off=0 if gc else 0x3a1a8
    ov=0x80033910+off
    first=0x80033748+off
    vf=ctx+0x7000
    put(1,sp)
    put(3,stream)
    put(4,vf)
    put(5,0)
    put(6,0)
    run(ov,first)
    seek=read(29)
    require(m.reg_read(p.UC_PPC_REG_CTR)==seek and image.code(seek),'ov seek target')
    run(first,seek,3)
    if first in sites:
        events.append(dict(site=first,target=seek,kind='call',source=dict(type='ov-open',start=ov)))
    # Independent installation block. No host implementation of the callee.
    install=first+8
    run(install,first+60)
    for orig,slot in [(0x80030e28,0x118),(0x800318f4,0x11c),(0x800330f0,0x120),
                      (0x80033268,0x11c),(0x80033278,0x124)]:
        site=orig+off
        if site in sites:
            dispatch(site,vf,slot,dict(type='ov-file',start=ov,install=install,stop=first+60))

    # Direct guest-supplied actions for _fwalk and _fwalk_reent.
    delta=0 if gc else 0x1b90c
    caller=0x80067f6c if gc else 0x800839b8
    put(1,sp)
    put(3,ctx)
    put(31,stream)
    run(caller-12,0x80063864+delta+28)
    branch(0x800638c0+delta,dict(type='fwalk',caller=caller),27,read(4))
    cleanup=load(ctx+60)
    put(3,ctx)
    run(cleanup,0x80063908+delta+36)
    branch(0x80063970+delta,dict(type='fwalk-reent',caller=cleanup),27,read(4))

    if gc:
        # Original DVD request construction passes a block with a completion routine.
        req=ctx+0xa000
        for start in (0x80021610,0x8002177c,0x800218c4):
            put(3,req)
            put(1,sp)
            run(start,0x8001fd14)
            for site in (0x8001f928,0x8001fc38,0x8001fcd8,0x8001feb8,0x80020998,0x80020a5c,0x80020b84,0x80020e24):
                dispatch(site,req,44,dict(type='dvd-command',start=start,stop=0x8001fd14))
        # The DI interrupt routine takes its callback from the small-data area.
        for store in (0x8001f19c,0x8001fc5c,0x80021518):
            put(13,ctx+0xc000)
            put(1,sp)
            run(store-16,store+4)
            dispatch(0x8001ebe8,ctx+0xc000,0x218,dict(type='DI-completion',store=store))

        # Read callback from the selected DISC_INTERFACE.
        put(1,sp)
        for n in range(4):
            getter=image.word(0x80403320+8*n+4)
            run(getter,getter+8)
            dptr=read(3)
            one(0x800107cc)
            run(0x800107dc,0x80010738)
            target=image.word(dptr+16)
            require(m.reg_read(p.UC_PPC_REG_CTR)==target and image.code(target),'disc read')
            run(0x80010738,target,3)
            events.append(dict(site=0x80010738,target=target,kind='jump',
                               source=dict(type='disc-read',getter=getter,descriptor=dptr,slot=16)))

    # Newlib C locale. Read its default structure address from the image.
    start=0x800650c0 if gc else 0x800809cc
    run(start,start+8)
    default=read(9)
    locale=dict(type='default-locale',init=start,table=default)
    for pc in ([0x8006509c,0x80065194,0x80073514,0x8007999c,0x8007b220] if gc else
               [0x80095800,0x80097084]):
        dispatch(pc,default,int(sites[pc]['offset']),locale)
    for pc in ([0x8006ac30,0x8006e6c8,0x8006e71c,0x8007049c,0x800704f0,0x80078e6c]
               if gc else [0x80086c70,0x8008a760,0x8008a7b4,0x8008c534,0x8008c588,0x80094cd0]):
        dispatch(pc,default,228,locale,pc-32)

    # PNG default write and flush callbacks.
    delta=0 if gc else 0x6d40
    png=ctx+0x10000
    put(31,png)
    put(6,0)
    start=0x8004eb38+delta
    run(start,start+32)
    for pc,slot in ((0x8004eaa8,0x20c),(0x8004ec0c,0x10c)):
        dispatch(pc+delta,png,slot,dict(type='png-default',start=start,stop=start+32))

    # DSP initialization uses an embedded task block. Direct its stores to a
    # standalone instance of the same layout and read the completion field.
    start=0x800305d8 if gc else 0x8006a780
    dsp=ctx+0x14000
    run(start,start+12)
    put(3,dsp)
    put(30,0)
    run(start+16,start+80)
    delta=0 if gc else 0x25898
    for pc in (0x800555c8,0x8005564c,0x800557a4,0x80055810):
        dispatch(pc+delta,dsp,0x30,dict(type='DSP',start=start,store=start+76),0x80055598+delta)

    if not gc:
        put(13,ctx+0x18000)
        for high,low,store in ((0x800457d0,0x800457e0,0x800457f4),
                               (0x80045838,0x80045848,0x80045870),
                               (0x80045a50,0x80045a60,0x80045aa4)):
            for a in (high,low,store):
                one(a)
            dispatch(0x8004569c,ctx+0x18000,0x450,dict(type='small-data',init=[high,low,store]))

    # scanf selects one of the signed or unsigned integer conversion functions.
    scratch=ctx+0x1a000
    delta=0 if gc else 0x1be64
    for start in (0x80079e64+delta,0x8007a154+delta):
        put(31,scratch)
        run(start,start+20)
        dispatch(0x80079468+delta,scratch,0x16c,dict(type='scanf',start=start,stop=start+20))

    # Explicitly retain non-DOL and list-sentinel evidence outside the manifest.
    extra=[]
    for pc in ([0x80007d44,0x800098a0,0x800225b4] if gc else [0x80032334]):
        run(pc-12,pc)
        target=m.reg_read(p.UC_PPC_REG_CTR)
        require(not image.code(target) and target==0x80001800,'not an external stub')
        extra.append(dict(site=pc,start=pc-12,type='non-DOL-loader',target=target))
    setter=0x80022ae8 if gc else 0x800327d0
    pc=0x8002848c if gc else 0x8002c8cc
    put(13,ctx+0x19000)
    run(setter-8,pc+28)
    one(pc-28)
    one(pc-12)
    value=m.reg_read(p.UC_PPC_REG_CTR)
    require(value==0x80001800 and not image.code(value),'bad loader callback')
    extra.append(dict(site=pc,caller=setter,store=pc+24,load=pc-28,type='non-DOL-loader',target=value))

    pc=0x8007d190 if gc else 0x80098af4
    run(pc-36,pc+24)
    require(read(9)==0xffffffff,'unexpected nonempty constructors')
    extra.append(dict(site=pc,type='constructor-end',entry=pc-36,sentinel=read(9),next_pc=pc+24))
    pc=0x8000b6f0 if gc else 0x8000d810
    put(1,sp)
    run(pc-92,pc-68)
    one(pc-60)
    one(pc-56)
    require(read(30)==0,'unexpected destructor count')
    extra.append(dict(site=pc,type='empty-destructor-list',start=pc-92,count=read(30)))
    return events,extra



def save(path,rows):
    path.write_text(json.dumps(rows,sort_keys=True,indent=2)+'\n')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('closure','fixtures','out'):
        p.add_argument(name,type=Path)
    args=p.parse_args()
    sys.path.insert(0,str(args.closure/'ppc_ee'))
    from recover import Guest
    with (args.closure/'sites.csv').open() as f:
        rows=list(csv.DictReader(f))
    args.out.mkdir(exist_ok=True,parents=True)
    details={}
    for g in ('gamecube','wii'):
        donor=json.loads((args.closure/'ppc_ee/controlled'/(g+'.json')).read_bytes())
        guest=Guest(g,(args.fixtures/'ppc'/(g+'.dol')).read_bytes())
        require(guest.sha==donor['sha256'],'image digest mismatch')
        old={x['site'] for x in donor['edges']}
        sites={int(r['site'],0):r for r in rows if r['platform']==g and r['initial_status']!='previous' and int(r['site'],0) not in old}
        ev,excluded=run_guest(guest,sites)
        edges=sorted({(e['site'],e['target'],e['kind']) for e in ev})
        data=dict(platform=g,version=1,sha256=guest.sha,edges=[dict(site=a,target=t,kind=k) for a,t,k in edges])
        save(args.out/(g+'.json'),data)
        covered={a for a,t,k in edges}
        details[g]=dict(events=ev,excluded=excluded,sites=len(covered),pairs=len(edges),start=len(sites),
                        residual=[hex(a) for a in sorted(set(sites)-covered)])
        print(g,len(covered),'sites',len(edges),'pairs')
    save(args.out/'evidence.json',details)


if __name__=='__main__':
    main()
