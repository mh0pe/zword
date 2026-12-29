"""PS2 JPEG callback tests using unmodified R5900 instruction slices.
The recover module in closure/ppc_ee supplies ELF mapping and text bounds.
"""
import argparse
import json
from pathlib import Path
import struct
import sys
from unicorn import mips_const as r


def require(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ('ppc_ee','elf','output'):
        parser.add_argument(arg,type=Path)
    args=parser.parse_args()
    sys.path.insert(0,str(args.ppc_ee))
    from recover import Guest
    i=Guest('ps2',args.elf.read_bytes())
    require(i.sha=='25faee2f98483f7f86d0dd7043e7b506c998728989347c8a38ae8af49c0a1af4','wrong ELF')
    remain={int(p,0) for p in json.loads((args.ppc_ee/'summary.json').read_text())['ps2']['unresolved_sites']}
    machine=i.mapped()
    stack=0x17e0000
    machine.reg_write(r.UC_MIPS_REG_SP,stack)

    import unicorn
    stop=None
    seen=None
    def hook(machine,pc,size,user):
        nonlocal seen
        seen=pc
        if pc==stop:
            machine.emu_stop()
    machine.hook_add(unicorn.UC_HOOK_CODE,hook)
    def run(start,end,budget=100):
        nonlocal seen,stop
        stop=end
        seen=None
        machine.emu_start(start,0,count=budget)
        pc=seen
        require(pc==end,f'{start:x} stopped at {pc:x}, expected {end:x}')

    def word(addr):
        return struct.unpack('<I',bytes(machine.mem_read(addr,4)))[0]

    # stbi_load_from_memory, through its call into stbi__decode_jpeg_header.
    # The original JAL delay slot installs the fifth resampler.
    require(i.word(0x102f94)==0x0c000000|(0x102610>>2),'missing texture caller')
    run(0x102610,0x1035b8)
    jpeg=machine.reg_read(r.UC_MIPS_REG_A0)
    sp=machine.reg_read(r.UC_MIPS_REG_SP)
    require(jpeg==sp+0xc0 and word(jpeg)==sp,'wrong JPEG context')
    require(word(sp+0x10)==word(sp+0x20)==0,'memory IO unexpectedly enables callbacks')
    rows=[]
    def invoke(load,site,base,slot,method,selector=None):
        op=i.word(load)
        register=(op>>16)&31
        branch=i.word(site)
        require(site in remain and op>>26==35 and (op&65535)==slot,'wrong callback load')
        require(branch==0xf809|(register<<21),'jalr consumes a different register')
        machine.reg_write(r.UC_MIPS_REG_0+((op>>21)&31),base)
        run(load,load+4,10)
        target=machine.reg_read(r.UC_MIPS_REG_0+register)
        require(i.code(target) and target==word(base+slot),'load target mismatch')
        run(site,target,10)
        require(machine.reg_read(r.UC_MIPS_REG_RA)==site+8,'bad jalr return')
        rows.append(dict(site=site,target=target,kind='call',load=load,slot=slot,
                         method=method,selector=selector))
    # All three IDCT calls and color conversion use the same JPEG object.
    for load,site in [(0x10a2dc,0x10a2e8),(0x10a540,0x10a54c),(0x10ac14,0x10ac28)]:
        invoke(load,site,jpeg,0x4700,'IDCT')
    invoke(0x1040b4,0x1040c0,jpeg,0x4704,'YCbCr to RGB')

    # Execute the row-kernel address setup and original conditional stores.
    # Feed legal component ratios, without writing a callback address.
    row_stack=0x1700000
    row=row_stack+16
    for h,v in [(1,1),(1,2),(2,1),(2,2),(3,1)]:
        machine.reg_write(r.UC_MIPS_REG_SP,row_stack)
        machine.reg_write(r.UC_MIPS_REG_S7,jpeg)
        run(0x103c80,0x103ca4)
        require(machine.reg_read(r.UC_MIPS_REG_S0)==row,'bad row structure')
        machine.mem_write(row,bytes(12)+struct.pack('<II',h,v)+bytes(12))
        machine.reg_write(r.UC_MIPS_REG_A1,h)
        machine.reg_write(r.UC_MIPS_REG_A0,v)
        machine.reg_write(r.UC_MIPS_REG_T8,1)
        run(0x103d34,0x103d68)
        for load,site in [(0x103e38,0x103e40),(0x103ed4,0x103ee0),(0x103f6c,0x103f74)]:
            invoke(load,site,row,0,'row resampling',[h,v])

    keys={(v['site'],v['target'],v['kind']) for v in rows}
    sites={a for a,b,k in keys}
    require(len(keys)==len(rows)==19 and len(sites)==7,'unexpected kernel coverage')
    checks={'version':1,'platform':'ps2','sha256':i.sha,
            'edges':[dict(site=a,target=b,kind=k) for a,b,k in sorted(keys)]}
    report=dict(caller=0x102f94,initializer=[0x102610,0x1035b8],
                resampler_setup=[0x103c80,0x103ca4],selector=[0x103d34,0x103d68],
                observed=rows,sites=len(sites),pairs=len(keys),
                remaining=[hex(a) for a in sorted(remain-sites)])
    args.output.mkdir(exist_ok=True,parents=True)
    for filename,value in [('ps2.json',checks),('evidence.json',report)]:
        (args.output/filename).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
    print(len(sites),'sites,',len(keys),'pairs,',len(remain-sites),'remaining')


if __name__=='__main__':
    main()
