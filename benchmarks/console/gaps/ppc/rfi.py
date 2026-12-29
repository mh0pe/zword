"""Check the original mode switch with physical DOL text aliases."""
import argparse
import json
import sys
from pathlib import Path
import unicorn as u
from unicorn import ppc_const as r


def record(img,site,caller):
    m=img.mapped()
    m.mem_map(0,0x100000,u.UC_PROT_ALL)
    for a,b in img.text:
        m.mem_write(a&0x3fffffff,img.raw(a,b-a))
    m.mem_protect(0,0x100000,u.UC_PROT_READ|u.UC_PROT_EXEC)
    data=dict(site=site,kind='jump',caller=caller,sha256=img.sha,platform=img.g)
    ins=[]
    def visit(cpu,pc,size,opaque):
        ins.append(pc)
        if pc==site-16:data['srr0_input']=cpu.reg_read(r.UC_PPC_REG_3)
        if pc==site-4:data['srr1_input']=cpu.reg_read(r.UC_PPC_REG_3)
        if pc==site:data['msr_before']=cpu.reg_read(r.UC_PPC_REG_MSR)
        if len(ins)>1 and ins[-2]==site:
            data.update(target=pc,physical_pc=pc,dol_alias=pc|0x80000000,
                        msr_after=cpu.reg_read(r.UC_PPC_REG_MSR))
            cpu.emu_stop()
    m.hook_add(u.UC_HOOK_CODE,visit)
    m.emu_start(caller-8,0,count=20)
    a=data['dol_alias']
    if (img.word(site)!=0x4c000064 or not img.code(a) or data['physical_pc']!=data['srr0_input']
        or data['msr_after']&0x30 or data['msr_after']!=data['srr1_input']
        or bytes(m.mem_read(data['physical_pc'],4))!=img.raw(a)):
        raise ValueError('bad mode transition')
    data['instructions']=[dict(pc=pc,word=f'{img.word(pc):08x}') for pc in ins[:-1]]
    data['next_word']=f'{img.word(a):08x}'
    return data


def main():
    arg=argparse.ArgumentParser()
    for name in ('closure','fixtures','out'):
        arg.add_argument(name,type=Path)
    args=arg.parse_args()
    sys.path.insert(0,str(args.closure/'ppc_ee'))
    from recover import Guest
    results={}
    for g,site,caller in (('gamecube',0x8000a42c,0x8000a804),('wii',0x8000c92c,0x8000cd70)):
        guest=Guest(g,(args.fixtures/'ppc'/(g+'.dol')).read_bytes())
        pinned=json.loads((args.closure/'ppc_ee/controlled'/(g+'.json')).read_bytes())
        if guest.sha!=pinned['sha256']:raise ValueError('image mismatch')
        results[g]=record(guest,site,caller)
        print(g,hex(site),hex(results[g]['target']),hex(results[g]['msr_after']))
    args.out.mkdir(exist_ok=True,parents=True)
    (args.out/'rfi.json').write_text(json.dumps(results,indent=2,sort_keys=True)+'\n')


if __name__=='__main__':
    main()
