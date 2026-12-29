#!/usr/bin/env python3
"""Sample candidate starts independently of the decoder. Static coverage only."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from collections import Counter
import argparse, hashlib, json, os, struct, subprocess, tempfile
import capstone as cs


def candidates(kind, path):
    data=path.read_bytes()
    result=set()
    if kind=='ps2':
        # Only defined functions with nonzero size in the supplied executable.
        listing=subprocess.check_output(['readelf','-Ws',path],text=True)
        for line in listing.splitlines():
            f=line.split()
            if len(f)>=8 and f[3]=='FUNC' and f[6].isdecimal() and int(f[2],0)>0:
                result.add(int(f[1],16))
        return 'sized ELF function symbols', result
    if kind=='xbox':
        word=lambda a:struct.unpack_from('<I',data,a)[0]
        base=word(0x104)
        sections=[]
        for i in range(word(0x11c)):
            off=word(0x120)-base+56*i
            flags,va,vs,raw,size=struct.unpack_from('<5I',data,off)
            if flags & 4:
                sections.append((va,data[raw:raw+min(size,vs)]))
        decoder=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32)
        decoder.skipdata=True
        for addr,buf in sections:
            for pc,size,mnemonic,operand in decoder.disasm_lite(buf,addr):
                if mnemonic=='call' and operand.startswith('0x'):
                    result.add(int(operand,16))
        method='Capstone linear decode, direct in-text call targets'
    else:
        sections=[]
        for i in range(7):
            off,addr,n=[struct.unpack_from('>I',data,start+4*i)[0] for start in (0,0x48,0x90)]
            if n:
                sections.append((addr,data[off:off+n]))
        for addr,buf in sections:
            for j in range(0,len(buf)-3,4):
                w=struct.unpack_from('>I',buf,j)[0]
                if w & 0xfc000003==0x48000001:
                    delta=((w & 0x03fffffc)^0x02000000)-0x02000000
                    if delta!=4:
                        result.add((addr+j+delta)&0xffffffff)
        method='DOL text, relative bl targets excluding bl +4'
    return method,{x for x in result if any(a<=x<a+len(b) for a,b in sections)}


def sample(binary,kind,path,count):
    method,found=candidates(kind,path)
    assert found
    # Lowest deterministic hash ranks, independent of symbol names and output.
    starts=sorted(found,key=lambda a:hashlib.sha256(struct.pack('<I',a)).digest())[:count]
    def check(addr):
        p=subprocess.run([binary,kind,path,hex(addr),'--strict','--limit','512'],text=True,
                         capture_output=True,timeout=20)
        try:
            info=json.loads(p.stderr.splitlines()[0])
        except (ValueError, IndexError):
            raise RuntimeError(p.stderr[:500])
        row={'address':hex(addr),'nodes':info['instruction_nodes']}
        if p.returncode:
            assert not p.stdout
            row['state']='unsupported_entry' if not row['nodes'] else 'partial'
            row['limit']='instruction limit' in info['gaps'].values()
            row['indirect']=bool(info['indirect_sites'])
            row["service"]=bool(info.get("services"))
            row['unmodeled']=any(v!='instruction limit' for v in info['gaps'].values())
            return row
        with tempfile.TemporaryDirectory() as td:
            obj=Path(td)/'routine.o'
            cc=subprocess.run([os.environ.get('CC','cc'),'-x','c','-std=c11','-O0','-ffp-contract=off',
                               '-c','-o',obj,'-'],input=p.stdout,text=True,capture_output=True,timeout=30)
            if cc.returncode==0 and (not obj.is_file() or not obj.stat().st_size):
                raise RuntimeError('compiler exited without an object file')
        row['state']='compile_error' if cc.returncode else 'compiled'
        row['return_seen']=bool(info['abi']['return_sites'])
        if cc.returncode:
            row['diagnostic']=cc.stderr[:300]
        return row
    with ThreadPoolExecutor(max_workers=5) as pool:
        rows=list(pool.map(check,starts))
    counts=dict(Counter(x['state'] for x in rows))
    return dict(platform=kind,sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                method=method,population=len(found),sample=len(starts),counts=counts,
                with_return=sum(x.get('return_seen',False) and x['state']=='compiled' for x in rows),
                rejection_reasons={k:sum(r.get(k,False) for r in rows) for k in ('limit','indirect','service','unmodeled')},
                entries=rows)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('binary',type=Path)
    p.add_argument('fixtures',type=Path)
    p.add_argument('--count',type=int,default=128)
    args=p.parse_args()
    files={'gamecube':'ppc/gamecube.dol','wii':'ppc/wii.dol','ps2':'ps2/source/demos/bin/dungeon_game.elf',
           'xbox':'xbox/neverball-nxdk-v0.2.0-alpha.2.xbe'}
    print(json.dumps({k:sample(args.binary.resolve(),k,args.fixtures/v,args.count) for k,v in files.items()},indent=2))
