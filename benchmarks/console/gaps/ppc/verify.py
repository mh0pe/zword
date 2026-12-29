"""Validate branch domains and reproduce the PowerPC tests."""
import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def check(condition, detail):
    if not condition:
        raise ValueError(detail)


def read(path):
    return json.loads(path.read_bytes())


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('closure','fixtures','out'):
        p.add_argument(k,type=Path)
    args=p.parse_args()
    sys.path.insert(0,str(args.closure/'ppc_ee'))
    from recover import Guest
    with (args.closure/'sites.csv').open() as f:
        rows=list(csv.DictReader(f))
    evidence=read(args.out/'evidence.json')
    rfi=read(args.out/'rfi.json')
    for g in ('gamecube','wii'):
        i=Guest(g,(args.fixtures/'ppc'/(g+'.dol')).read_bytes())
        prior=read(args.closure/'ppc_ee/controlled'/(g+'.json'))
        data=read(args.out/(g+'.json'))
        check(prior['sha256']==data['sha256']==i.sha,'DOL hash')
        check(data['platform']==g and data['version']==1,'wrong platform')
        old={v['site'] for v in prior['edges']}
        allowed={int(v['site'],0) for v in rows if v['platform']==g and v['initial_status']!='previous'}-old
        rec=evidence[g]
        def triple(e):
            return (e['site'],e['target'],e['kind'])
        events={triple(v) for v in rec['events']}
        check(events=={triple(v) for v in data['edges']} and len(events)==len(data['edges']),'manifest')
        for pc,t,k in events:
            check(pc in allowed and i.code(pc) and i.code(t),'domain')
            check(i.word(pc)==dict(jump=0x4e800420,call=0x4e800421)[k],'branch type')
        sites={a for a,t,k in events}
        check(sites.isdisjoint(v['site'] for v in rec['excluded']),'external target in text')
        check([int(s,0) for s in rec['residual']]==sorted(allowed-sites),'residual list')
        x=rfi[g]
        check(x['site'] not in sites and x['site'] in allowed and x['sha256']==i.sha,'RFI separation')
        check(i.word(x['site'])==0x4c000064 and x['srr0_input']==x['physical_pc'],'SRR0')
        check(x['msr_after']==x['srr1_input'] and x['msr_after']&0x30==0,'SRR1')
        check(not i.code(x['physical_pc']) and i.code(x['dol_alias']) and
              (x['physical_pc']|0x80000000)==x['dol_alias'],'mode transition')
        for ins in x['instructions']:
            check(i.word(ins['pc'])==int(ins['word'],16),'opcode')
        check(i.word(x['dol_alias'])==int(x['next_word'],16),'next opcode')
        print(g,len(sites),'sites',len(events),'pairs',len(rec['events']),'controlled cases')
    with tempfile.TemporaryDirectory() as root:
        for name in ['ppc.py','rfi.py']:
            script=Path(__file__).with_name(name)
            subprocess.run([sys.executable,'-B',script,args.closure,args.fixtures,root],check=True)
        for name in ['gamecube.json','wii.json','evidence.json','rfi.json']:
            check((Path(root)/name).read_bytes()==(args.out/name).read_bytes(),name+' changed')
    print('PowerPC observations verified and reproduced')


if __name__=='__main__':
    main()
