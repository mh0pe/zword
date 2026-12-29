"""Independently audit the branch evidence, then rerun the controlled harness."""
from pathlib import Path
import argparse
import collections
import json
import subprocess
import sys
import tempfile
from recover import Guest


def load(path):
    return json.loads(path.read_text())


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def audit(fixtures, checks, here):
    summary=load(here/'summary.json')
    for g in ('gamecube','wii','ps2'):
        f='ps2/source/demos/bin/dungeon_game.elf' if g=='ps2' else 'ppc/'+g+'.dol'
        i=Guest(g,(fixtures/f).read_bytes())
        unobserved={int(v,0) for v in checks[g]['unobserved_sites']}
        data=load(here/'evidence'/(g+'.json'))
        require(i.sha==checks[g]['guest_sha256'],g+' wrong image')
        static=collections.Counter()
        for tb in data['tables']:
            for slot,target in enumerate(tb['targets']):
                word=i.word(tb['table']+4*slot)
                if not i.ps:
                    word=(word+tb['table'])&0xffffffff
                require(word==target and i.code(word),'invalid table entry')
                static[tb['site'],target,'jump']+=1
        for rec in data.get('ppc_slices',[])+data.get('ps2_slices',[]):
            if rec.get('slot') is not None:
                require(i.word(rec['slot'])==rec['target'],'wrong PS2 slot')
            if rec.get('source',{}).get('type')=='DISC_INTERFACE':
                require(i.word(rec['source']['descriptor']+rec['offset'])==rec['target'],'wrong device slot')
            static[rec['site'],rec['target'],rec['kind']]+=1
        controlled=static.copy()
        for sort in data['sorts']:
            for pc,t,n in sort['events']:
                if pc in unobserved:
                    controlled[pc,t,'call']+=n
        for name,expected in [('controlled',controlled),('static',static)]:
            d=load(here/name/(g+'.json'))
            require((d['platform'],d['sha256'],d['version'])==(g,i.sha,1),'wrong metadata')
            rows={(v['site'],v['target'],v['kind']) for v in d['edges']}
            require(len(rows)==len(d['edges']) and rows==expected.keys(),'manifest mismatch')
            for pc,t,k in rows:
                require(pc in unobserved and i.code(pc) and i.code(t),'outside address domain')
                w=i.word(pc)
                if i.ps:
                    require(w&0xfc1fffff=={'call':0xf809,'jump':8}[k],'bad PS2 branch')
                else:
                    require(w=={'call':0x4e800421,'jump':0x4e800420}[k],'bad PPC branch')
            stats=summary[g][name]
            sites={a for a,t,k in rows}
            require([len(sites),len(rows),sum(expected.values())]==[stats[s] for s in ('sites','pairs','cases')],'wrong totals')
            if name=='controlled':
                require(sorted(unobserved-sites)==[int(a,0) for a in summary[g]['unresolved_sites']],'residual mismatch')
            print(g,name,len(sites),len(rows),sum(expected.values()))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('fixtures',type=Path)
    p.add_argument('checks',type=Path)
    p.add_argument('out',type=Path)
    args=p.parse_args()
    audit(args.fixtures,load(args.checks),args.out)
    with tempfile.TemporaryDirectory() as temp:
        subprocess.run([sys.executable,Path(__file__).with_name('recover.py'),args.fixtures,args.checks,temp],check=True)
        outputs=list(Path(temp).rglob('*.json'))
        require(len(outputs)==10,'missing outputs')
        for path in outputs:
            require(path.read_bytes()==(args.out/path.relative_to(temp)).read_bytes(),'non-deterministic '+path.name)
    print('all evidence and manifests reproduced')


if __name__=='__main__':
    main()
