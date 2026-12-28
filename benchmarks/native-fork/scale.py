"""Linux native sweep scaling. One pinned process at a time, checks outside timing."""
import argparse, json, os, time
from pathlib import Path
from compare_native import digest,validate_inputs,version_info
import isolated

def record(path,obj):
    with path.open('a') as f:
        print(json.dumps(obj),file=f)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary',type=Path)
    parser.add_argument('inputs',type=Path)
    parser.add_argument('reference',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--workers',type=int,nargs='+',default=[4,2,1])
    parser.add_argument('--reverse',action='store_true')
    args=parser.parse_args()
    os.umask(0o077)
    for k in list(os.environ):
        if k.startswith('ZWORD_'):del os.environ[k]
    topology=isolated.topology()
    order=topology[1:]+topology[:1]
    cpus=[g[i]for i in range(max(map(len,order)))for g in order if i<len(g)]
    binary=args.binary.resolve(strict=True)
    items=validate_inputs(args.inputs)
    expected={item['label']:item for item in map(json.loads,args.reference.read_text().splitlines())}
    results=args.output
    results.mkdir(exist_ok=True)
    env=dict(topology=topology,cpus=cpus,build=version_info(binary),reference=digest(args.reference),
             inputs=digest(args.inputs),workers=args.workers,reverse=args.reverse,
             model=next(s.split(':',1)[1].strip()for s in Path('/proc/cpuinfo').read_text().splitlines() if s.startswith('model name')),
             quota=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
             harness={p.name:digest(p) for p in Path(__file__).parent.glob('*.py') if p.stem in ('scale','isolated','replay','trace_native','compare_native')})
    config=results/'env.json'
    if config.exists():
        assert json.loads(config.read_text())==env
    else:config.write_text(json.dumps(env,indent=2))
    log=results/'runs.jsonl'
    seen=set()
    if log.exists():
        for row in map(json.loads,log.read_text().splitlines()):
            assert row['output']==expected[row['label']]['output']
            seen.add((row['workers'],row['label']))
    for n in args.workers:
        assert 0<n<=len(cpus)
        os.sched_setaffinity(0,cpus[:n])
        assert sorted(os.sched_getaffinity(0))==sorted(cpus[:n])
        for row in (items[::-1] if args.reverse else items):
            key=n,row['label']
            if key in seen:continue
            ref=expected[key[1]]
            assert row['sha256']==ref['sha256'] and row.get('base')==ref['base']
            for _ in range(15):
                a=isolated.ticks()
                start=time.monotonic()
                time.sleep(1)
                dt=time.monotonic()-start
                activity=isolated.load(a,isolated.ticks(),cpus[:n],os.sysconf('SC_CLK_TCK'),dt,0,check_siblings=False)
                ok=activity['eligible'] and activity['other_busy_s']<=activity['tick_margin_s']+0.02*len(cpus)*dt
                record(results/'idle.jsonl',dict(key=key,activity=activity,ok=ok))
                if ok:break
            else:raise RuntimeError('busy guest')
            print('RUN',*key,flush=True)
            r=isolated.trial(binary,row,args.inputs.parent.parent,n,True)
            assert r['output']==ref['output'] and all(m['reported_workers']==n for m in r['measurements'].values())
            record(log,dict(**r,workers=n,cpus=cpus[:n],end=time.time()))
            seen.add(key)
    assert version_info(binary)==env['build'] and len(seen)==len(args.workers)*len(items)
    print('COMPLETE',len(seen),flush=True)
if __name__=='__main__': main()
