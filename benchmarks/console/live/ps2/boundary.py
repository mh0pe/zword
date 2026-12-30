"""Compare all indirect transfers after an equal number of complete EE updates."""
import argparse
import csv
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent

STATE = r"""
extern "C" void counts();
static std::atomic<uint32_t> texture_jumps(0);
extern "C" unsigned ee_at_video(){return texture_jumps.load();}
static void record_pair(uint64_t pair){
    if((pair>>32)==0x12abb4)++texture_jumps;
    std::fprintf(stderr, "transfer %08x %08x %u\n", (unsigned)(pair>>32), (unsigned)pair, pad_tick);
}
static std::atomic<bool> sealed(false);
extern "C" int ee_ready(){return sealed.load();}
"""
HOOK = r"""
    if(pc==0x125278) {
        if(monitor_counts[pc] == 778 && monitor_counts[0x122b50]==779){
            std::fprintf(stderr, "seal updates=779\n");
            counts();
            sealed.store(true);
        }
    }
"""
DRAIN = r"""
    extern int ee_ready(void);
    extern unsigned ee_at_video(void);
    printf("at_video=%u\n",ee_at_video());
    unsigned extra=0;
    while(!ee_ready() && extra<3){
       ++extra;
       retro_run();
    }
    printf("extra=%u videos=%u\n",extra,videos);
    if(!ee_ready())return 9;
    retro_unload_game();retro_deinit();return 0;
"""

def compile_host(console, module, observe, replay, guards, cold_sites=None):
    ee = replay.EE
    repl = observe.replace_one
    with tempfile.TemporaryDirectory() as d:
        replay.EE = Path(d)
        for name in ('ee_instrument.inc','ee_runner.c','ee_logger.inc'):
            src = (ee/name).read_text()
            if name == 'ee_runner.c':
                src = repl(src, 'retro_unload_game();retro_deinit();extern void counts(void);counts();return 0;', DRAIN)
            if name == 'ee_logger.inc':
                src = repl(src, 'if(++observed[k]==1)',
                           'if(!sealed.load())record_pair(k); if(++observed[k]==1)')
                src = repl(src, 'if(!(update++%10)', 'if(!sealed.load() && (!(update++%10)')
                src = repl(src, 'update<750)) fprintf', 'update<750))) fprintf')
            (replay.EE/name).write_text(src)
        observe.HOOKS = STATE + repl(observe.HOOKS, 'switch(pc){', HOOK+'switch(pc){')
        bridge = Path("next/ps2/bridge.inc")
        (replay.EE/bridge).parent.mkdir(parents=True)
        host = (console/bridge).read_text()
        if cold_sites:
            import coldboot
            host = coldboot.prepare(host,replay,repl,cold_sites)
        (replay.EE/bridge).write_text(repl(host, "++zedges[pending_edge];",
                    "if(!sealed.load())record_pair(pending_edge); ++zedges[pending_edge];"))
        observe.build(module, replay.EE, replay, guards)
        replay.EE = ee


def verify(console, elf, module, observe, replay, compare, guards, modes, cold_sites=None):
    from collections import Counter
    report = {}
    if cold_sites:
        import coldboot
        report["cold_boot"] = {}
        report["build"] = coldboot.linked_module(module)
    for mode in modes:
        tracks = []
        samples = {}
        for engine in ('c', 'play'):
            folder = Path(engine+'-'+mode)
            lines = (folder/'events.log').read_text().splitlines()
            if lines.count('seal updates=779') != 1:
                raise RuntimeError('missing boundary')
            extra, = [row for row in lines if row.startswith('extra=')]
            limit, = [int(row[9:]) for row in lines if row.startswith('at_video=')]
            samples[engine] = dict(draws_at_frontend=limit, extra_retro_runs=int(extra.split()[0][6:]))
            records = [row.split()[1:] for row in lines if row.startswith('transfer ')]
            sample = compare.Run(folder,elf.read_bytes(),engine=='c')
            if cold_sites and engine=='c':
                report["cold_boot"][mode] = coldboot.check(folder,elf,sample,cold_sites)
            if cold_sites and engine=='play':
                report["cold_boot"][mode].update(coldboot.frames(mode,sample.seconds))
            if Counter((int(a,16),int(b,16)) for a,b,update in records) != sample.all:
                raise RuntimeError('ordered trace inconsistent')
            track = [' '.join(item) for item in records]
            tracks.append(track)
            print(mode, engine, len(track), extra, file=sys.stderr)
        if tracks[0] != tracks[1]:
            bad = next((j for j,(a,b) in enumerate(zip(*tracks)) if a!=b), min(map(len, tracks)))
            raise RuntimeError(('ordered trace mismatch', mode, bad,
                                 [t[max(0,bad-2):bad+3] for t in tracks]))
        report[mode] = dict(transfers=len(tracks[0]), timing=samples,
                            sequence=hashlib.sha256('\n'.join(tracks[0]).encode()).hexdigest())
    if len(modes)==2:
        kwargs = dict(extra_ranges=(coldboot.TEXT,)) if cold_sites else {}
        result = observe.check_runs(console,module,elf,replay,compare,guards,**kwargs)
        if cold_sites and result['guest_so_sha256'] != report['build']['guest']:
            raise RuntimeError('guest module changed during verification')
        for mode in modes:
            if cold_sites:
                measured = result[mode]['observations']
                report["cold_boot"][mode].update(
                    player={s['update']:[s['x'],s['y'],s['z'],s['animation'],s['attacking']]
                            for s in result[mode]['selected_player']},
                    memory_image_loads=measured['0x102610'],
                    empty_slot_checks=measured['0x125140']+measured['0x122b50'],
                    decoder_guard_hits={hex(pc):measured.get(hex(pc),0) for pc in sorted(guards)})
            if result[mode]['differing_counts']:
                raise RuntimeError('event counts diverged')
            report[mode].update(draw_texture_transfers=sum(row.startswith('0012abb4 0012adac ')
                                    for row in (Path("play-"+mode)/'events.log').read_text().split('transfer ')),
                                samples=result[mode]['player_samples'],
                                samples_sha=result[mode]['generated_sha256'],
                                frames={str(n):x['play']['sha256'] for n,x in result[mode]['frames'].items()},
                                generated=result[mode]['transfers']['generated'],
                                pairs=result[mode]['pairs'])
        report.update(sha256=result['elf_sha256'], module=result['guest_so_sha256'],
                      updates=779, callbacks=result['gap_sites']['hit'])
    print(json.dumps(report, indent=2, sort_keys=True))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('elf',type=Path)
    p.add_argument('module',type=Path)
    p.add_argument('--console',type=Path,default=HERE.parents[1])
    p.add_argument('--jobs',type=int,choices=[1,2],default=1)
    p.add_argument('--cold-boot',action='store_true',help='Run every ELF text block in generated C')
    p.add_argument('--check-only',action='store_true')
    p.add_argument('--reuse-build',action='store_true')
    p.add_argument('--modes', nargs='+', choices=('attack','idle'),default=['attack','idle'])
    opts = p.parse_args()
    console, elf, module = (v.resolve() for v in (opts.console,opts.elf,opts.module))
    sys.path[:0] = [str(console/'bindings/ps2'),str(console/'next/ps2')]
    import observe
    import compare
    import replay
    replay.verify_inputs(elf)
    base = console/'gaps/ps2'
    data = json.loads((base/'evidence.json').read_text())
    with (base/'sites.csv').open() as f:
        rows = list(csv.DictReader(f))
        guards = {int(row['guard'],16):int(data['instructions'][row['guard']][:8],16)>>21&31
                  for row in rows if row['classification']=='memory_reader_disabled'}
    cold_sites = {int(r['site'],16) for r in rows} if opts.cold_boot else None
    if cold_sites is not None and (len(cold_sites)!=48 or sorted(opts.modes)!=['attack','idle']):
        raise ValueError('cold boot requires all callback sites and both runs')
    if len(guards)!=43:
        raise ValueError('decoder guard set')
    before = None
    if not opts.check_only:
        if not opts.reuse_build:
            compile_host(console,module,observe,replay,{**guards,0x125278:0},cold_sites)
        if cold_sites:
            import coldboot
            before = coldboot.linked_module(module)
        with ThreadPoolExecutor(opts.jobs) as workers:
            tasks = [workers.submit(replay.run,elf,mode,use,timeout=1200 if cold_sites else 420)
                     for use in (True,False) for mode in opts.modes]
            for task in tasks:
                task.result()
    if before and before != coldboot.linked_module(module):
        raise RuntimeError('cold boot inputs changed during replay')
    verify(console,elf,module,observe,replay,compare,guards,opts.modes,cold_sites)


if __name__=='__main__':
    main()
