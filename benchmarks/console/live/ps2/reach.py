"""Evaluate per-site reachability in the pinned release's recorded EE graph.

The assumptions are explicit. Calls can return. For indirect destinations
we explore the recorded edges, then the union with candidate destinations. Delay slots are part of their branch.
The guarded walk constrains only branches verified in the decoder/SDK audit.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import re
import sys

HERE = Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise ValueError(message)


def assess(console, elf, module):
    sys.path.insert(0, str(console/'bindings/ps2'))
    from audit import direct, rs, ELF_SHA
    raw = elf.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==ELF_SHA, 'release')
    entry, = struct.unpack_from('<I', raw, 24)
    graph = json.loads((module.parent/'ps2.graph').read_bytes())
    code = (module/'nodes.bin').read_bytes()
    nodes = {pc for pc, in struct.iter_unpack('<I',code)}
    require(len(nodes)==46141 and len(code)==4*len(nodes) and not graph['gaps'], 'graph')
    with (console/'gaps/ps2/sites.csv').open() as stream:
        rows = list(csv.DictReader(stream))
    bypass = {int(r['guard'],16):int(r['observed_successor'],16) for r in rows if r['guard']}
    targets = {int(pc):set(dst) for pc,dst in graph['runtime_bindings'].items()}
    candidates = {int(pc):set(dst) for pc,dst in graph['guarded_targets'].items()}
    require(all(targets[k] <= candidates[k] for k in targets), 'candidate graph lost runtime edges')
    require(set(candidates)==set(targets), 'new candidate site needs review')
    # Recover the checks enforced in emitted C. A mismatching branch faults,
    # so its other successor cannot continue in the generated graph.
    constant = {}
    fixed = {}
    seen_cases = set()
    for part in module.glob('zpart*.c'):
        for case in part.read_text().split('case ')[1:]:
            pc = int(case.split('u:',1)[0])
            require(pc not in seen_cases, 'duplicate generated case')
            seen_cases.add(pc)
            arm = re.search(r'if\(!!\(ztake\)!=([01])\)return s->fault=3;',case)
            if arm:
                constant[pc] = bool(int(arm[1]))
            edge = re.search(r'if\(zdst!=(\d+)u\)return s->fault=3;',case)
            if edge:
                fixed[pc] = int(edge[1])
    require(seen_cases==nodes, 'compiled PCs')
    require({int(k):v for k,v in graph['constant_branches'].items()}==constant, 'branches')
    require({int(k):v for k,v in graph['fixed_targets'].items()}==fixed, 'fixed targets')
    open_sites = {int(row['site'],16) for row in rows}
    require(len(targets)==93 and sum(map(len,targets.values()))==167, 'bindings')
    require(len(open_sites)==48 and len(bypass)==46 and
            set(graph['indirect_sites'])-targets.keys()==open_sites, 'review')
    require(all(dest in nodes for values in candidates.values() for dest in values), 'uncompiled target')

    def successors(pc, edges):
        w, = struct.unpack_from('<I',raw,pc-0x100000+0x1000)
        op = w>>26
        target = direct(pc,w)
        if op==2:
            return {target}
        if op==3:
            return {target,pc+8}
        if not op and (w&63) in (8,9):
            if w&63==8 and rs(w)==31:
                return set()
            require(pc in targets or pc in fixed or pc in open_sites, f'unlisted transfer at {pc:#x}')
            dest = {fixed[pc]} if pc in fixed else edges.get(pc,set())
            return dest | ({pc+8} if w&63==9 and (w>>11)&31 else set())
        if not op and w&63==13:
            return set()
        if target is not None:
            if pc in constant:
                return {target if constant[pc] else pc+8}
            return {target,pc+8}
        return {pc+4}

    def walk(seeds, constraints, edges=targets):
        seen, pending = set(), list(seeds)
        while pending:
            pc = pending.pop()
            if pc in seen:
                continue
            require(pc in nodes, f'missing node {pc:#x}')
            seen.add(pc)
            choices = successors(pc,edges)
            if pc in constraints:
                require(constraints[pc] in choices, f'bad bypass at {pc:#x}')
                choices = {constraints[pc]}
            pending.extend(choices-seen)
        return seen

    roots = {int(r['entry'],16) for r in rows if r['guard']}
    callers = {int(r['site'],16) for r in rows if not r['guard']}
    apis = {int(r['entry'],16) for r in rows if not r['guard']}
    loose = walk({entry}, {})
    guarded = walk({entry}, bypass)
    extended = walk(roots|{entry}, bypass)
    enabled = walk(roots|{entry}, {})
    public = walk(roots|apis|{entry}, {})
    candidate_release = walk({entry},bypass,candidates)
    candidate_extended = walk(roots|{entry},bypass,candidates)
    require(guarded <= candidate_release and extended <= candidate_extended, 'candidate reachability')
    require(not (candidate_extended & open_sites), 'candidate exposes new path')
    require(open_sites & public == open_sites and len(apis)==2, 'public API control')
    require(guarded <= loose and extended <= enabled, 'inconsistent reachability')
    require(not (open_sites & extended), 'unexpected callback under guard constraints')
    require(open_sites & enabled == open_sites-callers, 'guard-free control')
    require({0x125140,0x122b50,0x123000,0x11fb24} <= guarded, 'lost gameplay path')
    return dict(sha256=ELF_SHA, entry=hex(entry), nodes_sha256=hashlib.sha256(code).hexdigest(),
                graph_sha256=hashlib.sha256((module.parent/'ps2.graph').read_bytes()).hexdigest(),
                constant_branches=len(constant), fixed_targets=len(fixed),
                candidate_pairs=sum(map(len,candidates.values())),
                runtime_pairs=sum(map(len,targets.values())), constrained_branches=len(bypass),
                extra_roots=[hex(pc) for pc in sorted(roots)], caller_roots=sorted(map(hex,apis)),
                walks={name:dict(nodes=len(seen), callback_sites=sorted(map(hex,seen&open_sites)),
                                 bound_sites=len(seen&targets.keys()), guards=len(seen&bypass.keys()))
                       for name,seen in (('release',loose),('release_guarded',guarded),
                                         ('extended',enabled),('extended_guarded',extended),
                                         ('public',public),('candidate_guarded',candidate_release),
                                         ('candidate_extended_guarded',candidate_extended))})


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf',type=Path)
    parser.add_argument('module',type=Path)
    parser.add_argument('--console',type=Path,default=HERE.parents[1])
    args=parser.parse_args()
    print(json.dumps(assess(args.console,args.elf,args.module),indent=2,sort_keys=True))
