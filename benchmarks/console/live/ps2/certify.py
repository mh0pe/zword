"""Derive the PS2 release's callback exclusions. No target table is modified.

Proof domain: the recorded EE graph widened to every guarded candidate,
C calling convention, private decoder context and normal SDK registration
semantics. This does not prove arbitrary machine-state or pointer safety.
"""
import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from reach import assess, require

HERE = Path(__file__).resolve().parent
MEM = 0x102610
INFO = 0x102ce0
READERS = {0x102780, 0x102dc0}
SOUND = {0x12ea28, 0x12ea40}
IDENTITY = '03f5f2d8c5a041b42665dfb50957ac3a6ec009da87f89b1f77f2867da9d572e1'


def source_contract(root):
    """Check all selected header bodies after C preprocessing and lowering."""
    from source_mode import check_source
    pinned = check_source(root)
    framework = root/'source/framework'
    unit = (framework/'texture.cpp').read_text().splitlines()
    flags = [line for line in unit[450:462] if line.startswith('#define ')]
    require(len(flags) == 8, 'decoder switches')
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        (folder/'tamtypes.h').write_text(
            '#include <stdint.h>\ntypedef uint16_t u16; typedef int16_t s16;\n'
            'typedef uint32_t u32; typedef int32_t s32;\n')
        c = '\n'.join(flags + ['#include "stb_image.h"', ''])
        subprocess.run(['gcc', '-std=c11', '-S', '-x', 'c', '-I', td,
                        '-I', framework/'third_party', '-fdump-tree-gimple=reader.ir',
                        '-', '-o', '/dev/null'], cwd=td, text=True, input=c, check=True)
        ir = (folder/'reader.ir').read_text()
    parts = re.findall(r'^\S[^\n]*?\b(\w+) \([^\n]*\)\n\{\n(.*?)^\}$',ir,re.M|re.S)
    bodies = dict(parts)
    require(len(parts) == len(bodies) == ir.count('\n{\n'), 'unparsed function')
    constructors = {}
    writes = defaultdict(list)
    for name, body in parts:
        if re.search(r'struct stbi__context \w+;', body):
            require(body.count('struct stbi__context s;') == 1, name)
            calls = re.findall(r'\b(stbi\w+) \(&s\b',body)
            api = re.fullmatch(r'stbi_(load|info)_from_(memory|callbacks)', name)
            require(api and body.count('&s') == 2, 'unexpected context use')
            first = 'stbi__start_' + ('mem' if api[2]=='memory' else 'callbacks')
            second = 'stbi_load_main' if api[1]=='load' else 'stbi__info_main'
            require(calls == [first,second] and 'goto ' not in body, 'initialization order')
            constructors[name] = first
        require(not re.search(r'&\w+(?:->|\.)(?:io|read_from_callbacks)\b',body),
                'address taken of protected field')
        require(not re.search(r'\*s = ',body), 'whole-context assignment')
        for line in body.splitlines():
            if re.search(r'(?:->|\.)(?:io(?:\.\w+)?|read_from_callbacks) = ',line):
                writes[name].append(line.strip())
    require(len(constructors) == 4, 'constructors')
    require(ir.count('stbi__start_callbacks') == ir.count('stbi__start_mem') == 3,
            'another initializer use')
    require(writes == {
        'stbi__start_mem':['s->io.read = 0B;', 's->read_from_callbacks = 0;'],
        'stbi__start_callbacks':['s->io = *c;', 's->read_from_callbacks = 1;'],
        'stbi__refill_buffer':['s->read_from_callbacks = 0;']}, 'reader write set')
    require('goto' not in bodies['stbi__start_mem'], 'conditional memory initialization')
    return dict(manifest=pinned['source_manifest_sha256'], functions=len(parts),
                constructors=constructors, field_writes={k:len(v) for k,v in writes.items()},
                application_root=pinned['references'][0][2])


def traversal(adj, roots, drop=None):
    seen = set()
    pending = list(roots)
    while pending:
        pc = pending.pop()
        if pc not in seen:
            seen.add(pc)
            pending.extend(q for q in adj[pc] if drop != (pc,q))
    return seen


def graph_edges(m, graph, nodes, optional):
    from audit import direct, rs
    edges = defaultdict(set)
    inbound = defaultdict(set)
    for pc in nodes:
        w = m.word(pc)
        op = w >> 26
        dest = direct(pc,w)
        if op == 2:
            choices = {dest}
        elif op == 3:
            choices = {dest,pc+8}
        elif not op and w&63 in (8,9):
            choices = set(graph['guarded_targets'].get(str(pc), []))
            require(choices or pc in optional or (w&63 == 8 and rs(w) == 31), 'unknown jump')
            if w&63 == 9 and (w>>11)&31:
                choices.add(pc+8)
        elif not op and w&63 == 13:
            choices = set()
        elif dest is not None:
            flag = graph['constant_branches'].get(str(pc))
            choices = {dest,pc+8} if flag is None else {dest if flag else pc+8}
        else:
            choices = {pc+4}
        require(choices <= nodes, f'edge beyond graph at {pc:#x}')
        edges[pc] = choices
        for target in choices:
            inbound[target].add(pc)
    return edges,inbound


def verify_reader(m, row, inbound):
    """Check every predecessor including loads in taken delay slots."""
    from audit import rs, rt, sx, direct
    b, ld = (int(row[k],16) for k in ('guard','guard_load'))
    g = m.word(b)
    slot = sx(m.word(ld))
    require(slot in (16,32) and m.word(ld)>>26 == 35 and rt(m.word(ld)) == rs(g), 'load')
    require(g>>26 in (4,5,21) and rt(g)==0 and rs(g)!=0, 'test')
    loads = set()
    for prev in inbound[b]:
        if prev != b-4:
            require(direct(prev,m.word(prev)) == b and m.word(prev)>>26 in (2,4,5,20,21),
                    f'nonlocal input {prev:#x}')
            src = prev+4
            # An unconditional PNG back edge carries the load past two
            # instructions, an unrelated add-immediate and a stack store.
            if prev == 0x109740:
                require(m.word(prev)==0x1000ff81 and m.word(prev-4)==0x24060001 and
                        m.word(prev+4)==0xafa60454 and inbound[prev]=={prev-4} and
                        inbound[prev-4]=={prev-8}, 'PNG back edge')
                src = prev-8
        else:
            src = ld
            require(4 <= b-src <= 12, 'nonlocal load')
            for pc in range(src+4,b,4):
                w = m.word(pc)
                require(inbound[pc] == {pc-4}, 'intervening edge')
                require((w>>26 == 9 and rt(w)!=rs(g)) or
                        (w>>26 == 0 and w&63 in (33,45) and (w>>11)&31 != rs(g)),
                        f'intervening write {pc:#x}')
        require(m.word(src) == m.word(ld), f'different load at {src:#x}')
        loads.add(src)
    require(ld in loads, 'missing documented load')
    return ('io.read' if slot==16 else 'read_from_callbacks', sorted(map(hex,loads)),
            direct(b,g) if g>>26==4 else b+8)


def prove_bases(m, rows, adj, inbound, sizes, nm):
    """Forward must analysis of the bases of all selector loads.

    Under the C ABI, a0 contains the formal pointer. JPEG and PNG carry
    their reader at offset zero. Join by intersection, following both sides
    of all nonconstant branches. Keep only nonvolatile registers over calls.
    """
    from audit import rs, rt, direct, sx

    def advance(pc, state):
        w = m.word(pc)
        op = w >> 26
        r, t, d = rs(w), rt(w), (w>>11)&31
        val = None
        nxt = dict(state)
        if op == 0:
            require(w&63 in (0,2,3,8,9,10,11,18,24,27,33,35,36,38,42,43,45), 'register op')
            dest = d
            if w&63 in (33,45) and (r==0 or t==0):
                val = state.get(r or t)
        elif op in (1,4,5,6,7,20,21,22,23,40,43,63):
            require(op != 1 or t in (0,1,2,3), 'link branch')
            return nxt
        elif op == 28:
            dest = d
            nxt.pop(t,None)
        elif op == 3:
            dest = 31
        else:
            require(op in (9,10,11,12,13,14,15,35,36,55), 'immediate op')
            dest = t
            if op == 35 and sx(w)==0 and state.get(r)=='container':
                val = 'context'
        if dest:
            nxt.pop(dest,None)
            if val:
                nxt[dest] = val
        return nxt

    checked = set()
    entries = {int(r['entry'],16):r['owner'] for r in rows.values()
               if r['classification']=='memory_reader_disabled'}
    for entry, owner in entries.items():
        require(re.search(rf'^{entry:08x} [0-9a-f]+ [tT] {re.escape(owner)}$', nm, re.M),
                f'formal type at {entry:#x}')
        require(any(f'(anonymous namespace)::stbi__{k}*' in owner
                    for k in ('context','jpeg','png')), 'reader argument')
        formal = 'context' if 'stbi__context*' in owner else 'container'
        end = entry+sizes[entry]
        require(all(entry<=p<end for q in range(entry+4,end,4) for p in inbound[q]),
                'external entry into decoder interior')
        held = {}
        pending = [(entry,{4:formal})]
        actual = {}

        def merge(old, new):
            return {r:v for r,v in old.items() if new.get(r)==v}

        def record(pc, state):
            actual[pc] = merge(actual.get(pc,state),state)

        while pending:
            pc, state = pending.pop()
            if pc in held:
                state = merge(held[pc],state)
                if state == held[pc]:
                    continue
            held[pc] = state
            record(pc,state)
            w = m.word(pc)
            op = w>>26
            call = op==3 or (op==0 and w&63==9)
            control = direct(pc,w) is not None or (op==0 and w&63 in (8,9))
            for target in ((pc+8,) if call else adj[pc]):
                if not entry<=target<end:
                    continue
                s = advance(pc,state)
                likely = op in (20,21,22,23) or (op==1 and rt(w) in (2,3))
                if control and not (likely and target==pc+8):
                    record(pc+4,s)
                    s = advance(pc+4,s)
                if call:
                    s = {r:v for r,v in s.items() if 16<=r<=23 or r in (29,30)}
                pending.append((target,s))
        for row in rows.values():
            if int(row['entry'],16) == entry:
                for addr in verify_reader(m,row,inbound)[1]:
                    pc = int(addr,16)
                    require(actual.get(pc,{}).get(rs(m.word(pc)))=='context', f'base at {addr}')
                    checked.add(pc)
    require(len(entries)==10 and len(checked)==46, 'selector loads')


def certify(console, elf, module, source):
    sys.path[:0] = [str(console/'bindings/ps2'),str(console/'closure/ppc_ee')]
    from recover import Guest
    from audit import direct, references, rs, rt, SLOTS
    contract = source_contract(source)
    old = assess(console,elf,module)
    require(old['graph_sha256'] == IDENTITY and old['fixed_targets']==0, 'graph identity')
    m = Guest('ps2',elf.read_bytes())
    graph = json.loads((module.parent/'ps2.graph').read_bytes())
    nodes = {a for a, in struct.iter_unpack('<I',(module/'nodes.bin').read_bytes())}
    nm = subprocess.check_output(['nm','-S','-n','-C',str(elf)],text=True,errors='replace')
    sizes = {int(a,16):int(b,16) for a,b in re.findall(
        r'^([0-9a-f]{8}) ([0-9a-f]{8}) [tTwW] ',nm,re.M)}
    refs = references(m,sizes,graph,nm)
    with (console/'gaps/ps2/sites.csv').open() as f:
        rows = {int(r['site'],16):r for r in csv.DictReader(f)}
    roots = {int(old['entry'],16)}
    extended = roots | {int(a,16) for a in old['extra_roots']}
    adj, inbound = graph_edges(m,graph,nodes,rows)
    prove_bases(m,rows,adj,inbound,sizes,nm)
    loose = traversal(adj,roots)
    widened = traversal(adj,extended)
    require(widened.intersection(rows) == {s for s,r in rows.items() if r['guard']},
            'positive controls')
    boundaries = {}
    for address in READERS | SOUND | {MEM,INFO}:
        body = set(range(address,address+sizes[address],4))
        incoming = {(p,q) for q in body for p in inbound[q] - body}
        expected = {(0x102f94,MEM)} if address == MEM else set()
        require(incoming == expected and not body & extended, 'entry set')
        boundaries[hex(address)] = dict(size=sizes[address],
                                        incoming=sorted([hex(p),hex(q)] for p,q in incoming))
    require({MEM,0x102f94} <= loose, 'lost application loader')
    init = {}
    for off in (16,32):
        sw, = [p for p in range(MEM,MEM+sizes[MEM],4) if m.word(p)==0xafa00000 | off]
        require(sw in loose and all(adj[p] == {p+4} for p in range(MEM,sw,4)), 'init dominance')
        init[hex(off)] = hex(sw)
    stores = {int(k,16) for k,r in refs['immediate_candidates'].items() if r['op']==43}
    require(stores.isdisjoint(widened), 'reachable registration')
    result = {}
    for site, row in sorted(rows.items()):
        record = result[hex(site)] = dict(operand=row['callback'], entry_path=site in loose)
        if not row['guard']:
            api = int(row['entry'],16)
            require(api in READERS and site not in widened and site in traversal(adj,{api}),
                    'caller separation')
            record.update(exclusion='no_api_entry', api=hex(api))
            continue
        b = int(row['guard'],16)
        ld = int(row['guard_load'],16)
        g = m.word(b)
        if row['classification']=='memory_reader_disabled':
            field, loads, off = verify_reader(m,row,inbound)
            record.update(exclusion='memory_context', field=field, loads=loads)
        else:
            slot = int(refs['immediate_candidates'][hex(ld)]['address'],16)
            require(slot in SLOTS and m.word(slot)==0, 'SDK slot')
            if slot==SLOTS[0]:
                require(g==0x0620000a and m.word(ld+4)==0x2471ffff and
                        inbound[b]=={ld+4} and inbound[ld+4]=={ld}, 'empty exit list')
                off=direct(b,g)
            else:
                require(inbound[b]=={ld} and g>>26==5 and not rt(g) and rs(g)==rt(m.word(ld)),
                        'empty sound handler')
                off=b+8
            record.update(exclusion='empty_sdk_slot', slot=hex(slot))
        require(off == int(row['observed_successor'],16) and off in adj[b], 'observed cross-check')
        on, = adj[b]-{off}
        require(b in widened and b not in extended, 'guard')
        remaining = traversal(adj,extended,(b,on))
        require(site not in remaining and off in remaining, f'guard fails alone {site:#x}')
        record.update(branch=hex(b), excluded_edge=hex(on), successor=hex(off),
                      remaining_sites=len(remaining.intersection(rows)))
    return dict(elf=m.sha, graph=IDENTITY, nodes=len(nodes), edges=sum(map(len,adj.values())),
                constant_branches=old['constant_branches'], candidate_pairs=old['candidate_pairs'],
                runtime_pairs=old['runtime_pairs'], application=contract, boundaries=boundaries,
                initializer=init, sdk_stores=sorted(map(hex,stores)), entry_nodes=len(loose),
                extended_nodes=len(widened), sites=result, added_targets=0)


if __name__=='__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ('elf','module','source'):
        ap.add_argument(arg,type=Path)
    ap.add_argument('--console',type=Path,default=HERE.parents[1])
    a = ap.parse_args()
    print(json.dumps(certify(a.console.resolve(),a.elf.resolve(),a.module.resolve(),
                             a.source.resolve()),indent=2,sort_keys=True))
