"""Compare DOL and synchronous-host reachability through all original text words."""
from collections import defaultdict
import re
import struct
import sys
from pathlib import Path
import json
from extend import LIVE, check, digest, load


def sign(n, bits):
    mask = 1 << (bits-1)
    return (n ^ mask)-mask


def successors(pc, word, bound):
    op = word >> 26
    lk = word & 1
    bo = word >> 21 & 31
    if op in (16,18):
        width = 26 if op == 18 else 16
        target = sign(word & ((1<<width)-4), width)
        if not word & 2:
            target += pc
        yield target & 0xffffffff
        if lk or (op==16 and bo & 20 != 20):
            yield pc+4
    elif op==19 and (word >> 1 & 1023) in (16,528):
        yield from bound.get(pc,())
        if lk or bo & 20 != 20:
            yield pc+4
    elif word==0x4c000064:
        yield from bound.get(pc,())
    else:
        yield pc+4



def owner_facts(k, raw, folder):
    """Re-run the pinned producer scans. Do not infer null from observation counts."""
    from providers import Text
    from registrations import audit
    program = Text(k,raw)
    providers = program.report()
    ledger = audit(k,raw,load(folder/"checks.json"),load(folder/"paths.json"))
    # One non-stack D-form write reaching +0x148 is a doubleword in a
    # contiguous FP context save. It does not target a libc owner in this ABI.
    save = 0xa88c if k=="gamecube" else 0xc00c
    check([(r,p) for r in range(32) if r!=1 for p in program.writes[r,0x148]]==[(3,save)],
          "additional potential exit-list writer")
    for i in range(-4,5):
        program.require(save+i*4,0xd8030000|((16+i)<<21)|(0x148+8*i))
    result = {}
    for entry in ledger["sites"]:
        if entry["kind"]!="conditional":
            continue
        site = entry["site"]
        if site in providers["png"]["sites"]:
            result[site]="png-abi"
        elif site in providers["tables"]["sites"]:
            result[site]="listener-table"
        elif site in providers["audio"]["sites"]:
            result[site]="audio-setup"
        elif entry["scope"]=="direct-r13":
            result[site]="sda"
        elif entry["scope"]=="ipc":
            result[site]="ipc-request"
        elif site in providers.get("poll",{}).get("sites",[]):
            result[site]="poll-argument"
        elif entry["scope"]=="exit-list":
            result[site]="exit-list"
    return result



def prove_input(words,k,pc,source,g):
    """Identify the load or argument tested on the actual conditional branch."""
    comparison = words[g-4]
    cr, register = (comparison>>23)&7, (comparison>>16)&31
    check(comparison==0x2c000000|cr<<23|register<<16, ("cmpwi",hex(g)))
    # Ignore the static prediction hint, preserving EQ, AA and LK.
    check(words[g] & 0xffdf0003 == 0x41820000 | cr<<18, ("beq",hex(g)))
    offset = pc-0x80000000
    def at(addr, *expected):
        check(tuple(words[addr+i*4] for i in range(len(expected))) == expected,
              ("stale dataflow",hex(addr)))
        return addr
    if source=="audio-setup":
        start = at(g-12,0x813f0c18,0x93bf0c14)
        check(register==9,"audio register")
    elif source=="sda":
        start = at(g-16,0x812d0208,0x39400000,0x914d0270) if offset==0x1fee8 else at(g-8,0x812d0208)
        check(register==9,"disc register")
    elif source=="listener-table":
        start = at(g-8,0x7d2a482e if offset in (0x2c858,0x44018) else 0x7d29e02e)
        check(register==9,"channel register")
    elif source=="exit-list":
        start = at(g-8,0x83bb0148)
        check(register==29,"exit-list register")
    elif source=="ipc-request":
        start = at(g-32,0x839e0000)
        check(register==28,"IPC register")
    elif source=="png-abi":
        png = offset-(0x6d40 if k=="wii" else 0)
        if png in (0x41570,0x4170c):
            check(register==(4 if png==0x41570 else 0),"PNG argument")
            start = at(g-(12 if png==0x41570 else 16),0x7c802378)
        else:
            off = {0x40dd8:0x104,0x40f58:0x100,0x4151c:0x30c,0x41640:0x308,
                   0x41e80:0x258,0x47a1c:0x118,0x49984:0x2dc,0x4f460:0x25c,0x50bc8:0x11c}[png]
            owner = {0x40dd8:3,0x40f58:30,0x4151c:9,0x41640:30}.get(png,31)
            start = at(g-8,0x80000000 | register<<21 | owner<<16 | off)
    else:
        raise ValueError(source)
    return dict(start=hex(start), register=register, cr=cr, skip=hex(next(successors(g,words[g],{}))))


def evaluate(k, image, graph, work):
    folder = LIVE/k
    raw = image.read_bytes()
    check(digest(raw)==load(folder/"checks.json")["sha256"], "wrong image")
    h = struct.unpack_from(">57I",raw)
    base = h[18]
    words = {base+i:struct.unpack_from(">I",raw,h[0]+i)[0] for i in range(0,h[36],4)}
    conditional = {int(r['site'],0) for r in load(folder/'checks.json')['sites'] if r["kind"]=="conditional"}
    g = load(graph)
    gc = k=='gamecube'
    bound = {int(p):set(t) for p,t in g["runtime_bindings"].items()}
    cases = load(folder/"switches.json")
    check(cases["sha256"]==digest(raw), "switches")
    for item in cases["tables"]:
        src, table = int(item["site"],0), int(item["table"],0)
        off, = [h[i]+table-h[i+18] for i in range(18)
                if h[i+18]<=table<h[i+18]+h[i+36]]
        check(words[src]==0x4e800420,"unexpected switch")
        for i, fact in enumerate(item["targets"]):
            target = table + struct.unpack_from(">i",raw,off+4*i)[0]
            check(target==int(fact,0) and target in words, "switch target")
            bound.setdefault(src,set()).add(target)
    for rec in load(folder/"cold.json")['transfers']:
        src, dst = int(rec['site'],0),int(rec['target'],0)
        if src in words and dst in words:
            bound.setdefault(src,set()).add(dst)
    # Treat physical phases as a single service, resume at the cached PC.
    bound[0x8000a42c if gc else 0x8000c92c] = {0x8000a808 if gc else 0x8000cd74}
    check(not conditional.intersection(bound), "pending call already assigned")
    hosts = {int(a,0):() for a in re.findall(r"case (0x8[0-9a-f]{7}):",(folder/"cold.c").read_text())}
    for off in ([0xa264,0x3224,0xa50c,0xa6f4,0xa188,0xa198] if gc else [0xc764,0x4124,0xc688,0xc698,0xcc50]):
        hosts[0x80000000+off] = (0x80000000+off+4,)
    for a,b in ([(0x236ac,0x23704),(0x2370c,0x23718),(0x2371c,0x23988),(0x283f4,0x28190)] if gc
                else [(0x33374,0x33570),(0x33578,0x33584),(0x33588,0x2c5d0)]):
        hosts[0x80000000+a] = (0x80000000+b,)
    succ = {a:tuple(successors(a,w,bound)) for a,w in words.items()}
    def walk(roots, services):
        stack = list(roots)
        seen = set()
        while stack:
            src = stack.pop()
            if src not in words or src in seen:
                continue
            seen.add(src)
            stack.extend(services.get(src,succ[src]))
        return seen
    hits = {base+i*4 for i,(x,) in enumerate(struct.iter_unpack("<I",(work/"hits.bin").read_bytes())) if x}
    check(len((work/"hits.bin").read_bytes())==len(words)*4, "counter array length")
    check(not hits.intersection(conditional), "callback executed, review its destination")
    roots = {h[56], *hits}
    sync = walk(roots,hosts)
    original = walk(roots,{})
    roots.update(g["trace_roots"])
    roots.update(p for v in bound.values() for p in v if p in words)
    linked = walk(roots,{})
    roots.update(p for i in range(len(raw)-3) if raw[i]==128 and
                 (p:=int.from_bytes(raw[i:i+4],"big")) in words)
    wide = walk(roots,{})
    rev = defaultdict(set)
    host_incoming = {dest for next_pcs in hosts.values() for dest in next_pcs}
    check(host_incoming <= roots, "unmodeled host destination")
    for a,children in succ.items():
        for b in children:
            rev[b].add(a)

    def bypass(guard, pc):
        # Starting at the transfer walk the CFG backwards to any admissible
        # seed, suppressing only edges out of the selected guard instruction.
        stack = [pc]
        seen = set()
        while stack:
            a = stack.pop()
            if a in seen:
                continue
            if a in roots:
                return hex(a)
            seen.add(a)
            stack.extend(b for b in rev[a] if b not in guard or a in allowed[b])
        return None

    sources = owner_facts(k,raw,folder)
    rows = {}
    for rec in load(folder/'checks.json')['sites']:
        if rec["kind"]!="conditional":
            continue
        pc = int(rec["site"],0)
        guards = set(int(g,0) for g in rec["guards"])
        d = load(folder/"branches.json")["destinations"]
        allowed = {a:set(int(t,0) for t in d[hex(a)]) for a in guards}
        bypass_entry = bypass(guards,pc)
        path = {}
        for gp in sorted(guards):
            path[hex(gp)]=list(map(hex,succ[gp]))
        source = sources.get(rec["site"])
        fact = None
        if pc not in sync:
            model = "no-sync-path"
        else:
            check(source and not bypass_entry, ("missing guard proof",hex(pc)))
            check(len(guards)==1, ("multiple guards",hex(pc)))
            guard, = guards
            check(allowed[guard]=={succ[guard][0]}, ("unexpected branch outcome",hex(guard)))
            fact = prove_input(words,k,pc,source,guard)
            # A branch or jump straight into the comparison could bypass the
            # input load. Check every intervening instruction for another entry.
            start = int(fact["start"],0)
            fact["alternate_entries"] = {hex(b):sorted(map(hex,rev[b]-{b-4}))
                for b in range(start+4,guard+1,4) if rev[b]-{b-4}}
            alt = fact["alternate_entries"]
            if pc in (0x8004170c,0x8004844c):
                # In the alternate allocation-size case r0 still holds
                # the caller's r4. The only extra predecessor changes r31.
                check(alt=={hex(guard-4):[hex(guard+0x58)]}, "PNG allocation entry")
                check(words[guard-8]==0x409e0050, "PNG alternate size")
                second = (0x2f830001,0x3bc00000,0x40beffdc,0x3be00348,0x4bffffa4)
                for i,op in enumerate(second):
                    insn = guard+0x48+4*i
                    check(words[insn]==op and rev[insn]=={insn-4 if i else guard-8},
                          "PNG allocation register or entry")
            else:
                check(not alt, ("alternate entry to guard",hex(guard)))
            model = "producer-cut"
        rows[rec["site"]] = dict(model=model,producer=source,operand=fact,guards=path,bypass=bypass_entry,sync=pc in sync,
                                 original=pc in original,linked=pc in linked,wide=pc in wide)
    outside = [hex(a) for a in sorted(sync) if (words[a]&0xfc0007fe)==0x4c000420
               and a not in conditional and a not in bound and a not in hosts]
    known = {r["site"] for r in load(folder/"checks.json")["sites"]
             if r["kind"] in ("external","constructor-end","empty-destructor-list")}
    check(set(outside)<=known, "unreviewed indirect branch")
    return dict(sha256=digest(raw),count=len(rows),sync=len(sync),original=len(original),
                other_unbound_ctr=outside,
                linked=len(linked),wide=len(wide),roots=len(roots),sites=rows)


if __name__=="__main__":
    print(json.dumps(evaluate(sys.argv[1], *map(Path,sys.argv[2:])),indent=2))
