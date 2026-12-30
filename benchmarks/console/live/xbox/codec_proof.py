"""Check closed-world callback exclusions for the pinned Neverball XBE."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
DIGEST = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"


def check(ok, arg):
    if not ok:
        raise ValueError(arg)


def read(f):
    return json.loads(f.read_bytes())


def reverse_slice(pred, destination, blocked):
    """All instructions from which the call can be reached avoiding a given edge."""
    seen, work = set(), [destination]
    while work:
        pc = work.pop()
        if pc in seen:
            continue
        seen.add(pc)
        work.extend(p for p in pred.get(pc, ()) if (p, pc) not in blocked)
    return seen


def addresses(collection):
    return [hex(p) for p in sorted(collection)]


def analyse(xbe, build, startup, evidence):
    sys.path.insert(0, str(evidence.parents[1]))
    from dispatch_xbox import Xbe

    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == DIGEST, "XBE")
    image = Xbe(xbe)
    base, data, _ = image.sections[0]
    life = read(evidence/"lifetime.json")
    limits = read(evidence/"roots.json")
    check(life["sha256"] == limits["sha256"] == DIGEST, "stale receipts")
    sites = {int(k, 0): r for k, r in life["sites"].items() if k != "0xeb88e"}
    check(len(sites) == 37, "site drift")
    nodes, seeds = set(), set()
    incoming = defaultdict(set)
    pred = defaultdict(set)
    for folder, name in ((build, "xbox"), (startup, "extra")):
        g = read(folder/(name+".graph"))
        packed = (folder/(name+".mod/nodes.bin")).read_bytes()
        check(hashlib.sha256(packed).hexdigest() == limits["modules"][name]["sha256"], name)
        nodes.update(a for a, in struct.iter_unpack("<I", packed))
        seeds.update(g.get("trace_roots", []))
        for key in ("runtime_bindings", "guarded_targets"):
            for pc, targets in g[key].items():
                for t in targets:
                    incoming[t].add(int(pc))
                    seeds.add(t)
        for pc, t in g["fixed_targets"].items():
            incoming[t].add(int(pc))
            seeds.add(t)
    for name in ("receipt", "vulkan", "media"):
        run = read(evidence/"cold"/(name+".json"))
        check(run["sha256"] == DIGEST, "cold image")
        seeds.add(int(run["entry"], 0))
        for a, b in run["cold_pairs"] + run["selector_pairs"]:
            incoming[int(b, 0)].add(int(a, 0))
            seeds.add(int(b, 0))
    nodes.update(int(x, 0) for x in limits["extra_pcs"])
    # A four-byte scan can mistake a relative branch for a function pointer.
    # Keep any independent root and every incoming edge to the same address.
    accidental = []
    for section, raw, flags in image.sections:
        for j in range(len(raw)-3):
            addr = struct.unpack_from("<I", raw, j)[0]
            if addr in nodes:
                if section+j == 0x1cc64c:
                    check(section == base and flags & 4 and addr == 0x1278e9, "relative branch")
                    accidental.append(section+j)
                else:
                    seeds.add(addr)
    mask = (startup/"executed.bin").read_bytes()
    check(hashlib.sha256(mask).hexdigest() == limits["coverage"], "cold PCs")
    executed = {i for i, seen in enumerate(mask) if seen}
    check(not executed.intersection(sites), "unaccounted call")
    seeds.update(executed)
    op = {}
    for pc in nodes:
        offset = pc-base
        _, n, name, args = next(image.decoder.disasm_lite(data[offset:offset+15], pc))
        if name not in ("jmp", "ret", "retf", "hlt", "int3", "ud2", "iretd"):
            pred[pc+n].add(pc)
        if name.startswith(("j", "loop", "call")) and args.startswith("0x"):
            incoming[int(args, 0)].add(pc)
        if 0x10000 <= pc <= 0x1ddfff:
            op[pc] = (n, name, args)
    for target, sources in incoming.items():
        pred[target].update(sources)

    def arc(pc, name, args=None):
        n, code, operand = op[pc]
        check((name == code) and (args is None or operand == args),
              (hex(pc), name, args, code, operand))
        return pc+n

    check(accidental == [0x1cc64c], "unexpected instruction encoding")
    check(data[0x1cc64c-base:0x1cc651-base] == bytes.fromhex("e978120000"), "instruction bytes")
    arc(0x1cc64c, "jmp", "0x1cd8c9")
    check(not any(p in nodes and p+op[p][0] > 0x1cc64c
                  for p in range(0x1cc64c-14,0x1cc64c)), "overlapping decode")
    callers = {}

    def only(entry, *expected):
        src = incoming[entry]
        check(set(expected) == src, (hex(entry), addresses(src)))
        callers[hex(entry)] = addresses(src)

    def linear(start, finish):
        """Reject interior edges bypassing the checked block's entry."""
        pc = start
        while pc < finish:
            nxt = pc + op[pc][0]
            if nxt < finish:
                check(not incoming[nxt], ("interior arrival", hex(nxt), addresses(incoming[nxt])))
            pc = nxt
        check(pc == finish, ("missing instruction", hex(finish)))

    def constant_caller(start, call, zero_slots):
        linear(start, call)
        writes = {}
        pc = start
        while pc < call:
            n, code, value = op[pc]
            if code == "mov" and value.startswith("dword ptr [esp"):
                dest, val = value.split(", ")
                writes[dest] = val
            pc += n
        for slot in zero_slots:
            check(writes.get(f"dword ptr [esp + {slot:#x}]") == "0", ("nonzero", hex(call), slot))

    # Direct registration edges and argument setup. Include the simplified
    # PNG interface, whose diagnostics are non-null but whose allocators are not.
    only(0xaa500, 0xaac3c)
    constant_caller(0xaac2c, 0xaac3c, [0x1c, 0x20])
    arc(0xaa649, "cmp", "dword ptr [ebp + 0x24], 0")
    only(0xd8210, 0xdbbd7, 0xdce57, 0xe0977, 0xe166f)
    only(0xe2b50, 0xd8273)
    for start, call in ((0xdbbc1,0xdbbd7), (0xdce41,0xdce57),
                        (0xe0961,0xe0977), (0xe1659,0xe166f)):
        linear(start, call)
        p = start
        for n in range(7):
            p = arc(p, "push", "0" if n < 3 else None)
        check(p == call, "PNG call")
    for p, args in ((0xd8221, "ebx, dword ptr [esp + 0x328]"),
                    (0xd8228, "ebp, dword ptr [esp + 0x32c]"),
                    (0xe2b59, "ecx, dword ptr [esp + 0x14]"),
                    (0xe2b5d, "edx, dword ptr [esp + 0x10]"),
                    (0xe2b6b, "dword ptr [eax + 0x234], edx"),
                    (0xe2b71, "dword ptr [eax + 0x238], ecx")):
        arc(p, "mov", args)
    linear(0xd8210, 0xd8278)
    arc(0xd823b, "call", "0xd2f30")
    for n, r in enumerate(("ebp", "ebx", "edi", "esi")):
        arc(0xd826f+n, "push", r)
    only(0xe6300)
    arc(0xe630c, "mov", "dword ptr [ecx + 0x3c], eax")
    arc(0xd73b1, "mov", "dword ptr [esi + 0x210], 0")
    only(0x11bb20, 0x11faa4)
    arc(0x11bb8a, "mov", "dword ptr [esi + 0x1c], eax")
    arc(0x11bb8f, "mov", "dword ptr [eax + 0x38], 0")
    arc(0x11bbaa, "mov", "edi, dword ptr [esi + 0x1c]")
    check(sites[0x11bc12]["checks"] == 35, "width matrix")
    # The only executable memory manager is the no-backing implementation.
    # Its open reports JERR_NO_BACKING_STORE via a nonreturning error object.
    only(0xeb920, 0x15f88)
    only(0x15d150, 0x127499, 0x127590)
    only(0x127d10, 0x1276cb, 0x127729)
    only(0x127e90, 0x1278fb, 0x127959)
    arc(0x15f4a, "lea", "eax, [0x16630]")
    arc(0x15f50, "mov", "dword ptr [esp + 0x24], eax")
    arc(0xeba03, "mov", "dword ptr [eax + 8], 0")
    arc(0x15d162, "mov", "dword ptr [eax + 0x14], 0x31")
    arc(0x16664, "call", "0xd2e1c")
    arc(0x16669, "int3")
    g = read(build/"xbox.graph")
    for pc in (0x15d176, 0x1276ab, 0x1278db):
        check(g["runtime_bindings"][str(pc)] == [0x16630], hex(pc))
    for pc in (0x1271ca, 0x12728a):
        arc(pc, "mov", "dword ptr [eax + 0x28], 0")
    for pc, store in ((0x127499, 0x1274a1), (0x127590, 0x127598)):
        linear(pc,store+7)
        arc(store, "mov", "dword ptr [eax + 0x28], 1")

    # Explicitly distinguish FreeType's public stream wrapper from internal
    # fallback opens. Both must omit the incremental-tagged parameter list.
    only(0x14dd50, 0x103a4a, 0x15558f)
    arc(0x103a2e, "mov", "dword ptr [esi + 0x5494], 2")
    arc(0x14e631, "mov", "dword ptr [ebx + 0x30], 0")
    arc(0x14e662, "cmp", "dword ptr [eax - 4], 0x696e6372")
    arc(0x14e669, "jne", "0x14e650")
    arc(0x14e66d, "mov", "dword ptr [edx + 0x30], edi")
    arc(0x18e168, "mov", "dword ptr [esp + 0x44], ecx")
    arc(0x18e10f, "mov", "ecx, dword ptr [eax + 0x30]")
    only(0x1513d0, 0x19755c)
    arc(0x197554, "push", "0x202941")
    arc(0x197564, "mov", "dword ptr [ebx + 0x214], eax")
    modules = life["tests"]["font_modules"]
    check(len(modules) == 7 and image.read(0x202941,17) == b"postscript-cmaps\x00", "font modules")
    classes = [int(v, 0) for v in modules.values()]
    drivers = [p for p in classes if image.read(p, 1)[0] & 1]
    check(drivers == [0x1fc018] and image.read(drivers[0]+0x44, 4) == bytes(4), "driver class")
    systems = struct.unpack("<5I", image.read(0x1fbd74,20))
    check(not systems[-1] and all(image.read(p+24,4)==bytes(4) for p in systems[:-1]), "systems")

    records = {}
    seeds.intersection_update(nodes)
    for pc, row in sites.items():
        if "path" in row:
            path = [int(x, 0) for x in row["path"]]
            branch, stop = path[-2:]
            end = arc(branch, "je", hex(stop))
            for a, b in zip(path, path[1:-1]):
                check(a+op[a][0] == b, ("nonlinear guard", hex(a)))
            check(op[path[-3]][1] in ("test","cmp","lea"), hex(pc))
            blocked = {(branch, end)}
        else:
            delta = 0x230 if pc > 0x127f00 else 0
            branch = 0x127690+delta
            error = 0x1276ab+delta
            arc(branch-4, "cmp", "dword ptr [eax + 0x28], 0")
            arc(branch, "jne", hex(error+2))
            arc(error, "call", "eax")
            blocked = {(branch, error+2), (error, error+2)}
        interior = reverse_slice(pred, pc, blocked)
        check(not seeds.intersection(interior), ("bypass", hex(pc), addresses(seeds & interior)))
        check(all(pred[p] for p in interior), hex(pc))
        check(any(t in interior for s,t in blocked), ("unrelated guard", hex(pc)))
        records[hex(pc)] = dict(via=row["via"], removed=[[hex(a),hex(b)] for a,b in sorted(blocked)],
                                predecessor_count=len(interior), alternate_entries=[])
    return dict(sha256=DIGEST, seeds=len(seeds), relative_branches=addresses(accidental), incoming=callers, sites=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("xbe","build","startup"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--evidence",type=Path,default=HERE)
    print(json.dumps(analyse(**vars(parser.parse_args())),indent=2,sort_keys=True))

