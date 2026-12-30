"""Check possible paths to unbound sites across startup and the expanded generated module."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import hashlib
import json
import struct
import sys

HERE = Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check(xbe, build, startup, evidence):
    sys.path.insert(0, str(evidence.parents[1]))
    from dispatch_xbox import Xbe
    media = json.loads((evidence/"cold/media.json").read_bytes())
    digest = hashlib.sha256(xbe.read_bytes()).hexdigest()
    require(digest == media["sha256"], "XBE")
    image = Xbe(xbe)
    base, text, _ = image.sections[0]
    edges = defaultdict(set)
    nodes, services, roots, census = set(), set(), set(), {}
    for prefix in (build/"xbox", startup/"extra"):
        graph = json.loads(prefix.with_suffix(".graph").read_bytes())
        payload = (prefix.with_suffix(".mod")/"nodes.bin").read_bytes()
        pcs = {p for p, in struct.iter_unpack("<I", payload)}
        require(len(pcs) == graph["instruction_nodes"], "stale module")
        if prefix.name == "xbox":
            pending = (set(graph["indirect_sites"])-set(map(int, graph["runtime_bindings"]))
                       - set(map(int, graph["guarded_imports"])))
            require(len(pending) == 129, "changed provider cohort")
        nodes.update(pcs)
        services.update(map(int, graph["services"]))
        services.update(map(int, graph["guarded_imports"]))
        roots.update(graph.get("trace_roots", []))
        census[prefix.name] = dict(nodes=len(pcs), sha256=hashlib.sha256(payload).hexdigest())
        for key in ("runtime_bindings", "guarded_targets"):
            for pc, values in graph[key].items():
                edges[int(pc)].update(values)
        for pc, value in graph["fixed_targets"].items():
            edges[int(pc)].add(value)
    entry = int(media["entry"], 0)
    require(entry in nodes and not (pending & services), "entry or services")
    for name in ("receipt", "vulkan", "media"):
        cold = json.loads((evidence/"cold"/(name+".json")).read_bytes())
        require(cold["sha256"] == digest, "changed cold receipt")
        for s, t in cold["cold_pairs"]+cold["selector_pairs"]:
            if int(t, 0) in nodes:
                edges[int(s, 0)].add(int(t, 0))
    require(not pending.intersection(edges), "new binding")
    roots.update(p for row in edges.values() for p in row)
    roots.add(entry)
    outside, stops = Counter(), Counter()
    succ = {}
    # XGETBV terminates the generated block on this CPU profile. Also
    # walk its hypothetical linear continuation up to the next known node.
    extra = []
    pc = 0x131071
    while pc not in nodes:
        offset = pc-base
        _, size, name, _ = next(image.decoder.disasm_lite(text[offset:offset+15], pc))
        require(len(extra) < 32 and not name.startswith(("j", "call", "ret", "loop")), name)
        extra.append(pc)
        pc += size
    nodes.update(extra)
    for pc in nodes:
        j = pc-base
        require(0 <= j < len(text), hex(pc))
        addr, n, op, arg = next(image.decoder.disasm_lite(text[j:j+15], pc))
        targets = []
        if op not in ("jmp", "ret", "retf", "hlt", "int3", "ud2", "iretd"):
            targets.append(pc+n)
        if op.startswith(("j", "loop", "call")):
            if arg.startswith("0x"):
                targets.append(int(arg, 0))
            elif pc in edges:
                targets.extend(edges[pc])
            elif pc in services:
                stops["imports"] += 1
            elif pc in pending:
                stops["unbound"] += 1
            else:
                outside[(pc, op, arg)] += 1
        if not set(targets) <= nodes:
            outside[(pc, op, arg)] += 1
        succ[pc] = targets
    require(not outside, ("incomplete CFG", list(outside)[:10]))
    require(stops["unbound"] == len(pending), "unmodeled provider")
    coverage = (startup/"executed.bin").read_bytes()
    executed = {idx for idx, b in enumerate(coverage) if b}
    require(len(coverage)==0x1de000 and entry in executed and executed <= nodes and
            not executed & pending, "stale reference PCs")

    def walk(seeds):
        stack, seen = list(seeds), set()
        while stack:
            k = stack.pop()
            if k in seen or k not in nodes:
                continue
            seen.add(k)
            stack.extend(succ[k])
        return dict(roots=len(seeds), reached=len(seen), absent=list(map(hex, sorted(pending-seen))))

    release = walk({entry})
    roots.update(executed)
    require(roots <= nodes, "outside seed")
    linked = walk(roots)
    for a, data, flags in image.sections:
        for i in range(len(data)-3):
            val = struct.unpack_from("<I", data, i)[0]
            if val in nodes:
                roots.add(val)
    widened = walk(roots)
    require(hashlib.sha256(xbe.read_bytes()).hexdigest() == digest, "XBE changed")
    return dict(sha256=digest, modules=census, extra_pcs=list(map(hex, extra)),
                coverage=hashlib.sha256(coverage).hexdigest(), executed=len(executed), stops=stops, entry=release, linked=linked, widened=widened)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("xbe", "build", "startup"):
        p.add_argument(key, type=Path)
    p.add_argument("--evidence", type=Path, default=HERE)
    print(json.dumps(check(**vars(p.parse_args())), indent=2))
