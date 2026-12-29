"""Profile a linked corpus without inserting callback destinations.

Run after corpus.py. The supplemental contexts are specific to the four
pinned releases and must not be applied to arbitrary inputs.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import corpus

HERE = Path(__file__).resolve().parent
HASHES = {
    "xbox": "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47",
    "gamecube": "ea9d0577523c1b476bcd3be98dcb4e1612c5d689e7617ecd27cd69cc042c2e30",
    "wii": "c1787aa5410f0a66d03bd2eee3e20375d4eb5d755267ec05ebc97d5a18d8c57b",
    "ps2": "25faee2f98483f7f86d0dd7043e7b506c998728989347c8a38ae8af49c0a1af4"
}


def contexts(k, sections, spans):
    def code(p):
        return any(lo <= p < hi for lo, hi in spans)
    if k in ("gamecube", "wii"):
        # libfat fatMount receives a short device name and a DISC_INTERFACE.
        # Identify the actual embedded interfaces by tag and all six pointers.
        mount = 0x800102c8 if k == "gamecube" else 0x80012968
        for a, b in sections:
            for i in range(0, len(b)-31, 4):
                if b[i:i+4] in (b"GCSD", b"WISD", b"WUSB") and all(
                        code(v) and not v % 4 for v in struct.unpack_from(">6I", b, i+8)):
                    yield mount, 1, a+i, 0
    elif k == "ps2":
        # FirstPersonCamera::getViewMatrix has a hidden result pointer.
        yield 0x11b418, 0x11a3c0, 1, 0
        for direction in range(4):
            yield 0x11b2a8, 0x11a3c0, 2, direction
        for ctor in (0x11a3c0, 0x1194f0):
            for entry in (0x122b50, 0x123000):
                yield entry, ctor, 3, 0
            yield 0x1203d0, ctor, 4, 0
    else:
        # Neverball share/state.h has eleven callbacks, gui_id, then touch.
        # Require a text reference, populated common methods and valid PCs.
        text = next(b for a, b in sections if a == 0x11000)
        b = next(b for a, b in sections if a == 0x210000)
        for i in range(0, len(b)-51, 4):
            v = struct.unpack_from("<13I", b, i)
            a = 0x210000+i
            if (v[11] or not all(v[:5]+v[7:10]) or
                    not all(x == 0 or code(x) for x in v) or struct.pack("<I", a) not in text):
                continue
            # Guest init_state, then st_point/stick/angle/wheel/click/keybd/buttn.
            for entry in (0x32460, 0x32510, 0x328b0, 0x32910, 0x32950, 0x329a0, 0x329f0):
                yield entry, 0x32100, a, 0
            yield 0x32110, 0x32100, a, a
            yield 0x32a40, 0x32100, a, 0x1500000


def run(k, fixtures, out, output, budget=4096, startup=False):
    image = fixtures/corpus.FILES[k]
    if hashlib.sha256(image.read_bytes()).hexdigest() != HASHES[k]:
        raise ValueError(f"unexpected {k} image")
    mod = (out/(k+".mod")).resolve()
    sections = list(corpus.segments(k, image))
    spans = corpus.executable(k, image)
    baseline = json.loads((out/(k+".probe")).read_text())
    if budget != 4096:
        entries = {"entries": {pc:0 for pc, _, _ in baseline}}
        baseline = corpus.probe(k, image, entries, mod, budget)
    (output/(k+".control")).write_text(json.dumps(baseline))
    power = k in ("gamecube", "wii")
    base = 0x80000000 if power else 0
    size = (24 if power else 32) << 20
    sp = 1 if power else 29 if k == "ps2" else 4
    cases = [(pc, 0, 0, 0) for pc, _, _ in baseline] + list(contexts(k, sections, spans))
    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        with (td/"ram.bin").open("wb") as f:
            f.truncate(size)
            for a, b in sections:
                if not base <= a <= base+size-len(b):
                    raise ValueError("unmapped guest bytes")
                f.seek(a-base)
                f.write(b)
        macros = {"PROFILE_BUDGET":budget, "RAM":size, "BASE":base, "SP":sp, "WII":int(k == "wii")}
        macros[{"ps2":"EE","xbox":"XBOX"}.get(k, "POWER")] = 1
        cfg = "".join(f"#define {key} {value}u\n" for key, value in macros.items())
        if k != "xbox":
            cfg += "static const u32 text_ranges[][2]={" + ",".join(
                "{%du,%du}" % (a, b-a) for a, b in spans) + "};\n"
        if startup:
            from gaps.startup import configuration
            cfg += configuration(k, image)
        (td/"profile_config.h").write_text(cfg)
        src = HERE/("test_"+("power" if power else k)+"_services.c")
        cc = [corpus.CC, "-O2", "-std=c11", "-ffp-contract=off", "-I", mod, "-I", td,
              "-DZ_CONSOLE_SERVICES"]
        subprocess.run([*cc, src, "-lm", "-o",td/"test"], check=True)
        subprocess.run([td/"test"], check=True)
        subprocess.run([*cc, HERE/"profile.c",mod/"guest.so","-lm","-o",td/"run"],check=True)
        with (output/(k+".log")).open("w") as log:
            subprocess.run([td/"run"],input="".join("%d %d %d %d\n" % row for row in cases),
                           cwd=td, text=True, stdout=log, timeout=120, check=True)
    return len(cases)


def cases(path):
    current = None
    for line in path.read_text().splitlines():
        op, *fields = line.split()
        if op == "B":
            if current is not None:
                raise ValueError("unterminated case")
            current = tuple(map(int, fields))
            vptr = 0
            events = []
        elif current is None:
            raise ValueError("event outside case")
        elif op == "C":
            vptr = int(fields[0])
        elif op == "R":
            yield current, vptr, events, tuple(map(int, fields))
            current = None
        elif op in ("S", "T", "H"):
            events.append((op, fields))
        else:
            raise ValueError(op)
    if current is not None:
        raise ValueError("incomplete replay")


def summarize(k, fixtures, out, output):
    image = fixtures/corpus.FILES[k]
    graph = json.loads((out/(k+".graph")).read_text())
    sites = set(graph["indirect_sites"])
    nodes = {v for v, in struct.iter_unpack("<I", (out/(k+".mod")/"nodes.bin").read_bytes())}
    if len(nodes) != graph["instruction_nodes"]:
        raise ValueError("module node list mismatch")
    spans = corpus.executable(k, image)
    sections = list(corpus.segments(k, image))
    big = k in ("gamecube", "wii")
    baseline = {pc:(rc, stop) for pc, rc, stop in json.loads((output/(k+".control")).read_text())}
    expected = [(pc, 0, 0, 0) for pc in baseline] + list(contexts(k, sections, spans))
    profile = list(cases(output/(k+".log")))
    if [row[0] for row in profile] != expected:
        raise ValueError("missing or reordered profile cases")
    def image_word(slot):
        for a, data in sections:
            if a <= slot <= a+len(data)-4:
                return int.from_bytes(data[slot-a:slot-a+4], "big" if big else "little")
        return None

    after, extra, before = Counter(), Counter(), Counter()
    service_ok, service_blocked, transitions = Counter(), Counter(), Counter()
    bindings, attempts, hints = {}, Counter(), Counter()
    invalid, roots, terminal, registrations = Counter(), set(), Counter(), set()
    for (root, init, arg, arg2), vptr, events, (rc, stop) in profile:
        if init:
            extra[rc] += 1
        else:
            before[baseline[root][0]] += 1
            after[rc] += 1
            transitions[f"{baseline[root][0]}->{rc}"] += 1
        for j, (op, fields) in enumerate(events):
            if op == "S":
                pc, name, param, result, fault = fields
                if name == "ee.syscall":
                    name += "/" + hex(int(param) - ((int(param) >> 31) << 32))
                if int(result):
                    service_blocked[name] += 1
                elif int(fault):
                    terminal[name] += 1
                else:
                    service_ok[name] += 1
                continue
            if op == "H":
                registrations.add(tuple(map(int, fields)))
                continue
            site, target, call, depth, load, slot = map(int, fields)
            if site not in sites:
                continue
            if not target or not any(a <= target < b for a,b in spans) or (k != "xbox" and target % 4):
                invalid["outside_text" if target else "null"] += 1
                continue
            kind = "call" if call else "jump"
            key = (site, target, kind)
            attempts[key] += 1
            # A matching recent value cannot establish its own provenance.
            quality = "register" if not load else "value-match"
            spec = graph["callback_loads"].get(str(site))
            if load and load == site and k == "xbox":
                quality = "memory-operand"
            if load and spec and spec[0] == load:
                quality = "matched-load"
            if init and image_word(slot) == target:
                if big and spec and load == spec[0] and slot == arg + spec[2]:
                    quality = "disc-interface"
                if k == "ps2" and vptr and spec and load == spec[0] and slot == vptr + spec[2]:
                    quality = "camera-vtable"
                if k == "xbox" and 0x32100 <= site < 0x32b00 and arg <= slot < arg + 52:
                    quality = "state-table"
            entered = target in nodes and not (j == len(events)-1 and rc == 2 and stop == target)
            if not init and entered:
                roots.add(root)
            rank = (entered, quality in ("disc-interface", "camera-vtable", "state-table"),
                    quality not in ("register", "value-match"), rc == 0, bool(init))
            if key not in bindings or rank > bindings[key][0]:
                bindings[key] = (rank, (root, init, arg, arg2, load, slot, quality, rc, entered))
    edges = [dict(site=a, target=b, kind=t) for a,b,t in sorted(bindings)]
    manifest = dict(version=1, platform=k, sha256=HASHES[k], edges=edges)
    (output/(k+".json")).write_text(json.dumps(manifest, separators=(",", ":"))+"\n")
    rows = []
    for (site, target, kind), (_, witness) in sorted(bindings.items()):
        root, init, arg, arg2, load, slot, quality, rc, entered = witness
        hints[quality] += 1
        rows.append([k,kind,hex(site),hex(target),attempts[site,target,kind],int(entered),
                     hex(root),hex(init),hex(arg),hex(arg2),hex(load),hex(slot),quality,rc])
    applied = {(int(a), b) for a, vals in graph["runtime_bindings"].items() for b in vals}
    observed = {(a,b) for a,b,t in bindings}
    # Reconcile exactly the independent starting PCs recorded before this pass.
    with (HERE/"coverage"/(k+".csv")).open() as stream:
        old = {int(r["pc"], 0):r for r in csv.DictReader(stream)}
    if old.keys() != baseline.keys():
        raise ValueError("candidate population changed")
    rejected, dynamic = Counter(), Counter()
    with (output/(k+"-entries.csv")).open("w",newline="") as f:
        csv_out = csv.writer(f,lineterminator="\n")
        csv_out.writerow(["root","control_rc","control_pc","profile_rc","profile_pc","observed_transfer"])
        for (pc,init,_,_), _, _, (rc,stop) in profile:
            if init:
                continue
            brc, bstop = baseline[pc]
            csv_out.writerow([hex(pc),brc,hex(bstop),rc,hex(stop),int(pc in roots)])
            if old[pc]["old512"] == "0":
                rejected[f"{brc}->{rc}"] += 1
            if old[pc]["graph"] != "static":
                dynamic[f"{brc}->{rc}"] += 1
    summary = dict(rejected=rejected, previously_nonstatic=dynamic, roots=len(baseline), baseline=before, services=after, transitions=transitions,
                   extra=extra, nodes=len(nodes), gaps=graph["gaps"], dynamic_sites=len(sites),
                   sites=len({a for a,b,t in bindings}), pairs=len(bindings),
                   call_sites=len({a for a,b,t in bindings if t=="call"}),
                   call_pairs=sum(t=="call" for a,b,t in bindings),
                   entered_pairs=sum(int(r[5]) for r in rows), original_roots_with_transfer=len(roots),
                   rejected_attempts=invalid, uncompiled=sorted({b for a,b in observed if b not in nodes}),
                   new_pairs=len(observed-applied), stale_pairs=len(applied-observed), origin=hints,
                   service_successes=service_ok, service_stops=service_blocked,
                   terminal_services=terminal, registrations=sorted(registrations))
    return summary, rows


def report(fixtures, out, output):
    summary = {}
    with (output/"witnesses.csv").open("w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["platform","kind","site","target","attempts","entered","root","init",
                         "arg","arg2","load_pc","slot","source","outer_rc"])
        for k in corpus.FILES:
            summary[k], rows = summarize(k, fixtures, out, output)
            writer.writerows(rows)
    (output/"summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True)+"\n")
    return summary


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("fixtures", type=Path)
    p.add_argument("corpus", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--budget", type=int, default=4096)
    p.add_argument("--startup", action="store_true", help="seed image-specific ABI registers and Pentium III identification")
    p.add_argument("--check", action="store_true",
                   help="require every observed pair to be applied and entered with no stale pairs")
    args = p.parse_args()
    if not 1 <= args.budget <= 10000000:
        p.error("budget must be in 1..10000000")
    args.output.mkdir(parents=True)
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda k: run(k,args.fixtures,args.corpus,args.output,args.budget,args.startup), corpus.FILES))
    result = report(args.fixtures, args.corpus, args.output)
    for k, row in result.items():
        print(k, row["sites"], "sites", row["pairs"], "pairs", row["new_pairs"], "new",
              len(row["uncompiled"]), "missing destinations")
    if args.check and any(r["new_pairs"] or r["stale_pairs"] or r["uncompiled"] or r["gaps"]
                          or r["entered_pairs"] != r["pairs"] for r in result.values()):
        raise SystemExit("rebuild with observed bindings or inspect the remaining misses")
