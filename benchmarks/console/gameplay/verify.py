"""Check the observed transfers against generated modules and the service replay."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BENCH = HERE.parent
sys.path.insert(0, str(BENCH))
import corpus
import dispatch
import services


def read(path):
    return json.loads(path.read_text())


def check(valid, detail):
    if not valid:
        raise ValueError(detail)


def pairs(folder, k):
    data = read(folder / (k + ".json"))
    check((data["platform"], data["version"], data["sha256"]) == (k, 1, services.HASHES[k]), k)
    rows = {(e["site"], e["target"], e["kind"]) for e in data["edges"]}
    check(all(a and b and kind in ("call", "jump") for a, b, kind in rows), k)
    check(len(rows) == len(data["edges"]) == len({(a, b) for a, b, _ in rows}), k)
    return rows


def replay_targets(k, image, mod, graph, transfers):
    # Exercise the generated dispatcher on the observed transfer operands.
    # All other register and memory inputs are fixtures, including delay slots.
    decode = {"ps2": dispatch.dispatch_ps2.cases,
              "xbox": dispatch.dispatch_xbox.cases}.get(k, dispatch.power)
    setup = dict(decode(image, graph))
    check(all(a in setup for a, _, _ in transfers), f"{k} missing dynamic sites")
    lines = [dispatch.HEADER]
    for a, b, kind in sorted(transfers):
        lines.append(f"{{u32 dst={b}u;start(s);{setup[a]}transfer(s,{a}u,dst);}}")
    lines.append(dispatch.FOOTER)
    with tempfile.TemporaryDirectory() as temp:
        src = Path(temp) / "targets.c"
        src.write_text("\n".join(lines))
        exe = Path(temp) / "check"
        subprocess.run([os.getenv("CC", "cc"), "-std=c11", "-O0", "-I", mod,
                        src, mod / "guest.so", "-lm", "-o", exe], check=True)
        output = subprocess.check_output([exe], text=True)
    count, failed = map(int, output.split())
    check(count == len(transfers) and not failed, k)
    return count


def verify(k, fixtures, build, replay):
    image = fixtures / corpus.FILES[k]
    check(hashlib.sha256(image.read_bytes()).hexdigest() == services.HASHES[k], k)
    base = pairs(BENCH / "emulators/combined", k)
    seen = pairs(HERE / "observed", k)
    union = pairs(HERE / "combined", k)
    check(union == base | seen, f"{k} bad union")
    mod = (build / (k + ".mod")).resolve()
    graph = read(build / (k + ".graph"))
    nodes = {a for a, in struct.iter_unpack("<I", (mod / "nodes.bin").read_bytes())}
    check(len(nodes) == graph["instruction_nodes"] and not graph["gaps"], k)
    applied = {(int(a), b) for a, tt in graph["runtime_bindings"].items() for b in tt}
    check(applied == {(a, b) for a, b, c in union}, f"{k} unapplied trace")
    check(all(a in nodes and b in nodes for a, b in applied), f"{k} missing nodes")
    check(all(str(pc) not in graph["entries"] for pc in graph["trace_roots"]), k)
    old_sites = {a for a, b, c in base}
    sites = {a for a, b, c in union}
    dynamic = set(graph["indirect_sites"])
    check(sites <= dynamic, f"{k} static promotion")
    dispatch_run = read(build / (k + ".dispatch"))
    check(not dispatch_run["failures"] and dispatch_run["sites"] == len(dynamic), k)
    result = read(replay / "summary.json")[k]
    generated = pairs(replay, k)
    check(result["roots"] == read(BENCH / "runtime/summary.json")[k]["roots"], k)
    check(not result["uncompiled"] and result["entered_pairs"] == len(generated), k)
    check(result["stale_pairs"] == len(union - generated) and generated <= union, k)
    return dict(guest_sha256=services.HASHES[k], observed=len(seen), new_pairs=len(seen-base),
                new_calls=sum(c == "call" for a, b, c in seen-base),
                new_sites=len(sites-old_sites), trace_roots=len(graph["trace_roots"]),
                combined_pairs=len(union), observed_sites=len(sites), dynamic_sites=len(dynamic),
                unobserved_sites=sorted(map(hex, dynamic - sites)), nodes=len(nodes),
                operand_replays=replay_targets(k, image, mod, graph, union),
                dispatch_tests=dispatch_run["injected_transfers"], roots=result["roots"],
                control=result["baseline"], services=result["services"],
                service_pairs=len(generated),
                log_sha256=hashlib.sha256((replay / (k + ".log")).read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("fixtures", "build", "replay"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    print(json.dumps({k: verify(k, args.fixtures, args.build, args.replay)
                      for k in corpus.FILES}, indent=2))
