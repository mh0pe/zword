"""Re-execute outstanding Nintendo transfers and audit direct callback producers."""
import argparse
from collections import defaultdict
from initializers import replay
import csv
import importlib.util
import json
from pathlib import Path
import struct

import unicorn as uc
from unicorn import ppc_const as reg

BASE = 0x80000000
HERE = Path(__file__).resolve().parent


def check(cond, detail):
    if not cond:
        raise ValueError(detail)


def load(path):
    spec = importlib.util.spec_from_file_location("ppc_probe", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run(bench, images, platform):
    image = images / (platform+".dol")
    modules = bench / "closure/ppc_ee"
    guest = load(modules/"recover.py").Guest(platform,image.read_bytes())
    optional = load(bench/"finish/ppc/recover.py")
    check(guest.sha == optional.SHA[platform], "wrong DOL")
    gc = platform == "gamecube"
    with (bench/"finish/remaining.csv").open() as f:
        sites = {int(row["site"],0):row for row in csv.DictReader(f) if row["platform"]==platform}
    rows = {}
    for pc,r in sites.items():
        check(guest.code(pc) and guest.word(pc) ==
              {"bctrl":0x4e800421, "bctr":0x4e800420, "rfi":0x4c000064}[r["instruction"]],
              hex(pc))
    def add(pc, **fields):
        check(pc in sites and pc not in rows, hex(pc))
        rows[pc] = dict(site=hex(pc), **fields)

    # Execute the earlier controlling branches again using the pinned guest, not the CSV.
    guards = defaultdict(list)
    suites = [(optional,bench/"finish/ppc")]
    if not gc:
        suites.append((load(bench/"bindings/wii_extra/recover.py"),bench/"bindings/wii_extra"))
    for probe, folder in suites:
        result = probe.recover(platform,image)
        check(result == json.loads((folder/(platform+"-checks.json")).read_bytes()), "guard replay")
        for row in result["skips"]:
            guards[int(row["site"],0)].append(row)
    for pc, trials in guards.items():
        add(pc,kind="conditional",trials=len(trials),guards=sorted({t["guard"] for t in trials}),
            next_pcs=sorted({t["next_pc"] for t in trials}))

    transition = json.loads((bench/"gaps/ppc/rfi.json").read_bytes())[platform]
    observed = load(bench/"gaps/ppc/rfi.py").record(guest,transition["site"],transition["caller"])
    check(observed == transition,"RFI replay")
    add(observed["site"],kind="physical",target=hex(observed["physical_pc"]),
        cached_alias=hex(observed["dol_alias"]),ir_enabled=bool(observed["msr_after"] & 32))

    # Install an instruction observer, never any code, at the external boundary.
    # Stop before the first instruction there executes.
    excluded = json.loads((bench/"gaps/ppc/evidence.json").read_bytes())[platform]["excluded"]
    for prior in excluded:
        pc = prior["site"]
        cpu = guest.mapped()
        cpu.reg_write(reg.UC_PPC_REG_1,0x17e0000)
        cpu.reg_write(reg.UC_PPC_REG_13,0x1629000)
        trace = []
        def hook(m, a, size, context):
            trace.append(a)
            if a == stop:
                m.emu_stop()
        cpu.hook_add(uc.UC_HOOK_CODE,hook)
        def execute(start, end):
            nonlocal stop
            stop = end
            cpu.emu_start(start,0,count=512)
            check(trace[-1] == end and cpu.reg_read(reg.UC_PPC_REG_PC)==end, (hex(start), hex(trace[-1])))
        stop = None
        if prior["type"] == "constructor-end":
            execute(prior["entry"],prior["next_pc"])
            check(pc not in trace and cpu.reg_read(reg.UC_PPC_REG_9)==prior["sentinel"], "constructor")
            add(pc,kind="constructor-end",sentinel=hex(prior["sentinel"]),next_pc=hex(trace[-1]))
            continue
        if prior["type"] == "empty-destructor-list":
            execute(pc-92,pc-68)
            execute(pc-60,pc-52)
            check(pc not in trace and cpu.reg_read(reg.UC_PPC_REG_30)==0, "destructor")
            add(pc,kind="empty-destructor-list",count=0)
            continue
        if "caller" in prior:
            execute(prior["caller"]-8,pc+28)
            execute(pc-28,pc-24)
            execute(pc-12,pc-8)
        else:
            execute(prior["start"],pc)
        dst = cpu.reg_read(reg.UC_PPC_REG_CTR)
        check(dst == prior["target"] == 0x80001800 and not guest.code(dst),"loader target")
        lr = cpu.reg_read(reg.UC_PPC_REG_LR)
        execute(pc,dst)
        final = cpu.reg_read(reg.UC_PPC_REG_LR)
        check(trace[-2:] == [pc,dst] and final == (pc+4 if guest.word(pc)&1 else lr), "loader transfer")
        add(pc,kind="external",target=hex(dst),link=hex(final),source=hex(prior.get("caller",prior.get("start"))))

    for item in replay(guest):
        pc = int(item["site"],0)
        check(rows[pc]["kind"]=="conditional","wrong branch")
        rows[pc].setdefault("initializers",[]).append(item)
    check(all("initializers" in rows[pc] for pc,r in sites.items()
              if r["disposition"]=="scratch_only"),"missing initializer")
    check(rows.keys()==sites.keys(),"partial site audit")
    check(image.read_bytes()==guest.data,"image changed")
    return dict(platform=platform, sha256=guest.sha, sites=[rows[pc] for pc in sorted(rows)])


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("images", type=Path)
    parser.add_argument("--bench", type=Path, default=HERE.parents[1])
    parser.add_argument("platform",choices=["gamecube","wii"])
    args = parser.parse_args()
    print(json.dumps(run(args.bench, args.images, args.platform),indent=2))
