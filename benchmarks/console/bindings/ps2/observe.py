"""Compare Play! and generated Dungeon Game logic with live callback checks."""
import argparse
import concurrent.futures
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent

HOOKS = r"""
static std::map<uint32_t, uint64_t> monitor_counts;
static int watch_register(uint32 pc){
    switch(pc) {
        @REGISTERS@
        default: return -1;
    }
}
static void inspect_value(uint32 pc, uint64_t value, CMIPS* cpu){
    switch(pc){
        case 0x125140: case 0x122b50:
            for(auto slot: {0x4c9184,0x4c97f4,0x4c97fc}){
                if(cpu->m_pMemoryMap->GetWord(slot))fail("slot registered",pc);
            }
            break;
        case 0x102610:
            if(value!=0x102f9c)fail("unexpected image caller",pc);
            break;
        case 0x102ce0: case 0x102780: case 0x102dc0: case 0x12ea28: case 0x12ea40:
            fail("new API path",pc); break;
        default:
            if(value)fail("memory guard enabled",pc);
    }
    ++monitor_counts[pc];
}
static void inspect_play(uint32 pc, CMIPS* cpu){
    inspect_value(pc,cpu->m_State.nGPR[watch_register(pc)].nD0,cpu);
}
"""
JIT = r"""
          if(watch_register(address)>=0){
             jitter->PushCst(address);jitter->PushCtx();
             jitter->Call(reinterpret_cast<void*>(&inspect_play),2,Jitter::CJitter::RETURN_VALUE_NONE);
          }
"""
OBSERVATIONS = r"""
    for(const auto& [pc,n]:monitor_counts)
        std::fprintf(stderr,"ps2check %08x %llu\n",pc,(unsigned long long)n);
"""


def replace_one(src, key, replacement):
    if src.count(key)!=1:
        raise ValueError(f"expected one host hook {key!r}")
    return src.replace(key, replacement)


def build(module, console, replay, guards):
    hook_dir = Path("hooks")
    hook_dir.mkdir()
    registers = {pc:0 for pc in (0x125140,0x122b50,0x102ce0,0x102780,0x102dc0,0x12ea28,0x12ea40)}
    registers[0x102610] = 31
    registers.update(guards)
    cases = "\n".join(f"case {pc:#x}: return {reg};" for pc,reg in registers.items())
    hooks = HOOKS.replace("@REGISTERS@",cases)
    host = (console/"next/ps2/bridge.inc").read_text()
    key = "static void runEE("
    host = replace_one(host, key, hooks + key)
    # Add the entire image parser and decoder region up to the next function.
    host = replace_one(host,"return (pc>=0x118318", "return (pc>=0x1025e0 && pc<0x10e540) || (pc>=0x118318")
    key = "u32 pc=s.pc;"
    host = replace_one(host,key,key+"""
        int source = watch_register(pc);
        if(source>=0)inspect_value(pc,s.r[source],cpu);""")
    (hook_dir/"bridge.inc").write_text(host)
    for name in ("ee_instrument.inc","ee_logger.inc","ee_runner.c"):
        src = (replay.EE/name).read_text()
        if name=="ee_instrument.inc":
            key="if(address==m_begin){"
            src = replace_one(src,key,JIT+key)
        (hook_dir/name).write_text(src)
    replay.HERE = hook_dir
    replay.REPORT += OBSERVATIONS
    replay.build(module, hook_dir)


def check_runs(console, module, elf, replay, compare, guards, *, extra_ranges=((0x1025e0,0x10e540),)):
    report = compare.verify(elf,module,replay.EE,Path.cwd(),extra_ranges=extra_ranges)
    if report["gap_sites"]["hit"]:
        raise ValueError("new guest transfers, review evidence")
    for mode in ("attack","idle"):
        samples = []
        for engine in ("play","c"):
            rows = (Path(engine+"-"+mode)/"events.log").read_text().splitlines()
            records = [s.split() for s in rows if s.startswith("ps2check ")]
            observed = {int(k,16): int(v) for tag,k,v in records}
            if len(observed)!=len(records) or observed[0x125140]!=1 or observed[0x122b50]!=779:
                raise ValueError("bad monitor samples")
            if observed[0x102610]<1 or not guards.keys() & observed.keys():
                raise ValueError("image decoder path absent")
            samples.append(observed)
        if samples[0]!=samples[1]:
            raise ValueError("monitor counts differ")
        if any(g!=r for a,b,g,r in report[mode]["generated_pairs"]):
            raise ValueError("generated transfer frequency")
        report[mode]["observations"] = {hex(pc):n for pc,n in sorted(samples[0].items())}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf",type=Path)
    parser.add_argument("module",type=Path)
    parser.add_argument("--console",type=Path,default=HERE.parents[1])
    parser.add_argument("--check-only",action="store_true")
    args = parser.parse_args()
    console = args.console.resolve()
    sys.path.insert(0,str(console/"next/ps2"))
    import replay
    import compare
    elf, module = args.elf.resolve(), args.module.resolve()
    replay.verify_inputs(elf)
    base = console/"gaps/ps2"
    data = json.loads((base/"evidence.json").read_bytes())
    with (base/"sites.csv").open() as f:
        guards = {int(row["guard"],16):int(data["instructions"][row["guard"]][:8],16)>>21&31
                  for row in csv.DictReader(f) if row["classification"]=="memory_reader_disabled"}
    if len(guards)!=43:
        raise ValueError("decoder guard count")
    if not args.check_only:
        build(module, console, replay, guards)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
            for mode in ("attack","idle"):
                tasks = [workers.submit(replay.run,elf,mode,use) for use in (True,False)]
                for task in tasks:
                    task.result()
    print(json.dumps(check_runs(console,module,elf,replay,compare,guards),indent=2))


if __name__=="__main__":
    main()
