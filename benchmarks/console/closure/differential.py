"""Compare each guest branch and its link effects with an independent CPU run.

Controlled incoming register and RAM values. This never creates bindings.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import unicorn as uc
from unicorn import mips_const as m, ppc_const as p, x86_const as x

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import corpus
import dispatch
from services import HASHES

DRIVER = dispatch.HEADER.split("static void transfer")[0] + r"""
static void dump(CPU *s, u32 slot) {
    u64 row[37];
    for(unsigned j=0;j<32;j++) row[j]=s->r[j];
    row[32]=s->pc;
    row[33]=s->lr;
    row[34]=s->ctr;
    row[35]=slot;
    row[36]=rd32(s,slot);
    if (s->fault || fwrite(row,sizeof row,1,stdout)!=1) abort();
}
static void run(CPU *s, u32 pc, u32 slot){
    dump(s,slot);
    if(zrun_at(s,pc,1)!=2) abort();
    s->fault=0;
    dump(s,slot);
    free(s->mem);
}
int main(void){
    CPU state, *s=&state;
"""

X86 = [getattr(x,"UC_X86_REG_E"+name) for name in ("AX","CX","DX","BX","SP","BP","SI","DI")]
EE = [getattr(m,"UC_MIPS_REG_"+str(i)) for i in range(1,32)]
PPC = [getattr(p,"UC_PPC_REG_"+str(i)) for i in range(32)]
RECORD = struct.Struct("<37Q")


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def run_c(kind, module, states):
    lines = [DRIVER, "u32 dst;"]
    for pc, setup, dest, op in states:
        lines.append(f"dst={dest}u;")
        if kind == "ps2":
            setup = "s->r[0]=0;" + setup
        slot = "s->r[4]-4" if kind == "xbox" else "0x200000"
        lines.append(f"start(s);{setup}run(s,{pc}u,{slot});")
    lines.append("return 0;}")
    with tempfile.TemporaryDirectory() as temp:
        src = Path(temp)/"oracle.c"
        src.write_text("\n".join(lines))
        binary = src.with_suffix("")
        subprocess.run([os.getenv("CC","cc"),"-std=c11","-O0","-I",module,src,
                        module/"guest.so","-lm","-o",binary],check=True)
        output = subprocess.check_output([binary])
    require(len(output)==len(states)*2*RECORD.size,"short generated C result")
    records = RECORD.iter_unpack(output)
    for pc, setup, dest, op in states:
        yield pc,setup,dest,op,next(records),next(records)


def oracle(kind, image, graph, module, dest, observations=None):
    x86 = kind == "xbox"
    ee = kind == "ps2"
    get = dispatch.dispatch_xbox.cases if x86 else dispatch.dispatch_ps2.cases if ee else dispatch.power
    states = list(get(image,graph))
    require([pc for pc,_ in states] == graph["indirect_sites"], "missing cases")
    init = dict(states)
    trials = [(pc,setup,dest,None) for pc,setup in states]
    edges = sorted((int(site),target) for site,targets in graph["runtime_bindings"].items()
                   for target in targets)
    from audit import sets
    observed = sorted(sets(kind)[2] if observations is None else observations)
    require(edges==[(a,b) for a,b,op in observed], "bindings do not match manifests")
    trials.extend((a,init[a],b,op) for a,b,op in observed)
    if x86:
        cpu = uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
        ip, regs = x.UC_X86_REG_EIP, X86
        exe = dispatch.dispatch_xbox.Xbe(image)
    elif ee:
        cpu = uc.Uc(uc.UC_ARCH_MIPS,uc.UC_MODE_MIPS64|uc.UC_MODE_LITTLE_ENDIAN)
        ip, regs = m.UC_MIPS_REG_PC, EE
    else:
        cpu = uc.Uc(uc.UC_ARCH_PPC,uc.UC_MODE_PPC32|uc.UC_MODE_BIG_ENDIAN)
        ip, regs = p.UC_PPC_REG_PC, PPC
    base = 0 if x86 or ee else 0x80000000
    cpu.mem_map(base,32<<20)
    spans = list(corpus.segments(kind,image))
    if not x86 and not ee:
        # Set the two saved registers for rfi in a private scratch page.
        cpu.reg_write(p.UC_PPC_REG_MSR,0)
        cpu.mem_write(0x81fff000,struct.pack(">II",0x7c7a03a6,0x7c9b03a6))
    pristine = cpu.context_save()
    h = hashlib.sha256()
    count = stores = links = 0
    for pc, setup, target, op_kind, before, after in run_c(kind,module,trials):
        prior_links = links
        cpu.context_restore(pristine)
        size = exe.transfer(pc).size if x86 else 8 if ee else 4
        code, = [data[pc-a:pc-a+size] for a,data in spans if a<=pc and pc+size<=a+len(data)]
        if x86:
            slot = re.search(r"wr32\(s,([0-9]+)u,dst\)",setup)
            if slot:
                cpu.mem_write(int(slot[1]),struct.pack("<I",target))
        elif not ee:
            if code == bytes.fromhex("4c000064"):
                cpu.reg_write(p.UC_PPC_REG_3,target)
                cpu.reg_write(p.UC_PPC_REG_4,0)
                cpu.emu_start(0x81fff000,0x81fff008,count=2)
            cpu.reg_write(p.UC_PPC_REG_LR,before[33])
            cpu.reg_write(p.UC_PPC_REG_CTR,before[34])
        start = 1 if ee else 0
        for i,r in enumerate(regs,start):
            cpu.reg_write(r,before[i])
        if x86 or ee:
            cpu.mem_write(before[35],struct.pack("<I",before[36]))
        cpu.mem_write(pc,code)
        cpu.ctl_remove_cache(pc,pc+size)
        cpu.emu_start(pc,target,count=2 if ee else 1)
        require(cpu.reg_read(ip)==after[32]==target,(kind,hex(pc),"destination",hex(cpu.reg_read(ip)),hex(after[32])))
        for i,r in enumerate(regs,start):
            require(cpu.reg_read(r)==after[i],(kind,hex(pc),i,hex(cpu.reg_read(r)),hex(after[i])))
        if ee or x86:
            word, = struct.unpack("<I",cpu.mem_read(after[35],4))
            require(word==after[36],(kind,hex(pc),"memory",word,after[36]))
            if ee:
                op = int.from_bytes(code[4:],"little")>>26
                if op in (35,43):
                    instr = int.from_bytes(code[4:],"little")
                    address = before[(instr>>21)&31] + int.from_bytes(code[4:6],"little",signed=True)
                    require(address==after[35],(kind,hex(pc),"delay slot address"))
                stores += op==43
                links += before[31]!=after[31]
            else:
                links += before[4]!=after[4]
        else:
            require((cpu.reg_read(p.UC_PPC_REG_LR),cpu.reg_read(p.UC_PPC_REG_CTR))==
                    after[33:35],(kind,hex(pc),"LR/CTR"))
            links += before[33]!=after[33]
        if op_kind:
            require(links-prior_links==(op_kind=="call"),(kind,hex(pc),"link kind",op_kind))
        h.update(struct.pack("<I",pc)+code+RECORD.pack(*before)+RECORD.pack(*after))
        count += 1
    require(count==len(trials),"short run")
    return dict(controlled_sites=len(states),recorded_pairs=len(edges),
                link_changes=links,delay_slots=count if ee else 0,
                delay_stores=stores,controlled_target=hex(dest),states_sha256=h.hexdigest())


def main(fixtures, build):
    require(sys.byteorder=="little","requires a little-endian host")
    result = {}
    late = json.loads((HERE/"late.json").read_text())
    for k,f in corpus.FILES.items():
        image = fixtures/f
        require(hashlib.sha256(image.read_bytes()).hexdigest()==HASHES[k],k)
        graph = json.loads((build/(k+".graph")).read_text())
        result[k] = oracle(k,image,graph,(build/(k+".mod")).resolve(),
                           int(late[k]["synthetic_return_address"],0))
        print(k,result[k]["controlled_sites"],result[k]["recorded_pairs"],file=sys.stderr,flush=True)
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures",type=Path)
    parser.add_argument("build",type=Path)
    args=parser.parse_args()
    main(args.fixtures,args.build)
