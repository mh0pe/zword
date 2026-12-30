"""Rerun PS2 guest guards and compare journaled successors with generated C."""
import argparse
from collections import Counter
import csv
import ctypes
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from source_mode import check

HERE = Path(__file__).resolve().parent
ELF_SHA = "25faee2f98483f7f86d0dd7043e7b506c998728989347c8a38ae8af49c0a1af4"
API = (0x102780,0x102dc0,0x12ea28,0x12ea40)
SLOTS = (0x4c9184,0x4c97f4,0x4c97fc)


def rs(word):
    return (word>>21)&31


def rt(word):
    return (word>>16)&31


def sx(word):
    return ((word&65535)^32768)-32768


def direct(pc, word):
    op = word>>26
    if op in (2,3):
        return ((pc+4)&0xf0000000) | ((word&0x3ffffff)<<2)
    if (op in (4,5,6,7,20,21,22,23) or (op==1 and rt(word) in (0,1,2,3,16,17,18,19))
            or (op in (16,17,18) and rs(word)==8)):
        return pc+4+4*sx(word)


def references(m, sizes, graph, nm):
    start, end = m.text[0]
    segment = m.raw(end,m.segments[0][1]-end)
    outside = []
    data_refs = []
    # Include calls into the middle of a callback API or sound registrar.
    for dest in API:
        for a in range(dest,dest+sizes[dest],4):
            for hit in re.finditer(re.escape(m.pack(a)),segment):
                data_refs.append((hex(a),hex(hit.start()+end)))
        for pc in range(start,end,4):
            if dest<=pc<dest+sizes[dest]:
                continue
            t = direct(pc,m.word(pc))
            if t is not None and dest<=t<dest+sizes[dest]:
                outside.append((hex(pc),hex(t)))
        for pc, targets in graph["runtime_bindings"].items():
            for t in targets:
                if dest<=t<dest+sizes[dest]:
                    outside.append((hex(int(pc)),hex(t)))
    check(not outside, str(outside))
    # Four byte sequences coincide with interior labels. They all belong to
    # one embedded resource and none equals the entry of a function.
    asset = re.search(r"(?m)^([0-9a-f]{8}) ([0-9a-f]{8}) [rRdD] .*::chiller_16bit_8k_mono$",nm)
    check(asset and len(data_refs)==4, "embedded resource bounds")
    base,length = (int(val,16) for val in asset.groups())
    check(all(int(a,16) not in API and base<=int(loc,16)<=base+length-4
              for a,loc in data_refs), "candidate function data pointer")
    check("004d2570 A _gp" in nm, "GP base")
    # Conservatively enumerate every matching low half regardless of destination
    # register. Resolve all collisions by inspecting the actual LUI producer.
    halves = {(a&65535) for a in API+SLOTS+(0x4de700,)}
    hits = {pc for pc in range(start,end,4)
            if m.word(pc)&65535 in halves and
            (m.word(pc)>>26 in (8,9,13,24,25) or m.word(pc)>>26>=32)}
    gps = [pc for pc in range(start,end,4) if rs(m.word(pc))==28
           and 0x4d2570+sx(m.word(pc)) in API+SLOTS+(0x4de700,)]
    check(not gps, "GP reference")
    producers = {0x11df10:0x11df08,0x12d310:0x12d30c,0x12d408:0x12d404,0x12d4e4:0x12d4dc,
                 0x128794:0x128784,0x1287a8:0x1287a0,0x12ea30:0x12ea28,0x12ea70:0x12ea50,
                 0x12ea84:0x12ea50,0x12eabc:0x12eab4,0x12eaf4:0x12eaec}
    check(hits==set(producers), "unexamined address candidate")
    refs = {}
    for pc, high in producers.items():
        hi, lo = m.word(high),m.word(pc)
        check(hi>>26==15 and rt(hi)==rs(lo), "LUI base")
        a = ((hi&65535)<<16)+sx(lo)
        check(a not in API, "registrar materialization")
        refs[hex(pc)] = dict(base_pc=hex(high), address=hex(a), op=lo>>26)
    check({k:v["address"] for k,v in refs.items() if v["op"]==43} ==
          {"0x12ea30":"0x4c97f4","0x12ea70":"0x4c97fc","0x12ea84":"0x4c97fc"},
          "unexpected slot store")
    check(all(m.word(a)==0 for a in SLOTS), "initialized callback state")
    check(not re.search(r"\b(?:stbi__stdio_\w+|atexit|__cxa_atexit|on_exit)\b",nm), "entry found")
    return dict(incoming=outside, embedded_addresses=data_refs, gp_references=gps,
                immediate_candidates=refs, text_words=(end-start)//4, data_bytes=len(segment))


def cut(m, entry, size, site, branch, off, graph):
    # Model dispatch between instructions outside delay slots. Delay slots
    # cannot contain a further legal control transfer. Keep all ordinary
    # calls returning, including those that solve to a non-returning routine.
    def walk(disabled):
        reached = set()
        pending = [entry]
        while pending:
            pc=pending.pop()
            if pc in reached or not entry<=pc<entry+size:
                continue
            reached.add(pc)
            w=m.word(pc)
            t=direct(pc,w)
            if disabled and pc==branch:
                pending.append(off)
            elif w>>26==2:
                pending.append(t)
            elif w>>26==3 or w&0xfc00003f==9:
                pending.append(pc+8)
            elif w&0xfc00003f==8:
                if rs(w)!=31:
                    targets=graph["runtime_bindings"][str(pc)]
                    check(targets,"missing jump table")
                    pending.extend(targets)
            elif t is not None and w>>26 in (4,20) and rs(w)==rt(w):
                pending.append(t)
            elif t is not None:
                pending.extend([t,pc+8])
            else:
                pending.append(pc+4)
        return reached
    on=walk(False)
    blocked=walk(True)
    check(site in on and branch in blocked and site not in blocked, f"bypass at {site:x}")
    return [len(on),len(blocked)]


def bridge(tmp, module):
    so=tmp/"guards.so"
    subprocess.run(["cc","-std=c11","-fPIC","-shared","-O2","-I",module,HERE/"guards.c",
                    module/"guest.so","-o",so],check=True)
    lib=ctypes.CDLL(str(so))
    for name in ("regval","read_word","step_pc"):
        getattr(lib,name).restype=ctypes.c_uint32
    return lib


def run(lib, m, start, stop, forbidden, regs=None):
    lib.start(start)
    for r,v in (regs or {}).items():
        lib.setreg(r,v)
    pc=start
    steps=[]
    for _ in range(100):
        if pc==stop:
            return steps+[stop]
        check(m.code(pc) and pc not in forbidden, f"unexpected generated step {pc:x} from {start:x}")
        steps.append(pc)
        pc=lib.step_pc()
    raise RuntimeError(f"budget from {start:x}")


def audit_sites(m, sizes, module, graph, rows, evidence, tmp):
    z=bridge(tmp,module)
    lo,hi,_=m.segments[0]
    segment=m.raw(lo,hi-lo)
    check(z.load_image(segment,len(segment))==1,"module provenance")
    blocked={int(row["site"],16) for row in rows}
    check(len(blocked)==48 and blocked==set(graph["indirect_sites"])-set(map(int,graph["runtime_bindings"])),
          "unresolved set differs")
    for ctx in evidence["contexts"]:
        z.poison_stack()
        path=run(z,m,int(ctx["entry"],16),int(ctx["stop"],16),blocked)
        sp=z.regval(29)
        for key,store in ctx["stores"].items():
            check(int(store["pc"],16) in path and z.read_word(sp+int(key,16))==0, "reader fields")
    out={}
    for row in rows:
        pc=int(row["site"],16)
        entry=int(row["entry"],16)
        tag=row["classification"]
        path=evidence["sites"][row["site"]]
        dest=rs(m.word(pc))
        check(m.word(pc)==0xf809 | (dest<<21), "jalr operand")
        record=dict(classification=tag,operand=row["callback"])
        out[hex(pc)]=record
        if tag=="caller_supplied":
            # The exact paired MIPS little-endian LDL/LDR and SDL/SDR
            # instructions copy the first two pointers. LW/SW copy the last.
            copy=[m.word(int(a,16)) for a in path["copy"]]
            check(copy==[0x68820007,0x6c820000,0x8c830008,0xb3a20017,0xb7a20010,0xafa30018],
                  "caller copy shape")
            check(m.word(pc-4)==0x8fa00010 | dest<<16,"read pointer from first copied word")
            record.update(argument="a0[0:12]",slot="sp+16",transfer_register=dest)
            continue
        branch=int(row["guard"],16)
        off=int(row["observed_successor"],16)
        record["cfg_counts"]=cut(m,entry,sizes[entry],pc,branch,off,graph)
        trace=[int(a,16) for a in path["trace_through_stop"]]
        regs={}
        load=int(row["guard_load"],16)
        if tag=="memory_reader_disabled":
            if trace[0]!=load:
                check(trace[0]==load-4 and m.word(load-4)>>26==20,"buffer branch")
                regs[rs(m.word(load-4))]=0
            regs[rs(m.word(load))]=sp
        actual=run(z,m,trace[0],off,blocked,regs)
        # Generated step handles a branch and its delay slot together.
        expected=[a for j,a in enumerate(trace) if not j or
                  direct(trace[j-1],m.word(trace[j-1])) is None or a!=trace[j-1]+4]
        check(actual==expected,f"{pc:x}: {actual} != {expected}")
        check(z.regval(rs(m.word(branch)))==(0xffffffff if tag=="empty_exit_list" else 0),
              "guard input changed")
        record.update(guard=hex(branch), bypass=hex(off), generated_steps=len(actual)-1)
    check(z.unchanged(segment,len(segment))==1,"loaded segment changed")
    return out


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf",type=Path)
    parser.add_argument("module",type=Path)
    parser.add_argument("--console",type=Path,default=HERE.parents[1])
    args=parser.parse_args()
    console=args.console.resolve()
    elf, module=args.elf.resolve(), args.module.resolve()
    sys.path.insert(0,str(console/"closure/ppc_ee"))
    from recover import Guest
    m=Guest("ps2",elf.read_bytes())
    check(m.sha==ELF_SHA,"wrong release")
    graph=json.loads((module.parent/"ps2.graph").read_bytes())
    nm=subprocess.check_output(["nm","-SnC",str(elf)],text=True,errors="replace")
    sizes={int(a,16):int(b,16) for a,b in re.findall(r"(?m)^([0-9a-f]{8}) ([0-9a-f]{8}) [tTwW] ",nm)}
    gaps=console/"gaps/ps2"
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td)
        subprocess.run([sys.executable,"-B",gaps/"verify.py",console/"closure",elf,tmp],
                       stdout=subprocess.DEVNULL,check=True)
        for filename in ("evidence.json","sites.csv"):
            check((tmp/filename).read_bytes()==(gaps/filename).read_bytes(),"Unicorn reference")
        with (tmp/"sites.csv").open() as fp:
            rows=list(csv.DictReader(fp))
        evidence=json.loads((tmp/"evidence.json").read_bytes())
        refs=references(m,sizes,graph,nm)
        result=audit_sites(m,sizes,module,graph,rows,evidence,tmp)
    check(elf.read_bytes()==m.data,"original image changed")
    report=dict(sha256=m.sha, added_edges=0, references=refs, sites=result,
                counts=dict(Counter(a["classification"] for a in result.values())))
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=="__main__":
    main()
