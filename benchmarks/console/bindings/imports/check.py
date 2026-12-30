"""Check guarded XBE imports in Unicorn and the actual Zword module."""
import argparse
import ctypes as C
import hashlib
import json
from collections import deque
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from capstone import x86_const as X
import unicorn as uc
from unicorn import x86_const as U
from exports import FUNCTIONS

HERE = Path(__file__).resolve().parent
SHA = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
SP = 0x1fff000
RAM = 32<<20
GPR = [U.UC_X86_REG_EAX,U.UC_X86_REG_ECX,U.UC_X86_REG_EDX,U.UC_X86_REG_EBX,
       U.UC_X86_REG_ESP,U.UC_X86_REG_EBP,U.UC_X86_REG_ESI,U.UC_X86_REG_EDI]
ALIAS = ("eax ax ah al", "ecx cx ch cl", "edx dx dh dl", "ebx bx bh bl",
         "esp sp", "ebp bp", "esi si", "edi di")


def check(ok, description):
    if not ok:
        raise ValueError(description)


def table(image):
    # The address of the retail kernel thunk list is pinned to this release.
    slots={}
    for slot in range(0x20f79c,0x20f900+4,4):
        value,=struct.unpack("<I",image.read(slot,4))
        if not value:
            break
        check(0x80000000<value<0x80010000,"invalid ordinal")
        slots[slot]=value
    check(slot==0x20f900 and value==0 and len(slots)==89,"incomplete XBE imports")
    return slots


def signature(token):
    number=token&0xffff
    export=FUNCTIONS[number]
    reg=export.startswith("@")
    symbol,marker,n=export.lstrip("@").partition("@")
    if not marker:
        return f"xboxkrnl!{number}:{symbol}:cdecl:-",0
    if reg:
        return f"xboxkrnl!{number}:{symbol}:fastcall:{n}",max(0,int(n)-8)
    return f"xboxkrnl!{number}:{symbol}:stdcall:{n}",int(n)


class Probe(C.Structure):
    _fields_=[(k,C.c_uint32) for k in ("load","load_end","site","resume","slot","token","reg","pop")]


def route(seq, nodes):
    # A load and call can bracket an entire loop. Require a path consisting
    # solely of decoded nodes, with calls modeled as returning to their
    # successor. Do not infer reachability from address order.
    insns={i.address:i for i in seq if i.address in nodes}
    first, last=seq[0].address, seq[-1].address
    queue=deque([first])
    pred={first:None}
    while queue:
        at=queue.popleft()
        if at==last:
            path=[]
            while at is not None:
                path.append(insns[at])
                at=pred[at]
            return path[::-1]
        i=insns[at]
        next_pc=i.address+i.size
        if i.mnemonic.startswith("j"):
            check(i.operands[0].type==X.X86_OP_IMM,"unresolved intermediate branch")
            candidates=[i.operands[0].imm]
            if i.id!=X.X86_INS_JMP:
                candidates.append(next_pc)
        elif i.mnemonic.startswith(("ret","iret","int","loop")):
            continue
        else:
            candidates=[next_pc]
        for dest in candidates:
            if dest in insns and dest not in pred:
                pred[dest]=at
                queue.append(dest)
    raise ValueError(("no route from import load to call",hex(first),hex(last)))


def validate(image, gpr, pc, record, nodes, slots):
    load,slot,token,name=record
    check(slots[slot]==token,(hex(pc),"XBE mismatch"))
    service,pop=signature(token)
    check(name==service,(hex(pc),"export mismatch",name,service))
    call=image.transfer(pc)
    check(call.id==X.X86_INS_CALL and call.operands[0].type==X.X86_OP_REG,"indirect call")
    reg=gpr[call.operands[0].reg]
    check(reg!=4 and load<pc,"unsafe call register")
    seq=list(image.decoder.disasm(image.read(load,pc+call.size-load,True),load))
    check(len(seq)>=2 and seq[-1].address==pc and load in nodes and pc in nodes,
          (hex(pc),"incomplete decode"))
    path=route(seq,nodes)
    missing=[i for i in seq if i.address not in nodes]
    check(all(i.id==X.X86_INS_NOP for i in missing),(hex(pc),"unrecognized padding"))
    first=seq[0]
    a,b=first.operands
    check(first.id==X.X86_INS_MOV and a.type==X.X86_OP_REG and a.reg==call.operands[0].reg
          and b.type==X.X86_OP_MEM and a.size==b.size==4 and b.mem.disp==slot
          and not (b.mem.base or b.mem.index or b.mem.segment), "not an absolute slot load")
    skipped_calls=0
    for ins in seq[1:-1]:
        if ins.id==X.X86_INS_CALL:
            check(reg in (3,5,6,7),"volatile register across a call")
            skipped_calls+=1
        writes={ins.reg_name(k) for k in ins.regs_access()[1]}
        check(writes.isdisjoint(ALIAS[reg].split()),(hex(ins.address),"register changed"))
    proof=dict(skipped_instructions=len(seq)-2,skipped_calls=skipped_calls,
               padding_bytes=sum(i.size for i in missing),route_instructions=len(path),
               route_calls=sum(i.id==X.X86_INS_CALL for i in path[1:-1]),
               route_jumps=[[hex(i.address),hex(j.address)] for i,j in zip(path,path[1:])
                            if i.address+i.size!=j.address])
    return Probe(load,load+first.size,pc,pc+call.size,slot,token,reg,pop),proof


def observe(cpu, state, probe):
    cpu.context_restore(state)
    cpu.reg_write(U.UC_X86_REG_ESP,SP)
    cpu.mem_write(SP-4,bytes(4))
    cpu.emu_start(probe.load,probe.load_end,count=1)
    check(cpu.reg_read(U.UC_X86_REG_EIP)==probe.load_end and
          cpu.reg_read(GPR[probe.reg])==probe.token and cpu.reg_read(U.UC_X86_REG_ESP)==SP,
          "Unicorn ordinal load")
    # Do not run the intervening code or enter a kernel routine.
    cpu.emu_start(probe.site,probe.token,count=1)
    check(cpu.reg_read(U.UC_X86_REG_EIP)==probe.token and cpu.reg_read(U.UC_X86_REG_ESP)==SP-4
          and bytes(cpu.mem_read(SP-4,4))==struct.pack("<I",probe.resume),"Unicorn call frame")


def bridge(module, tmp):
    library=tmp/"check.so"
    subprocess.run(["cc","-std=c11","-O2","-fPIC","-shared","-I",module,
                    HERE/"check.c",module/"guest.so","-lm","-o",library],check=True)
    lib=C.CDLL(str(library))
    lib.check_import.argtypes=[C.c_void_p,C.c_uint32,C.POINTER(Probe),C.c_char_p]
    lib.check_import.restype=C.c_int
    return lib


def run(xbe, graph_path, module, console):
    sys.path.insert(0,str(console))
    from dispatch_xbox import Xbe, GPR as capstone_gpr
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==SHA,"wrong XBE")
    image=Xbe(xbe)
    slots=table(image)
    graph=json.loads(graph_path.read_bytes())
    nodes={a for a, in struct.iter_unpack("<I",(module/"nodes.bin").read_bytes())}
    records={int(site):rec for site,rec in graph["guarded_imports"].items()}
    check(records and records.keys()<=set(graph["indirect_sites"]),"site set")
    ram=bytearray(RAM)
    u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
    u.mem_map(0,RAM)
    for start,data,flags in image.sections:
        check(start+len(data)<SP-4,"XBE mapping")
        u.mem_write(start,data)
        ram[start:start+len(data)]=data
    u.mem_protect(0,0x300000,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
    state=u.context_save()
    buf=(C.c_ubyte*RAM).from_buffer(ram)
    results={}
    with tempfile.TemporaryDirectory() as tmp:
        lib=bridge(module,Path(tmp))
        for pc,record in sorted(records.items()):
            q,proof=validate(image,capstone_gpr,pc,record,nodes,slots)
            observe(u,state,q)
            rc=lib.check_import(buf,RAM,C.byref(q),record[3].encode())
            check(rc==0,(hex(pc),"generated C",rc))
            results[hex(pc)]=dict(load=hex(q.load),slot=hex(q.slot),target=hex(q.token),
                service=record[3],kind="call",reg=ALIAS[q.reg].split()[0],resume=hex(q.resume),
                stack_cleanup=q.pop,**proof)
    for start,data,_ in image.sections:
        check(ram[start:start+len(data)]==data,"scratch image changed")
    check(hashlib.sha256(xbe.read_bytes()).hexdigest()==SHA,"original XBE changed")
    return dict(sha256=SHA,sites=len(records),ordinals=len({v[2] for v in records.values()}),
                export_revision="fafbe41b48fa00a31b79dd49ad1f86a30adcdd9e",
                unicorn_calls=len(results),generated_calls=len(results),fallbacks=3*len(results),
                rejected_frames_or_services=4*len(results),imports=results)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("xbe",type=Path)
    p.add_argument("graph",type=Path)
    p.add_argument("module",type=Path)
    p.add_argument("--console",type=Path,default=HERE.parents[1])
    args=p.parse_args()
    print(json.dumps(run(args.xbe,args.graph,args.module.resolve(),args.console),indent=2))
