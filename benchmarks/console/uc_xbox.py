"""Unicorn execution of a pinned Neverball XBE. No generated CPU code runs.

Pass the .xbe, an output directory, and --profile-log from services.py. The
benchmark supplies RAM, TLS, and kernel operations from Zword's Xbox profile.
The kernel adapter reads only from the host-mapped RAM and explicit CPU state.
The guest executable and its pointers remain unmodified throughout.
"""
import argparse
from collections import Counter
import ctypes as C
import csv
import hashlib
import json
import mmap
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import sys

import capstone
import unicorn as uc
from unicorn import x86_const as x
import corpus
from services import contexts, cases, HASHES
from dispatch_xbox import Xbe

HERE = Path(__file__).resolve().parent
RAM, SP, FS, TLS, GDT = 32 << 20, 0x1fff000, 0x1700000, 0x1f00000, 0x17f0000
REG = [x.UC_X86_REG_EAX, x.UC_X86_REG_ECX, x.UC_X86_REG_EDX, x.UC_X86_REG_EBX,
       x.UC_X86_REG_ESP, x.UC_X86_REG_EBP, x.UC_X86_REG_ESI, x.UC_X86_REG_EDI]

ADAPTER = r"""
#define Z_BIG 0
#include "cpu.h"
#include "services/xbox.h"
static ZXbox state;
static CPU s;
int begin(void *ram, u32 size) {
    s = (CPU){.size=size, .mem=ram};
    state = (ZXbox){.thread=0x1600000,.text_base=0x11000,.text_size=0x1cd000,
        .vm_base=0x800000,.vm_bytes=0x800000,.heap_base=0x1000000,.heap_bytes=0x400000,
        .heap_physical=0x1000000,.tsc_hz=733333333,.counter_hz=3375000};
    /* Startup uses a private blank 256-byte settings fixture. */
    if (size==(128u<<20)) {
        state.settings[0].index=0xffff;
        state.settings[0].type=3;
        state.settings[0].length=256;
        state.settings[0].buffer=0x1d00000;
    }
    zx_bind(&s,&state);
    return 0;
}
int stream(u32 i, u32 address) {
    if (!i || i>3 || rd32(&s,address)!=UINT32_MAX) return -1;
    state.files[i]=(ZXFile){.buffer=0x1800000+(i-1)*0x100000,.capacity=0x100000,.writable=i!=1};
    u32 h=zx_new_handle(&state,(ZXHandle){.kind=ZX_FILE,.file=i,.access=i==1?1u:2u,.share=3});
    wr32(&s,address,h);
    return !h || s.fault;
}
int invoke(const char *name, u32 *regs, u32 pc) {
    for(int i=0;i<8;i++)s.r[i]=regs[i];
    s.pc=pc;
    int result=zx_service(&s,name,0);
    for(int i=0;i<8;i++)regs[i]=(u32)s.r[i];
    return s.fault?(int)s.fault:result?10:0;
}
"""

def kernel(folder, src):
    target=folder/"kernel.so"
    subprocess.run(["cc","-std=c11","-O2","-I",src,"-fPIC","-shared","-x","c","-",
                    "-lm","-o",target],input=ADAPTER,text=True,check=True)
    lib=C.CDLL(str(target))
    lib.begin.argtypes = [C.c_void_p, C.c_uint]
    lib.stream.argtypes = [C.c_uint, C.c_uint]
    lib.invoke.argtypes = [C.c_char_p, C.POINTER(C.c_uint), C.c_uint]
    names=re.findall(r'"(xboxkrnl!(\d+):[^"]+)"',(src/"services/xbox.h").read_text())
    return lib,{int(ordinal):name for name,ordinal in names}


def descriptor(base, access):
    # Flat 32-bit segment with page granularity. FS addresses guest TLS.
    return struct.pack("<H H B B B B",0xffff,base&0xffff,base>>16&255,access,0xcf,base>>24)


def emulator(buf,model=None):
    u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
    if model is not None:
        u.ctl_set_cpu_model(model)
    u.mem_map_ptr(0,C.sizeof(buf),uc.UC_PROT_READ|uc.UC_PROT_WRITE,C.addressof(buf))
    u.mem_protect(0x11000,0x1cd000,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
    u.mem_write(GDT,bytes(8)+descriptor(0,0x9a)+descriptor(0,0x92)+descriptor(FS,0x92))
    u.reg_write(x.UC_X86_REG_GDTR,(0,GDT,31,0))
    for reg,seg in [(x.UC_X86_REG_CS,8),(x.UC_X86_REG_DS,16),(x.UC_X86_REG_ES,16),
                    (x.UC_X86_REG_SS,16),(x.UC_X86_REG_FS,24)]:
        u.reg_write(reg,seg)
    u.reg_write(x.UC_X86_REG_CR4,u.reg_read(x.UC_X86_REG_CR4)|0x200)
    u.reg_write(x.UC_X86_REG_FPCW,0x37f)
    u.reg_write(x.UC_X86_REG_EFLAGS,2)
    return u
class Guest:
    def __init__(self, image, adapter, size=RAM):
        self.image = image
        self.lib, self.names = adapter
        self.ram = mmap.mmap(-1,size)
        self.buf = (C.c_ubyte*size).from_buffer(self.ram)
        for a,b,_ in image.sections:
            self.ram[a:a+len(b)] = b
        self.lib.begin(self.buf,size)
        self.u = emulator(self.buf,getattr(self,"cpu_model",None))
        self.initial = self.u.context_save()
        self.u.hook_add(uc.UC_HOOK_CODE,self.observe)
        self.digest_ctx={}
        self.end_return=False
        self.count=0
        self.edges=[]
        self.calls=Counter()
        self.last=None
        self.u.reg_write(x.UC_X86_REG_ESP,SP)
        self.put(FS+4,TLS)

    def word(self,p):
        return struct.unpack_from("<I",self.ram,p)[0]

    def put(self,p,v):
        struct.pack_into("<I",self.ram,p,v&0xffffffff)

    def observe(self,u,pc,size,_):
        self.count+=1
        if self.last is not None:
            self.edges.append((*self.last,pc))
            self.last=None
        self.end_return=self.buf[pc] in (0xc3,0xc2)
        if self.buf[pc]==0xff and size>=2:
            field=(self.buf[pc+1]>>3)&7
            if field in (2,4):
                self.last=(pc,"call" if field==2 else "jump")
        if self.buf[pc]==15 and self.buf[pc+1] in (0x30,0x31,0x32,0xa2):
            self.stop="processor-service"
            u.emu_stop()

    def execute(self,entry,budget,sp):
        self.u.reg_write(x.UC_X86_REG_ESP,sp)
        self.count=0
        self.last=None
        self.stop=None
        self.end_return=False
        eip=entry
        while self.count<budget:
            try:
                self.u.emu_start(eip,0,count=budget-self.count)
            except uc.UcError as err:
                ip=self.u.reg_read(x.UC_X86_REG_EIP)
                if err.errno!=uc.UC_ERR_FETCH_UNMAPPED or not (0x80000000 < ip < 0x80000200):
                    return dict(reason=uc.uc_strerror(err.errno) if hasattr(uc,"uc_strerror") else str(err),
                                pc=ip, count=self.count)
                # Kernel thunks still contain release ordinals. The call has
                # executed, and the return PC resides on the actual guest stack.
                if self.last is None:
                    return dict(reason="unattributed-thunk",pc=ip,count=self.count)
                callpc=self.last[0]
                self.last=None
                ordinal=ip-0x80000000
                self.calls[ordinal]+=1
                if ordinal in (335,336,337):
                    # Startup uses these Xbox OS APIs to initialize a runtime
                    # cookie. Delegate the digest to the standard library.
                    sp=self.u.reg_read(x.UC_X86_REG_ESP)
                    args=(1,3,2)[ordinal-335]
                    eip=self.word(sp)
                    ctx=self.word(sp+4)
                    if not 0<ctx<len(self.ram):
                        raise ValueError("digest context out of RAM")
                    if ordinal==335:
                        self.digest_ctx[ctx]=hashlib.sha1()
                    if ordinal==336:
                        data=self.word(sp+8)
                        length=self.word(sp+12)
                        if data+length>len(self.ram):
                            raise ValueError("digest input out of RAM")
                        self.digest_ctx[ctx].update(self.ram[data:data+length])
                    if ordinal==337:
                        target=self.word(sp+8)
                        if not 0x1de000<=target<=len(self.ram)-20:
                            raise ValueError("digest output out of RAM")
                        self.ram[target:target+20]=self.digest_ctx.pop(ctx).digest()
                    self.u.reg_write(x.UC_X86_REG_ESP,sp+4*(args+1))
                    continue
                name=self.names.get(ordinal)
                if not name:
                    return dict(reason="unknown-service",pc=callpc,ordinal=ordinal,count=self.count)
                regs=(C.c_uint*8)(*(self.u.reg_read(reg) for reg in REG))
                eip=self.word(regs[4])
                rc=self.lib.invoke(name.encode(),regs,callpc)
                if rc:
                    return dict(reason="kernel-stop",pc=callpc,ordinal=ordinal,fault=rc,count=self.count)
                for reg,value in zip(REG,regs):
                    self.u.reg_write(reg,value)
                if eip==0:
                    return dict(reason="return",pc=0,count=self.count)
                continue
            ip=self.u.reg_read(x.UC_X86_REG_EIP)
            outcome=("return" if self.end_return else "null-target") if ip==0 else "budget"
            if not ip and self.last:
                self.edges.append((*self.last,0))
                self.last=None
            return dict(reason=self.stop or outcome,pc=ip,count=self.count)
        return dict(reason="budget",pc=eip,count=self.count)

    def init(self):
        # Same guest setup as profile.c, with the six runtime functions run
        # by Unicorn instead of translated C.
        start,end,index,_,zero=struct.unpack_from("<5I",self.ram,0x1f7698)
        assert (start,end,index,zero)==(0x278000,0x278110,0x27562c,0)
        tls=TLS-(end-start)
        offset=((start-end-zero-16)>>2)|3
        self.put(index,offset)
        self.put(TLS+4*offset,tls)
        self.ram[tls:TLS]=self.ram[start:end]
        base=0x1e00000
        for i in range(4):
            p=self.word(0x211f90+4*(i-1))+0x34 if i else 0x27388c
            self.put(base+4,p)
            self.put(base+8,int(i!=0))
            if i and self.lib.stream(i,p-0x34):
                raise RuntimeError("unable to initialize stream")
            r=self.execute(0x115fd0,4096,base)
            if r["reason"]!="return" or self.u.reg_read(x.UC_X86_REG_EAX)!=1 or not self.word(p):
                raise RuntimeError(("mutant init",r))
        for pc in (0x1179c0,0x1179f0):
            r=self.execute(pc,4096,base)
            if r["reason"]!="return":
                raise RuntimeError(("TLS init",hex(pc),r))
        assert self.word(0x275650)==self.word(0x27564c)==tls+8
        self.u.context_restore(self.initial)
        self.edges.clear()
        self.calls.clear()

    def run_case(self,case,budget):
        entry,init,arg,arg2=case
        self.init()
        self.put(SP+4,arg)
        result=self.execute(init,4096,SP)
        if result["reason"]!="return" or self.u.reg_read(x.UC_X86_REG_ESP)!=SP+4 or self.word(0x23b614)!=arg:
            raise RuntimeError(("init_state",case,result))
        self.put(SP+4,arg2)
        self.put(SP+8,1)
        result=self.execute(entry,budget,SP)
        return dict(case=case,edges=self.edges,services=dict(self.calls),result=result)

    def close(self):
        del self.buf
        self.ram.close()
def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("image",type=Path)
    cli.add_argument("output",type=Path)
    cli.add_argument("--src",type=Path,default=HERE.parents[1]/"src/console")
    cli.add_argument("--budget",type=int,default=65536)
    cli.add_argument("--limit",type=int,default=315)
    cli.add_argument("--profile-log",type=Path)
    cli.add_argument("--witnesses",type=Path)
    ns=cli.parse_args()
    buf=ns.image.read_bytes()
    digest=hashlib.sha256(buf).hexdigest()
    if digest!=HASHES["xbox"]:
        raise ValueError("unrecognized Neverball XBE")
    image=Xbe(ns.image)
    rows=list(contexts("xbox",list(corpus.segments("xbox",ns.image)),corpus.executable("xbox",ns.image)))
    assert len(rows)==315
    out=ns.output
    out.mkdir(exist_ok=True,parents=True)
    with tempfile.TemporaryDirectory() as td:
        adapter=kernel(Path(td),ns.src)
        machine=Guest(image,adapter,128<<20)
        start=machine.execute(0x1dd010,1_000_000,SP)
        boot=dict(entry=0x1dd010,services=dict(machine.calls),edges=machine.edges,result=start)
        print("startup",boot,flush=True)
        machine.close()
        trial=[]
        for case in rows[:ns.limit]:
            machine=Guest(image,adapter)
            row=machine.run_case(case,ns.budget)
            machine.close()
            trial.append(row)
            if len(trial)%50==0:
                print(len(trial),row["result"],flush=True)
    (out/"cases.json").write_text(json.dumps(trial))
    print(Counter(t["result"]["reason"] for t in trial))
    pairs={(a,b) for row in trial for a,kind,b in row["edges"] if b}
    summary=dict(sha256=digest,unicorn=uc.__version__,budget=ns.budget,
                 contexts=len(trial),outcomes=dict(Counter(t["result"]["reason"] for t in trial)),
                 unique_nonzero_pairs=len(pairs),boot=boot,
                 observations=dict(Counter(k for row in trial for a,k,b in row["edges"] if b)),
                 unique_kinds=dict(Counter(k for a,k,b in {(a,k,b)for row in trial for a,k,b in row["edges"]if b})))
    if ns.profile_log:
        by_case={case:([(int(t[0]),int(t[1])) for c,t in events if c=="T"],rc)
                 for case,_,events,(rc,_) in cases(ns.profile_log) if case[1]}
        expected={0:"return",2:"budget",3:"null-target"}
        equal=matched=0
        for row in trial:
            compare,rc=by_case[tuple(row["case"])]
            equal+=compare==[(a,b)for a,k,b in row["edges"]]
            matched+=expected.get(rc)==row["result"]["reason"]
        summary.update(same_ordered_targets=equal,same_exit_category=matched,
                       c_trace_sha256=hashlib.sha256(ns.profile_log.read_bytes()).hexdigest())
    if ns.witnesses:
        with ns.witnesses.open() as f:
            witnesses=[r for r in csv.DictReader(f)if r["platform"]=="xbox"]
        def targets(rows):
            return {(int(r["site"],0),int(r["target"],0))for r in rows}
        state=targets(r for r in witnesses if r["source"]=="state-table")
        summary.update(state_table_pairs=len(state),matched_state_table_pairs=len(state & pairs),
                       additional_pairs=sorted(pairs-targets(witnesses)))
    with (out/"targets.csv").open("w",newline="") as f:
        w=csv.writer(f,lineterminator="\n")
        w.writerow(["site","kind","target","count"])
        for (a,k,b),n in sorted(Counter((a,k,b)for row in trial for a,k,b in row["edges"] if b).items()):
            w.writerow([hex(a),k,hex(b),n])
    summary["cases_sha256"]=hashlib.sha256((out/"cases.json").read_bytes()).hexdigest()
    print(summary)
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")


if __name__=="__main__":
    main()

