"""Exercise newly exposed XBE address tables and the loaded import ordinals."""
from pathlib import Path
import argparse
import json
import struct
import hashlib
import sys
import tempfile

BENCH=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BENCH),str(BENCH/"closure")]
from tables import U, x, X, GPR, SP, check, prefix, HASHES, save

def guarded(seq, reg):
    for i in range(len(seq)-1,-1,-1):
        q=seq[i]
        if q.mnemonic!="cmp":
            continue
        a,b=q.operands
        if a.type!=X.X86_OP_REG or a.reg!=reg or b.type!=X.X86_OP_IMM:
            continue
        branch=None
        for step in seq[i+1:]:
            if step.mnemonic in ('ja','jae') and not branch:
                branch=step
                continue
            if step.mnemonic not in ('mov','movzx','movsx','lea','nop') or reg in step.regs_access()[1]:
                break
            if step.mnemonic!='nop' and step.operands[0].type==X.X86_OP_MEM:
                m=step.operands[0].mem
                if m.base!=X.X86_REG_ESP or m.segment or m.index or abs(m.disp)>128:
                    break
        else:
            if branch and 0<=b.imm<=255:
                return seq[i:],b.imm+(branch.mnemonic=='ja'),branch
    return None

def trial(m,pc,seq,ins):
    op=ins.operands[0]
    if op.type!=X.X86_OP_MEM or op.mem.base or op.mem.segment or not op.mem.index or op.mem.scale!=4:
        return None
    reg=op.mem.index
    bound=guarded(seq,reg)
    start,n,br=(bound[0][0].address,bound[1],bound[2]) if bound else (pc,1,None)
    count=len(bound[0])+1 if bound else 1
    if not 0<n<=256:
        raise ValueError(hex(pc))
    targets=set()
    for idx in range(n+int(br is not None)):
        m.last=None
        m.u.context_restore(m.initial)
        m.u.reg_write(x.UC_X86_REG_ESP,SP)
        m.u.reg_write(U.REG[GPR[reg]],idx)
        if idx==n:
            m.u.emu_start(start,0,count=next(j for j,r in enumerate(bound[0],1) if r.address==br.address))
            check(m.u.reg_read(x.UC_X86_REG_EIP)==br.operands[0].imm and m.last is None,"guard")
            continue
        ptr=op.mem.disp+idx*4
        expected,=struct.unpack("<I",m.image.read(ptr,4))
        m.image.read(expected,1,True)
        check(m.word(ptr)==expected,'table modified')
        m.u.emu_start(start,0,count=count)
        actual=m.u.reg_read(x.UC_X86_REG_EIP)
        kind='call' if ins.mnemonic=='call' else 'jump'
        check(m.last==(pc,kind) and actual==expected,hex(pc))
        if kind=='call':
            check(m.word(SP-4)==pc+ins.size,"return address")
        targets.add((pc,actual,kind))
    return targets,dict(start=hex(start),table=hex(op.mem.disp),indices=n,
        out_of_bounds_check=bool(br),mode="compare and branch" if br else "index zero only")

def external(m, pc, entry, nodes):
    # Execute the original ordinal load, any intervening instructions and
    # the indirect transfer. The unmapped kernel page is the boundary.
    start,slot,target,service = entry
    check(target & 0xffff0000 == 0x80000000 and
          service.split(':')[0] == f"xboxkrnl!{target&0xffff}", "kernel ordinal")
    check(m.word(slot) == target == int.from_bytes(m.image.read(slot,4),"little"), "import slot")
    ins = m.image.transfer(pc)
    seq = list(m.image.decoder.disasm(m.image.read(start,pc+ins.size-start,True),start))
    check(seq[-1].address == pc and all(i.address in nodes for i in seq), "sequence")
    a,b = seq[0].operands
    check(seq[0].mnemonic == "mov" and b.type == X.X86_OP_MEM and
          not (b.mem.index or b.mem.base or b.mem.segment) and b.mem.disp == slot
          and a.reg == ins.operands[0].reg, "ordinal load")
    check(all(i.mnemonic in ("nop","mov","lea","push") and a.reg not in i.regs_access()[1]
              for i in seq[1:-1]), "changed register")
    m.u.context_restore(m.initial)
    m.u.reg_write(x.UC_X86_REG_ESP,SP)
    m.last = None
    m.u.emu_start(start,pc,count=len(seq)-1)
    check(m.u.reg_read(x.UC_X86_REG_EIP) == pc and m.u.reg_read(U.REG[GPR[a.reg]]) == target,
          "loaded ordinal")
    sp = m.u.reg_read(x.UC_X86_REG_ESP)
    m.u.emu_start(pc,target,count=1)
    kind = "call" if ins.mnemonic == "call" else "jump"
    check(m.last == (pc,kind) and m.u.reg_read(x.UC_X86_REG_EIP) == target, "kernel entry")
    if kind == "call":
        check(m.u.reg_read(x.UC_X86_REG_ESP) == sp-4 and m.word(sp-4)==pc+ins.size,"call link")
    return dict(load=hex(start),slot=hex(slot),target=hex(target),kind=kind,service=service)


def main(xbe,build,output):
    digest=hashlib.sha256(xbe.read_bytes()).hexdigest()
    check(digest==HASHES["xbox"],"wrong XBE")
    image=U.Xbe(xbe)
    graph=json.loads((build/"xbox.graph").read_text())
    sites={int(a,0) for a in json.loads((BENCH/"gaps/checks.json").read_text())["xbox"]["all_missing_pcs"]}
    nodes={a for a, in struct.iter_unpack("<I",(build/"xbox.mod/nodes.bin").read_bytes())}
    cases={}
    pairs=set()
    with tempfile.TemporaryDirectory() as td:
        m=U.Guest(image,U.kernel(Path(td),BENCH.parents[1]/"src/console"))
        try:
            m.init()
            # The archived receipt covers the original short load sequences.
            # Longer and reused loads have separate probes in bindings.
            cohort = {int(k,0) for k in json.loads((Path(__file__).parent/"tables/imports.json").read_text())}
            check(cohort <= sites, "import cohort")
            imports = {hex(int(k)):external(m,int(k),v,nodes)
                       for k,v in graph["guarded_imports"].items() if int(k) in cohort}
            m.last = None
            for pc in sorted(sites & set(map(int,graph["guarded_targets"]))):
                result=trial(m,pc,prefix(pc,nodes,image),image.transfer(pc))
                if result:
                    group,info=result
                    pairs.update(group)
                    cases[hex(pc)]=info
        finally:
            m.close()
    output.mkdir(exist_ok=True)
    (output/"imports.json").write_text(json.dumps(imports,indent=2,sort_keys=True)+"\n")
    save(output/"xbox.json",digest,pairs)
    (output/"tables.json").write_text(json.dumps(cases,indent=2)+"\n")
    print(len(cases),len(pairs),sum(r["out_of_bounds_check"] for r in cases.values()))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ["xbe","build","output"]:
        p.add_argument(name,type=Path)
    main(**vars(p.parse_args()))
