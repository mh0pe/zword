"""Exercise the Wii dispatch blocks against the live registration captured in Dolphin."""
from pathlib import Path
import json
import struct
import sys

import unicorn as uc
from unicorn import ppc_const as ppc
from verify import check, prepare, IMAGE, BASE


def recover(image, private, extra=False):
    _, text, _, state = prepare(image, private, "wii")
    regs = struct.unpack(">39I",(private/"registers.bin").read_bytes())
    mem = (private/"memory.bin").read_bytes()
    m = uc.Uc(uc.UC_ARCH_PPC, uc.UC_MODE_PPC32 | uc.UC_MODE_BIG_ENDIAN)
    m.mem_map(BASE,len(mem))
    m.mem_write(BASE,mem)
    m.mem_protect(BASE,len(mem),uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    def word(a):
        check(BASE<=a<=BASE+len(mem)-4, "invalid pointer")
        return struct.unpack_from(">I",mem,a-BASE)[0]

    fetched = []
    def fetch(machine, pc, size, user):
        fetched.append(pc)
        if pc==target:
            machine.emu_stop()

    m.hook_add(uc.UC_HOOK_CODE,fetch)
    rows = []
    root = regs[13]+0x234
    obj = word(root)
    for pc, slot in [(0x80026a88,0x54), (0x80026d10,0x4c)]:
        for i,r in enumerate(regs[:32]):
            m.reg_write(ppc.UC_PPC_REG_0+i,r)
        m.reg_write(ppc.UC_PPC_REG_CTR,regs[36])
        m.reg_write(ppc.UC_PPC_REG_LR,regs[35])
        target = word(obj+slot)
        check(0<=target-0x80004000<len(text) and target%4==0, "unregistered callback")
        start = pc-28
        check(word(pc)==0x4e800421, "bctrl")
        fetched.clear()
        m.emu_start(start,pc,count=12)
        check(m.reg_read(ppc.UC_PPC_REG_PC)==pc, ("dispatch PC",hex(pc)))
        ctr = m.reg_read(ppc.UC_PPC_REG_CTR)
        check(ctr==target and m.reg_read(ppc.UC_PPC_REG_3)==word(obj),"dispatch values")
        m.emu_start(pc,0,count=3)
        check(m.reg_read(ppc.UC_PPC_REG_PC)==target and
              m.reg_read(ppc.UC_PPC_REG_LR)==pc+4 and
              fetched==[*range(start,pc+4,4),target], "indirect transfer")
        rows.append(dict(site=pc,kind="call",target=target,slot=slot,start=start,
                         root=root,object=obj,ctr=ctr,first_instruction=word(target)))
    # Regenerate the registration arguments in isolation from their
    # immediate loads, without writing to the captured callback field.
    def piece(start, count):
        m.emu_start(start,start+4*count,count=count+1)
        check(m.reg_read(ppc.UC_PPC_REG_PC)==start+4*count,"materialization")
    piece(0x8001c140,3)
    entry=m.reg_read(ppc.UC_PPC_REG_3)
    piece(0x8002460c,1)
    piece(0x80024628,3)
    check(word(0x8001c150)==0x480084b5 and word(0x80024634)==0x91430014,
          "registration call/store")
    check(m.reg_read(ppc.UC_PPC_REG_3)==word(obj)
          and entry==m.reg_read(ppc.UC_PPC_REG_10)==word(word(obj)+20),
          "registration address")
    # Fork completion status on a private data page. The original text and
    # captured callback field are never replaced.
    ctx = word(obj)
    page = ctx & ~4095
    check(page>=BASE+0x4000+len(text) and ctx-page<4096-28, "owner data")
    m.mem_protect(page,4096,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    cases=[(0x80023530,31,36), (0x80023688,31,40),
                          (0x800239fc,3,40), (0x80023c34,3,40),
                          (0x80023dc0,3,40), (0x80023ff8,31,40)]
    if extra:
        cases=[(0x80024258,31,40)]
        rows.clear()
    for pc,owner,dist in cases:
        start = pc-dist
        target = word(ctx+20)
        check(0<=target-0x80004000<len(text) and target%4==0, "completion")
        check(word(start)>>26==32 and word(start)>>16 & 31==owner and
              word(start)&65535==20 and word(pc)==0x4e800421, "completion slot")
        for i,r in enumerate(regs[:32]):
            m.reg_write(ppc.UC_PPC_REG_0+i,r)
        m.reg_write(ppc.UC_PPC_REG_CTR,regs[36])
        m.reg_write(ppc.UC_PPC_REG_LR,regs[35])
        # Recreate the incoming error status already selected by these
        # paths. The other four entries construct it inside the slice.
        if pc in (0x80023530,0x80023688):
            m.reg_write(ppc.UC_PPC_REG_30,0xfffffffa)
            m.reg_write(ppc.UC_PPC_REG_3,0xfffffffa)
        m.reg_write(ppc.UC_PPC_REG_0+owner,ctx)
        fetched.clear()
        m.emu_start(start,pc,count=12)
        check(m.reg_read(ppc.UC_PPC_REG_PC)==pc, "completion PC")
        ctr = m.reg_read(ppc.UC_PPC_REG_CTR)
        result = m.reg_read(ppc.UC_PPC_REG_3)
        check(ctr==target and result==(0xfffffff9 if pc==0x80023dc0 else 0xfffffffa)
              and m.reg_read(ppc.UC_PPC_REG_4)==word(ctx+24),"callback args")
        check(bytes(m.mem_read(ctx+20,4))==struct.pack(">I",target),
              "overwritten registration")
        m.emu_start(pc,0,count=3)
        check(m.reg_read(ppc.UC_PPC_REG_PC)==target and
              m.reg_read(ppc.UC_PPC_REG_LR)==pc+4 and
              fetched==[*range(start,pc+4,4),target], "completion transfer")
        rows.append(dict(site=pc,kind="call",target=target,slot=20,start=start,
                         root=root,controller=obj,object=ctx,ctr=ctr,
                         status=result-2**32,first_instruction=word(target)))
        m.mem_write(ctx,mem[ctx-BASE:ctx-BASE+16])
    return {"checkpoint_sha256":state,"dispatches":rows,
            "producer":{"call":0x8001c150,"store":0x80024634,"callback":entry,"owner":ctx}}


def main():
    _, image, private, out = sys.argv
    proof = recover(Path(image),Path(private))
    prefix = Path(out)
    prefix.mkdir(exist_ok=True)
    calls = [dict(site=r["site"],kind=r["kind"],target=r["target"]) for r in proof["dispatches"]]
    bindings = dict(version=1,platform="wii",sha256=IMAGE["wii"],edges=calls)
    (prefix/"registered.json").write_text(json.dumps(bindings,indent=2)+"\n")
    (prefix/"registrations.json").write_text(json.dumps(proof,indent=2)+"\n")


if __name__=="__main__":
    main()
