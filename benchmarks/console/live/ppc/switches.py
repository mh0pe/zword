"""Verify startup switch tables in the original DOL and the generated module."""
import argparse
import ctypes as C
import json
from pathlib import Path
import tempfile

from paths import REGS, compiled
from inspect_sites import check, load
from unicorn import ppc_const as p

HERE = Path(__file__).resolve().parent


def verify(k, binary, image, module):
    folder = HERE.parent/k
    manifest = json.loads((folder/(k+".json")).read_bytes())
    guest = load(HERE.parents[1]/"closure/ppc_ee/recover.py").Guest(k,image.read_bytes())
    check(manifest["sha256"] == guest.sha and manifest["platform"] == k, "image")
    claimed = {(e["site"],e["target"]) for e in manifest["edges"]}
    check(all(e["kind"]=="jump" for e in manifest["edges"]), "unexpected call")
    gc = k=="gamecube"
    # site, distance to guest setup, selector register, first value, length, table register
    cases = [(0x80041ee8 if gc else 0x80048c28,32,0,0,7,9),
             (0x80048348 if gc else 0x8004f088,24,7,0,5,9),
             (0x8005ae30 if gc else 0x8005f65c,52,9,0x3f34,31,20)]
    pcs = {pc for site,skip,*_ in cases for pc in range(site-skip,site+4,4)}
    cpu = guest.mapped()
    zero = cpu.context_save()
    scratch = 0x1600000
    state = C.c_uint32 * len(REGS)
    def regs():
        return [cpu.reg_read(reg) for reg in REGS]
    results = []
    seen = set()
    with tempfile.TemporaryDirectory() as d:
        lib,extra = compiled(binary,module,image,Path(d),pcs)
        for site,skip,reg,offset,count,table_reg in cases:
            check(guest.word(site)==0x4e800420,"not bctr")
            targets = []
            for index in range(count):
                cpu.context_restore(zero)
                cpu.reg_write(p.UC_PPC_REG_26,scratch)
                cpu.reg_write(p.UC_PPC_REG_27,scratch)
                cpu.reg_write(p.UC_PPC_REG_0+reg,offset+index)
                cpu.reg_write(p.UC_PPC_REG_PC,site-skip)
                initial = regs()
                cpu.emu_start(site-skip, site, count=skip//4)
                check(cpu.reg_read(p.UC_PPC_REG_PC)==site,"missed switch")
                table = cpu.reg_read(p.UC_PPC_REG_0+table_reg)
                dest = (table+guest.word(table+4*index))&0xffffffff
                check(guest.code(dest) and cpu.reg_read(p.UC_PPC_REG_CTR)==dest,"bad table read")
                cpu.emu_start(site,dest,count=1)
                check(cpu.reg_read(p.UC_PPC_REG_PC)==dest,"guest jump")
                lib.reset(state(*initial))
                for page in (scratch, (table+4*index)&~4095):
                    check(lib.page(page,bytes(cpu.mem_read(page,4096)),0)==0,"page")
                trace = list(range(site-skip,site+4,4))
                code = (C.c_uint32*len(trace))(*trace)
                actual = state()
                check(lib.replay(code,len(trace),actual)==0 and list(actual)==regs(),
                      ("generated code",hex(site),index))
                targets.append(hex(dest))
                seen.add((site,dest))
            results.append(dict(site=hex(site),table=hex(table),selector_base=hex(offset),
                                targets=targets))
    check(claimed <= seen and len(claimed)==10, "cold edge missing from table")
    check(image.read_bytes()==guest.data, "DOL modified")
    return dict(platform=k,sha256=guest.sha,selectors=sum(len(t["targets"]) for t in results),
                checked_pairs=len(seen),cold_additions=len(claimed),supplemental=len(extra),
                tables=results)


if __name__ == "__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("platform",choices=("gamecube","wii"))
    for name in ("binary","image","module"):
        ap.add_argument(name,type=Path)
    a=ap.parse_args()
    print(json.dumps(verify(a.platform,a.binary.resolve(),a.image.resolve(),a.module.resolve()),indent=2))
