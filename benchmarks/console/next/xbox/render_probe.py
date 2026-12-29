"""Run the Xbox SDL software-rendering controls on both guest CPU backends."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
from play import Machine, HERE, BENCH, U, require, sha256, P

sys.path.insert(0,str(BENCH/"gaps/renderer"))
import xbox_renderer as suite
sys.path.insert(0,str(BENCH/"closure"))
from lazy import Lookup, Modules


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("image","module","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--translator",type=Path,default=BENCH.parents[1]/"target/debug/zword-console")
    args=p.parse_args()
    linker=Modules(args.translator,"xbox",args.image,limit=40)
    require(sha256(args.image.read_bytes()).hexdigest()==P.IMAGE,"XBE")
    image=U.Xbe(args.image)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        kernel=U.kernel(d,BENCH.parents[1]/"src/console")
        # Sample the CPUID leaves used during SDL feature selection. Reuse
        # only this processor information in the second execution.
        leaves={}
        class Reference(U.Guest):
            # Unicorn's modern default advertises XGETBV, which would
            # correctly trap on an original Xbox.
            cpu_model=U.x.UC_CPU_X86_PENTIUM3
            def __init__(self,*args):
                super().__init__(*args)
                self.pending=None
                self.u.hook_add(U.uc.UC_HOOK_CODE,self.cpu_features)

            def cpu_features(self,cpu,pc,size,opaque):
                if self.pending is not None:
                    pair=self.pending
                    values=[cpu.reg_read(reg) for reg in U.REG[:4]]
                    require(leaves.setdefault(pair,values)==values,"variable CPUID")
                    self.pending=None
                if size==2 and self.buf[pc]==15 and self.buf[pc+1]==0xa2:
                    self.pending=(cpu.reg_read(U.REG[0]),cpu.reg_read(U.REG[1]))

        api=types.SimpleNamespace(Guest=Reference,x=U.x,SP=U.SP,RAM=U.RAM)
        reference=suite.run(api,image,kernel)
        bridge=d/"probe.so"
        subprocess.run(["cc","-fPIC","-O2","-shared","-I",args.module,HERE/"bridge.c",
                        args.module.resolve()/"guest.so","-lm","-o",bridge],check=True)

        class Native(Machine):
            def __init__(self,guest,adapter):
                super().__init__(guest,adapter[0],bridge)

            def context_restore(self,saved):
                super().context_restore(saved)
                self.native.set_lookup.argtypes=[Lookup]
                self.native.set_lookup.restype=None
                self.native.set_lookup(linker.callback)

            def service(self,name,regs,pc):
                if name==b"xbox.cpuid":
                    key=(regs[0],regs[1])
                    if key not in leaves:
                        self.error=RuntimeError(("unknown CPUID",key))
                        return 1
                    for i,value in enumerate(leaves[key]):
                        regs[i]=value
                    return 0
                return super().service(name,regs,pc)

        api=types.SimpleNamespace(Guest=Native,x=U.x,SP=U.SP,RAM=U.RAM)
        actual=suite.run(api,image,kernel)
        for group in ("frames","sites","pairs","transfers","observations","services"):
            require(actual[group]==reference[group],group)
        for stage in (actual,reference):
            for sample in stage["samples"]:
                del sample["instructions"]
        require(actual["samples"]==reference["samples"], "stages")
        report={key:actual[key] for key in ("xbe_sha256","frames","sites","pairs",
                                            "transfers","services","instructions")}
        require(not linker.last_error,linker.last_error)
        report["extra_modules"]=len(linker.loaded)
        report["cpuid"]=[dict(query=list(k),eax_ecx_edx_ebx=v) for k,v in leaves.items()]
        report["checked_stages"]=len(actual["samples"])
        args.output.write_text(json.dumps(report,indent=2)+"\n")
        print(report["checked_stages"],len(report["frames"]),report["pairs"])


if __name__=="__main__":
    main()
