"""Compile the complete oracle routines together, using the shared dispatcher."""
import os
from pathlib import Path
import subprocess


class Linked:
    def __init__(self, folder, binary, platform, image, entries):
        root = Path(folder)
        pcs = root/(platform+".pcs")
        module = root/(platform+".mod")
        pcs.write_text("".join(f"{addr:#x}\n" for addr in entries))
        subprocess.run([binary,platform,image,"--entries",pcs,"--module-dir",module,"--strict"],
                       stdout=subprocess.PIPE,check=True)
        self.lib = str(module/"guest.so")
        self.header = (module/"replay.h").read_text()
        subprocess.run([os.environ.get("CC","cc"),"-O2","-std=c11","-ffp-contract=off",
                        "-shared","-fPIC",*sorted(module.glob("*.c")),"-lm","-o",self.lib],
                       check=True)

    def harness(self, pc):
        return self.header + f"\nstatic int zrun(CPU*s,u32 budget){{return zrun_at(s,{pc}u,budget);}}\n"
