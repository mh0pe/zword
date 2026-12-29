"""Replay the 32-bit operations shared with LeanNative's published x86-64 samples.

Regenerate the input sequence and compare the model's final state checksum
and every architecturally defined flag. This is an overlap experiment only:
no assumption that 64-bit and 32-bit ABIs or instruction sets coincide.
"""
import json
import os
import subprocess
import tempfile
import urllib.request
from pathlib import Path

REV = '07bd0faa51ddc63f005b31b05f3efc2033a89ff6'
URL = f'https://raw.githubusercontent.com/lfglabs-dev/lean-native/{REV}/verification/machine-code/x86-64/coverage/'
BIN = Path(os.environ.get("ZWORD_CONSOLE", "target/debug/zword-console")).resolve()
# movl uses ESI in compatibility mode. The fixture observes a relative offset.
CASES = {'roll $7,%eax': ('c1c007', 0x800, [41]),
         'divl %ecx': ('f7f1', 0x8d5, [41,43]),
         'xorl %edx,%edx': ('31d2', 0x10, [43]),
         'movl (%rsi),%eax': ('8b06', 0, [41])}
RUN = r'''
#include <stdio.h>
static u64 seed=88172645463325252ull;
static u64 draw(void) {
  seed^=seed<<13; seed^=seed>>7; seed^=seed<<17;
  return seed*2685821657736338717ull;
}
int main(void) {
  u64 q[1024], hash=0;
  for (int t=0;t<=ROW;t++) for(int trial=0;trial<32;trial++){
    for(int k=0;k<1024;k++) {q[k]=draw(); if(real_rows[t]) (void)draw();}
    if(t!=ROW) continue;
    if(DIVIDE) {q[43]=(u32)q[42]?q[43]%(u32)q[42]:0;q[42]|=(1ULL<<63)|1;}
    CPU cpu={0}, *s=&cpu;
    s->size=8192;s->mem=(u8*)q;s->flags=(u32)q[47]&0x8d5;
    s->r[0]=(u32)q[41];s->r[1]=(u32)q[42];s->r[2]=(u32)q[43];s->r[6]=512;s->r[7]=1536;
    if(zrun(s,4)) return 2;
    if((u32)s->r[1]!=(u32)q[42]||s->r[6]!=512||s->r[7]!=1536) return 3;
    COPY_RESULT
    q[44]=1536;q[45]=512;q[46]=0;
    printf("%03x",s->flags&0x8d5);
    for(int i=0;i<1024;i++){hash=(hash^q[i])*1099511628211ull; hash^=hash>>29;}
  }
  printf(" %016llx\n",(unsigned long long)hash);
}
'''
def get(path):
    with urllib.request.urlopen(URL+path, timeout=30) as f:
        return f.read().decode().splitlines()

def main():
    rows = [x.split('\t') for x in get('model.txt')]
    kinds = {x.split(' ',1)[1]:x.split(' ',1)[0] for x in get('list.txt')}
    result = {}
    with tempfile.TemporaryDirectory() as td:
        wd = Path(td)
        for i,(inst,checksum,flags) in enumerate(rows):
            if inst not in CASES:
                continue
            code, undef, changed = CASES[inst]
            (wd/'prog').write_bytes(bytes.fromhex(code+'c3'))
            out=subprocess.run([BIN,'xbox','prog','--raw-base','0x10000','--strict'],cwd=wd,capture_output=True,text=True)
            if out.returncode:
                result[inst]={'unsupported':out.stderr.strip()}
                continue
            init=','.join(str(int(kinds[r[0]]=='matmul')) for r in rows)
            copy=' '.join(f'q[{k}]=(u32)s->r[{k-41}];' for k in changed)
            extra=f'\nstatic const int real_rows[]={{ {init} }};\n'
            driver=RUN.replace('ROW',str(i)).replace('DIVIDE',str(int(inst.startswith('div')))).replace('COPY_RESULT',copy)
            (wd/'check.c').write_text(out.stdout+extra+driver)
            subprocess.run(['cc','-std=c11','-O2','check.c','-lm','-o','check'],cwd=wd,check=True)
            v=subprocess.run(['./check'],cwd=wd,capture_output=True,text=True,timeout=10)
            if v.returncode:
                result[inst]={'fault':v.returncode}
                continue
            observed,h=v.stdout.split()
            bad=sum(bool((int(flags[j:j+3],16)^int(observed[j:j+3],16)) & ~undef) for j in range(0,96,3))
            result[inst]={'cases':32,'model_hash':checksum,'computed_hash':h,'flag_mismatches':bad,'matches':h==checksum and bad==0}
    print(json.dumps({'lean_native':REV,'results':result},indent=2))
    assert len(result)==len(CASES) and all(d.get('matches') for d in result.values())

if __name__=='__main__':
    main()
