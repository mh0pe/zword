"""Independent small vectors for control flow, FP, ABI, memory and virtual dispatch."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def run(binary):
    with tempfile.TemporaryDirectory() as temp:
        wd = Path(temp)
        def check(name, platform, code, body, extra=(), *, strict=True):
            data = bytes.fromhex(code) if isinstance(code,str) else b''.join(
                w.to_bytes(4, 'little' if platform=='ps2' else 'big') for w in code)
            (wd/'raw').write_bytes(data)
            cmd=[binary,platform,'raw','--raw-base','0x1000',*extra]
            if strict:
                cmd.append('--strict')
            job=subprocess.run(cmd,cwd=wd,capture_output=True,text=True)
            if job.returncode:
                raise ValueError((name,job.stderr))
            info=json.loads(job.stderr)
            (wd/'case.c').write_text(job.stdout+"""
#include <assert.h>
int main(void) {
    u8 mem[256]={0}; CPU state={0}, *s=&state;
    s->mem=mem; s->size=256;
""" + body + "\nreturn 0;}\n")
            subprocess.run([os.environ.get("CC","cc"),"-std=c11","-O2","-ffp-contract=off",
                            "-fno-sanitize-recover=all","-fsanitize=undefined","case.c","-lm","-o","case"],
                           cwd=wd,check=True)
            subprocess.run([wd/'case'],cwd=wd,check=True,timeout=10)
            print('pass',name)
            return info
        ret=0x4e800020
        check("quantize-pair-alias","gamecube",[0xe0230000,0x1021082a,0xf0230008,ret],"""
        s->r[3]=32; s->gqr[0]=0x01060106; mem[32]=0xf0; mem[33]=100;
        assert(zrun(s,8)==0); assert(s->f[1][0]==-16 && s->f[1][1]==100);
        assert(mem[40]==224 && mem[41]==127);
        """)
        check("big-endian-and-bounds","wii",[0x80630000,ret],"""
        s->r[3]=0;mem[0]=0xf0;mem[3]=0x24;
        assert(!zrun(s,2) && s->r[3]==0xf0000024u);
        s->r[3]=253;assert(zrun(s,2)==1);
        """)
        check("stop-at-before-budget","wii",[0x38600004],"assert(!zrun(s,1) && s->pc==0x1004 && s->r[3]==4);",
              ['--stop-at','0x1004'])
        check("budget","wii",[0x48000000],"assert(zrun(s,50)==2);")
        jr=0x03e00008
        info=check("likely-annulled-slot","ps2",[0x50800002,0x24020007,0x24020009,jr,0x24420001],"""
        s->r[4]=0; assert(!zrun(s,4) && s->r[2]==8);
        s->r[4]=1; assert(!zrun(s,4) && s->r[2]==10);
        """)
        assert info["abi"]["possible_integer_arguments"]==[4]
        assert info["abi"]["result_registers_written_on_all_returns"]==[2]
        check("delay-before-branch","ps2",[0x10800002,0x24040001,0x24020009,jr,0],"""
        assert(!zrun(s,4)&&s->r[4]==1&&s->r[2]==0);
        """)
        # Vsub.xyz vf6,vf4,vf5. Destination mask 0b1110 preserves w.
        check("mmi-and-vu0","ps2",[0x704344c9,0x4bc521ac,jr,0],"""
        s->r[2]=17; s->r[3]=19;s->hi[2]=24;s->hi[3]=25;
        for(int i=0;i<4;i++){s->v[4][i]=(float)i;s->v[5][i]=0.25f;}
        assert(!zrun(s,5)&&s->r[8]==2&&s->hi[8]==1);
        for(int i=0;i<4;i++)assert(s->v[6][i]==(i<3?(float)i-0.25f:0.0f));
        """)
        check("x87","xbox","d900 d84004 d95808 c3","""
        s->r[0]=16; s->x87_control=0x37f;
        wr32(s,16,0x3fc00000);wr32(s,20,0x40100000);
        assert(!zrun(s,8)&&rd32(s,24)==0x40700000&&s->depth==0);
        """)
        # FPATAN pops one register. FSTP ST(1) writes the empty destination
        # before popping, so the return value remains at the new stack top.
        check("x87-store-pop-empty-dst","xbox","d9e8 d9e8 d9f3 ddd9 c3","""
        s->x87_control=0x37f;
        assert(!zrun(s,8) && s->depth==1 && s->top==0);
        assert(fabsl(s->st[0]-atan2l(1.L,1.L))<1.e-16L);
        """)
        check("x87-store-extend","xbox","ddd1 c3","""
        s->top=7; s->depth=1; s->st[7]=2.5L;
        assert(!zrun(s,2) && s->depth==2 && s->top==7 && s->st[0]==2.5L);
        """)
        check("x87-store-underflow","xbox","ddd9 c3","""
        assert(zrun(s,2)==9 && s->depth==0);
        """)
        check("x87-store-hole","xbox","dddA c3","""
        s->depth=1;
        assert(zrun(s,2)==9 && s->depth==1);
        """)
        for op in ("d9f5", "d9f8"):
            check("x87-masked-remainder-"+op,"xbox",op+" ddd9 c3","""
            s->x87_control=0x37f; s->depth=2;
            assert(!zrun(s,3) && s->depth==1 && (s->x87_status&1));
            assert(isnan(s->st[1]) && signbit(s->st[1]));
            """)
            check("x87-infinite-divisor-"+op,"xbox",op+" c3","""
            s->x87_control=0x37f; s->depth=2;
            s->st[0]=-0.0L; s->st[1]=INFINITY; s->x87_status=0x4701;
            assert(!zrun(s,2) && s->x87_status==1 && signbit(s->st[0]));
            """)
            check("x87-unmasked-remainder-"+op,"xbox",op+" c3","""
            s->x87_control=0x37e; s->depth=2; s->st[0]=1;
            assert(zrun(s,2)==9 && s->st[0]==1);
            """)
        check("emms-clear-tags","xbox","0f77 c3","""
        s->top=3;s->depth=8;s->st[3]=7.25L;s->x87_status=0x4500;s->x87_control=0xb7f;
        s->flags=0x241;
        assert(!zrun(s,3)&&s->depth==0&&s->top==3&&s->st[3]==7.25L);
        assert(s->x87_status==0x4500&&s->x87_control==0xb7f&&s->flags==0x241);
        """)
        check("sse","xbox","0f1000 0f584010 0f114020 c3","""
        for(int i=0;i<8;i++)wr32(s,i*4,0x3f800000);
        assert(!zrun(s,8));
        for(int i=0;i<4;i++)assert(rd32(s,32+4*i)==0x40000000);
        """)
        info=check("vtable-and-guest-stack","xbox","8b01 ff5004 c3 b82a000000 c3 00000000 06100000","""
        s->r[1]=12; s->r[4]=200; wr32(s,12,40); wr32(s,44,0x1006);
        assert(!zrun(s,12) && s->r[0]==42 && s->r[4]==204);
        wr32(s,44,0x6000);s->r[4]=200;assert(zrun(s,12)==3);
        """,['--vtable','0x100c'],strict=False)
        assert info['object_evidence']['vtable_targets'][0]['target']==0x1006
        assert info["object_evidence"]["virtual_call_candidates"]==[
            {"vptr_load":4096,"object_offset":0,"slot":1,"call":4098}]
        info=check("frame-args-and-ret","xbox","5589e58b45085dc20400","""
        s->r[4]=120; s->r[5]=119; wr32(s,124,42);
        assert(!zrun(s,8) && s->r[0]==42 && s->r[4]==128 && s->r[5]==119);
        """)
        assert info["abi"]["x86_stack"]["entry_esp_reads"]=={"4":[4099]}
        assert info["abi"]["x86_stack"]["ret_cleanup_bytes"]=={"4103":4}
        check("ppc-msr-sprg","gamecube",[0x7ce000a6,0x68e78000,0x7ce00124,0x7c7042a6,ret],"""
        s->ppc_sprg[0]=9;
        assert(!zrun(s,5)&&s->ppc_msr==0x8000&&s->r[3]==9);
        """)
        check("ppc-reversed-word","wii",[0x7d204c2c,ret],"""
        wr32(s,32,0x12345678);s->r[9]=32;
        assert(!zrun(s,2)&&s->r[9]==0x78563412);
        """)
        proof=check("ppc-ctr","wii",[0x39801010,0x7d8903a6,0x4e800421,ret,0x3860002a,ret],
                    "assert(!zrun(s,7)&&s->r[3]==42);")
        assert proof["fixed_targets"]=={"4104":4112}
        proof=check("jalr-latch","ps2",[0x24191014,0x0320f809,0x24190000,jr,0,0x2402002a,jr,0],
                    "assert(!zrun(s,7)&&s->r[2]==42&&s->r[25]==0);")
        assert proof["fixed_targets"]=={"4100":4116}
        check("ee-likely-break","ps2",[0x50800001,0x1cd,jr,0],"""
        s->r[4]=1;assert(!zrun(s,2)&&s->ee_status==0);s->r[4]=0;
        assert(zrun(s,2)==9&&s->ee_epc==4096&&(s->ee_cause>>31)&&s->ee_bd);
        """)
        check("unbound-syscall","ps2",[12,jr,0],"assert(zrun(s,3)==10);",strict=False)
        check("rep-movs","xbox","fc f3a4 c3","""
        s->r[1]=4; s->r[6]=0; s->r[7]=1; mem[0]=0x42;
        assert(!zrun(s,6)&&s->r[1]==0&&mem[4]==0x42);
        """)
        check("mul-bswap","xbox","f7e1 0fc8 c3","""
        s->r[0]=0x80000000; s->r[1]=3;
        assert(!zrun(s,3)&&s->r[0]==128&&s->r[2]==1&&(s->flags&0x801)==0x801);
        """)
        check("lock-cmpxchg","xbox","f00fb132 c3","""
        s->r[0]=9; s->r[2]=32; s->r[6]=55; wr32(s,32,9);
        assert(!zrun(s,2)&&rd32(s,32)==55&&(s->flags&64));
        """)
        proof=check("fixed-reg-call","xbox","b808100000 ffd0 c3 b82a000000 c3",
                    "s->r[4]=200;assert(!zrun(s,7)&&s->r[0]==42&&s->r[4]==204);")
        assert proof["fixed_targets"]=={"4101":4104}
        # A second root can enter after the MOV. Retain dynamic dispatch.
        multi=check("other-entry","xbox","b808100000 ffd0 c3 b82a000000 c3",
                    "s->r[4]=200;assert(!zrun(s,7)&&s->r[0]==42);",
                    ["--target","0x1005","--target","0x1008"],strict=False)
        assert multi["indirect_sites"]==[4101] and not multi["fixed_targets"]
        for platform,code in [('xbox','0f0b'),('ps2','0c000000'),('gamecube','00000000'),('wii','0000')]:
            (wd/'bad').write_bytes(bytes.fromhex(code))
            p=subprocess.run([binary,platform,'bad','--raw-base','0x1000','--strict'],
                             cwd=wd,capture_output=True,timeout=10)
            assert p.returncode!=0 and not p.stdout and json.loads(p.stderr.splitlines()[0])['gaps']
            print("pass unsupported",platform)


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve())
