#include "replay.h"
/* Run a single transfer. Reuse the guest buffer and restore the scratch
 * return slot before Unicorn executes the same instruction. */
int dispatch_check(u8 *mem,u32 size,u32 pc,u32 dst,const u32 *regs,u32 resume) {
    CPU cpu={.mem=mem,.size=size,.pc=pc};
    for (unsigned i=0;i<8;i++) cpu.r[i]=regs[i];
    const ZModule *m=zmodule();
    if (!m || m->abi!=1 || m->cpu_size!=sizeof cpu) return 1;
    u32 sp=regs[4], prev=rd32(&cpu,sp-4);
    unsigned depth=1;
    u32 budget=4;
    if (m->step(&cpu,&depth,&budget)!=1 || cpu.fault || cpu.pc!=dst) return 2;
    if (depth!=(resume?2u:1u) || cpu.r[4]!=sp-(resume?4u:0u)) return 3;
    if (rd32(&cpu,sp-4)!=(resume?resume:prev)) return 4;
    wr32(&cpu,sp-4,prev);
    for (unsigned i=0;i<8;i++) if(i!=4 && cpu.r[i]!=regs[i]) return 5;
    return cpu.fault ? 6 : 0;
}

int check_skip(u8 *mem,u32 size,u32 start,u32 stop,u32 site,u32 owner,u32 *pcs,u32 count) {
    CPU cpu={.mem=mem,.size=size,.pc=start};
    const ZModule *m=zmodule();
    if (!m || m->abi!=1 || m->cpu_size!=sizeof cpu) return 1;
    cpu.r[7]=owner;
    cpu.r[4]=0x1c00200;
    unsigned depth=1;
    u32 budget=64;
    for (u32 i=0;i<count;i++) {
        if (cpu.pc!=pcs[i] || cpu.pc==site || cpu.pc==stop) return 2;
        if (m->step(&cpu,&depth,&budget)!=1 || cpu.fault || depth!=1) return 3;
    }
    return cpu.pc==stop ? 0 : 4;
}
