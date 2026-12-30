/* Execute the XBE's mount caller and unmount function with a single DOS table. */
#define Z_CONSOLE_SERVICES 1
#include "replay.h"
#include <stdio.h>
#include <stdlib.h>

static u8 ram[32u<<20];
static ZXDrives table;
static ZXbox hw;
static CPU cpu;
static const u32 sp=0x1fff000;

static int run(u32 start,u32 end) {
    unsigned depth=0;
    u32 budget=65536;
    cpu=(CPU){.mem=ram,.size=sizeof ram,.pc=start,.flags=2,.x87_control=0x37f};
    zx_bind(&cpu,&hw);
    cpu.r[4]=sp;
    const ZModule *m=zmodule();
    if (m->abi!=1 || m->cpu_size!=sizeof cpu || !m->image ||
        strcmp(m->image,"e7a6bdbbee7600be22c22e2098447dcb65731266721639d0e9b47be1bce1d508")) return 1;
    while (cpu.pc!=end && !cpu.fault && budget) {
        printf("%x\n",cpu.pc);
        --budget;
        if (m->step(&cpu,&depth,&budget)<=0) break;
    }
    if (cpu.pc!=end || cpu.fault || depth || cpu.r[4]!=sp || (u8)cpu.r[0]!=1) {
        fprintf(stderr,"stopped at %x, fault %u, depth %u, esp %x, al %x\n",
                cpu.pc,cpu.fault,depth,(u32)cpu.r[4],(u8)cpu.r[0]);
        return 1;
    }
    return 0;
}

int main(void) {
    if (fread(ram,1,sizeof ram,stdin)!=sizeof ram) return 1;
    hw.drives=&table;
    ZXDrive *d=&table.slot['E'-'A'];
    if (run(0x807d4,0x807ea) || d->length!=28 ||
        memcmp(d->bytes,"\\Device\\Harddisk0\\Partition1",28)) return 2;
    /* The unmount API is a separate entry. Stop immediately before its RET. */
    wr32(&cpu,sp,0);
    wr32(&cpu,sp+4,'E');
    if (run(0xd7db0,0xd7e00) || d->length) return 3;
    return 0;
}
