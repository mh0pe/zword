/* Verify the release's 32-way status switch using generated guest code. */
#define Z_CONSOLE_SERVICES 1
#include "replay.h"
#include <stdio.h>

static u8 ram[3<<20];
static u32 hit, target;

static void edge(const CPU *s, u32 site, u32 dst, unsigned link, unsigned depth) {
    (void)s;
    if (site!=0x7ce82 || link || depth || hit++) hit=2;
    target=dst;
}

int main(void) {
    const ZModule *m=zmodule();
    if (!m || m->abi!=1 || m->cpu_size!=sizeof(CPU) || !m->image ||
        strcmp(m->image,"e7a6bdbbee7600be22c22e2098447dcb65731266721639d0e9b47be1bce1d508")) return 1;
    if (fread(ram,1,sizeof ram,stdin)!=sizeof ram) return 1;
    ZTrace trace={NULL,edge,NULL};
    for (u32 row=0; row<34; row++) {
        u32 arg=row==33 ? UINT32_MAX : row;
        CPU s={.mem=ram,.size=sizeof ram,.pc=0x7ce60,.flags=2,.trace=&trace};
        s.r[4]=0x2ff000;
        wr32(&s,0x2ff004,arg);
        hit=target=0;
        unsigned depth=0,budget=32;
        while (budget && !s.fault && !hit && s.pc!=0x7d023) {
            --budget;
            if (m->step(&s,&depth,&budget)<=0) return 2;
        }
        u32 expected=row<32 ? rd32(&s,0x1df518+4*row) : 0x7d023;
        if (s.fault || s.pc!=expected || hit!=(row<32) ||
            (hit && (target!=expected || s.r[0]!=target)) || depth ||
            s.r[4]!=0x2feff4) return 3;
        printf("%x %x %u\n",arg,s.pc,hit);
    }
}
