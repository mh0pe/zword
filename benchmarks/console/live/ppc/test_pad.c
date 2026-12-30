/* Check PAD_ScanPads with a raw virtual pad. The getters and edge detection
 * run as guest code. No memory snapshot or precomputed button state. */
#define main bench_cold_main
#if WII
#include "../wii/cold.c"
#define SCAN 0x80031424u
#define RAW 0x80030e8cu
#else
#include "../gamecube/cold.c"
#define SCAN 0x8001d74cu
#define RAW 0x8001d1b4u
#endif
#undef main

static u32 invoke(CPU *s, u32 pc, u32 mask) {
    unsigned depth=1, reads=0;
    u32 budget=512;
    s->pc=pc;
    s->r[3]=0;
    s->lr=0;
    while (s->pc && budget) {
        --budget;
        if (s->pc==RAW) {
            need(depth==2 && ++reads==1, "unexpected PAD_Read");
            deliver_pad(s,s->r[3],mask);
            s->r[3]=0;
            s->pc=s->lr;
            --depth;
            continue;
        }
        need(zmodule()->step(s,&depth,&budget)==1 && !s->fault, "PAD guest step");
    }
    need(!s->pc && !depth && budget && reads==(pc==SCAN), "PAD return");
    return s->r[3];
}

int main(void) {
    CPU s={.base=BASE,.size=SIZE};
    s.mem=calloc(1,SIZE);
    need(s.mem && zmodule()->abi==1 && zmodule()->cpu_size==sizeof s, "ABI");
    s.r[1]=BASE + SIZE - 0x1000;
    u32 prior=0;
    for (u32 n=0;n<65536;++n) {
        /* Odd stride visits all 16-bit report words exactly once. */
        u32 mask=(n*40503u)&0xffffu;
        need(invoke(&s,SCAN,mask)==1, "port zero");
        need(invoke(&s,SCAN+0x1b4u,mask)==(mask&~prior), "down");
        need(invoke(&s,SCAN+0x1f4u,mask)==mask, "held");
        need(invoke(&s,SCAN+0x174u,mask)==(prior&~mask), "up");
        prior=mask;
    }
    free(s.mem);
    puts("65536 reports, 196608 getter values");
}
