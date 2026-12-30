/* Check draw_prim_end's vertex count before writing a GIF packet. */
#include <assert.h>
#include <fenv.h>
#include <stdio.h>
#include "replay.h"

static u8 ram[0x500000];

static u32 count(int rounding) {
    CPU c={0};
    c.mem=ram;
    c.size=sizeof ram;
    c.pc=0x12c468;
    wr32(&c,0x4c9740,0x200000);
    c.r[4]=0x200000+16+2880; /* tag plus 120 vertices at 24 bytes */
    c.r[5]=3;
    assert(!fesetround(rounding));
    unsigned depth=1;
    u32 budget=40;
    for (u32 pc=0x12c468;pc<0x12c4c8;pc+=4) {
        assert(c.pc==pc);
        assert(zmodule()->step(&c,&depth,&budget)==1);
        assert(!c.fault);
    }
    return rd32(&c,0x4c9744);
}

int main(void) {
    assert(zmodule()->abi==1 && zmodule()->cpu_size==sizeof(CPU));
    int old=fegetround();
    assert(count(FE_TOWARDZERO)==119);
    assert(count(FE_TONEAREST)==120);
    assert(!fesetround(old));
    puts("draw_prim_end returned 119 truncated and 120 nearest");
}
