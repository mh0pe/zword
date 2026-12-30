/* Standalone tests for the VU status service. No ELF or Play! required. */
#define Z_BIG 0
#include "cpu.h"
#include "ps2/ee.h"
#include "vu_status.h"
#include <assert.h>
#include <stdio.h>

static u8 ram[64];

static u32 vsub(unsigned lanes, unsigned dst, unsigned lhs, unsigned rhs) {
    return 0x4a00002cu | (lanes<<21) | (rhs<<16) | (lhs<<11) | (dst<<6);
}

static int refresh(CPU *s, const char *name, u32 previous) {
    assert(!strcmp(name,"ee.vu_status") && previous==0x321);
    return vector_status(s, 0, sizeof ram);
}

static CPU base(void) {
    CPU s={0};
    s.mem=ram;
    s.size=sizeof ram;
    s.service=refresh;
    s.ee_vu_status=0x321;
    s.r[5]=42;
    wr32(&s,0,0x48c08000); /* Clear sticky flags. */
    wr32(&s,4,vsub(8,3,1,2));
    wr32(&s,8,vsub(4,4,1,2));
    for (unsigned i=12;i<28;i+=4) wr32(&s,i,0x4a0002ff);
    wr32(&s,28,0x48458000); /* CFC2 a1, vi16 */
    s.pc=28;
    s.v[1][0]=1;
    s.v[2][0]=2;
    s.v[1][1]=s.v[2][1]=3;
    return s;
}

static void reject(CPU *s) {
    ee_read_vu_status(s,5);
    assert(s->fault==10 && s->ee_vu_status==0x321 && s->r[5]==42);
}

int main(void) {
    CPU s=base();
    ee_read_vu_status(&s,5);
    /* Both sticky bits are set. The last operation saw zero only. */
    assert(!s.fault && s.ee_vu_status==0xc1 && s.r[5]==0xc1);
    s=base(); wr32(&s,0,0); reject(&s);              /* No reset. */
    s=base(); wr32(&s,12,0); reject(&s);             /* Short drain. */
    s=base(); wr32(&s,8,vsub(4,4,3,2)); reject(&s); /* Overwritten input. */
    s=base(); wr32(&s,4,vsub(8,1,1,2)); reject(&s); /* In-place result. */
    s=base(); wr32(&s,28,0x48458800); reject(&s);   /* Different register. */
    s=base(); s.v[1][0]=INFINITY; reject(&s);
    s=base(); s.pc=sizeof ram; reject(&s);
    puts("VU status and rejection paths passed");
}
