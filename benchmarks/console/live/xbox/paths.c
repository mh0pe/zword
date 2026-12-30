#define Z_CONSOLE_SERVICES 1
#include "replay.h"
#include <stdio.h>

enum { SP=0x1fff000 };
#define CHECK(c) do { if (!(c)) {fprintf(stderr,"%x line %u: %s fault %u\n",s.pc,__LINE__,#c,s.fault); return __LINE__;} } while (0)

/* Stop after NtClose, before the caller updates thread-local last-error. */
int drives(u8 *mem,u32 size,u32 mask,u32 *count) {
    CPU s={.mem=mem,.size=size,.pc=0xd4fd0};
    ZXDrives drives={0};
    ZXbox x={.drives=&drives,.link_type=1};
    zx_bind(&s,&x);
    s.r[4]=SP;
    for (int i=0;i<26;i++) if ((mask>>i)&1)
        drives.slot[i]=(ZXDrive){.length=7,.bytes="\\Device"};
    const ZModule *z=zmodule();
    unsigned depth=1;
    u32 budget=10000, queries=0, steps=0;
    while (s.pc!=0xd50b0) {
        CHECK(++steps<10000);
        queries+=s.pc==0xd5046;
        int rc=z->step(&s,&depth,&budget);
        CHECK(rc==1 && !s.fault);
    }
    CHECK(s.r[6]==mask && !s.r[0] && depth==1);
    CHECK(!x.handles[0].kind);
    count[0]=queries; count[1]=steps;
    return 0;
}

int audio(u8 *mem,u32 size,u32 entry,u32 object,u32 format) {
    CPU s={.mem=mem,.size=size};
    s.r[4]=SP;
    wr32(&s,SP,0); wr32(&s,SP+4,object); wr32(&s,SP+8,format);
    CHECK(!s.fault);
    int rc=zrun_at(&s,entry,200000);
    CHECK(!rc && !s.fault && s.r[4]==SP+4);
    return 0;
}
