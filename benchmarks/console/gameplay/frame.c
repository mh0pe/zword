/* Re-enter generated C at an observed game_server_step boundary.
 * Only a private RAM snapshot and live registers initialize the replay. */
#define Z_CONSOLE_SERVICES 1
#include "replay.h"
#include <stdio.h>
#include <stdlib.h>
static unsigned exchanges, calls;
static int service(CPU *s, const char *name, u32 param) {
    if (!strcmp(name,"xboxkrnl!54:InterlockedExchange:fastcall:8")) exchanges++;
    return zx_service(s, name, param);
}
static void transfer(const CPU *s, u32 site, u32 target, unsigned call, unsigned depth) {
    printf("T %x %x %u\n", site, target, call);
    ++calls;
}
int main(void) {
    const unsigned size = 32u << 20;
    CPU s = {.size=size,.x87_control=0x37f,.have_segments=1};
    s.mem=malloc(size);
    if(!s.mem || fread(s.mem,1,size,stdin)!=size) return 1;
    u32 input[12];
    if(fread(input,sizeof(u32),12,stdin)!=12) return 2;
    for(unsigned i=0;i<8;i++)s.r[i]=input[i];
    s.fs_base=input[8];
    s.flags=input[9];
    u32 ball=input[10],n=input[11];
    if(ball>size-24 || n>256) return 3;
    ZXbox state={.thread=0x1600000,.text_base=0x11000,.text_size=0x1cd000,
                 .tsc_hz=733333333,.counter_hz=3375000};
    zx_bind(&s,&state);
    s.service=service;
    ZTrace trace={NULL,transfer,NULL};
    s.trace=&trace;
    u32 sp=(u32)s.r[4];
    if(sp>size-8) return 4;
    u32 period=rd32(&s,sp+4);
    for(u32 tick=0;tick<n;tick++){
        s.r[4]=sp;
        wr32(&s,sp,0);
        wr32(&s,sp+4,period);
        int rc=zrun_at(&s,0x4e2d0,5000000);
        u32 words[6];
        memcpy(words,s.mem+ball,sizeof(words));
        printf("R %u %u %x %u %u",tick,rc,s.pc,exchanges,calls);
        for(unsigned j=0;j<6;j++)printf(" %08x",words[j]);
        printf(" %08x\n",rd32(&s,0x24c900));
        if(rc || s.r[4]!=sp+4){free(s.mem);return 5;}
    }
    free(s.mem);
    return 0;
}
