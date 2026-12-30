/* Run the ELF's five clipping sequences using actual translated instructions.
 * Each test starts at CTC2 and ends after the ANDI on the status result. */
#include <stdio.h>
#include <assert.h>
#include "replay.h"
#include "vu_status.h"

static u8 mem[0x135de0];

static int service(CPU *s, const char *name, u32 value) {
    assert(!strcmp(name,"ee.vu_status"));
    assert(!(value&0xfc0u));
    return vector_status(s,0x100000,sizeof mem);
}

static void slice(u32 site, unsigned reg, unsigned corner, unsigned lane,
                  float coordinate, unsigned expected) {
    CPU c={0};
    c.pc=site-48;
    c.mem=mem;
    c.size=sizeof mem;
    c.service=service;
    c.ee_vu_status=0xfff;
    for (unsigned i=0;i<4;i++) {
        c.v[7][i]=10;
        c.v[6][i]=c.v[8][i]=c.v[9][i]=5;
    }
    c.v[corner][lane]=coordinate;
    unsigned depth=1;
    u32 budget=16;
    for (unsigned i=0;i<15;++i) {
        assert(c.pc == site-48+4*i);
        assert(zmodule()->step(&c,&depth,&budget)==1);
        assert(!c.fault);
    }
    assert(c.r[reg] == expected);
}

int main(int argc,char **argv) {
    assert(argc==2);
    FILE *game=fopen(argv[1],"rb");
    assert(game && !fseek(game,0x1000,SEEK_SET));
    assert(fread(mem+0x100000,1,0x35de0,game)==0x35de0);
    fclose(game);
    assert(zmodule()->abi==1 && zmodule()->cpu_size==sizeof(CPU));
    u32 sites[]={0x110128,0x110960,0x111254,0x111b14,0x113eb8};
    for (unsigned i=0;i<5;i++) {
        unsigned r=(i==1 || i==4)?4:8;
        slice(sites[i],r,6,0,5,0);
        slice(sites[i],r,6,0,0,0x40);
        slice(sites[i],r,6,1,-1,0x80);
        slice(sites[i],r,8,2,-1,0);  /* z masked off */
        slice(sites[i],r,8,3,-1,0x80); /* w has lower bound only */
        slice(sites[i],r,9,0,10,0x40);
        slice(sites[i],r,9,1,11,0x80);
    }
    puts("35 EE VU clipping cases passed");
}
