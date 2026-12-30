/* Unit tests for the bounded PFIFO trace model. No game media. */
#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
static u8 ram[64<<20];
#include "video.h"

int main(void){
    nv_reset();
    u64 x=0;
    assert(nv_access(NV_BASE+0x680500,4,&x,false)&&x==0x11c01);
    assert(!nv_access(NV_END,4,&x,false));
    assert(!nv_access(NV_BASE+1,4,&x,false));
    assert(!consume(1,4));
    assert(!consume(sizeof ram,4));
    assert(!consume(0,sizeof ram));
    const u32 jump=0x101;
    memcpy(ram,&jump,4);
    assert(consume(0,0x100)&&jumps==1);
    const u32 submit[]={0x40000,13,0x41d8c,0x123,0x41d90,0x456,0x40100,0xb2a,0x41d94,0xf1};
    memcpy(ram+0x100,submit,sizeof submit);
    assert(!consume(0x100,0x104));
    assert(consume(0x100,0x128));
    assert(nv[0x800044/4]==0x120 && nv[0x401a88/4]==0x123 && nv[0x40186c/4]==0x456);
    assert(trap==0xb2a && nv[0x100/4]==0x1000 && methods==4 && packets==4);
    x=0x100000;
    assert(nv_access(NV_BASE+0x400100,4,&x,true) && !nv[0x100/4]);
    trap=0;
    assert(consume(0x120,0x128) && halted==0x1d94 && nv[0x800044/4]==0x120);
    assert(!method(8,0,13) && !method(0,0,12) && !method(0,3,1));
    assert(!shutdown_record);
}
