#include "zxvk.h"
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
enum {RAM=64u<<20, PR=RAM-(1u<<20), PB=0x100000, FB=0x200000,W=64,H=32,N=W*H};
static zxvk*d;
static uint32_t *p,put;
static uint32_t rd(uint32_t a){uint32_t x;assert(zxvk_read(d,0xfd000000+a,4,&x));return x;}
static void wr(uint32_t a,uint32_t x){assert(zxvk_write(d,0xfd000000+a,4,x));}
static void crtc(unsigned i,unsigned x){
    assert(zxvk_write(d,0xfd6013d4,1,i));
    assert(zxvk_write(d,0xfd6013d5,1,x));
}
static void obj(uint32_t h,uint32_t inst,uint32_t k,uint32_t base){
    wr(0x701000+h*8,h);wr(0x701004+h*8,0x80000000|(inst>>4));
    wr(0x700000+inst,k);wr(0x700004+inst,RAM-1);wr(0x700008+inst,base);
}
static void m(uint32_t op,uint32_t x){p[put++]=(1u<<18)|op;p[put++]=x;}
int main(void){
    setbuf(stdout,NULL);
    unsigned char *ram=aligned_alloc(4096,RAM);
    assert(ram); memset(ram,0,RAM);
    p=(uint32_t*)(ram+PB); uint32_t *fb=(uint32_t*)(ram+FB);
    d=zxvk_open(ram,RAM,PR);assert(d);
    printf("pci %08x pll %08x cfg %08x\n",rd(0x1804),rd(0x680500),rd(0x100200));
    wr(0x140,1);wr(0x600140,1);zxvk_tick(d,600);
    printf("irq3 %d pending %08x\n",zxvk_irq3(d),rd(0x100));
    assert(zxvk_irq3(d));wr(0x600100,1);assert(!zxvk_irq3(d));
    wr(0x600800,FB);crtc(0x28,3);crtc(0x13,W/2);crtc(0x01,W/8-1);crtc(0x12,H-1);
    obj(0x97,0x2000,0x97,0);obj(0x51,0x2020,2,0);obj(0x52,0x2040,2,PB);
    assert(rd(0x702000)==0x97&&*(uint32_t*)(ram+PR+0x2000)==0x97);
    *(uint32_t*)(ram+PR+0x2080)=0xabe010c1;
    assert(rd(0x702080)==0xabe010c1);
    wr(0x2210,0x10);wr(0x2504,1);wr(0x3204,0x100);wr(0x322c,0x204);
    wr(0x3244,0);wr(0x3240,0);wr(0x3200,1);wr(0x3250,1);wr(0x3220,1);
    m(0,0x97);m(0x194,0x51);m(0x198,0x51);
    m(0x200,W<<16);m(0x204,H<<16);m(0x208,0x128);m(0x20c,(W*4<<16)|(W*4));m(0x210,FB);m(0x214,0x300000);
    m(0x1d98,(W-1)<<16);m(0x1d9c,(H-1)<<16);
    uint32_t colors[]={0xff135abd,0xff8dd331};
    int pass=1;
    for(int i=0;i<2;i++){
        uint32_t x=colors[i]; m(0x1d90,x);m(0x1d94,0xf0);
        wr(0x800040,put*4); int s=zxvk_sync(d);
        printf("sync %d get=%x put=%x target=%x pmc=%x intr=%x pixel=%08x\n",s,rd(0x800044),rd(0x800040),put*4,rd(0x100),rd(0x400100),fb[0]);
        unsigned char out[N*4];int ok=zxvk_rgba(d,W,H,out,sizeof(out));assert(ok);
        int a=0,b=0;
        for(int j=0;j<N;j++){
            a+=fb[j]==x;
            b+=(out[4*j]==((x>>16)&255)&&out[4*j+1]==((x>>8)&255)&&out[4*j+2]==(x&255)&&out[4*j+3]==255);
        }
        printf("color=%08x exact_ram=%d/%d exact_scan=%d/%d rgba=%02x%02x%02x%02x\n",x,a,N,b,N,out[0],out[1],out[2],out[3]);
        if(s||rd(0x800044)!=put*4||a!=N||b!=N)pass=0;
    }
    wr(0x400140,1u<<20); /* PGRAPH ERROR */
    m(0x1d8c,0x00123000);m(0x1d90,0x00000567);
    m(0x100,0x1234); /* NO_OPERATION, nonzero data requests notification */
    m(0x1d90,0xffab6923);m(0x1d94,0xf0); /* must wait for notification ack */
    wr(0x800040,put*4);
    int trap=zxvk_sync(d);
    printf("trap %d irq3=%d method=%x data=%x source=%x blocked_pixel=%08x\n",
        trap,zxvk_irq3(d),rd(0x400704),rd(0x400708),rd(0x400108),fb[0]);
    printf("param_a=%08x param_b=%08x\n",rd(0x401a88),rd(0x40186c));
    if(rd(0x401a88)!=0x00123000 || rd(0x40186c)!=0x567)pass=0;
    if(trap!=1||!zxvk_irq3(d)||rd(0x400704)!=0x100||rd(0x400708)!=0x1234||
       rd(0x400108)!=1||fb[0]!=colors[1])pass=0;
    wr(0x400100,1u<<20);
    wr(0x400720,1);
    int resume=zxvk_sync(d);
    printf("resumed %d irq3=%d get=%x put=%x final_pixel=%08x\n",resume,zxvk_irq3(d),rd(0x800044),put*4,fb[0]);
    if(resume||zxvk_irq3(d)||rd(0x800044)!=put*4||fb[0]!=0xffab6923)pass=0;
    /* Single PUT, four successive software notifications. GET can equal
       PUT at once because fetched words remain pending in CACHE1. */
    assert(zxvk_notifications(d)==1);
    for(unsigned i=0;i<4;i++){
        p[put++]=(2u<<18)|0x1d8c; p[put++]=0x220000+i*4; p[put++]=0x663300+i;
        m(0x100,0xb2a);
    }
    m(0x1d90,0xff129436);m(0x1d94,0xf0);
    wr(0x800040,put*4); assert(zxvk_sync(d)==1);
    for(unsigned i=0;i<4;i++){
        uint32_t a=rd(0x401a88), b=rd(0x40186c);
        printf("pending[%u] get=%x put=%x irq=%d data=%x a=%x b=%x pixel=%08x\n",
            i,rd(0x800044),rd(0x800040),zxvk_irq3(d),rd(0x400708),a,b,fb[0]);
        assert(zxvk_irq3(d) && (rd(0x400100)&0x100000) && rd(0x400108)==1);
        assert(rd(0x400708)==0xb2a && a==0x220000+i*4 && b==0x663300+i);
        assert(fb[0]==0xffab6923 && zxvk_notifications(d)==1+i);
        wr(0x400100,1u<<20); /* no further PUT or explicit sync within DPC */
    }
    assert(zxvk_sync(d)==0 && !zxvk_irq3(d) && zxvk_notifications(d)==5);
    assert(rd(0x800044)==put*4);
    for(unsigned i=0;i<N;i++)assert(fb[i]==0xff129436);
    printf("four ACKs delivered, resumed pixel=%08x\n",fb[0]);
    assert(zxvk_av(d,0,0x12,640*4));
    unsigned char *large=calloc(640*480,4);
    assert(large && zxvk_rgba(d,640,480,large,640*480*4));
    printf("AV mode RGBA=%02x%02x%02x%02x\n",large[0],large[1],large[2],large[3]);
    assert(large[0]==0x12 && large[1]==0x94 && large[2]==0x36 && large[3]==255);
    free(large);
    assert(zxvk_av(d,0,0,0));
    zxvk_close(d);free(ram);puts(pass?"PASS":"FAIL");return !pass;
}
