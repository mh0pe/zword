/* Real Xermu MMIO, shared physical RAM and synchronous IRQ boundaries. */
#include "zxvk.h"
#define NV_BASE 0xfd000000u
#define NV_END  0xfd801000u
static zxvk *gpu;
static u32 nv[0x801000/4], nvreads, nvwrites, shutdown_record;
static u32 jumps,packets,methods,trap,halted,submits;
static void nv_reset(void){
    gpu=zxvk_open(ram,64<<20,0x3f00000);
    if(!gpu)exit(10);
}
static u32 sample(u32 off){
    u32 v;
    if(!zxvk_read(gpu,NV_BASE+off,4,&v))exit(11);
    return nv[off/4]=v;
}
static int consume(u32 from,u32 to){
    (void)from;(void)to;
    int r=zxvk_sync(gpu);
    u32 get=sample(0x800044),put=sample(0x800040);
    sample(0x140);sample(0x100);sample(0x400100);
    fprintf(stderr,"sync %d %x %x %x %x %x %d\n",r,get,put,nv[0x140/4],nv[0x100/4],nv[0x400100/4],zxvk_irq3(gpu));
    if(r<0)return 0;
    if(r){
        trap=sample(0x400708);
        fprintf(stderr,"trap %x %x %x\n",trap,sample(0x401a88),sample(0x40186c));
        if(!trap||!zxvk_irq3(gpu))return 0;
    }
    return 1;
}
static int nv_access(u32 a,u32 n,u64 *v,bool write){
    if(a<NV_BASE || a>=NV_END)return 0;
    u32 off=a-NV_BASE, value;
    if(!write){
        nvreads++;
        if(!zxvk_read(gpu,a,n,&value))return 0;
        *v=value;
        nv[off/4]=value;
        if(nvreads<215 || !(nvreads%100000))fprintf(stderr,"rd %x %x\n",off,value);
        return 1;
    }
    nvwrites++;
    if(!zxvk_write(gpu,a,n,(u32)*v))return 0;
    if(off==0x800040){
        submits++;
        if(!consume(0,0))return 0;
    }
    if(off==0x140||off==0x400100)sample(off);
    return 1;
}
static u32 wait_vblank,frames;
static bool pulsed;
static int capture(void){
    static u8 rgba[640*480*4];
    u32 base=sample(0x600800),lit=0,colors=0;
    if(!zxvk_rgba(gpu,640,480,rgba,sizeof rgba))return 0;
    for(size_t i=0;i<sizeof rgba;i+=4){
        if(rgba[i]|rgba[i+1]|rgba[i+2])lit++;
        if(memcmp(rgba,rgba+i,3))colors++;
    }
    unsigned char hash[32];
    if(!EVP_Digest(rgba,sizeof rgba,hash,NULL,EVP_sha256(),NULL))return 0;
    fprintf(stderr,"scanout %u %x %u %u ",++frames,base,lit,colors);
    for(unsigned j=0;j<32;j++)fprintf(stderr,"%02x",hash[j]);
    fprintf(stderr,"\n");
#ifdef ZX_ASSETS
    if((lit && colors) || frames==4)halted=0x600800;
#else
    halted=0x600800;
#endif
    return 1;
}
