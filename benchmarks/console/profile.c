/* Replay trusted fixtures in a private RAM image per case. This driver never
 * supplies an indirect PC, changes a callback slot or completes a failed call. */
#define Z_CONSOLE_SERVICES 1
#include "replay.h"
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#include "profile_config.h"

typedef struct { u32 pc, addr, value; } Load;
typedef struct {
    Load loads[64];
    u32 seen;
    u32 entry;
    int (*next)(CPU *, const char *, u32);
} Context;
static const u8 *reference;
static void observe(const CPU *s, u32 pc, u32 addr, u32 word) {
    Context *ctx=s->trace->user;
    ctx->loads[ctx->seen++ % 64]=(Load){pc,addr,word};
}
static void transfer(const CPU *s, u32 site, u32 target, unsigned call, unsigned depth) {
    Context *ctx=s->trace->user;
    Load last={0};
    /* Equality alone does not establish dataflow. Retain the matching load
     * as a hint so independent slot checks can be made by the reader. */
    for(u32 i=0;i<ctx->seen && i<64;i++){
        Load v=ctx->loads[(ctx->seen-1-i)%64];
        if(v.value==target){last=v;break;}
    }
    printf("T %u %u %u %u %u %u\n",site,target,call,depth,last.pc,last.addr);
}
#ifdef EE
static bool unchanged(const CPU *s) {
    for(size_t i=0;i<sizeof(text_ranges)/sizeof(text_ranges[0]);i++){
        u32 a=text_ranges[i][0]-BASE, n=text_ranges[i][1];
        if(n>RAM || a>RAM-n || memcmp(reference+a,s->mem+a,n)) return false;
    }
    return true;
}
#endif
static int service(CPU *s,const char *name,u32 arg) {
    Context *ctx=s->trace->user;
    u32 pc=s->pc;
    int rc=ctx->next(s,name,arg);
    printf("S %u %s %u %d %u\n",pc,name,arg,rc,s->fault);
#ifdef EE
    if(rc && !strcmp(name,"ee.syscall") && getenv("Z_EE_REPORT")){
        u32 a=(u32)s->r[4], b=(u32)s->r[5];
        fprintf(stderr,"EE_STOP %x %x %x %x %x",ctx->entry,pc,arg,a,b);
        if((arg==0x77 || arg==(u32)-0x77) && b && b<=32 && !(a&3) &&
           a<=RAM-b*16){
            for(u32 j=0;j<b*16;j+=4){
                u32 word;
                memcpy(&word,s->mem+a+j,4);
                fprintf(stderr," %x",word);
            }
        }
        fputc('\n',stderr);
    }
    if(!rc && !s->fault && !strcmp(name,"ee.syscall") && (arg==0x10 || arg==0x12)){
        const ZEHandler *h=ze_handler(s,arg==0x12,(u32)s->r[4],(u32)s->r[2]);
        if(h && s->r[2]) printf("H %u %u %u %u %u\n",pc,arg,h->line,h->pc,h->gp);
    }
#endif
    return rc;
}
#ifdef XBOX
/* Pinned Neverball XBE only. Replay the guest lock/list initializers,
 * including the startup mutant creation at 0x1dd040. The image's TLS
 * directory and the instructions at 0x1dd016 determine the index. */
static int runtime(CPU *s) {
    CPU boot=*s;
    boot.trace=NULL;
    u32 start=rd32(&boot,0x1f7698),end=rd32(&boot,0x1f769c);
    u32 index=rd32(&boot,0x1f76a0),zero=rd32(&boot,0x1f76a8);
    if(start!=0x278000 || end!=0x278110 || index!=0x27562c || zero) return 1;
    u32 tls_end=0x1f00000,tls_start=tls_end-(end-start);
    u32 offset=((start-end-zero-16u)>>2)|0xc0000003u;
    boot.have_segments=s->have_segments=1;
    boot.fs_base=s->fs_base=0x1700000;
    wr32(&boot,boot.fs_base+4,tls_end);
    wr32(&boot,index,offset);
    wr32(&boot,tls_end+4*offset,tls_start);
    memcpy(boot.mem+tls_start,boot.mem+start,end-start);
    /* Keep the boot stack separate from all measured argument slots. */
    u32 sp=0x1e00000;
    /* The startup routine at 0x1dd039 initializes the runtime and each
     * standard stream through the same guest wrapper. */
    for(u32 i=0;i<4;i++){
        u32 p=i ? rd32(&boot,0x211f90+(i-1)*4)+0x34 : 0x27388c;
        boot.r[4]=sp;
        wr32(&boot,sp+4,p);
        wr32(&boot,sp+8,i!=0);
        if(i){
            /* Map stdin to empty RAM and stdout/err to independent 1 MiB
             * scratch files. The guest never touches a native descriptor. */
            ZXbox *x=s->platform;
            x->files[i]=(ZXFile){.buffer=0x1800000+(i-1)*0x100000,
                .capacity=0x100000,.writable=i!=1};
            u32 handle=zx_new_handle(x,(ZXHandle){.kind=ZX_FILE,.file=i,
                .access=i==1?1u:2u,.share=3});
            if(!handle || rd32(&boot,p-0x34)!=UINT32_MAX)return 6;
            wr32(&boot,p-0x34,handle);
        }
        if(zrun_at(&boot,0x115fd0,4096) || boot.r[0]!=1 || !rd32(&boot,p)) return 2;
    }
    boot.r[4]=sp;
    if(zrun_at(&boot,0x1179c0,4096)) return 3;
    boot.r[4]=sp;
    if(zrun_at(&boot,0x1179f0,4096)) return 4;
    if(rd32(&boot,0x275650)!=tls_start+8 || rd32(&boot,0x27564c)!=tls_start+8) return 5;
    return boot.fault;
}
#endif

int main(void) {
    int fd=open("ram.bin",O_RDONLY);
    if(fd<0)return 1;
    reference=mmap(NULL,RAM,PROT_READ,MAP_PRIVATE,fd,0);
    if(reference==MAP_FAILED)return 2;
    unsigned entry,init,arg,arg2;
    while(scanf("%u %u %u %u",&entry,&init,&arg,&arg2)==4){
        CPU s={.size=RAM,.base=BASE,.flags=2,.x87_control=0x37f};
        s.mem=mmap(NULL,RAM,PROT_READ|PROT_WRITE,MAP_PRIVATE,fd,0);
        if(s.mem==MAP_FAILED)return 3;
        s.r[SP]=BASE+RAM-4096;
        Context ctx={.entry=entry};
        ZTrace trace={observe,transfer,&ctx};
        s.trace=&trace;
#if Z_BIG
        ZPower state={.libogc_sync=1,.wii=WII,.reference=reference,.reference_size=RAM};
        for(size_t i=0;i<sizeof(text_ranges)/sizeof(text_ranges[0]);i++){
            state.text_base[i]=text_ranges[i][0];
            state.text_size[i]=text_ranges[i][1];
        }
        if(WII)s.ppc_hid4=0x80000000u;
#ifdef STARTUP_R13
        s.r[2]=STARTUP_R2;
        s.r[13]=STARTUP_R13;
#endif
        zp_bind(&s,&state);
#elif defined(EE)
        ZEE state={.revalidate=unchanged,.thread=1,.stack_base=0x1f00000,.stack_size=0x100000,
                   .heap_valid=true,.heap_end=0xf00000,.timer2_valid=true};
        state.iop_size=2u<<20;
        state.iop=calloc(1,state.iop_size);
        if(!state.iop)return 11;
#ifdef STARTUP_GP
        s.r[28]=STARTUP_GP;
        state.gp=STARTUP_GP;
        state.register_io=true;
#endif
        ze_bind(&s,&state);
#else
        ZXbox state={.vm_base=0x800000,.vm_bytes=0x800000,.thread=0x1600000,.heap_base=0x1000000,.heap_bytes=0x400000,.heap_physical=0x1000000,
                     .text_base=0x11000,.text_size=0x1cd000,.tsc_hz=733333333,.counter_hz=3375000};
#ifdef STARTUP_CPUID
        STARTUP_CPUID
#endif
        zx_bind(&s,&state);
        int init_rc=runtime(&s);
        if(init_rc){fprintf(stderr,"runtime init %d\n",init_rc);return 12;}
#endif
        ctx.next=s.service;
        s.service=service;
        printf("B %u %u %u %u\n",entry,init,arg,arg2);
        if(init){
#ifdef XBOX
            u32 sp=(u32)s.r[SP];
#ifdef XBOX_STATES
            if(entry==0x32260){
                state.push_base=0x1400000;
                state.push_size=0x100000;
                if(rd32(&s,0x275094))return 13;
                wr32(&s,0x275094,state.push_base);
            }
            if(entry==0x32330){
                wr32(&s,sp+4,0);
                if(zrun_at(&s,init,4096)) return 14;
                s.r[SP]=sp;
                if(zrun_at(&s,0x32260,65536) || rd32(&s,0x23b61c)!=1)return 15;
                s.r[SP]=sp;
            }
#endif
            wr32(&s,sp+4,arg);
            int irc=zrun_at(&s,init,4096);
            if(irc || (u32)s.r[SP]!=sp+4) return 4;
            s.r[SP]=sp;
            wr32(&s,sp+4,arg2);
#ifndef XBOX_STATES
            wr32(&s,sp+8,1);
#endif
#elif defined(EE)
            /* Construct guest objects in scratch RAM using the release
             * constructors. Only data pointers are passed by the host. */
            const u32 obj=0x1000000,world=0x1100000,buf=0x1200000;
            s.r[4]=obj;
            int irc=zrun_at(&s,init,4096);
            if(irc || !rd32(&s,obj))return 5;
            printf("C %u\n",rd32(&s,obj));
            if(arg==1){
                s.r[4]=buf;
                s.r[5]=obj;
            }else if(arg==2){
                s.r[4]=obj;
                s.r[5]=arg2;
            }else if(arg==3){
                s.r[4]=world;
                /* A zeroed world fixture, not a running level. */
                wr32(&s,world+0x164,obj);
                wr32(&s,world+0x160,buf);
                s.r[4]=world;
            }else if(arg==4){
                s.r[4]=world;
                if(zrun_at(&s,0x11f608,4096))return 9;
                wr32(&s,world+0x38,obj);
                wr32(&s,world+0x30,buf);
                wr32(&s,world+8,buf+0x1000);
                s.r[4]=world;
            }else return 10;
#else
            /* libfat mount arguments, including an actual DISC_INTERFACE. */
            u32 name=BASE+0x1000000;
            memcpy(s.mem+name-BASE,"sd",3);
            s.r[3]=name; s.r[4]=arg; s.r[6]=8; s.r[7]=64;
#endif
            ctx.seen=0;
        }
        int rc=zrun_at(&s,entry,PROFILE_BUDGET);
        printf("R %d %u\n",rc,s.pc);
#ifdef EE
        free(state.iop);
#endif
        if(munmap(s.mem,RAM))return 6;
    }
    if(munmap((void *)reference,RAM))return 7;
    return close(fd);
}
