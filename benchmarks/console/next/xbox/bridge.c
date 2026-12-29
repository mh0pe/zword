/* Neverball headless guest. The CPU entry points come from the compiled
 * replay.h and guest.so generated from the matching XBE. */
#define Z_CONSOLE_SERVICES 1
#include "replay.h"
#include <stdio.h>
typedef int (*Sys)(const char *,u32 *,u32);
typedef int (*Bus)(int,u32,u32,u32 *);
typedef void (*Edge)(u32,u32,int);
static CPU s;
static ZXbox hw;
static Sys syscall_handler;
static Bus bus;
static Edge record;
static u32 last_site,last_target;
static u64 executed;
static ZLookup lookup;
void set_lookup(ZLookup loader){lookup=loader;}

static void trace(const CPU *cpu,u32 pc,u32 target,unsigned call,unsigned depth){
    (void)cpu;(void)depth;
    last_site=pc;last_target=target;
    if(target<0x80000000u)record(pc,target,call);
}
static const ZTrace watch={NULL,trace,NULL};
static bool alias(u32 addr,u32 size) {
    return addr>=0x81000000u && size<=8 && addr<=0x81400000u-size;
}
static bool read_io(CPU *cpu,u32 addr,u32 size,u64 *value){
    if(alias(addr,size)){
        *value=z_read(cpu,addr&0x7fffffffu,size);
        return true;
    }
    if(addr>=0x80000000u && addr<=0x80001000u-size){
        *value=0; /* same blank read-only hardware page as the CPU reference */
        return true;
    }
    if(addr>=0xfed00000u && addr<0xfed01000u && size==4 && !(addr&3)){
        u32 data=0;
        if(bus(0,addr-0xfed00000u,size,&data))return false;
        *value=data;return true;
    }
    fprintf(stderr,"unexpected read at PC %x: %x size %u\n",cpu->pc,addr,size);
    return false;
}
static bool write_io(CPU *cpu,u32 addr,u32 size,u64 value){
    if(alias(addr,size)){
        z_write(cpu,addr&0x7fffffffu,size,value);
        return true;
    }
    if(addr>=0xfed00000u && addr<0xfed01000u && size==4 && !(addr&3)){
        u32 data=(u32)value;
        return bus(1,addr-0xfed00000u,size,&data)==0;
    }
    fprintf(stderr,"unexpected write at PC %x: %x size %u\n",cpu->pc,addr,size);
    return false;
}
static int service(CPU *cpu,const char *name,u32 arg){
    if(!strcmp(name,"xbox.rdtsc")){
        hw.tsc=executed*8;  /* monotonic instruction clock for SDL queue timestamps */
        return zx_service(cpu,name,arg);
    }
    u32 r[8];
    for(int i=0;i<8;i++)r[i]=(u32)cpu->r[i];
    int rc=syscall_handler(name,r,cpu->pc);
    if(rc)fprintf(stderr,"failed service at %x: %s (%u)\n",cpu->pc,name,rc);
    for(int i=0;i<8;i++)cpu->r[i]=r[i];
    return rc;
}
int start_c(u8 *ram,u32 size,Sys sys,Bus io,Edge edge){
    if(!ram||size!=(32u<<20)||!sys||!io||!edge||zmodule()->abi!=1||zmodule()->cpu_size!=sizeof s)return 1;
    /* zword-console:1:xbox:None:None: and all bytes of this release. */
    if(!zmodule()->image || strcmp(zmodule()->image,
        "e7a6bdbbee7600be22c22e2098447dcb65731266721639d0e9b47be1bce1d508"))return 1;
    lookup=NULL;
    syscall_handler=sys;bus=io;record=edge;last_site=last_target=0;executed=0;
    hw=(ZXbox){.tsc_hz=733333333,.counter_hz=3375000};
    s=(CPU){.mem=ram,.size=size,.flags=2,.x87_control=0x37f,.have_segments=1,
        .fs_base=0x1700000,.platform=&hw,.service=service,.io_read=read_io,
        .io_write=write_io,.trace=&watch};
    return 0;
}
int run_c(u32 pc,u32 sp,u32 budget,u32 *result){
    const ZModule *m=zmodule();
    unsigned depth=0;
    s.pc=pc;s.r[4]=sp;
    u32 limit=budget;
    while(!s.fault){
        if(!budget){s.fault=2;break;}
        --budget;executed++;
        int rc=m->step(&s,&depth,&budget);
        if(rc<0 && lookup){
            const ZModule *next=lookup(NULL,s.pc);
            if(next && next->abi==m->abi && next->cpu_size==m->cpu_size && next->image &&
                    !strcmp(next->image,m->image) && next->step){
                rc=next->step(&s,&depth,&budget);
            }
        }
        if(rc<0){
            s.fault=3;break;
        }
        if(!rc)break;
    }
    result[0]=s.pc;result[1]=limit-budget;result[2]=last_site;result[3]=last_target;
    for(int i=0;i<8;++i)result[4+i]=(u32)s.r[i];
    return s.fault;
}
