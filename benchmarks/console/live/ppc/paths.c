/* Differential replay of entire guest slices, including the instructions
 * that derive owners, initialize fields and select or skip a callback. */
#include "replay.h"
#include <dlfcn.h>
#include <stdlib.h>
#include <stdio.h>
#define BASE 0x80000000u
#define MEM (24u<<20)
static const ZModule *main_mod, *extra;
static CPU cpu;
static u8 memory[MEM];
static u8 scratch[MEM];
static u8 loaded[MEM/4096];
static u8 low_loaded[MEM/4096];

static int mapped(void *unused,u32 a,u32 n) {
    a-=BASE;
    return n<=MEM && a<=MEM-n && loaded[a/4096] && loaded[(a+n-1)/4096];
}
static bool read_low(CPU *s,u32 a,u32 n,u64 *val){
    if(n>MEM || a>MEM-n || !low_loaded[a/4096] || !low_loaded[(a+n-1)/4096])return false;
    *val=0;
    for(u32 i=0;i<n;++i)*val=(*val<<8)|scratch[a+i];
    return true;
}
static bool write_low(CPU *s,u32 a,u32 n,u64 val){
    if(n>MEM || a>MEM-n || !low_loaded[a/4096] || !low_loaded[(a+n-1)/4096])return false;
    for(u32 i=0;i<n;++i)scratch[a+i]=val>>(8*(n-i-1));
    return true;
}
int setup(const char *file){
    main_mod=zmodule();
    void *lib=dlopen(file,RTLD_LOCAL|RTLD_NOW);
    if(!lib)return 1;
    const ZModule *(*get)(void)=dlsym(lib,"zmodule");
    if(!get)return 2;
    extra=get();
    return !main_mod || !extra || !main_mod->image || !extra->image ||
        main_mod->abi!=1 || extra->abi!=1 || main_mod->cpu_size!=sizeof(CPU) ||
        extra->cpu_size!=sizeof(CPU) || strcmp(extra->image,main_mod->image);
}
void reset(u32 *state){
    memset(loaded,0,sizeof loaded);
    memset(low_loaded,0,sizeof low_loaded);
    cpu=(CPU){.base=BASE,.size=MEM,.mem=memory,.mapped=mapped,.io_read=read_low,.io_write=write_low};
    memcpy(cpu.r,state,sizeof cpu.r);
    cpu.pc=state[32];cpu.cr=state[33];cpu.ctr=state[34];cpu.lr=state[35];cpu.ppc_msr=state[36];
}
int page(u32 address,const void *ref,int check) {
    u32 a=address & ~BASE;
    if((a&4095) || a>=MEM)return 1;
    u8 *buf=(address>=BASE? memory:scratch)+a;
    if(check)return memcmp(buf,ref,4096)!=0;
    (address>=BASE ? loaded:low_loaded)[a/4096]=1;
    memcpy(buf,ref,4096);
    return 0;
}
int replay(u32 *trace,u32 n,u32 *out){
    u32 rem=n+1;
    unsigned depth=64;
    for(u32 i=0;i<n;++i){
        if(cpu.pc!=trace[i])return -1;
        int ret=main_mod->step(&cpu,&depth,&rem);
        if(ret<0)ret=extra->step(&cpu,&depth,&rem);
        if(ret!=1||cpu.fault)return i+1;
    }
    memcpy(out,cpu.r,sizeof cpu.r);
    out[32]=cpu.pc;out[33]=cpu.cr;out[34]=cpu.ctr;out[35]=cpu.lr;out[36]=cpu.ppc_msr;
    return 0;
}
