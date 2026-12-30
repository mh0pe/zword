/* Independent x86, one Unicorn engine per scheduled thread. Use the same
 * external service boundary, virtual clock and RAM for both CPU runs. */
#include <unicorn/unicorn.h>
#include "imports.h"

static u8 executed[0x1de000];
static uc_engine *engines[18];
static const int reg8[] = {
    UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_EBX,
    UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_ESI, UC_X86_REG_EDI
};
static u32 last, hop, proc_len, main_seen;
static const char *proc;
static unsigned *remaining;
static void insn(uc_engine *u, u64 addr, u32 n, void *data) {
    (void)data;
    u32 pc=addr;
    if (halted || (trap && !irq_phase) || !*remaining || pc<0x11000 || pc>=0x1de000) {
        uc_emu_stop(u);
        return;
    }
    if (hop) transfer(&cpu,hop,pc,0,0);
    hop=0;
    last=pc;
    executed[pc]=1;
    if (pc==0x68640 && !main_seen++) fprintf(stderr,"main %x steps %u\n",pc,steps);
    history[steps++&31]=pc;
    --*remaining;
#ifndef ZX_EVENT_CLOCK
    cycles+=8;
#endif
    if (n>=2 && ram[pc]==0xff) {
        unsigned field=(ram[pc+1]>>3)&7;
        if (field==2 || field==4) hop=pc;
    }
    if (n!=2 || ram[pc]!=15) return;
    switch (ram[pc+1]) {
    case 0x31: proc="xbox.rdtsc"; break;
    case 0x32: proc="xbox.rdmsr"; break;
    case 0x30: proc="xbox.wrmsr"; break;
    case 0xa2: proc="xbox.cpuid"; break;
    case 0x09: proc="xbox.wbinvd"; break;
    default: return;
    }
    proc_len=n;
    uc_emu_stop(u);
}
static u64 mmio_get(uc_engine *u,u64 off,unsigned n,void *ctx) {
    u64 v=0;
    if (!read_device(&cpu,(u32)(uintptr_t)ctx+off,n,&v)) {
        cpu.fault=1; uc_emu_stop(u);
    }
    return v;
}
static void mmio_set(uc_engine *u,u64 off,unsigned n,u64 v,void *ctx) {
    if (!write_device(&cpu,(u32)(uintptr_t)ctx+off,n,v)) {
        cpu.fault=1; uc_emu_stop(u);
    }
}
static void uc_check(uc_err e){
    if (e) {fprintf(stderr,"Unicorn %s\n",uc_strerror(e));exit(8);}
}
static uc_engine *new_reference(void) {
    uc_engine *u;
    uc_check(uc_open(UC_ARCH_X86,UC_MODE_32,&u));
    uc_check(uc_ctl_set_cpu_model(u,UC_CPU_X86_PENTIUM3));
    uc_check(uc_mem_map_ptr(u,0,LOW_RAM,UC_PROT_READ|UC_PROT_WRITE,ram));
    uc_check(uc_mem_protect(u,0x11000,0x1cd000,UC_PROT_READ|UC_PROT_EXEC));
    /* Route only devices actually used by this launch. */
    const u32 pages[]={0x80000000,0xfed00000,0xfec00000};
    for (unsigned j=0;j<sizeof pages/sizeof *pages;j++) {
        void *ctx=(void *)(uintptr_t)pages[j];
        uc_check(uc_mmio_map(u,pages[j],4096,mmio_get,ctx,mmio_set,ctx));
    }
    uc_check(uc_mem_map_ptr(u,0x81000000,ARENA,UC_PROT_READ|UC_PROT_WRITE,ram+0x1000000));
    uc_check(uc_mmio_map(u,NV_BASE,NV_END-NV_BASE,mmio_get,(void *)(uintptr_t)NV_BASE,mmio_set,(void *)(uintptr_t)NV_BASE));
    const u32 base=cpu.fs_base, gdt=0x27f0000+active*64;
    const u64 data=0x00cf92000000ffffull;
    wr64(&cpu,gdt+8,0x00cf9a000000ffffull);
    wr64(&cpu,gdt+16,data);
    wr64(&cpu,gdt+24,data|((u64)(base&0xffffff)<<16)|((u64)(base>>24)<<56));
    uc_x86_mmr gdtr={0,gdt,31,0};
    uc_check(uc_reg_write(u,UC_X86_REG_GDTR,&gdtr));
    const int segments[]={UC_X86_REG_CS,UC_X86_REG_DS,UC_X86_REG_SS,UC_X86_REG_ES,UC_X86_REG_FS};
    const u32 sel[]={8,16,16,16,24};
    for (int i=0;i<5;i++) uc_check(uc_reg_write(u,segments[i],sel+i));
    u32 cr;
    uc_check(uc_reg_read(u,UC_X86_REG_CR4,&cr));
    cr|=0x200;
    uc_check(uc_reg_write(u,UC_X86_REG_CR4,&cr));
    uc_check(uc_reg_write(u,UC_X86_REG_FPCW,&cpu.x87_control));
    uc_check(uc_reg_write(u,UC_X86_REG_EFLAGS,&cpu.flags));
    uc_hook h;
    uc_check(uc_hook_add(u,&h,UC_HOOK_CODE,insn,NULL,1,0));
    return u;
}
static int reference_step(unsigned *budget) {
    uc_engine *u=engines[active];
    if (!u) engines[active]=u=new_reference();
    for(int i=0;i<8;i++) uc_check(uc_reg_write(u,reg8[i],&cpu.r[i]));
    proc=NULL; hop=0; remaining=budget;
    uc_err result=uc_emu_start(u,cpu.pc,0,0,0);
    u32 ip;
    uc_check(uc_reg_read(u,UC_X86_REG_EIP,&ip));
    for (int i=0;i<8;i++) uc_check(uc_reg_read(u,reg8[i],&cpu.r[i]));
    cpu.pc=last;
    if (!result && (halted || (trap && !irq_phase))) {cpu.pc=ip;return 1;}
    if (result==UC_ERR_FETCH_PROT && ip>0x80000000u && ip<0x80000200u) {
        const char *name=imports[ip-0x80000000u];
        u32 ret=rd32(&cpu,cpu.r[4]);
        if (!name || !hop || service(&cpu,name,0)) return -2;
        cpu.pc=ret;
    } else if (!result && !ip && (ram[last]==0xc3 || ram[last]==0xc2)) {
        cpu.pc=0;
        return 0;
    } else if (!result && proc) {
        if (service(&cpu,proc,0)) return -2;
        cpu.pc+=proc_len;
    } else {
        fprintf(stderr,"Unicorn stop %x %s\n",ip,uc_strerror(result));
        cpu.pc=ip;
        return -3;
    }
    return 1;
}
