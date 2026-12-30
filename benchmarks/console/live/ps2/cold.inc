// Route the full EE image to generated C. Only the CPU state transported
// by the bridge belongs to the ELF. Play! delivers kernel and device events.
#include "COP_SCU.h"
static constexpr u32 image_first = 0x100000, image_end = 0x135de0;
static constexpr u32 image_entry = 0x1000d8;
static bool in_image(u32 pc) {
    return pc >= image_first && pc < image_end;
}
static uint64_t cold_syscalls, cold_cache, cold_translated;
static u32 cold_first;
static uint64_t cold_hits[(image_end - image_first)/4];

// Play! maps kernel segments 0 and 1 to the same physical EE memory.
static bool kernel_ram(u32 a) {
    return (a>=0x80000000 && a<0x82000000) ||
           (a>=0xa0000000 && a<0xa2000000);
}
static u32 physical(u32 a) {
    return (kernel_ram(a) || (a>=0x20000000 && a<0x22000000) ||
            (a>=0x30000000 && a<0x32000000)) ? a & 0x1ffffff : a;
}
static uint64_t cold_status;
#include "vu_status.h"
static int kernel_service(CPU* s,const char* service,u32 value) {
    if(!std::strcmp(service,"ee.vu_status")){
        if(vector_status(s,image_first,image_end))return 1;
        ++cold_status;
        return 0;
    }
    if(!std::strcmp(service,"ee.syscall")){
        // Publish EPC and let Play!'s outer exception handler read v1 and
        // the arguments after the block has committed its register writes.
        if(value != u32(s->r[3]))return 1;
        host->m_State.nCOP0[CCOP_SCU::EPC]=s->pc;
        host->m_State.nHasException=MIPS_EXCEPTION_SYSCALL;
        ++cold_syscalls;
        return 0;
    }
    if(std::strcmp(service,"ee.cache") || value!=s->pc)return 1;
    ++cold_cache;
    auto cache=(ZEE*)s->platform;
    u32 op=rd32(s,value), reg=(op>>21)&31;
    // DHWBIN compares physical tags. Convert only its address operand
    // without modifying the guest's original virtual base register.
    if(((op>>16)&31)==0x18 && reg) {
        i32 offset=(i16)op;
        u32 addr=u32(s->r[reg])+offset;
        if(physical(addr)!=addr) {
            ++cold_translated;
            CPU request=*s;
            request.r[reg]=physical(addr)-offset;
            int status=ze_cache(&request,cache,value);
            s->fault=request.fault;
            return status;
        }
    }
    return ze_cache(s,cache,value);
}
