// Guest application code executes in the generated module. The emulator
// continues to service device accesses, graphics and system calls.
#include "BasicBlock.h"
#include "MipsJitter.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <cstdint>
#include <atomic>
using std::memory_order_seq_cst, std::atomic_thread_fence;
extern "C" {
#include "replay.h"
}
static void fail(const char* reason, uint32_t pc) {
    std::fprintf(stderr, "REFUSE %s at %08x\n",reason,pc);
    std::abort();
}
static std::map<uint64_t,uint64_t> zedges;
static uint64_t zsteps, zcalls;
// A module callback announces intent. Commit only after a successful step
// whose output PC actually equals that destination.
static thread_local uint64_t pending_edge;
static void observe(const CPU*,u32 site,u32 dest,unsigned,unsigned){
    if(pending_edge)fail("overlapping edge",site);
    pending_edge=(uint64_t(site)<<32)|dest;
}
static thread_local CMIPS* host;
static bool mapped(u32 a) {
    return (a>=0x10000000 && a<0x10010000) || (a>=0x12000000 && a<0x12002000)
      || (a>=0x20000000 && a<0x22000000) || (a>=0x30000000 && a<0x32000000)
      || (a>=0x70000000 && a<0x70004000);
}
static u32 translated(u32 a){
    return a>=0x20000000&&a<0x32000000 ? (a&0x1ffffff):a;
}
static bool load_io(CPU* s,u32 a,u32 n,u64* v){
    if(!mapped(a)){fprintf(stderr,"UNMAPPED READ %08x size %u at %08x\n",a,n,s->pc);return false;}
    auto m=host->m_pMemoryMap;
    a=translated(a);
    if(n==4)*v=m->GetWord(a);
    else if(n==1)*v=m->GetByte(a);
    else if(n==2)*v=m->GetHalf(a);
    else if(n==8)*v=m->GetWord(a)|(uint64_t(m->GetWord(a+4))<<32);
    else return false;
    return true;
}
static bool store_io(CPU* s,u32 a,u32 n,u64 v){
    if(!mapped(a)){fprintf(stderr,"UNMAPPED WRITE %08x size %u at %08x\n",a,n,s->pc);return false;}
    auto m=host->m_pMemoryMap;
    a=translated(a);
    if(n==4)m->SetWord(a,v);
    else if(n==1)m->SetByte(a,v);
    else if(n==2)m->SetHalf(a,v);
    else if(n==8){m->SetWord(a,v);m->SetWord(a+4,v>>32);}
    else return false;
    return true;
}
static int ee_service(CPU* s,const char* service,u32 value){
    if(!strcmp(service,"ee.cache"))return ze_cache(s,(ZEE*)s->platform,value);
    std::fprintf(stderr,"SERVICE %s %08x at %08x\n",service,value,s->pc);
    return 1;
}
static uint8_t *ram(CMIPS* cpu){
    auto m=cpu->m_pMemoryMap;
    auto r=m->GetReadMap(0x100000);
    auto w=m->GetWriteMap(0x100000);
    if(!r||!w||r->nStart!=0||r->nEnd<0x1ffffff||
       r->nType!=CMemoryMap::MEMORYMAP_TYPE_MEMORY||w->pPointer!=r->pPointer)
        fail("EE RAM",cpu->m_State.nPC);
    return static_cast<uint8_t*>(r->pPointer);
}
static uint32_t text_checks;
static void check_code(uint32 pc, CMIPS* cpu){
    static unsigned char bytes[0x135de0-0x100000];
    if(!text_checks){
        auto f=std::fopen(std::getenv("ORIGINAL_ELF"),"rb");
        if(!f || std::fseek(f,0x1000,SEEK_SET) ||
           std::fread(bytes,1,sizeof bytes,f)!=sizeof bytes)fail("ELF text",pc);
        std::fclose(f);
    }
    if(std::memcmp(ram(cpu)+0x100000,bytes,sizeof bytes))fail("text changed",pc);
    ++text_checks;
}
static void enter(CPU& s,CMIPS* cpu){
    auto& r=cpu->m_State;
    s.pc=r.nPC;
    s.mem=ram(cpu);s.size=32<<20;
    for(unsigned j=0; j<32; ++j){
        s.r[j]=r.nGPR[j].nD0;s.hi[j]=r.nGPR[j].nD1;
    }
    std::memcpy(s.ee_f,r.nCOP1,sizeof s.ee_f);
    std::memcpy(&s.ee_acc,&r.nCOP1A,4);
    s.ee_cc=(r.nFCSR>>23)&1;
    std::memcpy(s.v,r.nCOP2,sizeof s.v);
    std::memcpy(s.acc,&r.nCOP2A,sizeof s.acc);
    std::memcpy(&s.ee_q,&r.nCOP2Q,4);
    std::memcpy(&s.ee_i,&r.nCOP2I,4);
    for(unsigned j=0; j<16; ++j)s.ee_vi[j]=r.nCOP2VI[j];
    s.ee_clip=r.nCOP2CF;s.ee_rand=r.nCOP2R;s.ee_sa=r.nSA;
    s.ee_status=r.nCOP0[12];
    std::memcpy(&s.lo0,r.nLO,8);std::memcpy(&s.hi0,r.nHI,8);
    std::memcpy(&s.lo1,r.nLO1,8);std::memcpy(&s.hi1,r.nHI1,8);
}
static void leave(CPU& s,CMIPS* cpu){
    auto& r=cpu->m_State;
    for(unsigned j=1; j<32; ++j){
        r.nGPR[j].nD0=s.r[j];r.nGPR[j].nD1=s.hi[j];
    }
    std::memcpy(r.nCOP1,s.ee_f,sizeof s.ee_f);
    std::memcpy(&r.nCOP1A,&s.ee_acc,4);
    r.nFCSR=(r.nFCSR&~(1u<<23))|((s.ee_cc&1)<<23);
    std::memcpy(r.nCOP2,s.v,sizeof s.v);
    std::memcpy(&r.nCOP2A,s.acc,sizeof s.acc);
    std::memcpy(&r.nCOP2Q,&s.ee_q,4);
    std::memcpy(&r.nCOP2I,&s.ee_i,4);
    for(unsigned j=0; j<16; ++j)r.nCOP2VI[j]=s.ee_vi[j];
    r.nCOP2CF=s.ee_clip;r.nCOP2R=s.ee_rand;r.nSA=s.ee_sa;
    r.nCOP0[12]=s.ee_status;
    std::memcpy(r.nLO,&s.lo0,8);std::memcpy(r.nHI,&s.hi0,8);
    std::memcpy(r.nLO1,&s.lo1,8);std::memcpy(r.nHI1,&s.hi1,8);
}
static void visit(uint32, CMIPS*);
static bool application(uint32 pc){
    return (pc>=0x118318 && pc<0x125288) || (pc>=0x134ba8 && pc<0x134c30);
}
static bool watch(uint32 pc) {
    switch(pc){
        // main, world initialization, level loading, per-frame logic and draw calls
        case 0x125140: case 0x121a40: case 0x1222c8: case 0x1242e8:
        case 0x122b50: case 0x123000: case 0x123560: case 0x123d88:
        // pad update, player update, controls, attack branch, movement, enemy AI
        case 0x118dc0: case 0x11f778: case 0x11fa98: case 0x11fb24:
        case 0x1203d0: case 0x120ca0: return true;
        default: return false;
    }
}
static std::map<uint32,uint64_t> counts_c;
static void runEE(CMIPS* cpu,uint32 end){
    CPU s{};
    static thread_local ZEE ee{};
    static const ZTrace trace={nullptr,observe,nullptr};
    enter(s,cpu);
    const auto entry=s.pc;
    host=cpu;s.io_read=load_io;s.io_write=store_io;
    s.platform=&ee;
    s.trace=&trace;
    s.service=ee_service;
    static const auto module=zmodule();
    if(!module || module->abi!=1 || module->cpu_size!=sizeof(CPU) || !module->step ||
       !module->image || std::strcmp(module->image,
        "be6573c1f4a5c4ec680545e5719e403855d244a995f7aa6bac63a885565a3e5d"))
        fail("module ABI or image",entry);
    unsigned depth=1;
    u32 budget=16000000;
    auto& r=cpu->m_State;
    if(!application(entry)||end<entry || (end-entry)%4!=0)fail("block shape",entry);
    do {
        u32 pc=s.pc;
        if (watch(pc) || pc==entry){
            leave(s,cpu);r.nPC=pc;
            visit(pc,cpu);
            if(watch(pc))++counts_c[pc];
        }
        // The outer caller belongs to the EE executor. Preserve guest RA
        // returns across a block boundary, as execution has no host exit PC.
        if(!budget--)fail("runaway batch",pc);
        int rc=module->step(&s,&depth,&budget);
        ++zsteps;
        if(rc!=1||s.fault){
            std::fprintf(stderr,"FAULT entry=%08x current=%08x prev=%08x ra=%08x rc=%d fault=%u steps=%llu\n",
              entry,s.pc,pc,(u32)s.r[31],rc,s.fault,(unsigned long long)zsteps);
            fail("zstep",s.pc);
        }
        if(pending_edge){
            if((pending_edge>>32)!=pc || u32(pending_edge)!=s.pc)
                fail("indirect transfer",pc);
            ++zedges[pending_edge];
            pending_edge=0;
        }
        if(s.pc!=pc+4 || pc==end)break;
    } while(true);
    ++zcalls;
    leave(s,cpu);
    // Retain Play!'s native block epilog, including its cycle debit, idle
    // loop handling and linking. Zword has already executed the delay slot.
    r.nPC=entry;
    r.nDelayedJumpAddr=s.pc==end+4 ? MIPS_INVALID_PC:s.pc;
    if(zcalls<=8||zcalls%500000==0)std::fprintf(stderr,"C_RUN entry=%08x next=%08x steps=%llu calls=%llu\n",entry,s.pc,(unsigned long long)zsteps,(unsigned long long)zcalls);
}
