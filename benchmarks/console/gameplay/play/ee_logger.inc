#include "BasicBlock.h"
#include "MipsJitter.h"
#include <cstdio>
#include <cstdlib>
#include <map>
#include <set>
static std::map<uint64_t, uint64_t> observed;
static std::set<uint32_t> visits;
static uint32 lastpc=0, lastdst=0;
static uint64_t blocks=0, branches=0, rejected=0;
static void visit(uint32 pc, CMIPS *cpu){
 ++blocks;
 if(pc==0x122b50){
    static unsigned update=0;
    uint32 world=cpu->m_State.nGPR[4].nV[0];
    auto m=cpu->m_pMemoryMap;
    auto value=[&](uint32 off){uint32 bits=m->GetWord(world+off);float f;__builtin_memcpy(&f,&bits,4);return f;};
    uint32 animation=m->GetWord(world+0x46c);
    uint32 attacking=m->GetWord(world+0x488)&255;
    if(!(update++%10) || (update>720 && update<750)) fprintf(stderr,"player update=%u world=%08x x=%f y=%f z=%f animation=%u attacking=%u\n",update-1,world,value(0x450),value(0x454),value(0x458),animation,attacking);
 }

 if(lastpc){
   const auto k=(static_cast<uint64_t>(lastpc)<<32)|lastdst;
   if(lastdst==pc && cpu->m_State.nPC==pc) {if(++observed[k]==1)fprintf(stderr,"new %08x %08x\n",lastpc,pc);}
   else ++rejected;
   lastpc=0;
 }
 if(pc==0x1000d8 || pc==0x125140 || pc==0x122b50 || pc==0x123000 || pc==0x10ec08 || pc==0x12aaf8 || pc==0x12ab00 || pc==0x123cd0 || pc==0x1242e8 || pc==0x11fb24 || pc==0x124f48 || pc==0x116a00){
   if(visits.insert(pc).second)fprintf(stderr,"hit %08x ra=%08x blocks=%llu\n",pc,cpu->m_State.nGPR[31].nV[0],(unsigned long long)blocks);
 }
 if(!(blocks%5000000)) fprintf(stderr,"block %llu at %08x real=%08x ra=%08x branches=%llu\n",(unsigned long long)blocks,pc,cpu->m_State.nPC,cpu->m_State.nGPR[31].nV[0],(unsigned long long)branches);
 if(blocks==500000000){
   for(const auto& [key,count]: observed) fprintf(stderr,"edge %08x %08x %llu\n",(uint32)(key>>32),(uint32)key,(unsigned long long)count);
   fprintf(stderr,"stop blocks=%llu branches=%llu rejected=%llu unique=%zu\n",(unsigned long long)blocks,(unsigned long long)branches,(unsigned long long)rejected,observed.size());
   std::fflush(nullptr);
   std::_Exit(0);
 }
}
static void branch(uint32 pc,uint32 idx,CMIPS *cpu){
 ++branches; lastpc=pc; lastdst=cpu->m_State.nGPR[idx].nV[0];
}
extern "C" void counts(){
  for(const auto& [key,count]: observed) fprintf(stderr,"edge %08x %08x %llu\n",(uint32)(key>>32),(uint32)key,(unsigned long long)count);
  fprintf(stderr,"stop blocks=%llu branches=%llu rejected=%llu unique=%zu pending=%u\n",(unsigned long long)blocks,(unsigned long long)branches,(unsigned long long)rejected,observed.size(),lastpc!=0);
 }
 