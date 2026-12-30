#define Z_BIG 0
#include "cpu.h"
#include "services/xbox.h"
#include "objects.h"
#include "media.h"
#include "ac97.h"
#include <assert.h>

int main(void) {
    static u8 mem[4096];
    ZXbox x={0};
    CPU s={.mem=mem,.size=sizeof mem};
    const char *ref="xboxkrnl!246:ObReferenceObjectByHandle:stdcall:12";
    const char *unref="xboxkrnl!250:ObfDereferenceObject:fastcall:4";
    objects[1]=(ThreadObject){.addr=0x200};
    u32 key=zx_new_handle(&x,(ZXHandle){.kind=THREAD_TAG,.owner=0x200});
    s.r[4]=0x100;
    wr32(&s,0x104,key);
    wr32(&s,0x108,THREAD_TYPE);
    wr32(&s,0x10c,0x300);
    assert(!object_service(&s,&x,ref) && s.r[4]==0x110 && !s.r[0]);
    assert(objects[1].refs==1 && rd32(&s,0x300)==0x200);
    s.r[1]=0x200;
    assert(!object_service(&s,&x,unref) && s.r[4]==0x114 && !objects[1].refs);
    assert(object_service(&s,&x,unref)==1 && s.r[4]==0x114);
    s.r[4]=0x100;
    wr32(&s,0x108,THREAD_TYPE+1);
    assert(object_service(&s,&x,ref)==1 && !objects[1].refs && s.r[4]==0x100);
    wr32(&s,0x108,THREAD_TYPE);
    assert(!zx_sync(&s,&x,187,&key) && object_service(&s,&x,ref)==1);
    wr32(&s,0x104,0x200);
    wr32(&s,0x108,16);
    assert(!object_service(&s,&x,"xboxkrnl!143:KeSetBasePriorityThread:stdcall:8"));
    assert(!s.r[0] && s.r[4]==0x10c && objects[1].priority==16);
    wr32(&s,0x110,0x200);
    assert(!object_service(&s,&x,"xboxkrnl!124:KeQueryBasePriorityThread:stdcall:4"));
    assert(s.r[0]==16 && s.r[4]==0x114);
    s.r[4]=0x100;
    u32 open_args[]={0x400,0x100001,0,0x410,1,0x21};
    memcpy(mem+0x800,data_path,sizeof data_path);
    assert(data_dir(&s,&x,202,open_args,0x800,sizeof data_path)==-1);
    assert(!data_dir(&s,&x,202,open_args,0x800,sizeof data_path-1));
    u32 handle=rd32(&s,0x400);
    assert(handle && rd32(&s,0x414)==1);
    const u32 q[10]={handle,0,0,0,0x410,0x500,0x150,1,0,1};
    memcpy(mem+0x104,q,sizeof q);
    x.files[2].size=2492;
    assert(!query_dir(&s,&x,0x100) && s.r[4]==0x12c && !s.r[0]);
    assert(rd32(&s,0x528)==2492 && rd32(&s,0x53c)==sizeof cfg_name-1 &&
           !memcmp(mem+0x540,cfg_name,sizeof cfg_name-1));
    wr32(&s,0x128,0);
    s.r[4]=0x100;
    assert(!query_dir(&s,&x,0x100) && s.r[0]==0x80000006u);
    s.r[4]=0x100;
    wr32(&s,0x11c,64);
    assert(query_dir(&s,&x,0x100)==1 && s.r[4]==0x100);
    u64 v=30;
    assert(ac97(0xfec0011b,1,&v,true));
    assert(ac97(0xfec0011b,1,&v,false) && v==0);
    v=32;
    assert(!ac97(0xfec00115,1,&v,true));
    assert(!ac97(0xfec00115,4,&v,true));
    assert(!ac97(0xfec00140,4,&v,true));
}
