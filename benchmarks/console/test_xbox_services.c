/* Build against a generated Xbox replay.h. All addresses are guest addresses. */
#ifndef Z_CONSOLE_SERVICES
#define Z_CONSOLE_SERVICES 1
#endif
#include "replay.h"
#include <assert.h>
#include <stdio.h>

static u8 ram[0x40000];
static CPU cpu;
static CPU *const s=&cpu;
static ZXbox x;
enum { SP=0x1100, PTR=0x1400, OUT=0x1500, DATA=0x1800, HEAP=0x8000 };

static void reset(void) {
    cpu=(CPU){.mem=ram,.base=0x1000,.size=sizeof ram};
    memset(ram,0,sizeof ram);
    x=(ZXbox){0};
    zx_bind(s,&x);
    assert(s->service==zx_service && s->platform==&x);
}

/* Exercise the same ABI as the lifted import thunks. An unsupported service
 * must leave the live registers, return address and caller's cleanup intact. */
static u32 call(const char *name,int ok,u32 bytes,const u32 *args) {
    assert(!s->fault && zx_supports(name));
    s->r[4]=SP;
    wr32(s,SP,0x12345678);
    for (u32 i=0;i<bytes;i+=4) wr32(s,SP+4+i,args[i/4]);
    CPU old=*s;
    int error=s->service(s,name,0x4000);
    assert((error==0)==ok);
    assert(!s->fault && rd32(s,SP)==0x12345678);
    if (ok) assert(s->r[4]==SP+bytes+4);
    else assert(!memcmp(old.r,s->r,sizeof old.r));
    return (u32)s->r[0];
}
#define K(id,name,n) "xboxkrnl!" #id ":" #name ":stdcall:" #n
#define CALL(id,name,n,...) call(K(id,name,n),1,n,(u32[]){__VA_ARGS__})
#define MISS(id,name,n,...) call(K(id,name,n),0,n,(u32[]){__VA_ARGS__})

static void test_abi(void) {
    reset();
    s->r[4]=SP;
    assert(!zx_supports(NULL) && !zx_supports(K(53,InterlockedIncrement,4)));
    assert(s->service(s,K(1,AvGetSavedDataAddress,8),0) && s->r[4]==SP);
    CALL(4,AvSetSavedDataAddress,4,DATA);
    assert(CALL(1,AvGetSavedDataAddress,0,0)==DATA);
    s->r[1]=PTR; s->r[2]=9;
    wr32(s,PTR,UINT32_MAX);
    assert(!call("xboxkrnl!53:InterlockedIncrement:fastcall:4",1,0,NULL));
    assert(rd32(s,PTR)==0);
    assert(call("xboxkrnl!52:InterlockedDecrement:fastcall:4",1,0,NULL)==UINT32_MAX);
    assert(call("xboxkrnl!54:InterlockedExchange:fastcall:8",1,0,NULL)==UINT32_MAX);
    assert(rd32(s,PTR)==9);
    s->r[1]=SP;
    call("xboxkrnl!54:InterlockedExchange:fastcall:8",0,0,NULL);
    assert(CALL(301,RtlNtStatusToDosError,4,0xc0000034)==2);
    assert(CALL(301,RtlNtStatusToDosError,4,0x80070005)==5);
    MISS(301,RtlNtStatusToDosError,4,0xc1234567);
    MISS(289,RtlInitAnsiString,8,SP,DATA);
    CALL(289,RtlInitAnsiString,8,PTR,0);
    assert(!rd64(s,PTR));
    s->r[4]=s->base+s->size-4;
    assert(s->service(s,K(4,AvSetSavedDataAddress,4),0));
    assert(s->fault==1 && s->r[4]==s->base+s->size-4 && x.av_saved==DATA);
}

static void test_drives(void) {
    reset();
    ZXDrives table={0};
    enum { NAME=DATA, DEVICE=DATA+32, REQUEST=DATA+128, FILE_NAME=DATA+192 };
    const char path[]="\\Device\\Harddisk0\\Partition1\\scores";
    memcpy(ram+NAME-s->base,"\\??\\E:",7);
    memcpy(ram+DEVICE-s->base,"\\Device\\Harddisk0\\Partition1",29);
    memcpy(ram+REQUEST-s->base,"\\??\\E:\\scores",14);
    memcpy(ram+FILE_NAME-s->base,path,sizeof path);
    x.files[0]=(ZXFile){.path=FILE_NAME,.length=sizeof path-1,.buffer=HEAP,.capacity=16,.size=3};
    CALL(289,RtlInitAnsiString,8,PTR,NAME);
    CALL(289,RtlInitAnsiString,8,PTR+8,DEVICE);
    CALL(289,RtlInitAnsiString,8,PTR+16,REQUEST);
    wr32(s,PTR+36,PTR+16);
    MISS(67,IoCreateSymbolicLink,8,PTR,PTR+8);
    x.drives=&table;
    MISS(67,IoCreateSymbolicLink,8,PTR,0);
    MISS(67,IoCreateSymbolicLink,8,PTR,PTR);
    wr16(s,PTR+10,27);
    MISS(67,IoCreateSymbolicLink,8,PTR,PTR+8);
    wr16(s,PTR+10,28);
    wr8(s,DEVICE+16,0);
    MISS(67,IoCreateSymbolicLink,8,PTR,PTR+8);
    wr8(s,DEVICE+16,'0');
    wr8(s,NAME+4,'e');
    MISS(67,IoCreateSymbolicLink,8,PTR,PTR+8);
    wr8(s,NAME+4,'?');
    MISS(67,IoCreateSymbolicLink,8,PTR,PTR+8);
    wr8(s,NAME+4,'E');
    assert(!zx_path(s,&x,PTR+32));
    assert(!CALL(67,IoCreateSymbolicLink,8,PTR,PTR+8));
    wr8(s,DEVICE+27,'2');
    assert(CALL(67,IoCreateSymbolicLink,8,PTR,PTR+8)==0xc0000035);
    assert(!CALL(210,NtQueryFullAttributesFile,8,PTR+32,OUT));
    assert(rd64(s,OUT+40)==3);
    wr8(s,REQUEST+4,'e');
    assert(!zx_path(s,&x,PTR+32));
    wr32(s,PTR+40,0x40);
    assert(zx_path(s,&x,PTR+32)==x.files);
    wr8(s,REQUEST+6,'a');
    assert(!zx_path(s,&x,PTR+32));
    wr8(s,REQUEST+6,'\\');
    assert(!CALL(69,IoDeleteSymbolicLink,4,PTR));
    assert(CALL(69,IoDeleteSymbolicLink,4,PTR)==0xc0000034);
    assert(!zx_path(s,&x,PTR+32));
    assert(!CALL(67,IoCreateSymbolicLink,8,PTR,PTR+8));
    assert(!zx_path(s,&x,PTR+32)); /* new mount uses Partition2 */
}

static void test_directory(void) {
    reset();
    ZXDrives table={0};
    enum { OBJ=DATA, CURSOR=DATA+16, LENGTH=DATA+20 };
    wr32(s,OBJ,0xfffffffdu);
    wr32(s,OBJ+8,0x40);
    MISS(201,NtOpenDirectoryObject,8,PTR,OBJ);
    x.drives=&table;
    MISS(201,NtOpenDirectoryObject,8,PTR,OBJ);
    x.link_type=7;
    wr32(s,OBJ+4,DATA+32);
    MISS(201,NtOpenDirectoryObject,8,PTR,OBJ);
    wr32(s,OBJ+4,0);
    wr32(s,OBJ+8,0x80);
    MISS(201,NtOpenDirectoryObject,8,PTR,OBJ);
    wr32(s,OBJ+8,0x40);
    MISS(201,NtOpenDirectoryObject,8,SP,OBJ);
    assert(!x.handles[0].kind && !rd32(s,PTR));
    assert(!CALL(201,NtOpenDirectoryObject,8,PTR,OBJ));
    u32 h=rd32(s,PTR);
    assert(h && zx_handle(&x,h)->kind==ZX_DIRECTORY);
    MISS(233,NtWaitForSingleObject,12,h,0,0);
    assert(CALL(208,NtQueryDirectoryObject,24,h,OUT,16,1,CURSOR,0)==0x8000001a);
    table.slot[4].length=table.slot[25].length=1;
    wr32(s,OUT,0x1234);
    assert(CALL(208,NtQueryDirectoryObject,24,h,OUT,15,0,CURSOR,LENGTH)==0xc0000023);
    assert(rd32(s,OUT)==0x1234 && !rd32(s,CURSOR) && rd32(s,LENGTH)==16);
    MISS(208,NtQueryDirectoryObject,24,h,OUT,16,0,0,0);
    MISS(208,NtQueryDirectoryObject,24,h,OUT,16,0,CURSOR,SP);
    MISS(208,NtQueryDirectoryObject,24,h,SP,16,0,CURSOR,LENGTH);
    assert(rd32(s,OUT)==0x1234 && !rd32(s,CURSOR));
    wr32(s,LENGTH,0);
    assert(!CALL(208,NtQueryDirectoryObject,24,h,OUT,16,0,CURSOR,LENGTH));
    assert(rd16(s,OUT)==2 && rd16(s,OUT+2)==4 && rd32(s,OUT+4)==OUT+12);
    assert(rd32(s,OUT+8)==7 && rd32(s,OUT+12)==0x3a45); /* E: */
    assert(rd32(s,CURSOR)==5 && rd32(s,LENGTH)==16);
    assert(!CALL(208,NtQueryDirectoryObject,24,h,OUT,16,0,CURSOR,0));
    assert(rd32(s,OUT+12)==0x3a5a && rd32(s,CURSOR)==26); /* Z: */
    assert(CALL(208,NtQueryDirectoryObject,24,h,OUT,16,0,CURSOR,0)==0x8000001a);
    assert(!CALL(208,NtQueryDirectoryObject,24,h,OUT,16,1,CURSOR,0));
    assert(rd32(s,CURSOR)==5 && rd32(s,OUT+12)==0x3a45);
    assert(!CALL(187,NtClose,4,h));
    MISS(208,NtQueryDirectoryObject,24,h,OUT,16,1,CURSOR,0);
}

static void test_statistics(void) {
    reset();
    ZXStatistics stats={16384,4096,0x10000,0x30000,11,12,13,14};
    const u32 fields[]={36,16384,4096,0x10000,0x30000,11,12,13,14};
    wr32(s,OUT,36);
    wr32(s,OUT+4,0x1234);
    wr32(s,OUT+36,0x5678);
    MISS(181,MmQueryStatistics,4,OUT);
    x.statistics=&stats;
    stats.available_pages=16385;
    MISS(181,MmQueryStatistics,4,OUT);
    stats.available_pages=4096;
    wr32(s,OUT,32);
    assert(CALL(181,MmQueryStatistics,4,OUT)==0xc0000004);
    assert(rd32(s,OUT+4)==0x1234);
    wr32(s,OUT,36);
    assert(!CALL(181,MmQueryStatistics,4,OUT));
    for (u32 i=0;i<9;++i) assert(rd32(s,OUT+4*i)==fields[i]);
    assert(rd32(s,OUT+36)==0x5678);
    /* A partially mapped structure must fail before writing any fields. */
    u32 tail=s->base+s->size-8;
    wr32(s,tail,36);
    wr32(s,tail+4,0xdead);
    s->r[4]=SP;
    wr32(s,SP+4,tail);
    assert(s->service(s,K(181,MmQueryStatistics,4),0));
    assert(s->fault==1 && s->r[4]==SP);
    s->fault=0;
    assert(rd32(s,tail+4)==0xdead);
}

static void test_video_debug(void) {
    reset();
    ZXDisplay mode={0};
    MISS(3,AvSetDisplayMode,24,0xfd000000,0,1,2,2560,HEAP);
    x.display=&mode;
    MISS(3,AvSetDisplayMode,24,0,0,1,2,2560,HEAP);
    MISS(3,AvSetDisplayMode,24,0xfd000000,1,1,2,2560,HEAP);
    MISS(3,AvSetDisplayMode,24,0xfd000000,0,1,2,0,HEAP);
    assert(!mode.changes);
    assert(!CALL(3,AvSetDisplayMode,24,0xfd000000,0,1,2,2560,HEAP));
    assert(mode.changes==1 && mode.mode==1 && mode.format==2);
    assert(mode.pitch==2560 && mode.framebuffer==HEAP);
    MISS(3,AvSetDisplayMode,24,0xfd000000,1,7,8,640,0);
    assert(mode.changes==1 && mode.framebuffer==HEAP);

    const char *dbg="xboxkrnl!8:DbgPrint:cdecl:-";
    ZXDebug log={0};
    wr32(s,SP+4,PTR); wr32(s,SP+8,DATA);
    memcpy(ram+PTR-s->base,"%s",3);
    memcpy(ram+DATA-s->base,"100% ready",11);
    call(dbg,0,0,NULL);
    x.debug=&log;
    assert(!call(dbg,1,0,NULL));
    assert(log.length==10 && !strcmp(log.text,"100% ready"));
    assert(rd32(s,SP+4)==PTR && rd32(s,SP+8)==DATA);
    wr8(s,PTR+1,'d');
    call(dbg,0,0,NULL);
    wr8(s,PTR+1,'s');
    memset(ram+DATA-s->base,'X',sizeof log.text);
    call(dbg,0,0,NULL);
    assert(log.length==10 && !strcmp(log.text,"100% ready"));
    wr8(s,DATA+sizeof log.text-1,0);
    assert(!call(dbg,1,0,NULL));
    assert(log.length==511 && log.text[510]=='X' && !log.text[511]);
}

/* Exercise the ABI separately from any digest implementation. Record the
 * provider's input and return fixed bytes to verify the guest copy. */
typedef struct { unsigned calls, fail; u32 length; u8 data[8]; } Provider;

static int provider_init(void *state) {
    Provider *v=state;
    ++v->calls;
    if (v->fail) return 1;
    v->length=0;
    return 0;
}
static int provider_update(void *state,const u8 *bytes,u32 n) {
    Provider *v=state;
    ++v->calls;
    if (v->fail || n>sizeof(v->data)-v->length) return 1;
    memcpy(v->data+v->length,bytes,n);
    v->length+=n;
    return 0;
}
static int provider_finish(void *state,u8 out[20]) {
    Provider *v=state;
    ++v->calls;
    memset(out,0xa5,20);
    return v->fail!=0;
}

static void test_digest_provider(void) {
    reset();
    Provider v={0};
    ZXSha sha={.state=&v,.init=provider_init,.update=provider_update};
    MISS(335,XcSHAInit,4,PTR);
    x.sha=&sha;
    MISS(335,XcSHAInit,4,PTR);
    sha.finish=provider_finish;
    MISS(336,XcSHAUpdate,12,PTR,DATA,3);
    MISS(337,XcSHAFinal,8,PTR,OUT);
    assert(!v.calls);
    v.fail=1;
    MISS(335,XcSHAInit,4,PTR);
    assert(!sha.active);
    v.fail=0;
    CALL(335,XcSHAInit,4,PTR);
    assert(sha.active==PTR && v.calls==2);
    MISS(335,XcSHAInit,4,OUT);
    MISS(336,XcSHAUpdate,12,OUT,DATA,1);
    MISS(336,XcSHAUpdate,12,PTR,PTR+4,1);
    MISS(337,XcSHAFinal,8,PTR,SP);
    MISS(337,XcSHAFinal,8,PTR,PTR);
    CALL(336,XcSHAUpdate,12,PTR,0,0);
    assert(v.calls==2 && sha.active==PTR);
    memcpy(ram+DATA-s->base,"hello",5);
    CALL(336,XcSHAUpdate,12,PTR,DATA,2);
    CALL(336,XcSHAUpdate,12,PTR,DATA+2,3);
    assert(v.length==5 && !memcmp(v.data,"hello",5));
    v.fail=1;
    MISS(336,XcSHAUpdate,12,PTR,DATA,1);
    assert(v.length==5);
    MISS(337,XcSHAFinal,8,PTR,OUT);
    assert(!rd32(s,OUT) && !rd32(s,OUT+16));
    v.fail=0;
    CALL(335,XcSHAInit,4,PTR);
    CALL(336,XcSHAUpdate,12,PTR,DATA,5);
    CALL(337,XcSHAFinal,8,PTR,OUT);
    for (u32 i=0;i<20;++i) assert(rd8(s,OUT+i)==0xa5);
    assert(!rd8(s,OUT-1) && !rd8(s,OUT+20));
}

static void test_msr(void) {
    reset();
    const u64 snapshot=UINT64_C(0x89abcdef01234567);
    s->r[0]=42; s->r[1]=0x2a; s->r[2]=99;
    s->flags=0x246; s->r[4]=SP;
    assert(s->service(s,"xbox.rdmsr",0x14780c));
    assert(s->service(s,"xbox.wrmsr",0));
    assert(s->r[0]==42 && s->r[2]==99);
    x.msr[0]=(ZXMsr){.valid=true,.index=0x2a,.value=snapshot};
    assert(!s->service(s,"xbox.rdmsr",0x14780c));
    assert(s->r[0]==0x01234567 && s->r[2]==0x89abcdef);
    assert(s->service(s,"xbox.wrmsr",0)); /* read-only, even for the same value */
    x.msr[0].write_mask=UINT64_C(0x0000000100000001);
    s->r[0]^=2;
    assert(s->service(s,"xbox.wrmsr",0) && x.msr[0].value==snapshot);
    s->r[0]^=3; s->r[2]^=1;
    assert(!s->service(s,"xbox.wrmsr",0));
    assert(x.msr[0].value==(snapshot^x.msr[0].write_mask));
    s->r[0]=s->r[2]=0;
    x.msr[1]=x.msr[0];
    assert(s->service(s,"xbox.rdmsr",0x14780c) && !s->r[0] && !s->r[2]);
    x.msr[1].valid=false;
    assert(!s->service(s,"xbox.rdmsr",0x14780c));
    assert(s->r[0]==0x01234566 && s->r[2]==0x89abcdee);
    assert(s->flags==0x246 && s->r[1]==0x2a && s->r[4]==SP && !s->fault);
}

static void test_clocks(void) {
    reset();
    MISS(126,KeQueryPerformanceCounter,0,0);
    assert(s->service(s,"xbox.rdtsc",0));
    assert(s->service(s,"xbox.cpuid",0));
    s->r[0]=1; s->r[1]=0;
    x.cpuid[0].valid=true; x.cpuid[0].leaf=1; x.cpuid[0].eax=10;
    x.cpuid[0].ebx=11; x.cpuid[0].ecx=12; x.cpuid[0].edx=13;
    assert(!s->service(s,"xbox.cpuid",0));
    assert(s->r[0]==10 && s->r[1]==12 && s->r[2]==13 && s->r[3]==11 && s->r[4]==SP);
    assert(!s->service(s,"xbox.wbinvd",0));
    x.counter_hz=3; x.tsc_hz=733000000; x.tsc=UINT32_MAX;
    assert(CALL(127,KeQueryPerformanceFrequency,0,0)==3 && s->r[2]==0);
    wr64(s,PTR,0u-UINT64_C(5000000));
    assert(CALL(99,KeDelayExecutionThread,12,0,0,PTR)==0 && x.counter==1);
    CALL(99,KeDelayExecutionThread,12,0,0,PTR);
    assert(CALL(126,KeQueryPerformanceCounter,0,0)==3 && s->r[2]==0);
    assert(!s->service(s,"xbox.rdtsc",0) && s->r[2]==1 && s->r[0]==732999999);
    CALL(128,KeQuerySystemTime,4,OUT);
    assert(rd64(s,OUT)==10000000);
    wr64(s,PTR,UINT64_C(116444736000000000)); /* 1970-01-01, Thursday */
    CALL(305,RtlTimeToTimeFields,8,PTR,OUT);
    assert(rd16(s,OUT)==1970 && rd16(s,OUT+2)==1 && rd16(s,OUT+4)==1 && rd16(s,OUT+14)==4);
    assert(CALL(304,RtlTimeFieldsToTime,8,OUT,DATA)==1);
    assert(rd64(s,DATA)==rd64(s,PTR));
    wr16(s,OUT,1900); wr16(s,OUT+2,2); wr16(s,OUT+4,29);
    assert(CALL(304,RtlTimeFieldsToTime,8,OUT,DATA)==0);
    wr16(s,OUT,2000); wr16(s,OUT+12,987);
    assert(CALL(304,RtlTimeFieldsToTime,8,OUT,DATA)==1);
    CALL(305,RtlTimeToTimeFields,8,DATA,PTR);
    assert(rd16(s,PTR+12)==987 && rd16(s,PTR+14)==2);
    wr64(s,PTR,INT64_MAX);
    CALL(305,RtlTimeToTimeFields,8,PTR,OUT);
    assert(rd16(s,OUT)==30828 && rd16(s,OUT+2)==9);
}

static void test_memory(void) {
    reset();
    MISS(165,MmAllocateContiguousMemory,4,1);
    x.heap_base=HEAP; x.heap_physical=0x2000; x.heap_bytes=0x6000;
    u32 p=CALL(166,MmAllocateContiguousMemoryEx,20,5000,0x2000,0x5fff,0x4000,4);
    assert(p==HEAP+0x2000);
    assert(CALL(173,MmGetPhysicalAddress,4,p+23)==0x4017);
    assert(CALL(180,MmQueryAllocationSize,4,p)==8192);
    assert(!CALL(165,MmAllocateContiguousMemory,4,8193));
    assert(CALL(165,MmAllocateContiguousMemory,4,8192)==HEAP);
    CALL(175,MmLockUnlockBufferPages,12,p,5000,0);
    MISS(171,MmFreeContiguousMemory,4,p);
    CALL(175,MmLockUnlockBufferPages,12,p,5000,1);
    CALL(178,MmPersistContiguousMemory,12,p,5000,1);
    MISS(171,MmFreeContiguousMemory,4,p);
    CALL(178,MmPersistContiguousMemory,12,p,5000,0);
    CALL(171,MmFreeContiguousMemory,4,p);
    MISS(171,MmFreeContiguousMemory,4,p);
    assert(CALL(165,MmAllocateContiguousMemory,4,1)==p);
}

static void test_vm(void) {
    reset();
    enum { VM=0x10000 };
    wr32(s,OUT,4097);
    MISS(184,NtAllocateVirtualMemory,20,PTR,0,OUT,0x3000,4);
    wr32(s,VM,123);
    x.vm_base=VM; x.vm_bytes=0x30000;
    assert(!z_in(s,VM-1,2) && s->fault==1);
    s->fault=0;
    assert(!CALL(184,NtAllocateVirtualMemory,20,PTR,0,OUT,0x2000,4));
    assert(rd32(s,PTR)==VM && rd32(s,OUT)==8192);
    assert(!z_in(s,VM,1) && s->fault==1);
    s->fault=0;
    assert(CALL(184,NtAllocateVirtualMemory,20,PTR,0,OUT,0x3000,4)==0xc0000018);
    wr32(s,PTR,VM+1); wr32(s,OUT,64);
    assert(!CALL(184,NtAllocateVirtualMemory,20,PTR,0,OUT,0x1000,4));
    assert(rd32(s,PTR)==VM && rd32(s,OUT)==4096 && !rd32(s,VM));
    wr32(s,VM,1234);
    assert(!CALL(184,NtAllocateVirtualMemory,20,PTR,0,OUT,0x1000,4));
    assert(rd32(s,VM)==1234);
    assert(!z_in(s,VM+4095,2) && s->fault==1);
    s->fault=0;
    wr32(s,OUT,8192);
    assert(!CALL(184,NtAllocateVirtualMemory,20,PTR,0,OUT,0x1000,4));
    assert(z_in(s,VM-2,8194));
    assert(!CALL(199,NtFreeVirtualMemory,12,PTR,OUT,0x4000));
    assert(!z_in(s,VM,1) && s->fault==1);
    s->fault=0;
    assert(!CALL(184,NtAllocateVirtualMemory,20,PTR,0,OUT,0x1000,4));
    assert(!rd32(s,VM));
    wr32(s,OUT,0); wr32(s,PTR,VM+4096);
    assert(CALL(199,NtFreeVirtualMemory,12,PTR,OUT,0x8000)==0xc000009f);
    wr32(s,PTR,VM);
    assert(!CALL(199,NtFreeVirtualMemory,12,PTR,OUT,0x8000));
    assert(rd32(s,OUT)==8192 && rd32(s,PTR)==VM);
    assert(!zx_vm_access(&x,VM,1));
    wr32(s,PTR,0); wr32(s,OUT,0x10000);
    assert(!CALL(184,NtAllocateVirtualMemory,20,PTR,0,OUT,0x101000,4));
    assert(rd32(s,PTR)==0x30000 && zx_vm_access(&x,0x3ffff,2));
    wr32(s,PTR,0); wr32(s,OUT,0x30000);
    assert(CALL(184,NtAllocateVirtualMemory,20,PTR,0,OUT,0x3000,4)==0xc0000017);
    assert(!rd32(s,PTR) && rd32(s,OUT)==0x30000);
    MISS(184,NtAllocateVirtualMemory,20,PTR,0,OUT,0x3000,2);
    MISS(199,NtFreeVirtualMemory,12,PTR,OUT,0xc000);
}

static void test_state(void) {
    reset();
    MISS(104,KeGetCurrentThread,0,0);
    x.thread=DATA; x.irql=2;
    assert(CALL(104,KeGetCurrentThread,0,0)==DATA);
    assert(CALL(103,KeGetCurrentIrql,0,0)==2);
    assert(CALL(238,NtYieldExecution,0,0)==0x40000024);
    CALL(291,RtlInitializeCriticalSection,4,PTR);
    CALL(277,RtlEnterCriticalSection,4,PTR);
    assert(CALL(306,RtlTryEnterCriticalSection,4,PTR)==1);
    assert(rd32(s,PTR+16)==1 && rd32(s,PTR+20)==2 && rd32(s,PTR+24)==DATA);
    ++x.thread;
    assert(!CALL(306,RtlTryEnterCriticalSection,4,PTR));
    MISS(294,RtlLeaveCriticalSection,4,PTR);
    --x.thread;
    CALL(294,RtlLeaveCriticalSection,4,PTR);
    CALL(294,RtlLeaveCriticalSection,4,PTR);
    assert(rd32(s,PTR+16)==UINT32_MAX && rd32(s,PTR+24)==0);
    CALL(107,KeInitializeDpc,12,PTR,0x10000,DATA);
    assert(rd32(s,PTR+12)==0x10000 && rd32(s,PTR+16)==DATA);
    assert(!CALL(137,KeRemoveQueueDpc,4,PTR));
    wr8(s,PTR+2,1);
    wr32(s,PTR+4,OUT); wr32(s,PTR+8,OUT);
    wr32(s,OUT,PTR+4); wr32(s,OUT+4,PTR+4);
    assert(CALL(137,KeRemoveQueueDpc,4,PTR)==1 && rd32(s,OUT)==OUT && rd32(s,OUT+4)==OUT);
    MISS(44,HalGetInterruptVector,8,3,OUT);
    x.irq[3].valid=true; x.irq[3].irql=6; x.irq[3].vector=0x33;
    assert(CALL(44,HalGetInterruptVector,8,3,OUT)==0x33 && rd8(s,OUT)==6);
    MISS(24,ExQueryNonVolatileSetting,20,7,PTR,OUT,4,PTR+4);
    x.settings[0].index=7; x.settings[0].type=4; x.settings[0].length=4; x.settings[0].buffer=DATA;
    wr32(s,DATA,3);
    assert(CALL(24,ExQueryNonVolatileSetting,20,7,PTR,OUT,2,PTR+4)==0xc0000023);
    assert(rd32(s,PTR+4)==4);
    assert(!CALL(24,ExQueryNonVolatileSetting,20,7,PTR,OUT,8,PTR+4));
    assert(rd64(s,OUT)==3 && rd32(s,PTR)==4);
}

static void test_interrupts(void) {
    reset();
    ZXInterrupt binding={0};
    x.text_base=0x3000; x.text_size=0x1000;
    MISS(109,KeInitializeInterrupt,28,PTR,0x3300,DATA,0x33,6,1,0);
    x.irq[3].valid=true; x.irq[3].vector=0x33; x.irq[3].irql=6;
    x.irq[4]=x.irq[3];
    MISS(44,HalGetInterruptVector,8,3,OUT);
    x.irq[4].valid=false;
    MISS(109,KeInitializeInterrupt,28,PTR,0x3300,DATA,0x33,5,1,0);
    MISS(109,KeInitializeInterrupt,28,PTR,0x4000,DATA,0x33,6,1,0);
    MISS(109,KeInitializeInterrupt,28,0x3100,0x3300,DATA,0x33,6,1,0);
    MISS(98,KeConnectInterrupt,4,PTR);
    CALL(109,KeInitializeInterrupt,28,PTR,0x3300,DATA,0x33,6,1,0);
    assert(rd32(s,PTR)==0x3300 && rd32(s,PTR+4)==DATA && rd32(s,PTR+8)==3);
    assert(rd32(s,PTR+12)==6 && rd8(s,PTR+18)==1 && !rd32(s,PTR+20));
    assert(!zx_interrupt_target(s,0x33,&binding));
    assert(CALL(98,KeConnectInterrupt,4,PTR)==1 && rd8(s,PTR+16)==1);
    assert(!CALL(98,KeConnectInterrupt,4,PTR));
    assert(zx_interrupt_target(s,0x33,&binding));
    assert(binding.object==PTR && binding.routine==0x3300 && binding.context==DATA);
    assert(binding.bus==3 && binding.irql==6 && binding.mode==1 && binding.connected);
    assert(!zx_interrupt_target(s,0x34,&binding));
    wr32(s,PTR,0x3301);
    assert(!zx_interrupt_target(s,0x33,&binding));
    MISS(100,KeDisconnectInterrupt,4,PTR);
    wr32(s,PTR,0x3300);
    CALL(109,KeInitializeInterrupt,28,OUT,0x3340,0,0x33,6,0,0);
    assert(!CALL(98,KeConnectInterrupt,4,OUT));
    assert(CALL(100,KeDisconnectInterrupt,4,PTR)==1 && !rd8(s,PTR+16));
    assert(!zx_interrupt_target(s,0x33,&binding));
    assert(!CALL(100,KeDisconnectInterrupt,4,PTR));
    assert(CALL(98,KeConnectInterrupt,4,OUT)==1);
    MISS(49,HalReturnToFirmware,4,5);
    assert(!x.firmware_valid);
    wr32(s,SP+4,2);
    assert(!s->service(s,K(49,HalReturnToFirmware,4),0));
    assert(s->fault==ZX_FIRMWARE_TRANSFER && x.firmware_valid && x.firmware_routine==2);
    assert(s->r[4]==SP && s->r[0]==1);
    assert(zx_interrupt_target(s,0x33,&binding) && binding.routine==0x3340);
    assert(s->fault==ZX_FIRMWARE_TRANSFER);
}

static void test_handles(void) {
    reset();
    assert(!CALL(189,NtCreateEvent,16,PTR,0,1,1));
    u32 event=rd32(s,PTR);
    assert(!CALL(233,NtWaitForSingleObject,12,event,0,0));
    MISS(233,NtWaitForSingleObject,12,event,0,0);
    wr64(s,DATA,10);
    assert(CALL(234,NtWaitForSingleObjectEx,16,event,0,0,DATA)==0x102 && x.time_100ns==10);
    assert(!CALL(205,NtPulseEvent,8,event,OUT) && rd32(s,OUT)==0);
    assert(!CALL(187,NtClose,4,event));
    MISS(187,NtClose,4,event);
    x.thread=DATA;
    assert(!CALL(192,NtCreateMutant,12,PTR,0,1));
    u32 mutant=rd32(s,PTR);
    assert(!CALL(233,NtWaitForSingleObject,12,mutant,0,0));
    assert(!CALL(221,NtReleaseMutant,8,mutant,OUT) && rd32(s,OUT)==UINT32_MAX);
    assert(!CALL(221,NtReleaseMutant,8,mutant,OUT) && rd32(s,OUT)==0);
    assert(CALL(221,NtReleaseMutant,8,mutant,OUT)==0xc0000046);
    assert(!CALL(193,NtCreateSemaphore,16,PTR,0,0,2));
    u32 sem=rd32(s,PTR);
    assert(!CALL(222,NtReleaseSemaphore,12,sem,2,OUT) && rd32(s,OUT)==0);
    assert(CALL(222,NtReleaseSemaphore,12,sem,1,OUT)==0xc0000047);
    assert(!CALL(233,NtWaitForSingleObject,12,sem,0,0));
    assert(!CALL(222,NtReleaseSemaphore,12,sem,1,OUT) && rd32(s,OUT)==1);
}

static void test_files(void) {
    reset();
    enum { NAME=0x2000, OBJ=0x2100, IO=0x2200, BYTES=0x2300 };
    wr32(s,NAME,0x6362615c); /* guest ANSI path */
    CALL(289,RtlInitAnsiString,8,OBJ+16,NAME);
    assert(rd16(s,OBJ+16)==4 && rd16(s,OBJ+18)==5);
    wr32(s,OBJ+4,OBJ+16);
    MISS(202,NtOpenFile,24,PTR,0xc0000000,OBJ,IO,3,0x60);
    x.files[0]=(ZXFile){.path=NAME,.length=4,.buffer=BYTES,.capacity=20,.writable=true};
    assert(!CALL(190,NtCreateFile,36,PTR,0xc0000000,OBJ,IO,0,0,3,1,0x60));
    u32 h=rd32(s,PTR);
    assert(h && rd32(s,IO+4)==1);
    wr32(s,DATA,0xabcdef12);
    assert(!CALL(236,NtWriteFile,32,h,0,0,0,IO,DATA,4,0) && rd32(s,IO+4)==4);
    assert(!CALL(211,NtQueryInformationFile,20,h,IO,OUT,8,14) && rd64(s,OUT)==4);
    assert(!CALL(210,NtQueryFullAttributesFile,8,OBJ,OUT) && rd64(s,OUT+40)==4);
    assert(CALL(219,NtReadFile,32,h,0,0,0,IO,OUT,4,0)==0xc0000011);
    wr64(s,OUT,0);
    assert(!CALL(226,NtSetInformationFile,20,h,IO,OUT,8,14));
    MISS(219,NtReadFile,32,h,0,PTR,0,IO,OUT,8,0);
    assert(!CALL(219,NtReadFile,32,h,0,0,0,IO,OUT,8,0));
    assert(rd32(s,OUT)==0xabcdef12 && rd32(s,IO+4)==4);
    assert(CALL(236,NtWriteFile,32,h,0,0,0,IO,DATA,17,0)==0xc000007f);
    assert(CALL(202,NtOpenFile,24,PTR,0x80000000,OBJ,IO,1,0x60)==0xc0000043);
    assert(!CALL(187,NtClose,4,h));
    assert(!CALL(202,NtOpenFile,24,PTR,0x80000000,OBJ,IO,1,0x60));
    assert(CALL(236,NtWriteFile,32,rd32(s,PTR),0,0,0,IO,DATA,4,0)==0xc0000022);
}

static void test_push(void) {
    reset();
    wr32(s,0xfd100410,0x10000);
    assert(s->fault && !x.flush_count);
    reset();
    x.push_base=HEAP;
    x.push_size=4096;
    wr32(s,0xfd100410,0x10000);
    assert(!rd32(s,0xfd100410) && !s->fault && x.flush_count==1);
    wr32(s,0xfd800040,HEAP+40);
    assert(!s->fault && x.dma_put==HEAP+40 && x.put_count==1);
    wr32(s,0xfd800040,HEAP+41);
    assert(s->fault && x.put_count==1);
    s->fault=0;
    wr32(s,0xfd800040,HEAP+4100);
    assert(s->fault && x.put_count==1);
    s->fault=0;
    wr16(s,0xfd100410,0);
    assert(s->fault && x.flush_count==1);
    s->fault=0;
    rd32(s,0xfd800044);
    assert(s->fault);
}

int main(void) {
    test_push();
    test_abi(); test_msr(); test_clocks(); test_memory(); test_vm(); test_state(); test_interrupts();
    test_handles(); test_files(); test_drives();
    test_directory(); test_statistics(); test_video_debug(); test_digest_provider();
    puts("Xbox services OK");
    return 0;
}
