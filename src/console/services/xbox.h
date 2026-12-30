/* Single-thread Xbox service profile for bounded replay. ABI and layout
 * references: XboxDev/nxdk lib/xboxkrnl/{xboxkrnl.h,xboxkrnl.exe.def,
 * ntstatus.h}, xboxdevwiki Kernel/MmAllocateContiguousMemory, Microsoft
 * RtlNtStatusToDosError, Cxbx-Reloaded core/kernel/common/types.h and
 * core/kernel/memory-manager/VMManager.cpp for Xbox allocation granularity.
 *
 * Bind a zero-initialized ZXbox per guest. Addresses including file bytes,
 * strings and settings refer to guest RAM. Reserve an unused page-aligned
 * heap interval explicitly. There is no host file, device, clock or thread
 * access. The model has one current thread, no queued APCs, and synchronous
 * coherent memory. Unknown requests and waits requiring a second participant
 * return nonzero, leaving stack cleanup to the unresolved-service path.
 */
#include <stdatomic.h>
typedef struct {
    u32 base, size, locks, protect;
    bool persistent;
} ZXBlock;
typedef struct {
    u32 kind, count, limit, owner;
    u32 file, position, access, share;
} ZXHandle;
typedef struct {
    u32 path, length, buffer, size, capacity;
    bool writable;
    u64 creation, access, write, change;
} ZXFile;
typedef struct { u32 length; u8 bytes[256]; } ZXDrive;
typedef struct { ZXDrive slot[26]; } ZXDrives;
/* Optional per-guest adapters. Never store host addresses in guest RAM. */
typedef struct {
    u32 total_pages, available_pages, vm_committed, vm_reserved;
    u32 cache_pages, pool_pages, stack_pages, image_pages;
} ZXStatistics;
typedef struct { u32 mode, format, pitch, framebuffer; u64 changes; } ZXDisplay;
typedef struct { u32 length; char text[512]; } ZXDebug;
typedef struct {
    void *state;
    int (*init)(void *);
    int (*update)(void *, const u8 *, u32);
    int (*finish)(void *, u8 digest[20]);
    u32 active;
} ZXSha;
enum { ZX_FIRMWARE_TRANSFER=17 };
typedef struct {
    u32 object, routine, context, bus, vector, irql, mode, share;
    bool connected;
} ZXInterrupt;
/* Guest-only register snapshots. Bind plain register state whose effects
 * fit this model. A zero mask makes a register strictly read-only. */
typedef struct {
    bool valid;
    u32 index;
    u64 value, write_mask;
} ZXMsr;
typedef struct {
    u32 heap_base, heap_bytes, heap_physical;
    ZXBlock blocks[128];
    /* Optional disjoint VM area in RAM. Use a 64 KiB aligned base and a
     * page-multiple size up to 64 MiB. Configure before binding the CPU. */
    u32 vm_base, vm_bytes;
    u8 vm_pages[16384];
    ZXHandle handles[64];
    /* File path is an absolute ANSI byte sequence of length 'length'.
     * The mount must be disjoint from caller buffers and the heap. */
    ZXFile files[16];
    struct { u32 index, type, length, buffer; } settings[32];
    struct { bool valid; u32 leaf, subleaf, eax, ebx, ecx, edx; } cpuid[16];
    ZXMsr msr[32];
    /* Configure a unique vector and IRQL per exposed bus line and the
     * executable guest address range containing permitted ISR targets. */
    struct { bool valid; u8 irql; u32 vector; } irq[32];
    ZXInterrupt interrupts[32];
    u32 text_base, text_size;
    bool firmware_valid;
    u32 firmware_routine;
    u32 thread, irql, av_saved;
    /* Wall time in 100 ns NT ticks. Delay advances virtual time and counters.
     * Query instructions sample state without advancing it. Set rates in Hz.
     * RDTSC and performance counter queries require configured rates. */
    u64 time_100ns, tsc, counter;
    u32 tsc_hz, counter_hz, tsc_fraction, counter_fraction;
    /* Optional coherent write-combine flush and channel 0 DMA PUT latch.
     * No rendering, command consumption, GET progress or interrupts. */
    u32 push_base, push_size, dma_put;
    u64 flush_count, put_count;
    ZXDrives *drives; /* Optional zero-initialized, per guest. */
    const ZXStatistics *statistics; /* MM_STATISTICS snapshot without Length */
    ZXDisplay *display; /* synchronous display mode latch */
    ZXDebug *debug;
    ZXSha *sha; /* one opaque guest context per adapter */
    u32 link_type; /* object manager type value for symbolic links */
} ZXbox;

typedef struct { const char *name; u32 code, cleanup; } ZXSignature;
/* Require a complete, trusted ABI spelling. Keep ordinals distinct from
 * synthetic IDs assigned to non-kernel processor operations. */
static inline const ZXSignature *zx_lookup(const char *name) {
    static const ZXSignature services[] = {
        {"xboxkrnl!1:AvGetSavedDataAddress:stdcall:0",1,0},
        {"xboxkrnl!3:AvSetDisplayMode:stdcall:24",3,24},
        {"xboxkrnl!4:AvSetSavedDataAddress:stdcall:4",4,4},
        {"xboxkrnl!8:DbgPrint:cdecl:-",8,0},
        {"xboxkrnl!24:ExQueryNonVolatileSetting:stdcall:20",24,20},
        {"xboxkrnl!44:HalGetInterruptVector:stdcall:8",44,8},
        {"xboxkrnl!49:HalReturnToFirmware:stdcall:4",49,4},
        {"xboxkrnl!52:InterlockedDecrement:fastcall:4",52,0},
        {"xboxkrnl!53:InterlockedIncrement:fastcall:4",53,0},
        {"xboxkrnl!54:InterlockedExchange:fastcall:8",54,0},
        {"xboxkrnl!67:IoCreateSymbolicLink:stdcall:8",67,8},
        {"xboxkrnl!69:IoDeleteSymbolicLink:stdcall:4",69,4},
        {"xboxkrnl!98:KeConnectInterrupt:stdcall:4",98,4},
        {"xboxkrnl!99:KeDelayExecutionThread:stdcall:12",99,12},
        {"xboxkrnl!100:KeDisconnectInterrupt:stdcall:4",100,4},
        {"xboxkrnl!103:KeGetCurrentIrql:stdcall:0",103,0},
        {"xboxkrnl!104:KeGetCurrentThread:stdcall:0",104,0},
        {"xboxkrnl!107:KeInitializeDpc:stdcall:12",107,12},
        {"xboxkrnl!109:KeInitializeInterrupt:stdcall:28",109,28},
        {"xboxkrnl!126:KeQueryPerformanceCounter:stdcall:0",126,0},
        {"xboxkrnl!127:KeQueryPerformanceFrequency:stdcall:0",127,0},
        {"xboxkrnl!128:KeQuerySystemTime:stdcall:4",128,4},
        {"xboxkrnl!137:KeRemoveQueueDpc:stdcall:4",137,4},
        {"xboxkrnl!165:MmAllocateContiguousMemory:stdcall:4",165,4},
        {"xboxkrnl!166:MmAllocateContiguousMemoryEx:stdcall:20",166,20},
        {"xboxkrnl!171:MmFreeContiguousMemory:stdcall:4",171,4},
        {"xboxkrnl!173:MmGetPhysicalAddress:stdcall:4",173,4},
        {"xboxkrnl!175:MmLockUnlockBufferPages:stdcall:12",175,12},
        {"xboxkrnl!178:MmPersistContiguousMemory:stdcall:12",178,12},
        {"xboxkrnl!180:MmQueryAllocationSize:stdcall:4",180,4},
        {"xboxkrnl!181:MmQueryStatistics:stdcall:4",181,4},
        {"xboxkrnl!184:NtAllocateVirtualMemory:stdcall:20",184,20},
        {"xboxkrnl!187:NtClose:stdcall:4",187,4},
        {"xboxkrnl!189:NtCreateEvent:stdcall:16",189,16},
        {"xboxkrnl!190:NtCreateFile:stdcall:36",190,36},
        {"xboxkrnl!192:NtCreateMutant:stdcall:12",192,12},
        {"xboxkrnl!193:NtCreateSemaphore:stdcall:16",193,16},
        {"xboxkrnl!199:NtFreeVirtualMemory:stdcall:12",199,12},
        {"xboxkrnl!201:NtOpenDirectoryObject:stdcall:8",201,8},
        {"xboxkrnl!202:NtOpenFile:stdcall:24",202,24},
        {"xboxkrnl!205:NtPulseEvent:stdcall:8",205,8},
        {"xboxkrnl!208:NtQueryDirectoryObject:stdcall:24",208,24},
        {"xboxkrnl!210:NtQueryFullAttributesFile:stdcall:8",210,8},
        {"xboxkrnl!211:NtQueryInformationFile:stdcall:20",211,20},
        {"xboxkrnl!219:NtReadFile:stdcall:32",219,32},
        {"xboxkrnl!221:NtReleaseMutant:stdcall:8",221,8},
        {"xboxkrnl!222:NtReleaseSemaphore:stdcall:12",222,12},
        {"xboxkrnl!226:NtSetInformationFile:stdcall:20",226,20},
        {"xboxkrnl!233:NtWaitForSingleObject:stdcall:12",233,12},
        {"xboxkrnl!234:NtWaitForSingleObjectEx:stdcall:16",234,16},
        {"xboxkrnl!236:NtWriteFile:stdcall:32",236,32},
        {"xboxkrnl!238:NtYieldExecution:stdcall:0",238,0},
        {"xboxkrnl!277:RtlEnterCriticalSection:stdcall:4",277,4},
        {"xboxkrnl!289:RtlInitAnsiString:stdcall:8",289,8},
        {"xboxkrnl!291:RtlInitializeCriticalSection:stdcall:4",291,4},
        {"xboxkrnl!294:RtlLeaveCriticalSection:stdcall:4",294,4},
        {"xboxkrnl!301:RtlNtStatusToDosError:stdcall:4",301,4},
        {"xboxkrnl!304:RtlTimeFieldsToTime:stdcall:8",304,8},
        {"xboxkrnl!305:RtlTimeToTimeFields:stdcall:8",305,8},
        {"xboxkrnl!306:RtlTryEnterCriticalSection:stdcall:4",306,4},
        {"xboxkrnl!335:XcSHAInit:stdcall:4",335,4},
        {"xboxkrnl!336:XcSHAUpdate:stdcall:12",336,12},
        {"xboxkrnl!337:XcSHAFinal:stdcall:8",337,8},
        {"xbox.cpuid", 1001, 0}, {"xbox.rdtsc", 1002, 0}, {"xbox.wbinvd", 1003, 0},
        {"xbox.rdmsr", 1004, 0}, {"xbox.wrmsr", 1005, 0}
    };
    if (name) {
        for (size_t i=0; i<sizeof(services)/sizeof(*services); i++)
            if (strcmp(services[i].name,name)==0) return services+i;
    }
    return NULL;
}
static inline bool zx_supports(const char *name) { return zx_lookup(name)!=NULL; }

/* A null pointer cannot be an object even if RAM begins at address zero. */
static inline bool zx_ptr(CPU *s,u32 p,u32 n) {
    return p!=0 && n!=0 && z_in(s,p,n);
}
static inline bool zx_out(CPU *s,u32 p,u32 n) {
    if (!zx_ptr(s,p,n)) return false;
    u32 sp=(u32)s->r[4];
    return (u64)p+n<=sp || (u64)sp+4<=p;
}
static inline void zx_result64(CPU *s,u64 x) {
    s->r[0]=(u32)x;
    s->r[2]=(u32)(x>>32);
}

/* Only recognized translations are accepted. A missing row is not evidence
 * that the NT status has no DOS mapping. */
static inline bool zx_dos(u32 status,u32 *result) {
    static const u32 pairs[][2]={
        {0,0},{0x102,1460},{0x103,997},{0x40000000,183},
        {0x80000005,234},{0x80000006,18},{0x8000001a,259},
        {0xc0000001,31},{0xc0000002,1},{0xc0000003,87},{0xc0000004,24},
        {0xc0000005,998},{0xc0000008,6},{0xc000000d,87},{0xc000000e,2},
        {0xc000000f,2},{0xc0000010,1},{0xc0000011,38},{0xc0000017,8},
        {0xc0000018,487},{0xc000001a,87},{0xc0000022,5},{0xc0000023,122},{0xc0000024,6},
        {0xc0000033,123},{0xc0000034,2},{0xc0000035,183},{0xc000003a,3},
        {0xc0000043,32},{0xc0000046,288},{0xc0000047,298},{0xc000007f,112},
        {0xc000009a,1450},{0xc000009f,487},{0xc00000a0,487},{0xc00000ba,5},{0xc0000101,145},
        {0xc0000103,267},{0xc0000120,995}
    };
    if (status & 0x20000000u) { *result=status; return true; }
    if ((status>>28)==13) status &= ~0x10000000u;
    if ((status>>16)==0xc007 || (status>>16)==0x8007) {
        *result=status&65535u; return true;
    }
    if (status>=0xc00000ef && status<=0xc00000fa) { *result=87; return true; }
    for (size_t i=0;i<sizeof(pairs)/sizeof(*pairs);i++)
        if (pairs[i][0]==status) { *result=pairs[i][1]; return true; }
    return false;
}

/* Contiguous physical arena with deterministic first-fit placement.
 * Only ordinary read/write mappings and their cache attributes are supported.
 * Allocation exhaustion returns a guest null. An unbound heap is unsupported. */
static inline int zx_memory(CPU *s,ZXbox *x,u32 id,const u32 *a) {
    const u64 high=(u64)x->heap_physical+x->heap_bytes;
    if (!x->heap_bytes || ((x->heap_base|x->heap_physical|x->heap_bytes)&4095u)
        || high>UINT64_C(0x100000000) || !zx_ptr(s,x->heap_base,x->heap_bytes)) return 1;
    if (id==165 || id==166) {
        u32 low=id==166?a[1]:0, last=id==166?a[2]:UINT32_MAX;
        u32 align=id==166?a[3]:0, protect=id==166?a[4]:4;
        if (!a[0] || (align&(align-1)) || (protect!=4 && protect!=0x204 && protect!=0x404))
            return 1;
        if (align<4096) align=4096;
        u64 need=((u64)a[0]+4095)&~UINT64_C(4095);
        u64 start=low>x->heap_physical?low:x->heap_physical;
        ZXBlock *free_block=NULL;
        for (size_t i=0;i<128;i++) if (!x->blocks[i].size) {
            free_block=&x->blocks[i]; break;
        }
        if (!free_block) return 1;
        for (;;) {
            start=(start+align-1)&~((u64)align-1);
            if (start+need>high || start+need-1>last) { s->r[0]=0; return 0; }
            u64 va=x->heap_base+start-x->heap_physical;
            size_t i=0;
            for (;i<128;i++) {
                ZXBlock b=x->blocks[i];
                u64 end=(u64)b.base+b.size;
                if (b.size && va<end && b.base<va+need) {
                    start=end-x->heap_base+x->heap_physical;
                    break;
                }
            }
            if (i==128) {
                *free_block=(ZXBlock){(u32)va,(u32)need,0,protect,false};
                s->r[0]=(u32)va;
                return 0;
            }
        }
    }
    for (size_t i=0;i<128;i++) {
        ZXBlock *b=x->blocks+i;
        if (!b->size || a[0]<b->base || a[0]-b->base>=b->size) continue;
        if (id==173) { s->r[0]=x->heap_physical+(a[0]-x->heap_base); return 0; }
        if (a[0]!=b->base) return 1;
        if (id==180) { s->r[0]=b->size; return 0; }
        if (id==171) {
            if (b->locks || b->persistent) return 1;
            *b=(ZXBlock){0};
            return 0;
        }
        if ((a[1]+UINT64_C(4095))/4096!=b->size/4096) return 1;
        if (id==178) b->persistent=(u8)a[2]!=0;
        else if (id==175) {
            if ((u8)a[2]) { if (!b->locks) return 1; --b->locks; }
            else { if (b->locks==UINT32_MAX) return 1; ++b->locks; }
        } else return 1;
        return 0;
    }
    return 1;
}

static inline u32 zx_days_before(u32 year) {
    u32 y=year-1;
    return 365*y+y/4-y/100+y/400-584388; /* 1601-01-01 */
}
static inline u32 zx_month_days(u32 year,u32 month) {
    static const u8 days[]={0,31,28,31,30,31,30,31,31,30,31,30,31};
    return days[month]+(month==2 && year%4==0 && (year%100!=0 || year%400==0));
}

static inline int zx_time_fields(CPU *s,u32 id,u32 src,u32 dst) {
    if (id==304) {
        if (!zx_ptr(s,src,16) || !zx_out(s,dst,8)) return 1;
        u32 y=rd16(s,src),m=rd16(s,src+2),d=rd16(s,src+4),h=rd16(s,src+6);
        u32 minute=rd16(s,src+8),sec=rd16(s,src+10),ms=rd16(s,src+12);
        if (y<1601 || y>30828 || !m || m>12 || !d || d>zx_month_days(y,m) ||
            h>23 || minute>59 || sec>59 || ms>999) { s->r[0]=0; return 0; }
        u64 days=zx_days_before(y)+d-1;
        for (u32 i=1;i<m;i++) days+=zx_month_days(y,i);
        u64 ticks=((((days*24+h)*60+minute)*60+sec)*1000+ms)*10000;
        if (ticks>INT64_MAX) { s->r[0]=0; return 0; }
        wr64(s,dst,ticks);
        s->r[0]=1;
    } else {
        if (!zx_ptr(s,src,8) || !zx_out(s,dst,16)) return 1;
        u64 ticks=rd64(s,src);
        if (ticks>INT64_MAX) return 1;
        u64 ms=ticks/10000;
        u32 days=(u32)(ms/86400000),year=1601,end=30829,month=1;
        while (year+1<end) {
            u32 mid=(year+end)/2;
            if (zx_days_before(mid)<=days) year=mid;
            else end=mid;
        }
        u32 d=days-zx_days_before(year);
        while (d>=zx_month_days(year,month)) d-=zx_month_days(year,month++);
        wr16(s,dst,year); wr16(s,dst+2,month); wr16(s,dst+4,d+1);
        wr16(s,dst+6,(ms/3600000)%24); wr16(s,dst+8,(ms/60000)%60);
        wr16(s,dst+10,(ms/1000)%60); wr16(s,dst+12,ms%1000);
        wr16(s,dst+14,(days+1)%7);
    }
    return 0;
}
static inline u64 zx_elapsed(u64 ticks,u32 hz,u32 *fraction) {
    u64 part=(ticks%10000000)*hz+*fraction;
    *fraction=part%10000000;
    return (ticks/10000000)*hz+part/10000000;
}
static inline int zx_delay(CPU *s,ZXbox *x,u32 timeout) {
    if (!zx_ptr(s,timeout,8) || x->time_100ns>INT64_MAX) return 1;
    u64 t=rd64(s,timeout);
    u64 ticks=t>INT64_MAX ? 0-t : (t>x->time_100ns?t-x->time_100ns:0);
    if (ticks>INT64_MAX-x->time_100ns) return 1;
    x->time_100ns+=ticks;
    x->counter+=zx_elapsed(ticks,x->counter_hz,&x->counter_fraction);
    x->tsc+=zx_elapsed(ticks,x->tsc_hz,&x->tsc_fraction);
    return 0;
}

static inline int zx_status(CPU *s,u32 status) { s->r[0]=status; return 0; }

enum { ZX_RESERVED=1, ZX_START=2, ZX_COMMITTED=4 };
static inline bool zx_overlap(u32 a,u32 n,u32 b,u32 m) {
    return n && m && a<(u64)b+m && b<(u64)a+n;
}
/* Called from z_in. Check all touched VM pages, including accesses starting
 * outside the arena or spanning a committed/uncommitted boundary. */
static inline int zx_vm_access(void *platform,u32 addr,u32 bytes) {
    const ZXbox *x=(const ZXbox *)platform;
    if (!x || !zx_overlap(addr,bytes,x->vm_base,x->vm_bytes)) return 1;
    u64 end=(u64)addr+bytes,limit=(u64)x->vm_base+x->vm_bytes;
    if (end>limit) end=limit;
    u32 first=addr<x->vm_base?0:(addr-x->vm_base)/4096;
    u32 last=(u32)((end-1-x->vm_base)/4096);
    if (last>=sizeof(x->vm_pages)) return 0;
    for (u32 i=first;i<=last;i++) if (!(x->vm_pages[i]&ZX_COMMITTED)) return 0;
    return 1;
}
static inline u32 zx_vm_find(const ZXbox *x,u32 pages,u32 n,bool top) {
    u32 start=0,found=UINT32_MAX;
    for (u32 i=0;i<pages;i++) {
        if (x->vm_pages[i]) start=(i+16u)&~15u;
        else if (i+1>=start+n) {
            if (!top) return start;
            found=(i+1-n)&~15u;
        }
    }
    return found;
}
/* Private read/write RAM only. The start flag distinguishes reservations
 * even when adjacent. Recommitting a live page preserves its contents. */
static inline int zx_vm(CPU *s,ZXbox *x,u32 id,const u32 *a) {
    u32 base=x->vm_base,len=x->vm_bytes,pages=len/4096;
    if (!len || !base || (base&65535) || (len&4095) || pages>sizeof(x->vm_pages) ||
        (u64)base+len>0x80000000u || base<s->base || len>s->size || base-s->base>s->size-len ||
        zx_overlap(base,len,x->heap_base,x->heap_bytes) ||
        zx_overlap(base,len,x->text_base,x->text_size)) return 1;
    bool alloc=id==184;
    u32 ptr=a[0],sizeptr=alloc?a[2]:a[1],flags=alloc?a[3]:a[2];
    if (!zx_out(s,ptr,4) || !zx_out(s,sizeptr,4) || zx_overlap(ptr,4,sizeptr,4)) return 1;
    u32 addr=rd32(s,ptr),size=rd32(s,sizeptr);
    bool reserve=alloc && (!addr || (flags&0x2000));
    if (alloc) {
        if ((flags&~0x903000u) || !(flags&0x3000) || a[1]>21 ||
            (a[4]!=4 && a[4]!=0x204 && a[4]!=0x404)) return 1;
        if (!size) return zx_status(s,0xc000000d);
    } else if (flags!=0x4000 && flags!=0x8000) return 1;
    if (addr && (addr<base || addr-base>=len)) return 1;
    if (!addr && !alloc) return 1;
    u32 start=addr & (reserve?~65535u:~4095u);
    u32 n=(u32)(((u64)size+(reserve?0:addr-start)+4095)/4096);
    u32 first=(start-base)/4096;
    if (!addr) {
        u64 ceiling=UINT64_C(0x100000000)>>a[1];
        if (ceiling<=base) return zx_status(s,0xc0000017);
        if (ceiling<(u64)base+len) pages=(u32)((ceiling-base)/4096);
        first=zx_vm_find(x,pages,n,(flags&0x100000)!=0);
        if (first==UINT32_MAX) return zx_status(s,0xc0000017);
        start=base+first*4096;
    }
    if (reserve) {
        if (n>pages-first) return zx_status(s,0xc0000018);
        for (u32 i=first;i<first+n;i++) if (x->vm_pages[i]) return zx_status(s,0xc0000018);
    } else {
        if (!x->vm_pages[first]) return zx_status(s,alloc?0xc0000018:0xc00000a0);
        u32 stop=first+1;
        while (stop<pages && x->vm_pages[stop] && !(x->vm_pages[stop]&ZX_START)) ++stop;
        if (!n) {
            if (!(x->vm_pages[first]&ZX_START)) return zx_status(s,0xc000009f);
            n=stop-first;
        }
        if (n>stop-first) return zx_status(s,alloc?0xc0000018:0xc000001a);
    }
    size=n*4096;
    if (zx_overlap(start,size,ptr,4) || zx_overlap(start,size,sizeptr,4) ||
        zx_overlap(start,size,(u32)s->r[4],alloc?24:16)) return 1;
    if (reserve) {
        memset(x->vm_pages+first,ZX_RESERVED,n);
        x->vm_pages[first]|=ZX_START;
    }
    if (alloc && (flags&0x1000)) {
        for (u32 i=first;i<first+n;i++) if (!(x->vm_pages[i]&ZX_COMMITTED)) {
            if (!(flags&0x800000)) memset(s->mem+(base-s->base)+i*4096,0,4096);
            x->vm_pages[i]|=ZX_COMMITTED;
        }
    } else if (!alloc && flags==0x4000) {
        for (u32 i=first;i<first+n;i++) x->vm_pages[i]&=~ZX_COMMITTED;
    } else if (!alloc) {
        memset(x->vm_pages+first,0,n);
        if (first+n<pages && x->vm_pages[first+n]) x->vm_pages[first+n]|=ZX_START;
    }
    wr32(s,ptr,start); wr32(s,sizeptr,size);
    return zx_status(s,0);
}

static inline int zx_critical(CPU *s,ZXbox *x,u32 id,u32 p) {
    if (!zx_out(s,p,28)) return 1;
    if (id==291) {
        wr32(s,p,0x00040001); wr32(s,p+4,0);
        wr32(s,p+8,p+8); wr32(s,p+12,p+8);
        wr32(s,p+16,UINT32_MAX); wr32(s,p+20,0); wr32(s,p+24,0);
        return 0;
    }
    if (!x->thread || rd8(s,p)!=1 || rd8(s,p+2)!=4) return 1;
    u32 owner=rd32(s,p+24), depth=rd32(s,p+20);
    if (owner && owner!=x->thread) return id==306 ? zx_status(s,0) : 1;
    /* A contended release would need to wake another thread. */
    if ((!owner)!=(!depth) || rd32(s,p+16)!=depth-1 || depth>INT32_MAX) return 1;
    if (id==294) {
        if (!depth) return 1;
        --depth;
    } else {
        if (depth==INT32_MAX) return 1;
        ++depth;
    }
    wr32(s,p+16,depth-1); wr32(s,p+20,depth); wr32(s,p+24,depth?x->thread:0);
    if (id==306) s->r[0]=1;
    return 0;
}

enum { ZX_MANUAL=1, ZX_AUTO, ZX_MUTANT, ZX_SEMAPHORE, ZX_FILE, ZX_DIRECTORY };
static inline ZXHandle *zx_handle(ZXbox *x,u32 handle) {
    if (handle<4 || (handle&3) || handle/4>64) return NULL;
    ZXHandle *h=&x->handles[handle/4-1];
    return h->kind?h:NULL;
}
static inline u32 zx_new_handle(ZXbox *x,ZXHandle h) {
    for (u32 i=0;i<64;i++) if (!x->handles[i].kind) {
        x->handles[i]=h;
        return (i+1)*4;
    }
    return 0;
}
static inline int zx_sync(CPU *s,ZXbox *x,u32 id,const u32 *a) {
    if (id==189 || id==192 || id==193) {
        if (a[1] || !zx_out(s,a[0],4)) return 1; /* anonymous objects */
        ZXHandle h={0};
        if (id==189) {
            if (a[2]>1) return 1;
            h.kind=a[2]?ZX_AUTO:ZX_MANUAL;
            h.count=(u8)a[3]!=0;
        } else if (id==192) {
            h.kind=ZX_MUTANT;
            if ((u8)a[2]) {
                if (!x->thread) return 1;
                h.owner=x->thread;
                h.count=1;
            }
        } else {
            if (!a[3] || a[3]>INT32_MAX || a[2]>a[3]) return 1;
            h.kind=ZX_SEMAPHORE; h.count=a[2]; h.limit=a[3];
        }
        u32 key=zx_new_handle(x,h);
        if (!key) return 1;
        wr32(s,a[0],key);
        return zx_status(s,0);
    }
    ZXHandle *h=zx_handle(x,a[0]);
    if (!h) return 1; /* foreign handles must be bound separately */
    if (id==187) {
        *h=(ZXHandle){0};
    } else if (id==205) {
        if ((h->kind!=ZX_MANUAL && h->kind!=ZX_AUTO) || (a[1] && !zx_out(s,a[1],4))) return 1;
        if (a[1]) wr32(s,a[1],h->count);
        h->count=0; /* no other waiters */
    } else if (id==221) {
        if (h->kind!=ZX_MUTANT || !x->thread || (a[1] && !zx_out(s,a[1],4))) return 1;
        if (h->owner!=x->thread) return zx_status(s,0xc0000046);
        if (a[1]) wr32(s,a[1],1-h->count);
        if (!--h->count) h->owner=0;
    } else if (id==222) {
        if (h->kind!=ZX_SEMAPHORE || !a[1] || a[1]>INT32_MAX || (a[2] && !zx_out(s,a[2],4)))
            return 1;
        if (a[1]>h->limit-h->count) return zx_status(s,0xc0000047);
        if (a[2]) wr32(s,a[2],h->count);
        h->count+=a[1];
    } else if (id==233 || id==234) {
        u32 timeout=id==234?a[3]:a[2];
        if (h->kind==ZX_MUTANT) {
            if (!x->thread || h->count==INT32_MAX) return 1;
            if (!h->owner || h->owner==x->thread) {
                h->owner=x->thread; ++h->count;
                return zx_status(s,0);
            }
        } else if (h->kind==ZX_FILE || h->kind==ZX_DIRECTORY) return 1;
        else if (h->count) {
            if (h->kind!=ZX_MANUAL) --h->count;
            return zx_status(s,0);
        }
        if (zx_delay(s,x,timeout)) return 1; /* infinite wait would block */
        return zx_status(s,0x102);
    } else return 1;
    return zx_status(s,0);
}

/* One optional guest-only DOS namespace. Accept canonical drive aliases and
 * counted device names. Do not retain the caller's stack or string pointers. */
static inline ZXDrive *zx_drive(CPU *s,ZXbox *x,u32 src,u32 n,bool fold) {
    if (!x->drives || n<6 || memcmp(s->mem+(src-s->base),"\\??\\",4) ||
        rd8(s,src+5)!=':') return NULL;
    u8 letter=rd8(s,src+4);
    if (fold && letter>='a' && letter<='z') letter-=32;
    return letter>='A' && letter<='Z' ? &x->drives->slot[letter-'A'] : NULL;
}
static inline int zx_link(CPU *s,ZXbox *x,u32 id,const u32 *a) {
    u32 name=a[0];
    if (!x->drives || !zx_ptr(s,name,8) || rd16(s,name)!=6 || rd16(s,name+2)<6) return 1;
    u32 src=rd32(s,name+4);
    if (!zx_ptr(s,src,6)) return 1;
    ZXDrive *d=zx_drive(s,x,src,6,false);
    if (!d) return 1;
    if (id==69) {
        if (!d->length) return zx_status(s,0xc0000034);
        *d=(ZXDrive){0};
        return zx_status(s,0);
    }
    u32 target=a[1];
    if (!zx_ptr(s,target,8)) return 1;
    u32 n=rd16(s,target),p=rd32(s,target+4);
    if (n<=8 || n>sizeof d->bytes || n>rd16(s,target+2) || !zx_ptr(s,p,n)) return 1;
    const u8 *bytes=s->mem+(p-s->base);
    if (memcmp(bytes,"\\Device\\",8) || memchr(bytes,0,n) || bytes[n-1]=='\\') return 1;
    if (d->length) return zx_status(s,0xc0000035);
    memcpy(d->bytes,bytes,n);
    d->length=n;
    return zx_status(s,0);
}

/* Flat namespace of explicit guest RAM files. Resolve only fully qualified
 * names. Case folding is limited to ASCII. No implicit host path resolution. */
static inline ZXFile *zx_path(CPU *s,ZXbox *x,u32 obj) {
    if (!zx_ptr(s,obj,12) || rd32(s,obj)) return NULL;
    u32 str=rd32(s,obj+4),flags=rd32(s,obj+8);
    if (!zx_ptr(s,str,8) || (flags&~0x40u)) return NULL;
    u32 n=rd16(s,str),src=rd32(s,str+4);
    if (n>rd16(s,str+2) || !zx_ptr(s,src,n) || rd8(s,src)!='\\') return NULL;
    const ZXDrive *d=zx_drive(s,x,src,n,flags!=0);
    u32 prefix=0;
    if (d && d->length) {
        if (d->length>sizeof d->bytes || (n>6 && rd8(s,src+6)!='\\')) return NULL;
        prefix=d->length;
        src+=6;
        n=n-6+prefix;
    }
    for (size_t i=0;i<16;i++) {
        ZXFile *f=&x->files[i];
        if (f->length!=n) continue;
        if (!zx_ptr(s,f->path,n)) return NULL;
        u32 j=0;
        for (;j<n;j++) {
            u8 a=j<prefix ? d->bytes[j] : rd8(s,src+(j-prefix)),b=rd8(s,f->path+j);
            if (flags) {
                if (a>=128 || b>=128) break;
                if (a>='A' && a<='Z') a+=32;
                if (b>='A' && b<='Z') b+=32;
            }
            if (a!=b) break;
        }
        if (j==n && f->size<=f->capacity && zx_ptr(s,f->buffer,f->capacity)) return f;
    }
    return NULL;
}
static inline int zx_io(CPU *s,u32 iosb,u32 status,u32 info) {
    wr32(s,iosb,status); wr32(s,iosb+4,info);
    return zx_status(s,status);
}
static inline int zx_open(CPU *s,ZXbox *x,u32 id,const u32 *a) {
    ZXFile *f=zx_path(s,x,id==210?a[0]:a[2]);
    if (!f) return 1;
    if (id==210) {
        u32 p=a[1];
        if (!zx_out(s,p,52)) return 1;
        wr64(s,p,f->creation); wr64(s,p+8,f->access);
        wr64(s,p+16,f->write); wr64(s,p+24,f->change);
        wr64(s,p+32,f->capacity); wr64(s,p+40,f->size);
        wr32(s,p+48,f->writable?0x80:1);
        return zx_status(s,0);
    }
    /* OPEN and OPEN_IF of existing synchronous non-directory files. */
    u32 options=id==190?a[8]:a[5],share=id==190?a[6]:a[4];
    if ((id==190 && (a[4] || (a[7]!=1 && a[7]!=3))) || (share&~7u) ||
        (options&~0x76u) || ((options&0x30)!=0x10 && (options&0x30)!=0x20) ||
        !zx_out(s,a[0],4) || !zx_out(s,a[3],8)) return 1;
    u32 access=a[1];
    if (access&~0xc012019fu) return 1;
    if (access&0x80000000) access|=1; /* GENERIC_READ */
    if (access&0x40000000) access|=2; /* GENERIC_WRITE */
    if (access&4u && !(access&2)) return 1; /* append-only */
    if ((access&2) && !f->writable) return zx_io(s,a[3],0xc0000022,0);
    ZXHandle h={0};
    h.kind=ZX_FILE; h.file=(u32)(f-x->files); h.access=access&3; h.share=share;
    for (size_t j=0;j<64;j++) {
        ZXHandle *other=&x->handles[j];
        if (other->kind==ZX_FILE && other->file==h.file &&
            ((h.access&~other->share) || (other->access&~share)))
            return zx_io(s,a[3],0xc0000043,0);
    }
    u32 key=zx_new_handle(x,h);
    if (!key) return 1;
    wr32(s,a[0],key);
    return zx_io(s,a[3],0,1);
}
static inline int zx_file(CPU *s,ZXbox *x,u32 id,const u32 *a) {
    if (id==190 || id==202 || id==210) return zx_open(s,x,id,a);
    ZXHandle *h=zx_handle(x,a[0]);
    if (!h || h->kind!=ZX_FILE || h->file>=16) return 1;
    ZXFile *f=&x->files[h->file];
    if (f->size>f->capacity || !zx_ptr(s,f->buffer,f->capacity)) return 1;
    if (id==211 || id==226) {
        u32 info=a[2],len=a[3],cls=a[4];
        if (!zx_out(s,a[1],8)) return 1;
        if (id==211 && cls==5 && len>=24 && zx_out(s,info,24)) {
            wr64(s,info,f->capacity); wr64(s,info+8,f->size);
            wr32(s,info+16,1); wr32(s,info+20,0);
            return zx_io(s,a[1],0,24);
        }
        if (cls!=14 || len<8) return 1;
        if (id==211) {
            if (!zx_out(s,info,8)) return 1;
            wr64(s,info,h->position);
        } else {
            if (!zx_ptr(s,info,8) || rd64(s,info)>UINT32_MAX) return 1;
            h->position=rd32(s,info);
        }
        return zx_io(s,a[1],0,id==211?8:0);
    }
    u32 iosb=a[4],buf=a[5],n=a[6];
    if (a[1] || a[2] || !zx_out(s,iosb,8) || (a[7] && !zx_ptr(s,a[7],8))) return 1;
    u64 offset=a[7]?rd64(s,a[7]):h->position;
    if (offset==UINT64_MAX-1) offset=h->position; /* FILE_USE_FILE_POINTER_POSITION */
    if (id==236 && offset==UINT64_MAX) offset=f->size;
    if (offset>UINT32_MAX) return 1;
    u32 pos=(u32)offset;
    u8 *data=s->mem+(f->buffer-s->base);
    if (id==219) {
        if (!(h->access&1)) return zx_io(s,iosb,0xc0000022,0);
        if (n && pos>=f->size) return zx_io(s,iosb,0xc0000011,0);
        if (n>f->size-pos) n=f->size-pos;
        if (n && !zx_out(s,buf,n)) return 1;
        if (n) memmove(s->mem+(buf-s->base),data+pos,n);
        f->access=x->time_100ns;
    } else if (id==236) {
        if (!f->writable || !(h->access&2)) return zx_io(s,iosb,0xc0000022,0);
        if (pos>f->capacity || n>f->capacity-pos) return zx_io(s,iosb,0xc000007f,0);
        if (n) {
            if (!zx_ptr(s,buf,n) || !zx_out(s,f->buffer,f->capacity)) return 1;
            if (pos>f->size) memset(data+f->size,0,pos-f->size);
            memmove(data+pos,s->mem+(buf-s->base),n);
            if (pos+n>f->size) f->size=pos+n;
            f->write=f->change=x->time_100ns;
        }
    } else return 1;
    if (n) h->position=pos+n;
    return zx_io(s,iosb,0,n);
}

/* Require a one-to-one configured bus/vector mapping. Avoid accidentally
 * assigning an interrupt to a different device when a table is ambiguous. */
static inline u32 zx_bus(const ZXbox *x,u32 vector) {
    u32 bus=32;
    if (vector<32 || vector>255) return 32;
    for (u32 i=0;i<32;i++) if (x->irq[i].valid && x->irq[i].vector==vector) {
        if (bus!=32 || !x->irq[i].irql || x->irq[i].irql>31) return 32;
        bus=i;
    }
    return bus;
}
static inline bool zx_isr(CPU *s,const ZXbox *x,u32 routine) {
    return routine>=x->text_base && routine-x->text_base<x->text_size &&
        (u64)x->text_base+x->text_size<=UINT64_C(0x100000000) && zx_ptr(s,routine,1);
}
static inline bool zx_intact(CPU *s,const ZXbox *x,const ZXInterrupt *b) {
    u32 p=b->object;
    return b->bus<32 && zx_bus(x,b->vector)==b->bus && x->irq[b->bus].irql==b->irql &&
        zx_isr(s,x,b->routine) && zx_ptr(s,p,112) && rd32(s,p)==b->routine &&
        rd32(s,p+4)==b->context && rd32(s,p+8)==b->bus && rd32(s,p+12)==b->irql &&
        rd8(s,p+16)==b->connected && rd8(s,p+17)==b->share && rd8(s,p+18)==b->mode;
}
/* Read-only diagnostic, also available after replay has stopped. No IRQ is
 * synthesized and no guest pointer is ever called as a host function. */
static inline bool zx_interrupt_target(const CPU *s,u32 vector,ZXInterrupt *out) {
    if (!s || !s->platform || !out) return false;
    const ZXbox *x=(const ZXbox *)s->platform;
    for (size_t i=0;i<32;i++) {
        const ZXInterrupt *b=&x->interrupts[i];
        if (!b->connected || b->vector!=vector) continue;
        CPU view=*s;
        view.fault=0;
        if (!zx_intact(&view,x,b)) return false;
        *out=*b;
        return true;
    }
    return false;
}
static inline int zx_interrupt(CPU *s,ZXbox *x,u32 id,const u32 *a) {
    u32 p=a[0];
    if ((p&3) || !zx_out(s,p,112)) return 1;
    ZXInterrupt *b=NULL,*empty=NULL;
    for (size_t i=0;i<32;i++) {
        ZXInterrupt *other=&x->interrupts[i];
        if (!other->object) empty=other;
        else if (other->object==p) b=other;
        else if (p<(u64)other->object+112 && other->object<(u64)p+112) return 1;
    }
    if (id==109) {
        u32 bus=zx_bus(x,a[3]);
        if (bus>=32 || (u8)a[4]!=x->irq[bus].irql || a[5]>1 || !zx_isr(s,x,a[1])) return 1;
        if (p<(u64)x->text_base+x->text_size && x->text_base<(u64)p+112) return 1;
        if (!b) b=empty;
        if (!b || b->connected) return 1;
        *b=(ZXInterrupt){p,a[1],a[2],bus,a[3],(u8)a[4],a[5],(u8)a[6]!=0,false};
        /* KINTERRUPT fields used by the guest. DispatchCode[22] is reserved
         * kernel space. This profile never generates or executes an ISR stub. */
        wr32(s,p,b->routine); wr32(s,p+4,b->context);
        wr32(s,p+8,bus); wr32(s,p+12,b->irql);
        wr8(s,p+16,0); wr8(s,p+17,b->share); wr8(s,p+18,b->mode);
        wr32(s,p+20,0);
        return 0;
    }
    if (!b || !zx_intact(s,x,b)) return 1;
    if (b->connected==(id==98)) return zx_status(s,0);
    if (id==98) {
        for (size_t i=0;i<32;i++) {
            const ZXInterrupt *other=&x->interrupts[i];
            if (other->connected && other->vector==b->vector) return zx_status(s,0);
        }
    }
    b->connected=id==98;
    wr8(s,p+16,b->connected);
    return zx_status(s,1);
}

/* Object manager pseudo-handle -3 opens the DOS devices directory.
 * The release requests one drive at a time with a 16-byte buffer. */
static inline int zx_directory(CPU *s,ZXbox *x,u32 id,const u32 *a) {
    if (!x->drives || !x->link_type) return 1;
    u32 p=a[1];
    if (id==201) {
        if (!zx_ptr(s,p,12) || !zx_out(s,a[0],4) || rd32(s,p)!=0xfffffffdu ||
            rd32(s,p+4) || (rd32(s,p+8)&~0x40u)) return 1;
        u32 handle=zx_new_handle(x,(ZXHandle){.kind=ZX_DIRECTORY});
        if (!handle) return 1;
        wr32(s,a[0],handle);
        return zx_status(s,0);
    }
    ZXHandle *h=zx_handle(x,a[0]);
    if (!h || h->kind!=ZX_DIRECTORY || !zx_out(s,a[4],4) ||
        (a[5] && !zx_out(s,a[5],4))) return 1;
    u32 i=(u8)a[3]?0:rd32(s,a[4]);
    while (i<26 && !x->drives->slot[i].length) ++i;
    if (i>=26) return zx_status(s,0x8000001a);
    if (a[2]<16) {
        if (a[5]) wr32(s,a[5],16);
        return zx_status(s,0xc0000023);
    }
    if (!zx_out(s,p,16)) return 1;
    wr16(s,p,2); wr16(s,p+2,4); wr32(s,p+4,p+12); wr32(s,p+8,x->link_type);
    wr8(s,p+12,'A'+i); wr8(s,p+13,':'); wr16(s,p+14,0);
    wr32(s,a[4],i+1);
    if (a[5]) wr32(s,a[5],16);
    return zx_status(s,0);
}

/* Neverball passes "%s" and a preformatted string. Never use host printf.
 * The caller retains its cdecl arguments. */
static inline int zx_print(CPU *s,ZXbox *x) {
    u32 sp=(u32)s->r[4];
    if (!x->debug || !z_in(s,sp,12)) return 1;
    u32 fmt=rd32(s,sp+4), p=rd32(s,sp+8);
    if (!zx_ptr(s,fmt,3) || memcmp(s->mem+(fmt-s->base),"%s",3) || !p) return 1;
    for (u32 n=0;n<sizeof(x->debug->text);++n) {
        if (p>UINT32_MAX-n || !zx_ptr(s,p+n,1)) return 1;
        if (!rd8(s,p+n)) {
            memcpy(x->debug->text,s->mem+(p-s->base),n+1);
            x->debug->length=n;
            return zx_status(s,0);
        }
    }
    return 1;
}

/* The release treats the SHA context as opaque. Keep state in a caller
 * supplied provider. Reject copied, inactive or aliased contexts. */
static inline int zx_sha(CPU *s,ZXbox *x,u32 id,const u32 *a) {
    ZXSha *h=x->sha;
    u32 ctx=a[0], p=a[1], n=id==336?a[2]:20;
    if (!h || !h->init || !h->update || !h->finish || !zx_ptr(s,ctx,116)) return 1;
    if (id==335) {
        if ((h->active && h->active!=ctx) || h->init(h->state)) return 1;
        h->active=ctx;
        return 0;
    }
    if (h->active!=ctx || (n && (u64)p+n>ctx && (u64)ctx+116>p)) return 1;
    if (id==336) {
        if (!n) return 0;
        if (!zx_ptr(s,p,n)) return 1;
        return h->update(h->state,s->mem+(p-s->base),n);
    }
    u8 out[20];
    if (!zx_out(s,p,20) || h->finish(h->state,out)) return 1;
    memcpy(s->mem+(p-s->base),out,20);
    h->active=0;
    return 0;
}

static inline int zx_kernel(CPU *s,ZXbox *x,u32 id,const u32 *a) {
    u32 p=a[0];
    switch (id) {
    case 1: s->r[0]=x->av_saved; return 0;
    case 3:
        if (!x->display || p!=0xfd000000 || a[1]!=0 || !a[4]) return 1;
        *x->display=(ZXDisplay){a[2],a[3],a[4],a[5],x->display->changes+1};
        return zx_status(s,0);
    case 8: return zx_print(s,x);
    case 4: x->av_saved=p; return 0;
    case 24:
        for (size_t i=0;i<32;i++) {
            u32 n=x->settings[i].length,src=x->settings[i].buffer;
            if (!n || x->settings[i].index!=p) continue;
            if (a[4] && !zx_out(s,a[4],4)) return 1;
            if (a[3]<n) {
                if (a[4]) wr32(s,a[4],n);
                return zx_status(s,0xc0000023);
            }
            if (!zx_ptr(s,src,n) || !zx_out(s,a[1],4) || !zx_out(s,a[2],a[3])) return 1;
            u8 *dst=s->mem+(a[2]-s->base);
            memmove(dst,s->mem+(src-s->base),n);
            memset(dst+n,0,a[3]-n);
            wr32(s,a[1],x->settings[i].type);
            if (a[4]) wr32(s,a[4],n);
            return zx_status(s,0);
        }
        return 1;
    case 44:
        if (p>=32 || zx_bus(x,x->irq[p].vector)!=p || (a[1] && !zx_out(s,a[1],1))) return 1;
        if (a[1]) wr8(s,a[1],x->irq[p].irql);
        s->r[0]=x->irq[p].vector;
        return 0;
    case 52: case 53: case 54: {
        p=(u32)s->r[1]; /* fastcall */
        if ((p&3) || !zx_out(s,p,4)) return 1;
        u32 old=rd32(s,p);
        u32 value=id==54?(u32)s->r[2]:id==53?old+1:old-1;
        wr32(s,p,value);
        atomic_thread_fence(memory_order_seq_cst);
        s->r[0]=id==54?old:value;
        return 0;
    }
    case 67: case 69: return zx_link(s,x,id,a);
    case 98: case 100: case 109:
        return zx_interrupt(s,x,id,a);
    case 99:
        if (zx_delay(s,x,a[2])) return 1;
        return zx_status(s,0);
    case 103: s->r[0]=x->irql; return 0;
    case 104:
        if (!x->thread) return 1;
        s->r[0]=x->thread; return 0;
    case 107:
        if (!zx_out(s,p,28)) return 1;
        wr16(s,p,0x13); wr8(s,p+2,0); wr32(s,p+12,a[1]); wr32(s,p+16,a[2]);
        return 0;
    case 126: case 127:
        if (!x->counter_hz) return 1;
        zx_result64(s,id==126?x->counter:x->counter_hz);
        return 0;
    case 128:
        if (!zx_out(s,p,8)) return 1;
        wr64(s,p,x->time_100ns); return 0;
    case 137: {
        if (!zx_out(s,p,28) || rd16(s,p)!=0x13) return 1;
        if (!rd8(s,p+2)) return zx_status(s,0);
        u32 next=rd32(s,p+4),prev=rd32(s,p+8);
        if (!zx_out(s,next,8) || !zx_out(s,prev,8) ||
            rd32(s,next+4)!=p+4 || rd32(s,prev)!=p+4) return 1;
        wr32(s,next+4,prev); wr32(s,prev,next); wr8(s,p+2,0);
        return zx_status(s,1);
    }
    case 165: case 166: case 171: case 173: case 175: case 178: case 180:
        return zx_memory(s,x,id,a);
    case 181: {
        const ZXStatistics *v=x->statistics;
        if (!v || v->available_pages>v->total_pages || !zx_ptr(s,p,4)) return 1;
        if (rd32(s,p)!=36) return zx_status(s,0xc0000004);
        if (!zx_out(s,p,36)) return 1;
        wr32(s,p+4,v->total_pages); wr32(s,p+8,v->available_pages);
        wr32(s,p+12,v->vm_committed); wr32(s,p+16,v->vm_reserved);
        wr32(s,p+20,v->cache_pages); wr32(s,p+24,v->pool_pages);
        wr32(s,p+28,v->stack_pages); wr32(s,p+32,v->image_pages);
        return zx_status(s,0);
    }
    case 201: case 208: return zx_directory(s,x,id,a);
    case 335: case 336: case 337: return zx_sha(s,x,id,a);
    case 184: case 199:
        return zx_vm(s,x,id,a);
    case 187: case 189: case 192: case 193: case 205: case 221: case 222: case 233: case 234:
        return zx_sync(s,x,id,a);
    case 190: case 202: case 210: case 211: case 219: case 226: case 236:
        return zx_file(s,x,id,a);
    case 238: return zx_status(s,0x40000024); /* STATUS_NO_YIELD_PERFORMED */
    case 277: case 291: case 294: case 306: return zx_critical(s,x,id,p);
    case 289: {
        if (!zx_out(s,p,8)) return 1;
        u32 n=0;
        if (a[1]) {
            while (n<UINT16_MAX && a[1]<=UINT32_MAX-n && rd8(s,a[1]+n)) ++n;
            if (s->fault || n==UINT16_MAX || a[1]>UINT32_MAX-n) return 1;
        }
        wr16(s,p,n); wr16(s,p+2,a[1]?n+1:0); wr32(s,p+4,a[1]);
        return 0;
    }
    case 301: {
        u32 code;
        if (!zx_dos(p,&code)) return 1;
        s->r[0]=code; return 0;
    }
    case 304: case 305: return zx_time_fields(s,id,p,a[1]);
    default: return 1;
    }
}

static inline int zx_service(CPU *s,const char *name,u32 param) {
    (void)param;
    const ZXSignature *sig=zx_lookup(name);
    if (!sig || !s || !s->platform || s->fault) return 1;
    ZXbox *x=(ZXbox *)s->platform;
    if (sig->code==1001) {
        for (size_t i=0;i<16;i++) {
            if (!x->cpuid[i].valid || x->cpuid[i].leaf!=(u32)s->r[0] ||
                x->cpuid[i].subleaf!=(u32)s->r[1]) continue;
            s->r[0]=x->cpuid[i].eax; s->r[1]=x->cpuid[i].ecx;
            s->r[2]=x->cpuid[i].edx; s->r[3]=x->cpuid[i].ebx;
            return 0;
        }
        return 1;
    }
    if (sig->code==1002) {
        if (!x->tsc_hz) return 1;
        zx_result64(s,x->tsc);
        return 0;
    }
    if (sig->code==1003) {
        atomic_thread_fence(memory_order_seq_cst);
        return 0;
    }
    if (sig->code==1004 || sig->code==1005) {
        ZXMsr *entry=NULL;
        for (size_t i=0;i<sizeof(x->msr)/sizeof(*x->msr);i++) {
            if (!x->msr[i].valid || x->msr[i].index!=(u32)s->r[1]) continue;
            if (entry) return 1;
            entry=&x->msr[i];
        }
        if (!entry) return 1;
        if (sig->code==1004) zx_result64(s,entry->value);
        else {
            u64 value=((u64)(u32)s->r[2]<<32)|(u32)s->r[0];
            if (!entry->write_mask || ((entry->value^value)&~entry->write_mask)) return 1;
            entry->value=value;
        }
        return 0;
    }
    /* A CALL or tail JMP has already placed the return address at [esp].
     * Snapshot the arguments before touching guest output buffers. */
    u32 sp=(u32)s->r[4],a[9]={0};
    if (sig->cleanup>sizeof(a) || !z_in(s,sp,4+sig->cleanup)) return 1;
    for (u32 j=0;j<sig->cleanup/4;j++) a[j]=rd32(s,sp+4+j*4);
    if (sig->code==49) {
        /* HalReturnToFirmware is noreturn. Stop at the hand-off, before
         * firmware execution. Leave the original guest frame available. */
        if (a[0]>=5) return 1;
        x->firmware_valid=true;
        x->firmware_routine=a[0];
        s->fault=ZX_FIRMWARE_TRANSFER;
        return 0;
    }
    if (zx_kernel(s,x,sig->code,a) || s->fault) return 1;
    s->r[4]=sp+4+sig->cleanup;
    return 0;
}
/* NV2A PFB_WBC and USER_DMA_PUT, as in xemu hw/xbox/nv2a.
 * Disabled unless the caller explicitly reserves a guest RAM interval. */
static inline bool zx_push_enabled(const CPU *s,const ZXbox *x) {
    return x && x->push_base && x->push_size && !((x->push_base|x->push_size)&3) &&
        x->push_base >= s->base && x->push_size <= s->size &&
        x->push_base-s->base <= s->size-x->push_size &&
        x->push_base <= UINT32_MAX-x->push_size;
}
static inline bool zx_io_read(CPU *s,u32 addr,u32 size,u64 *v) {
    const ZXbox *x=s->platform;
    if(size!=4 || addr!=0xfd100410u || !zx_push_enabled(s,x)) return false;
    *v=0; /* The profile uses synchronous, coherent RAM. */
    return true;
}
static inline bool zx_io_write(CPU *s,u32 addr,u32 size,u64 v) {
    ZXbox *x=s->platform;
    if(size!=4 || !zx_push_enabled(s,x)) return false;
    if(addr==0xfd100410u && v==0x10000u){
        atomic_thread_fence(memory_order_seq_cst);
        x->flush_count++;
        return true;
    }
    if(addr==0xfd800040u && !(v&3) && v>=x->push_base && v-x->push_base<=x->push_size){
        x->dma_put=(u32)v;
        x->put_count++;
        return true;
    }
    return false;
}
static inline void zx_bind(CPU *s,ZXbox *state) {
    s->platform=state;
    s->service=zx_service;
    s->mapped=zx_vm_access;
    s->io_read=zx_io_read;
    s->io_write=zx_io_write;
}
