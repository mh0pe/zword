/* Wiicross GC, from DOL entry with zero registers and zero-filled RAM.
 * No checkpoint, reference frame or game state enters this process. */
#define Z_CONSOLE_SERVICES 1
#include <dlfcn.h>
#include "replay.h"
#include <time.h>
#include <stdio.h>
#include <stdlib.h>

static void need(int ok, const char* why) {
    if (!ok) {
        fprintf(stderr, "failed %s\n", why);
        exit(1);
    }
}

#define BASE 0x80000000u
#define SIZE (24u<<20)
#define HEAP 0x80600000u
/* Both libogc workspace and newlib heap calls share this 32-byte-aligned
 * MEM1 allocator. Metadata remains private to the platform runtime. */
static u32 high=HEAP;
static struct {u32 size;bool used;} blocks[(BASE+SIZE-HEAP)/32];
static u32 allocate(CPU *s, u32 n, bool clear) {
    need(n<=BASE+SIZE-HEAP,"allocation size");
    u32 len=n?(n+31)&~31u:32;
    for(u32 a=HEAP;a<=BASE+SIZE-len;){
        u32 index=(a-HEAP)/32;
        u32 size=blocks[index].size;
        if(!size)size=BASE+SIZE-a;
        if(blocks[index].used) {a+=size; continue;}
        while(size<len && a+size<BASE+SIZE){
            u32 next=index+size/32;
            if(blocks[next].used)break;
            u32 extra=blocks[next].size;
            blocks[next].size=0;
            size+=extra?extra:BASE+SIZE-a-size;
        }
        if(size>=len){
            if(size>len)blocks[index+len/32].size=size-len;
            blocks[index].size=len;
            blocks[index].used=true;
            if(clear)memset(s->mem+(a-BASE),0,n);
            if(high<a+len)high=a+len;
            return a;
        }
        blocks[index].size=size;
        a+=size;
    }
    need(0,"MEM1 exhausted");
    return 0;
}
static void release(u32 a) {
    if(!a)return;
    need(a>=HEAP&&a<high&&!(a&31)&&blocks[(a-HEAP)/32].used,"invalid free");
    blocks[(a-HEAP)/32].used=false;
}

static bool cached(CPU *s, u32 addr, u32 len, u64 *out) {
    /* PI revision, followed by the uncached MEM1 alias. */
    if(addr==0xcc00302c && len==4){ *out=0;return true; }
    if (len>s->size || addr < 0xc0000000 || addr-0xc0000000 > s->size-len) return false;
    *out=z_read(s,addr-0x40000000,len);
    return true;
}

static bool uncached(CPU *s, u32 addr, u32 len, u64 val) {
    if (len>s->size || addr < 0xc0000000 || addr-0xc0000000 > s->size-len) return false;
    z_write(s,addr-0x40000000,len,val);
    return true;
}

/* Watched branches are generated from the independent Unicorn guard
 * review. Observe their real outcomes, without changing control flow. */
static void guard(u32 pc,u32 next) {
    switch(pc) {
#include "guards.h"
    default: return;
    }
    printf("G %08x %08x\n",pc,next);
}

static void transfer(const CPU *s,u32 site,u32 dst,unsigned call,unsigned depth) {
    printf("T %08x %08x %u\n",site,dst,call);
}

static u32 readbe(FILE *f) {
    u8 b[4];
    need(fread(b,1,4,f)==4, "read BE");
    return (u32)b[0]<<24 | (u32)b[1]<<16 | (u32)b[2]<<8 | (u32)b[3];
}

static u32 phys(CPU *s, u32 p, u32 n) {
    u32 a=p&~0x40000000u;
    need(a>=s->base && n<=s->size && a-s->base<=s->size-n, "MEM1");
    return a-s->base;
}

static FILE *fp(const char *name, const char *mode) {
    FILE *f=fopen(name,mode);
    need(f!=NULL,name);
    return f;
}

static void load(CPU *s,ZPower *p,const char *path) {
    FILE *f=fp(path,"rb");
    u32 h[57];
    for(unsigned i=0;i<57;i++)h[i]=readbe(f);
    s->base=BASE;
    s->size=SIZE;
    s->mem=calloc(1,s->size);
    u8 *ref=calloc(1,s->size);
    need(ref && s->mem,"MEM1");
    s->pc=h[56];
    for(unsigned i=0;i<18;i++) {
        u32 n=h[36+i],a=h[18+i];
        if(!n)continue;
        need(!fseek(f,h[i],SEEK_SET) && fread(ref+phys(s,a,n),1,n,f)==n,"section");
        if(i<7){p->text_base[i]=a;p->text_size[i]=n;}
    }
    fclose(f);
    memcpy(s->mem,ref,s->size);
    p->reference=ref;p->reference_size=s->size;
    p->mem1_boot=true;p->libogc_sync=true;
    zp_bind(s,p);
    s->io_read=cached;s->io_write=uncached;
    printf("ENTRY %08x\n",s->pc);
}
/* Supply only the raw report. Original PAD_ScanPads and all three
 * getters calculate pressed, held and released buttons in generated C.
 * Port 0 is present. The other channels have no ready sample. */
static void deliver_pad(CPU *s, u32 address, u32 buttons) {
    u8 *pad=s->mem+phys(s,address,4*12);
    memset(pad,0,4*12);
    pad[0]=buttons>>8;
    pad[1]=buttons;
    for(unsigned i=1;i<4;++i)pad[12*i+10]=0xfe;
}

int main(int argc,char **argv) {
    CPU cpu={0}, *s=&cpu;
    ZPower power={0};
    need(argc==3,"cold image physical.so");
    load(s,&power,argv[1]);
    const ZModule *mod=zmodule();
    void *lib=dlopen(argv[2],RTLD_LOCAL|RTLD_NOW);
    need(lib!=NULL,"physical module");
    const ZModule *(*get)(void)=dlsym(lib,"zmodule");
    need(get!=NULL,"zmodule");
    const ZModule *low=get();
    need(mod && low && mod->cpu_size==sizeof(CPU) && mod->abi==1 &&
        low->cpu_size==sizeof(CPU) && low->abi==1 && !strcmp(mod->image,low->image),"ABI");
    ZTrace tr={NULL,transfer,NULL};
    s->trace=&tr;
    void *startlib=dlopen("./entry.so",RTLD_LOCAL|RTLD_NOW);
    need(startlib!=NULL,"entry module");
    const ZModule *(*entry)(void)=dlsym(startlib,"zmodule");
    need(entry!=NULL,"entry zmodule");
    const ZModule *startup=entry();
    need(startup && startup->cpu_size==sizeof(CPU) && startup->abi==1 &&
         !strcmp(startup->image,mod->image),"entry ABI");
    static u8 additional[0x80000/4];
    FILE *pcs=fp("additional","r");
    u32 addr;
    while(fscanf(pcs,"%x",&addr)==1){
        need((addr&3u)==0 && addr-BASE<sizeof(additional)*4,"additional pc");
        additional[(addr-BASE)/4]=1;
    }
    need(feof(pcs),"additional pc list");
    fclose(pcs);
    u32 menu=0, presentations=0;
    static u32 hits[0x7a0e0/4];
    s->ppc_msr=0x40;
    unsigned dep=0;
    u32 rem=UINT32_MAX;
    u32 frames=0, clears=0, vsyncs=0, board=0;
    u32 held=0, polls=0;
    int started=0;
    clock_t begin=clock(), first=0;
    FILE *inputs=fp("inputs.txt","r"), *out=fp("results.bin","wb");
    u32 target;
    need(fscanf(inputs,"%u",&target)==1 && target>0,"input count");
    for(u32 i=0; i<UINT32_MAX; ++i) {
        u32 p=s->pc;
        u32 *r=s->r;
        if(p==0x8000c524){
            need(!board && r[3]==0,"level");
            board=r[25];
            printf("BOARD %08x %u %u %u\n",board,UINT32_MAX-rem,presentations,menu);
        }
        int matched=1;
        switch(p) {
        /* SYS_Init runs the original scheduler, thread creation, mutex
         * pool and newlib setup. IRQ/DSP/device initialization is synchronous
         * in this profile. These three ranges contain no game logic. */
        case 0x800236ac:
            need(!power.mem1_boot && r[3]==0x100000,"SYS_Init workspace");
            s->pc=0x80023704;
            continue;
        case 0x8002370c: s->pc=0x80023718; continue;
        case 0x8002371c: s->pc=0x80023988; continue;
        case 0x800283f4: { /* LWP_StartMultitasking, select the actual heir */

            u32 th=rd32(s,r[13]+0x2f4);
            need(th==rd32(s,r[13]+0x300),"main thread");
            need(th>=HEAP && th<high,"thread allocation");
            wr32(s,r[13]+0x2ec,0);
            wr32(s,r[13]+0x2f8,th);
            wr32(s,r[13]+8,rd32(s,th+0x3c0));
            s->ppc_fpscr=0;
            r[1]=rd32(s,th+0x100);
            r[2]=rd32(s,th+0x104);
            r[13]=rd32(s,th+0x130);
            s->pc=rd32(s,th+0x1a0);
            need(s->pc==0x80028190 && r[1]==0x804a8f90 && r[13]==0x8043c4e0 &&
                 rd32(s,th+0x98)==0x8000b76c,"libogc thread context");
            printf("THREAD %08x %08x %08x %08x\n",th,s->pc,r[1],rd32(s,th+0x98));
            continue;
        }
        case 0x8000a264: /* Coherent L2, configure data-only mode. */
            need(r[3]==0x80000,"L2CR");
            s->ppc_l2cr=r[3];
            s->pc+=4;
            continue;
        case 0x80003224: case 0x8000a50c: case 0x8000a6f4:
        case 0x8000a188: case 0x8000a198: {
            u32 op=rd32(s,p),msr=r[(op>>21)&31];
            need((op&0xfc1fffff)==0x7c000124 && !((s->ppc_msr^msr)&~0x2040u),"crt0 mtmsr");
            s->ppc_msr=msr;
            s->pc+=4;
            continue;
        }
        case 0x8001b580: /* VIDEO_Init */
        case 0x8001d47c: /* PAD_Init */
        case 0x8001a290: /* console_init */
        case 0x8001ba10: /* VIDEO_Configure */
        case 0x8001c234: /* VIDEO_SetBlack */
        case 0x80030484: /* ASND_Init */
        case 0x80030a74: case 0x80030a7c: case 0x8003082c: /* ASND */
        case 0x80004820: case 0x80030990: case 0x80030638: /* muted output */
        case 0x80010638: /* fatInitDefault, no storage */
        case 0x800230d4: case 0x80023068: /* NTSC, no progressive scan */
            r[3]=0;
            break;
        case 0x800645dc: /* memalign */
            need(r[3]<=32,"alignment");
            /* fallthrough */
        case 0x8001aebc: /* workspace */
            r[3]=r[4];
            /* fallthrough */
        case 0x800647d0: r[3]=allocate(s,r[3],false); break;
        case 0x80061a4c:
            need(r[4] && r[3]<=SIZE/r[4],"calloc");
            r[3]=allocate(s,r[3]*r[4],true);
            break;
        case 0x800647e0: release(r[3]); break;
        case 0x8001a4c0: /* LWP_CreateThread, no auxiliary threads available */
            r[3]=UINT32_MAX;
            break;
        case 0x800657ec: /* memcpy */
            if(r[5])memmove(s->mem+phys(s,r[3],r[5]),s->mem+phys(s,r[4],r[5]),r[5]);
            break;
        case 0x80065ad4: /* memset */
            if(r[5])memset(s->mem+phys(s,r[3],r[5]),r[4],r[5]);
            break;
        case 0x800647f0: /* _malloc_r */
            r[3]=allocate(s,r[4],false);
            break;
        case 0x80062e64: /* _free_r */
            release(r[4]);
            break;
        case 0x800616e0: /* opendir */
        case 0x80062874: /* fopen */
            wr32(s,rd32(s,r[13]+8),2); /* ENOENT, no device */
            r[3]=0;
            break;
        case 0x80063ed0: {
            time_t now=(time_t)rd64(s,r[3]);
            const struct tm *t=gmtime(&now);
            need(t!=NULL,"localtime");
            r[3]=rd32(s,r[13]+8)+0x7c;
            const int parts[]={t->tm_sec,t->tm_min,t->tm_hour,t->tm_mday,t->tm_mon,
                               t->tm_year,t->tm_wday,t->tm_yday,t->tm_isdst};
            for(u32 j=0;j<9;++j)wr32(s,r[3]+j*4,parts[j]);
            break;
        }
        case 0x8006da44: /* time */
            need(r[3]==0,"time argument");
            if(board && !started){
                first=clock();
                started=1;
                printf("START %u\n",UINT32_MAX-rem);
            }
            r[3]=0;
            r[4]=1775000000+vsyncs/60;
            break;
        case 0x8001d1b4: /* PAD_Read */
            if(started){
                need(fscanf(inputs," P %u",&held)==1,"pad");
            }else if(!board){
                held=(menu++%4==2)?256:0;
            }else{
                need(fscanf(inputs," H %u",&held)==1,"help");
                ++polls;
            }
            deliver_pad(s,r[3],held);
            r[3]=0;
            break;
        case 0x8001c5b4: { /* VIDEO_ClearFrameBuffer */
            u32 a=phys(s,r[4],640*480*2);
            for(unsigned j=0;j<640*480*2;j+=4){
                s->mem[a+j]=r[5]>>24; s->mem[a+j+1]=r[5]>>16;
                s->mem[a+j+2]=r[5]>>8; s->mem[a+j+3]=r[5];
            }
            clears++;
            break;
        }
        case 0x8001c0f0: /* VIDEO_SetNextFramebuffer */
            ++presentations;
            if(started){
                u32 xfb=phys(s,r[3],640*480*2);
                need(fwrite(s->mem+phys(s,board,0xb80),1,0xb80,out)==0xb80,"board");
                need(fwrite(s->mem+xfb,1,640*480*2,out)==640*480*2,"pixels");
                printf("FRAME %u %08x %u %u %u %u %u %u\n",frames++,r[3],rd32(s,board+0xb50),
                    rd32(s,board+0xb54),rd32(s,board+0xae4),rd32(s,board+0xae8),
                    rd32(s,board+0xaec),i);
                if(frames==target)goto complete;
            }
            break;
        case 0x8001c14c: /* synchronous VIDEO_Flush */
            break;
        case 0x8001bf8c:
            ++vsyncs;
            break;
        default: matched=0;
        }
        if(matched) {
            if(!dep){fprintf(stderr,"missing caller at %x\n",p);return 1;}
            s->pc=s->lr;
            dep--;
            continue;
        }
        --rem;
        if(p>=0x80003100 && p<0x8007d1e0)++hits[(p-0x80003100)/4];
        const ZModule *m=p<BASE?low:
            (p-BASE<sizeof(additional)*4 && additional[(p-BASE)/4])?startup:mod;
        int status=m->step(s,&dep,&rem);
        guard(p,s->pc);
        if(status!=1 || s->fault){
            fprintf(stderr,"stop %08x pc=%08x lr=%08x fault=%u status=%d dep=%u steps=%u\n",
                    p,s->pc,s->lr,s->fault,status,dep,i);
            for(int j=0;j<32;j++)fprintf(stderr,"r%d=%x ",j,r[j]);
            fprintf(stderr,"\n");return 2;
        }
    }
complete:
    need(frames==target && !s->fault,"presentation count");
    char extra;
    need(fscanf(inputs," %c",&extra)==EOF,"unused controller input");
    printf("DONE %u %u %u %u %u\n",frames,clears,vsyncs,UINT32_MAX-rem,polls);
    printf("CPU %.8f %.8f\n",(double)(clock()-begin)/CLOCKS_PER_SEC,(double)(clock()-first)/CLOCKS_PER_SEC);
    FILE *hit=fp("hits.bin","wb");
    need(fwrite(hits,sizeof(hits),1,hit)==1 && !fclose(hit),"pc counts");
    FILE *code=fp("text.bin","wb");
    u32 len=0x7a0e0u;
    need(fwrite(s->mem+(0x3100),1,len,code)==len,"text");
    need(fclose(code)==0,"text");
    need(zp_unchanged(s,&power,s->base,s->size,0),"text");
    free((void*)power.reference);free(s->mem);dlclose(startlib);dlclose(lib);
    fclose(inputs);
    return fclose(out);
}
