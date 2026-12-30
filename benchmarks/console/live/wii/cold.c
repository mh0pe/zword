/* Private, unmodified Wiicross DOL, single-threaded platform profile. */
#define Z_CONSOLE_SERVICES 1
#include "replay.h"
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>

#define BASE 0x80000000u
#define SIZE (24u<<20)
#define PIXELS (640*480*2)

static void need(int ok, const char *why){
    if (!ok) { fprintf(stderr,"failed %s\n",why); exit(1); }
}
static bool cached(CPU *s,u32 addr,u32 len,u64 *out){
    if (len>s->size || addr<0xc0000000 || addr-0xc0000000>s->size-len) return false;
    *out=z_read(s,addr-0x40000000,len);
    return true;
}
static bool uncached(CPU *s,u32 addr,u32 len,u64 value){
    if (len>s->size || addr<0xc0000000 || addr-0xc0000000>s->size-len) return false;
    z_write(s,addr-0x40000000,len,value);
    return true;
}
static unsigned hits[0x94b40/4];
static void transfer(const CPU *s,u32 site,u32 dst,unsigned link,unsigned depth){
    printf("T %08x %08x %u\n",site,dst,link);
}
static u32 phys(CPU *s,u32 p,u32 n){
    u32 a=p&~0x40000000u;
    need(a>=s->base && n<=s->size && a-s->base<=s->size-n,"MEM1");
    return a-s->base;
}

#define HEAP 0x80600000u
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

int main(int argc,char **argv){
    need(argc==3,"args");
    void *lib=dlopen(argv[1],RTLD_LOCAL|RTLD_NOW);
    need(lib!=NULL,"physical.so");
    const ZModule *(*get)(void)=dlsym(lib,"zmodule");
    need(get!=NULL,"zmodule");
    const ZModule *mod=zmodule(), *physical=get();
    need(mod && physical && mod->cpu_size==sizeof(CPU) && physical->cpu_size==sizeof(CPU)
        && mod->abi==1 && physical->abi==1 && !strcmp(mod->image,physical->image),"ABI");
    void *startup=dlopen("./ent.so",RTLD_LOCAL|RTLD_NOW);
    need(startup!=NULL,"ent.so");
    get=dlsym(startup,"zmodule");
    need(get!=NULL,"zmodule");
    const ZModule *entry=get();
    need(entry && entry->abi==1 && entry->cpu_size==sizeof(CPU)
        && !strcmp(entry->image,mod->image),"entry ABI");
    CPU state={.base=BASE,.size=SIZE,.pc=0x80004000u,.ppc_msr=0x40u,.ppc_hid4=BASE}, *s=&state;
    u8 *ref=malloc(SIZE);
    s->mem=malloc(SIZE);
    FILE *f=fopen(argv[2],"rb");
    need(ref && s->mem && f && fread(ref,1,SIZE,f)==SIZE && !fclose(f),"load DOL sections");
    memcpy(s->mem,ref,SIZE);
    ZPower profile={.wii=true,.libogc_sync=true,.mem1_boot=true,.reference=ref,.reference_size=SIZE,
        .text_base={0x80004000},.text_size={0x94b40}};
    zp_bind(s,&profile);
    s->io_read=cached;
    s->io_write=uncached;
    ZTrace trace={NULL,transfer,NULL};
    s->trace=&trace;
    u32 buttons=0,vsyncs=0,polls=0,frames=0;
    u32 board=0, started=0, count=0, help=0;
    FILE *out=fopen("results.bin","wb");
    need(out!=NULL,"results.bin");
    u32 dep=0, rem=UINT32_MAX;
    clock_t begin=clock();
    setvbuf(stdout,NULL,_IOLBF,0);
    for(u32 i=0;i<UINT32_MAX;++i){
        u32 pc=s->pc,*r=s->r;
        if(!(i%10000000))printf("I %u %08x %08x\n",i,pc,s->lr);
        if(pc==0x8000e6ac) {
            need(!board && r[3]==0,"level");
            board=r[25];
            printf("LEVEL %08x %u %u %u %u\n",board,i,frames,polls,rd32(s,0x8046bab8));
        }
        int match=1;
        switch(pc){
            case 0x8000c764:
                need(r[3]==(s->ppc_l2cr|0x80000),"L2CR");
                s->ppc_l2cr=r[3];s->pc+=4;continue;
            case 0x80004124: /* mtmsr r3, enable FP from crt0 */
                need(r[3]==(s->ppc_msr|0x2000),"mtmsr");
                s->ppc_msr=r[3];
                s->pc+=4;
                continue;
            case 0x8000c688:
            case 0x8000c698:
            case 0x8000cc50: {
                u32 op=rd32(s,pc),msr=r[(op>>21)&31];
                need((op&0xfc1fffff)==0x7c000124 && !((s->ppc_msr^msr)&~0x2040u),"cache mtmsr");
                s->ppc_msr=msr;
                s->pc+=4;
                continue;
            }
            case 0x80033374: /* SYS_Init, schedule idle + main via original libogc */
                need(!profile.mem1_boot && rd32(s,0x80033574)==0x4bff94a1,"thread init");
                s->pc=0x80033570;
                continue;
            case 0x8007d358: /* calloc */
                need(r[4] && r[3]<=SIZE/r[4],"calloc");
                r[3]=allocate(s,r[3]*r[4],true); break;
            case 0x8002dbec: /* workspace memory */
                r[3]=allocate(s,r[4],false);break;
            case 0x80033578: /* Allocate the newlib mutex pool. */
                s->pc=0x80033584;
                continue;
            case 0x80033588: {
                u32 th=rd32(s,r[13]+0x2a4);
                need(th==rd32(s,r[13]+0x2b0),"scheduler");
                need(th>=0x80600000 && th<high,"main thread");
                wr32(s,r[13]+0x29c,0);
                wr32(s,r[13]+0x2a8,th);
                s->ppc_fpscr=0; /* new thread, fresh floating point context */
                wr32(s,0x8045dc28,rd32(s,th+0x3c0));
                r[1]=rd32(s,th+0x100);
                r[2]=rd32(s,th+0x104);
                r[13]=rd32(s,th+0x130);
                s->pc=rd32(s,th+0x1a0);
                need(s->pc==0x8002c5d0 && r[1]==0x80538230 && r[13]==0x8045dc20,"thread descriptor");
                printf("THREAD %08x %08x\n",th,s->pc);
                continue;
            }
            case 0x80032480: /* libogc second-stage init */
            case 0x8002fc04: /* VIDEO_Init */
            case 0x80031154: /* PAD_Init */
            case 0x8001dde0: /* WPAD_Init */
            case 0x8002b844: /* console_init */
            case 0x8002ecc8: /* VIDEO_Configure */
            case 0x8002f4ec: /* VIDEO_SetBlack */
            case 0x8002f404: /* VIDEO_Flush */
            case 0x8001dab0: /* WPAD_SetVRes */
            case 0x8001d928: /* WPAD_SetDataFormat */
            case 0x8001e0a8: /* WPAD_SetIdleTimeout */
            case 0x8001d788: /* WPAD_ScanPads */
            case 0x8003daf8: /* CONF_GetVideo */
            case 0x8003d8c4: /* CONF_GetProgressiveScan */
                r[3]=0;
                break;
            case 0x8007cfec: /* opendir */
            case 0x8007e180: /* fopen */
                wr32(s,rd32(s,0x8045dc28),2);
                r[3]=0;
                break;
            case 0x80012cd8: /* fatInitDefault, no device */
            case 0x8002d19c:
            case 0x8002ccd0:
            case 0x8006a62c:
            case 0x8006a7e0:
            case 0x8006a9d4:
            case 0x8006ab38:
            case 0x8006ac24:
                r[3]=0;break;
            case 0x8002cb28: /* LWP_CreateThread unavailable in the single-thread profile */
                need(s->lr==0x80018cdc,"unexpected thread request");
                r[3]=UINT32_MAX;break;
            case 0x800810f8: /* newlib memcpy */
                if(r[5])memmove(s->mem+phys(s,r[3],r[5]),s->mem+phys(s,r[4],r[5]),r[5]);
                break;
            case 0x800813e0: /* newlib memset */
                if(r[5])memset(s->mem+phys(s,r[3],r[5]),(int)r[4],r[5]);
                break;
            case 0x800800fc: /* _malloc_r */
                r[3]=allocate(s,r[4],false);break;
            case 0x8007e770: /* _free_r */
                release(r[4]);break;

            case 0x8001e0d4: /* WPAD_Data */
                r[3]=0x80580000; break;
            case 0x8001dc14: /* WPAD_Probe */
                r[3]=UINT32_MAX; break;
            case 0x8002f244:
                ++vsyncs; break;
            case 0x8002f3a8:
                if(frames<5||!(frames%60))printf("video %u %08x %08x\n",frames,r[3],s->lr);
                ++frames;
                if(started) {
                    u32 xfb=phys(s,r[3],PIXELS);
                    need(fwrite(s->mem+phys(s,board,0xb80),1,0xb80,out)==0xb80,"board");
                    need(fwrite(s->mem+xfb,1,PIXELS,out)==PIXELS,"pixels");
                    printf("FRAME %u %08x %u %u %u %u %u %u\n",count++,r[3],rd32(s,board+0xb50),
                        rd32(s,board+0xb54),rd32(s,board+0xae4),rd32(s,board+0xae8),
                        rd32(s,board+0xaec),i);
                    if(count==38) goto finished;
                }
                break;
            case 0x8003028c: {
                u32 a=phys(s,r[4],PIXELS);
                for(u32 j=0;j<PIXELS;j+=4){
                    s->mem[a+j]=r[5]>>24; s->mem[a+j+1]=r[5]>>16;
                    s->mem[a+j+2]=r[5]>>8; s->mem[a+j+3]=r[5];
                }
                break;
            }
            case 0x80030e8c: /* PAD_Read */ {
                enum {L=1,R=2,D=4,U=8,A=0x100,B=0x200};
                static const u32 menu[]={R,A,L,U,A,0,L,A,A,0,A,0,R,A,0,A,A};
                static const u32 play[]={0,0,0,R,0,D,0,B,B,0,R,0,A,A,0,R,0,B,B,0,L,0,D,0,A,0,R,0,R,0,D,0,D,0,A,A,0,0};
                if(started){need(count<sizeof play/sizeof *play,"input range");buttons=play[count];}
                else if(board) buttons=(++help==3)?A:0;
                else buttons=(polls%4==1)?menu[polls/4%(sizeof menu/sizeof *menu)]:0;
                if(polls<20||!(polls%30)) printf("pad %u %08x %08x %u\n",polls,s->lr,r[1],vsyncs);
                polls++;
                deliver_pad(s,r[3],buttons);
                r[3]=0;
                break;
            }
            case 0x8007f7dc: { /* localtime, UTC */
                time_t now=(time_t)rd64(s,r[3]);
                const struct tm *t=gmtime(&now);
                need(t!=NULL,"localtime");
                r[3]=rd32(s,0x8045dc28)+0x7c;
                const int parts[]={t->tm_sec,t->tm_min,t->tm_hour,t->tm_mday,t->tm_mon,
                                   t->tm_year,t->tm_wday,t->tm_yday,t->tm_isdst};
                for(u32 j=0;j<9;++j)wr32(s,r[3]+j*4,parts[j]);
                break;
            }
            case 0x80089adc:
                if(board && !started){started=i;printf("START %u\n",i);}
                r[3]=0;r[4]=1775000000+vsyncs/60;break;
            case 0x80032990:
                need(rd16(s,r[3]+4)==640&&rd16(s,r[3]+8)==480,"video mode");
                r[3]=PIXELS;
                /* fallthrough */
            case 0x800800dc: /* malloc */
                r[3]=allocate(s,r[3],false);
                break;
            case 0x800800ec: /* free */
                release(r[3]);
                break;
            default:match=0;
        }
        if(match){
            need(dep>0,"caller");
            s->pc=s->lr;
            --dep;
            continue;
        }
        if(pc>=BASE+0x4000 && pc<BASE+0x98b40){
            ++hits[(pc-BASE-0x4000)/4];
        }
        --rem;
        int status=(pc<BASE?physical:mod)->step(s,&dep,&rem);
        if(status<0 && pc>=BASE) status=entry->step(s,&dep,&rem);
        if(status!=1||s->fault){
            printf("STOP %08x pc=%08x lr=%08x fault=%u status=%d dep=%u steps=%u msr=%x\n",
                    pc,s->pc,s->lr,s->fault,status,dep,i,s->ppc_msr);
            for(int j=0;j<32;++j)printf("r%d=%x ",j,r[j]);
            printf("\n");
            return 2;
        }
    }
finished:
    need(count==38 && !fclose(out),"frame count");
    need(zp_unchanged(s,&profile,BASE,SIZE,0),"modified text");
    double elapsed=(double)(clock()-begin)/CLOCKS_PER_SEC;
    FILE *counts=fopen("hits.bin","wb");
    need(counts && fwrite(hits,sizeof hits,1,counts)==1 && !fclose(counts),"execution counts");
    printf("DONE %u %.8f\n",UINT32_MAX-rem,elapsed);
    free(ref);free(s->mem);
    dlclose(startup);
    return dlclose(lib);
}
