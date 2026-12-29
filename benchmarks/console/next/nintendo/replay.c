/* Run a continuous sequence of Zword instructions with a private MEM1 snapshot.
 * The event stream supplies only clock and controller values. No frame output
 * or game-state check enters this process. */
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

static bool cached(CPU *s, u32 addr, u32 len, u64 *out) {
    if (addr < 0xc0000000 || addr-0xc0000000 > s->size-len) return false;
    *out=z_read(s,addr-0x40000000,len);
    return true;
}

static bool uncached(CPU *s, u32 addr, u32 len, u64 val) {
    if (addr < 0xc0000000 || addr-0xc0000000 > s->size-len) return false;
    z_write(s,addr-0x40000000,len,val);
    return true;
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

static void load(CPU *s) {
    FILE *f=fp("registers.bin","rb");
    for(unsigned i=0;i<32;i++)s->r[i]=readbe(f);
    s->pc=readbe(f);
    s->ppc_msr=readbe(f);
    s->cr=readbe(f);
    s->lr=readbe(f);
    s->ctr=readbe(f);
    s->xer=readbe(f);
    s->ppc_fpscr=readbe(f);
    fclose(f);
    f=fp("memory.bin","rb");
    s->base=0x80000000;
    s->size=24u<<20;
    s->mem=malloc(s->size);
    need(s->mem && fread(s->mem,1,s->size,f)==s->size,"MEM1 image");
    fclose(f);
    s->io_read=cached;
    s->io_write=uncached;
}

int main(void) {
    CPU cpu={0}, *s=&cpu;
    setvbuf(stdout,NULL,_IOLBF,0);
    load(s);
    ZTrace tr={NULL,transfer,NULL};
    s->trace=&tr;
    const ZModule *mod=zmodule();
    const unsigned w=WII;
    need(mod && mod->cpu_size==sizeof(CPU) && mod->abi==1,"ABI");
    need(s->pc==(w?0x8000e6acu:0x8000c524u),"checkpoint");
    unsigned dep=0;
    u32 rem=UINT32_MAX;
    u32 frames=0, clears=0, vsyncs=0, board=s->r[25];
    u32 buttons[3]={0}, polls=0;
    int started=0;
    clock_t begin=clock(), first=0;
    FILE *inputs=fp("inputs.txt","r"), *out=fp("results.bin","wb");
    u32 target;
    need(fscanf(inputs,"%u",&target)==1 && target>0,"input count");
    for(u32 i=0; i<1500000000u; ++i) {
        u32 p=s->pc;
        u32 *r=s->r;
        int matched=1;
        if(p==(w?0x80089adcu:0x8006da44u)){
            if(!started)first=clock();
            started=1;
            need(r[3]==0,"time argument");
            need(fscanf(inputs," C %u %u", &r[3],&r[4])==2,"clock");
        }else if(p==(w?0x80031424u:0x8001d74cu)){
            if(started){
                need(fscanf(inputs," P %u %u %u",&buttons[0],&buttons[1],&buttons[2])==3,"pad");
            }else{
                need(fscanf(inputs," H %u",&buttons[0])==1,"help");
                ++polls;
                buttons[1]=buttons[2]=0;
            }
            r[3]=1;
        }else if(p==(w?0x800315d8u:0x8001d900u)){
            need(r[3]==0,"pad0");r[3]=buttons[0];
        }else if(p==(w?0x80031618u:0x8001d940u)){
            need(r[3]==0,"pad0");r[3]=buttons[1];
        }else if(p==(w?0x80031598u:0x8001d8c0u)){
            need(r[3]==0,"pad0");r[3]=buttons[2];
        }else if(p==(w?0x8003028cu:0x8001c5b4u)){
            u32 a=phys(s,r[4],640*480*2);
            for(unsigned j=0;j<640*480*2;j+=4){
                s->mem[a+j]=r[5]>>24; s->mem[a+j+1]=r[5]>>16;
                s->mem[a+j+2]=r[5]>>8; s->mem[a+j+3]=r[5];
            }
            clears++;
        }else if(p==(w?0x8002f3a8u:0x8001c0f0u)){
            if(started){
                u32 xfb=phys(s,r[3],640*480*2);
                need(fwrite(s->mem+phys(s,board,0xb80),1,0xb80,out)==0xb80,"board");
                need(fwrite(s->mem+xfb,1,640*480*2,out)==640*480*2,"pixels");
                printf("FRAME %u %08x %u %u %u %u %u %u\n",frames++,r[3],rd32(s,board+0xb50),
                    rd32(s,board+0xb54),rd32(s,board+0xae4),rd32(s,board+0xae8),
                    rd32(s,board+0xaec),i);
                if(frames==target)break;
            }
        }else if(p==(w?0x8002f404u:0x8001c14cu)){
            /* Synchronous presentation. */
        }else if(p==(w?0x8002f244u:0x8001bf8cu)){
            vsyncs++;
        }else if(p==(w?0x800058dcu:0x80004820u)||p==(w?0x8006ab38u:0x80030990u)){
            /* Muted output, no audio work. */
            r[3]=0;
        }else if(p==(w?0x8006a7e0u:0x80030638u)){
            /* ASND_SetVoice */
            r[3]=0;
        }else if(w && p==0x8001d788u){
            r[3]=0;
        }else if(w && p==0x8001e0d4u){
            r[3]=rd32(s,board+0xb84);
        }else if(w && p==0x8001dc14u){
            r[3]=UINT32_MAX;
        }else matched=0;
        if(matched) {
            if(!dep){fprintf(stderr,"missing caller at %x\n",p);return 1;}
            s->pc=s->lr;
            dep--;
            continue;
        }
        --rem;
        int status=mod->step(s,&dep,&rem);
        if(status!=1 || s->fault){
            fprintf(stderr,"stop %08x pc=%08x lr=%08x fault=%u status=%d dep=%u steps=%u\n",
                    p,s->pc,s->lr,s->fault,status,dep,i);
            for(int j=0;j<32;j++)fprintf(stderr,"r%d=%x ",j,r[j]);
            fprintf(stderr,"\n");return 2;
        }
    }
    need(frames==target,"presentation count");
    printf("DONE %u %u %u %u %u\n",frames,clears,vsyncs,UINT32_MAX-rem,polls);
    printf("CPU %.8f %.8f\n",(double)(clock()-begin)/CLOCKS_PER_SEC,(double)(clock()-first)/CLOCKS_PER_SEC);
    FILE *code=fp("text.bin","wb");
    u32 len=w?0x94b40u:0x7a0e0u;
    need(fwrite(s->mem+(w?0x4000:0x3100),1,len,code)==len,"text");
    need(fclose(code)==0,"text");
    free(s->mem);
    fclose(inputs);
    return fclose(out);
}
