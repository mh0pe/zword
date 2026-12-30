#define _GNU_SOURCE
#include <sys/mman.h>
#include <unistd.h>
#include <dlfcn.h>
#define Z_CONSOLE_SERVICES 1
#include "replay.h"
#include <stdio.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include "startup.h"
#include "objects.h"
#include "ac97.h"
#include "media.h"
#define LOW_RAM (128u<<20)
#define ARENA (16u<<20)
#define MAP_END 0x82000000u
static u8 *ram;
static int mapped(void *ctx,u32 addr,u32 bytes){
    if(addr<LOW_RAM && bytes<=LOW_RAM-addr)return zx_vm_access(ctx,addr,bytes);
    return (addr>=0x81000000 && addr<MAP_END && bytes<=MAP_END-addr) ||
           (addr>=0x80000000 && addr<0x80001000 && bytes<=0x80001000-addr);
}
static int map_ram(void){
    int fd=memfd_create("zx-guest",MFD_CLOEXEC);
    if(fd<0 || ftruncate(fd,LOW_RAM))return 0;
    ram=mmap(NULL,MAP_END,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(ram==MAP_FAILED)return 0;
    int rw=PROT_READ|PROT_WRITE, flags=MAP_SHARED|MAP_FIXED;
    if(mmap(ram,LOW_RAM,rw,flags,fd,0)!=ram ||
       mmap(ram+0x81000000,ARENA,rw,flags,fd,0x1000000)!=ram+0x81000000 ||
       mmap(ram+0x80000000,4096,rw,flags,fd,0)!=ram+0x80000000)return 0;
    close(fd);
    return 1;
}
#ifdef ZX_VULKAN
#include "render.h"
#else
#include "video.h"
#endif
extern int xid_bind(u8 *,u32);
extern int xid_write(u32,u32);
extern u32 xid_read_mmio(u32);
extern int xid_frame(const u8 *);
extern int xid_irq(void);
static u32 usb_reads,usb_writes;

static ZXbox state;
static CPU cpu;
static ZXDrives drives;
static ZXDebug debug;
static ZXDisplay display;
static u32 encoder[32],dac_index,dac_writes;
static u8 gamma_ramp[768];
static const ZXStatistics stats={16384,8192,65536,131072,7,16,8,500};
static int init(void *ctx){return !EVP_DigestInit_ex(ctx,EVP_sha1(),NULL);}
static int update(void *ctx,const u8 *buf,u32 len){return !EVP_DigestUpdate(ctx,buf,len);}
static int finish(void *ctx,u8 *out){EVP_MD_CTX *copy=EVP_MD_CTX_new(); int ok=copy && EVP_MD_CTX_copy_ex(copy,ctx) && EVP_DigestFinal_ex(copy,out,NULL); EVP_MD_CTX_free(copy);return !ok;}
static u32 steps, history[32], services, counts[1100];
static struct Pending {
    u32 thunk, entry, context, handle, tls, stack;
} pending;
static unsigned started,active;
static struct Thread { CPU cpu; unsigned depth; u32 id; u64 wake; bool live; } threads[17];
static u64 cycles,wait_until;
static void park(unsigned depth,u64 wake) {
    threads[active]=(struct Thread){cpu,depth,state.thread,wake,true};
}
static bool schedule(unsigned *depth) {
    unsigned next=17;
    for(unsigned i=0;i<=started;i++)
        if(threads[i].live && (next==17 || threads[i].wake<threads[next].wake))next=i;
    if(next==17)return false;
    active=next;
    struct Thread *t=&threads[active];
    if(cycles<t->wake)cycles=t->wake;
    cpu=t->cpu;*depth=t->depth;state.thread=t->id;t->live=false;
    return true;
}
static int child(CPU *s, u32 sp) {
    if (pending.handle || sp > LOW_RAM-44 || rd32(s,sp+8) ||
        rd32(s,sp+32) || rd32(s,sp+36))return 1;
    u32 out=rd32(s,sp+4),id=rd32(s,sp+20),top=rd32(s,sp+40),pc=rd32(s,sp+24);
    if (!zx_out(s,out,4) || (id && !zx_out(s,id,4)) ||
        !top || !pc || rd32(s,sp+16)!=0x114 || rd32(s,sp+12)>0x80000 || started>=16)return 1;
    u32 h=zx_new_handle(&state,(ZXHandle){.kind=THREAD_TAG,.owner=0x4000000u+started*0x100000});
    if(!h)return 1;
    pending=(struct Pending){top,pc,rd32(s,sp+28),h,rd32(s,sp+16),rd32(s,sp+12)};
    wr32(s,out,h);
    if(id)wr32(s,id,0x100+started);
    s->r[0]=0;
    s->r[4]=sp+44;
    return 0;
}
#include "irq.h"
#ifdef ZX_ASSETS
#ifdef ZX_PLAY
#include "play/volume.h"
#else
#include "assets.h"
#endif
#endif
static int service(CPU *s,const char *name,u32 arg) {
    u32 sp=s->r[4];
    const ZXSignature *sig=zx_lookup(name);
    if(!sig || counts[sig->code]++<3) {
        fprintf(stderr,"svc %x %s %x",s->pc,name,sp);
        for(int i=1;i<=8 && sp<LOW_RAM-36;i++)fprintf(stderr," %x",rd32(s,sp+4*i));
        fprintf(stderr,"\n");
    }
    fprintf(stderr,"call %x %s %x\n",s->pc,name,sp);
    services++;
    if(!strcmp(name,"xboxkrnl!119:KeInsertQueueDpc:stdcall:12"))return queue_dpc(s);
    if(!strcmp(name,"xboxkrnl!217:NtQueryVirtualMemory:stdcall:8")){
        if(!zx_ptr(s,sp,12))return 1;
        u32 va=rd32(s,sp+4), out=rd32(s,sp+8);
        if(!zx_out(s,out,28) || va<state.vm_base || va-state.vm_base>=state.vm_bytes)return 1;
        u32 p=(va-state.vm_base)/4096,begin=p, end=p+1;
        u32 attr=state.vm_pages[p]&~ZX_START;
        while(begin && attr && !(state.vm_pages[begin]&ZX_START))begin--;
        while(end<state.vm_bytes/4096 && state.vm_pages[end]==attr)end++;
        u32 alloc=attr?state.vm_base+begin*4096:0;
        u32 status=(attr&ZX_COMMITTED)?0x1000:attr?0x2000:0x10000;
        wr32(s,out,va&~4095u);wr32(s,out+4,alloc);
        wr32(s,out+8,attr?4:0);wr32(s,out+12,(end-p)*4096);
        wr32(s,out+16,status);wr32(s,out+20,(attr&ZX_COMMITTED)?4:0);
        wr32(s,out+24,attr?0x20000:0);
        s->r[4]=sp+12;
        return zx_status(s,0);
    }
    if(!strcmp(name,"xboxkrnl!168:MmClaimGpuInstanceMemory:stdcall:8")){
        if(!zx_ptr(s,sp,12)||rd32(s,sp+4)!=UINT32_MAX||!zx_out(s,rd32(s,sp+8),4))return 1;
        wr32(s,rd32(s,sp+8),0x10000);
        s->r[0]=0x83ff0000;s->r[4]=sp+12;return 0;
    }
    if(!strcmp(name,"xboxkrnl!47:HalRegisterShutdownNotification:stdcall:8")){
        if(!zx_ptr(s,sp,12))return 1;
        u32 record=rd32(s,sp+4),add=rd32(s,sp+8);
        if(!zx_ptr(s,record,16) || add>1 ||
           (add?shutdown_record!=0:shutdown_record!=record))return 1;
        shutdown_record=add?record:0;
        s->r[4]=sp+12;return 0;
    }
    /* The descriptor ring lives in static image data, not a heap block. */
    static u32 pins[0x280];
    if(sig && sig->code==175 && zx_ptr(s,sp,16)){
        u32 va=rd32(s,sp+4),size=rd32(s,sp+8),unlock=rd32(s,sp+12);
        if(va>=0x210000 && va<0x278000 && size && size<=0x278000-va && unlock<=1){
            if(!zx_ptr(s,va,size))return 1;
            u32 first=va>>12,last=(va+size-1)>>12;
            for(unsigned j=first;j<=last;j++)if(unlock?!pins[j]:pins[j]==UINT32_MAX)return 1;
            for(unsigned j=first;j<=last;j++)pins[j]+=unlock?-1:1;
            s->r[4]=sp+16;return 0;
        }
    }
    if(sig && sig->code==173 && zx_ptr(s,sp,8)){
        u32 va=rd32(s,sp+4);
        if(va>=0x210000 && va<0x278000 && pins[va>>12]){
            s->r[4]=sp+8;s->r[0]=va;return 0;
        }
    }
    if(sig && sig->code==211 && zx_ptr(s,sp,24) && rd32(s,sp+20)==34) {
        ZXHandle *h=zx_handle(&state,rd32(s,sp+4));
        u32 iosb=rd32(s,sp+8),p=rd32(s,sp+12);
        if(!h || h->kind!=ZX_FILE || h->file>=16 || !zx_out(s,iosb,8) ||
           rd32(s,sp+16)<56 || !zx_out(s,p,56))return 1;
        ZXFile *f=&state.files[h->file];
        wr64(s,p,f->creation);wr64(s,p+8,f->access);
        wr64(s,p+16,f->write);wr64(s,p+24,f->change);
        wr64(s,p+32,f->capacity);wr64(s,p+40,f->size);
        wr32(s,p+48,f->writable?0x80:1);wr32(s,p+52,0);
        s->r[4]=sp+24;
        return zx_io(s,iosb,0,56);
    }
    int objrc=object_service(s,&state,name);if(objrc>=0)return objrc;
#ifdef ZX_EVENT_CLOCK
    /* A second test profile for CPU comparison. Model one microsecond per
     * service at 733 MHz. Advance waits to the requested time and vblank
     * to the next 60 Hz boundary. Keep every guest spin and service call. */
    cycles+=state.tsc_hz/1000000;
#endif
    state.tsc=cycles;
    state.time_100ns=cycles*10000000ull/state.tsc_hz;
    state.counter=cycles*state.counter_hz/state.tsc_hz;
    if(sig && sig->code==99 && rd32(s,sp+4)<=1 && !rd32(s,sp+8)) {
        u32 interval=rd32(s,sp+12);
        if(!zx_ptr(s,interval,8))return 1;
        u64 delta=0-rd64(s,interval);
        if(delta>600000000)return 1;
        wait_until=cycles+delta*state.tsc_hz/10000000;
        s->r[0]=0;s->r[4]=sp+16;return 0;
    }
    if(!strncmp(name,"xboxkrnl!46:",12) && sp<=LOW_RAM-28 && !rd32(s,sp+4) && rd32(s,sp+8)==0x60 && rd32(s,sp+12)==0x6c && rd32(s,sp+20)==4 && !rd32(s,sp+24)){
        u32 buf=rd32(s,sp+16);if(!zx_out(s,buf,4))return 1;wr32(s,buf,0x801);s->r[4]=sp+28;return 0;
    }
    if(!strcmp(name,"xboxkrnl!255:PsCreateSystemThreadEx:stdcall:40"))return child(s,sp);
    if(!strcmp(name,"xboxkrnl!203:NtOpenSymbolicLinkObject:stdcall:8")){
        u32 out=rd32(s,sp+4),oa=rd32(s,sp+8);
        if(!zx_out(s,out,4)||!zx_ptr(s,oa,12)||rd32(s,oa)||(rd32(s,oa+8)&~0x40u))return 1;
        u32 str=rd32(s,oa+4);
        if(!zx_ptr(s,str,8)||rd16(s,str)!=6||rd16(s,str+2)<6||!zx_ptr(s,rd32(s,str+4),6))return 1;
        ZXDrive *d=zx_drive(s,&state,rd32(s,str+4),6,true);
        if(!d)return 1;
        if(d->length){
            u32 h=zx_new_handle(&state,(ZXHandle){.kind=0x101});
            if(!h)return 1;
            wr32(s,out,h);
            s->r[0]=0;
        }else s->r[0]=0xc0000034;
        s->r[4]=sp+12;return 0;
    }
    if(sig && (sig->code==236 || sig->code==187) && rd32(s,sp+4)==UINT32_MAX){
        s->r[0]=0xc0000008;s->r[4]=sp+4+sig->cleanup;return 0;
    }
    if(!strcmp(name,"xboxkrnl!207:NtQueryDirectoryFile:stdcall:40"))
        return query_dir(s,&state,sp);
    if(sig && (sig->code==190 || sig->code==202 || sig->code==210)) {
        u32 a[9]={0};
        for(unsigned i=0;i<sig->cleanup/4;i++)a[i]=rd32(s,sp+4+i*4);
        u32 obj=sig->code==210?a[0]:a[2];
        u32 str=rd32(s,obj+4),addr=rd32(s,str+4),len=rd16(s,str);
        if(s->fault || len>512 || !zx_ptr(s,addr,len))return 1;
        fprintf(stderr,"path %x %x %x %.*s\n",rd32(s,obj),rd32(s,obj+8),a[8],len,ram+addr);
        if(rd32(s,obj)==0xfffffffdu) {
            int res=data_dir(s,&state,sig->code,a,addr,len);
            if(res>=0){if(!res)s->r[4]=sp+4+sig->cleanup;return res;}
        }
        if(rd32(s,obj)==0xfffffffdu && len>=3 && ram[addr+1]==':' && ram[addr+2]=='\\'){
            const u32 tmp=0x2a01000;
            wr32(s,tmp+4,tmp+16);wr32(s,tmp+8,rd32(s,obj+8));
            wr16(s,tmp+16,len+4);wr16(s,tmp+18,len+4);wr32(s,tmp+20,tmp+32);
            memcpy(ram+tmp+32,"\\??\\",4);
            memcpy(ram+tmp+36,ram+addr,len);
            obj=tmp;a[sig->code==210?0:2]=tmp;
        }
        ZXFile *file=zx_path(s,&state,obj);
#ifdef ZX_PLAY
        if(!file) {
            mount_file(s,addr,len);
            file=zx_path(s,&state,obj);
        }
#endif
        if(sig->code==190 && a[7]==5 && file && file->writable && !a[4]) {
            a[7]=1;
            if(zx_open(s,&state,190,a))return 1;
            if(!s->r[0]){file->size=0;wr32(s,a[3]+4,3);}
            s->r[4]=sp+40;
            return 0;
        }
        if(file && !zx_open(s,&state,sig->code,a)){s->r[4]=sp+4+sig->cleanup;return 0;}
        if(!file && (sig->code!=190 || a[7]==1)){
            s->r[0]=0xc0000034;s->r[4]=sp+4+sig->cleanup;return 0;
        }
    }
    if(!strcmp(name,"xboxkrnl!2:AvSendTVEncoderOption:stdcall:16") &&
       rd32(s,sp+4)==0xfd000000 && rd32(s,sp+8)==6 && !rd32(s,sp+12) &&
       zx_out(s,rd32(s,sp+16),4)){
        wr32(s,rd32(s,sp+16),0x101);s->r[4]=sp+20;return 0;
    }
    if(!strcmp(name,"xboxkrnl!2:AvSendTVEncoderOption:stdcall:16") &&
       rd32(s,sp+4)==0xfd000000 && ((rd32(s,sp+8)==9 && rd32(s,sp+12)<=1) || (rd32(s,sp+8)==11 && rd32(s,sp+12)<=7) || (rd32(s,sp+8)==14 && rd32(s,sp+12)<=1)) && !rd32(s,sp+16)){
        encoder[rd32(s,sp+8)]=rd32(s,sp+12);s->r[4]=sp+20;return 0;
    }
    u32 prior=state.sha->active;
    if(sig && (sig->code==173 || sig->code==171 || sig->code==180) && zx_ptr(s,sp,8)) {
        u32 src=rd32(s,sp+4);
        if(src>=0x81000000u && src<0x82000000u) {
            u32 a[]={src&0x7fffffffu};
            if(zx_memory(s,&state,sig->code,a))return 1;
            s->r[4]=sp+8;return 0;
        }
    }
#ifdef ZX_VULKAN
    if(sig && sig->code==233 && !irq_phase && zx_ptr(s,sp,16) &&
       !rd32(s,sp+8) && !rd32(s,sp+12) && rd32(s,sp+4)==rd32(s,0x2750dc)) {
        ZXHandle *h=zx_handle(&state,rd32(s,sp+4));
        if(h && !h->count && (h->kind==ZX_MANUAL || h->kind==ZX_AUTO)){
            if(wait_vblank || trap)return 1;
            wait_vblank=rd32(s,sp+4);
#ifdef ZX_EVENT_CLOCK
            cycles=(cycles/(state.tsc_hz/60)+1)*(state.tsc_hz/60);
#endif
            zxvk_tick(gpu,600);
            if(!zxvk_irq3(gpu) || !(sample(0x100)&0x1000000) || !sample(0x140))return 1;
            trap=UINT32_MAX;
            s->r[4]=sp+16;
            return 0;
        }
    }
#endif
    int rc=zx_service(s,name,arg);
#ifdef ZX_VULKAN
    if(!rc && sig && sig->code==205 && irq_phase==2 && wait_vblank && rd32(s,sp+4)==wait_vblank){
        fprintf(stderr,"pulse %x\n",wait_vblank);
        wait_vblank=0;
        pulsed=true;
    }
    if(!rc && sig && sig->code==3 && display.changes){
        if(!zxvk_av(gpu,display.mode,display.format,display.pitch) ||
           !zxvk_write(gpu,0xfd600800,4,display.framebuffer&0x03ffffff))return 1;
    }
#endif
    if (!rc && sig && sig->code==166 && s->r[0])s->r[0]|=0x80000000u;
    if(!rc && sig && sig->code==337)state.sha->active=prior;
    if(rc){
        fprintf(stderr,"REJECT %x %s",s->pc,name);
        for(int i=1;i<=10 && sp<LOW_RAM-44;i++)fprintf(stderr," %x",rd32(s,sp+4*i));
        fprintf(stderr,"\n");
    }
    return rc;
}
static bool read_device(CPU *s,u32 addr,u32 size,u64 *v){
    if(ac97(addr,size,v,false))return true;
    if(addr==rd32(s,0x20f814) && size==4){*v=(u32)(cycles*1000/state.tsc_hz);return true;}
    /* Unicorn can split unaligned device reads across aligned words. */
    if(addr>=0x80000140 && addr<=0x80000150u-size){
        *v=0;
        for(u32 i=0;i<size;i++){
            u32 at=addr+i;
            u8 b=at>=0x80000146 && at<0x8000014e ?
                 rd8(s,0x2a00000+at-0x80000146) : rd8(s,at & 0x7fffffffu);
            *v|=(u64)b<<(8*i);
        }
        return true;
    }
    if(addr>=0xfed00000u && addr<=0xfed00ffcu && !(addr&3) && size==4){
        ++usb_reads; *v=xid_read_mmio(addr-0xfed00000u); return true;
    }
    if(nv_access(addr,size,v,false))return true;
    if(zx_io_read(s,addr,size,v))return true;
    if(addr>=0x80000000u && addr<=0x84000000u-size){*v=z_read(s,addr&0x7fffffffu,size);return true;}
    fprintf(stderr,"read %x %u\n",addr,size);
    return false;
}
static bool write_device(CPU *s,u32 addr,u32 size,u64 value){
    if(ac97(addr,size,&value,true))return true;
#ifdef ZX_VULKAN
    if((addr==0xfd6813c8u||addr==0xfd6813c9u) && size==1 && !zxvk_write(gpu,addr,size,value))return false;
#endif
    if(addr==0xfd6813c8u && size==1){dac_index=(u8)value*3;return true;}
    if(addr==0xfd6813c9u && size==1){gamma_ramp[dac_index]=(u8)value;dac_index=(dac_index+1)%768;dac_writes++;return true;}
    if(addr>=0xfed00000u && addr<=0xfed00ffcu && !(addr&3) && size==4){
        ++usb_writes; return !xid_write(addr-0xfed00000u,value);
    }
    if(nv_access(addr,size,&value,true))return true;
    if(zx_io_write(s,addr,size,value))return true;
    if(addr>=0x80000000u && addr<=0x84000000u-size){z_write(s,addr&0x7fffffffu,size,value);return true;}
    fprintf(stderr,"write %x %u %llx\n",addr,size,(unsigned long long)value);
    return false;
}
static void transfer(const CPU *s,u32 pc,u32 dst,unsigned call,unsigned depth){
    (void)s; (void)call; (void)depth;
    if(dst<0x80000000) fprintf(stdout,"%x %x\n",pc,dst);
}
#ifdef COLD_REF
#include "ref.h"
#endif
int main(int argc,char **argv){
#ifndef COLD_REF
    const ZModule *m=zmodule();
    if(m->abi!=1 || m->cpu_size!=sizeof cpu || !m->image ||
        strcmp(m->image,"e7a6bdbbee7600be22c22e2098447dcb65731266721639d0e9b47be1bce1d508"))return 1;
    const ZModule *more[64];if(argc>64)return 2;
    for(int i=1;i<argc;i++){
        void *lib=dlopen(argv[i],RTLD_LOCAL|RTLD_NOW);
        if(!lib){fprintf(stderr,"%s\n",dlerror());return 2;}
        const ZModule *(*get)(void)=dlsym(lib,"zmodule");if(!get)return 2;
        more[i]=get();if(more[i]->abi!=1||more[i]->cpu_size!=sizeof cpu||strcmp(more[i]->image,m->image))return 2;
    }
#endif
    if(!map_ram())return 2;
    if(fread(ram,1,0x300000,stdin)!=0x300000)return 2;
    ZTrace trace={NULL,transfer,NULL};
    cpu=(CPU){.mem=ram,.size=LOW_RAM,.pc=0x1dd010,.flags=2,.x87_control=0x37f,.have_segments=1,.fs_base=0x2700000,.trace=&trace};
    cpu.r[4]=0x2fff000;
    wr32(&cpu,cpu.fs_base+4,0x2f00000);
    ZXSha sha={EVP_MD_CTX_new(),init,update,finish,0};
    if(!sha.state)return 3;
    state=(ZXbox){.thread=0x2600000,.text_base=0x11000,.text_size=0x1cd000,
        .vm_base=0x800000,.vm_bytes=0x800000,.heap_base=0x1000000,.heap_bytes=ARENA,
        .heap_physical=0x1000000,.tsc_hz=733333333,.counter_hz=3375000,
        .drives=&drives,.display=&display,.debug=&debug,.statistics=&stats,.link_type=1,.sha=&sha,
        .settings={{.index=0xffff,.type=3,.length=256,.buffer=0x2d00000}}};
    objects[0].addr=state.thread;
    static const char mount[]="\\Device\\CdRom0";
    drives.slot[3].length=sizeof mount-1;
    memcpy(drives.slot[3].bytes,mount,sizeof mount-1);
    const char *logs[]={"\\Device\\CdRom0\\log.txt","\\Device\\CdRom0\\stderr.txt"};
    for(unsigned i=0;i<2;i++){
        u32 off=0x2800000+i*256;
        memcpy(ram+off,logs[i],strlen(logs[i]));
        state.files[i]=(ZXFile){.path=off,.length=strlen(logs[i]),.buffer=0x2900000+i*0x10000,.capacity=0x10000,.writable=true};
    }
    static const char journal[]="\\Device\\CdRom0\\Neverball\\neverball.log";
    memcpy(ram+0x2800300,journal,sizeof journal);
    state.files[3]=(ZXFile){.path=0x2800300,.length=sizeof journal-1,.buffer=0x2930000,.capacity=0x10000,.writable=true};
    static const char silent[]="\\Device\\CdRom0\\Neverball\\no-audio";
    memcpy(ram+0x2800400,silent,sizeof silent);
    state.files[4]=(ZXFile){.path=0x2800400,.length=sizeof silent-1,.buffer=0x2940000,.capacity=1};
    const char cfg[]="\\Device\\CdRom0\\Neverball\\neverballrc";
    memcpy(ram+0x2800200,cfg,sizeof cfg);
#ifdef ZX_ASSETS
    u32 cfg_len;
    if(fread(&cfg_len,4,1,stdin)!=1 || cfg_len>=0x10000 ||
       fread(ram+0x2920000,1,cfg_len,stdin)!=cfg_len || !read_assets())return 2;
#else
    u32 cfg_len=fread(ram+0x2920000,1,0x10000,stdin);
#endif
    if(!cfg_len || cfg_len>=0x10000)return 2;
    state.files[2]=(ZXFile){.path=0x2800200,.length=sizeof cfg-1,.buffer=0x2920000,.size=cfg_len,.capacity=cfg_len};
    static const char path[]="\\Device\\CdRom0\\default.xbe";
    memcpy(ram+0x2a00010,path,sizeof path);
    wr16(&cpu,0x2a00000,sizeof path-1);wr16(&cpu,0x2a00002,sizeof path);wr32(&cpu,0x2a00004,0x2a00010);
    memcpy(ram+0x146,ram+0x2a00000,8);
    if(xid_bind(ram,32<<20)) return 4;
    state.irq[1].valid=true;state.irq[1].irql=25;state.irq[1].vector=49;
    state.irq[6].valid=true;state.irq[6].irql=20;state.irq[6].vector=54;
    nv_reset();
    state.irq[3].valid=true;state.irq[3].irql=23;state.irq[3].vector=51;
    STARTUP_CPUID
    state.msr[0]=(ZXMsr){true,0x2a,4u<<22,0};
    zx_bind(&cpu,&state);
    cpu.mapped=mapped;cpu.size=MAP_END;cpu.service=service;cpu.io_read=read_device;cpu.io_write=write_device;
    unsigned depth=0,budget=30000000;
#ifdef ZX_PLAY
    budget=4100000000u;
#elif defined(ZX_ASSETS)
    budget=450000000;
#endif
    int rc=1;
#ifndef COLD_REF
    int main_seen=0;
#endif
    while(!cpu.fault && budget && rc>0 && !halted){
#ifdef COLD_REF
        rc=reference_step(&budget);
#else
        if(cpu.pc==0x68640 && !main_seen++)fprintf(stderr,"main %x steps %u\n",cpu.pc,steps);
        u32 tick=rd32(&cpu,0x20f814);
        if(tick>=0x80000000 && tick<=0x80000ffc)wr32(&cpu,tick,(u32)(cycles*1000/state.tsc_hz));
        history[steps++&31]=cpu.pc;
        --budget;
#ifndef ZX_EVENT_CLOCK
        cycles+=8;
#endif
        rc=m->step(&cpu,&depth,&budget);
        for(int i=1;rc<0 && i<argc;i++)rc=more[i]->step(&cpu,&depth,&budget);
#endif
        if((irq_phase || trap) && rc>=0 && !cpu.fault){
            rc=interrupt(&depth,rc);
            if(rc>0 && trap && !irq_phase && !halted)rc=interrupt(&depth,rc);
        }else if (pending.handle && rc>0 && !cpu.fault) {
            park(depth,cycles);
            active=started+1;
            u32 base=0x4000000u+(started++)*0x100000;
            u32 tls_end=base+0xff000;
            u32 esp=tls_end-0x200;
            state.thread=base;
            objects[active].addr=base;
            cpu=(CPU){.mem=ram,.size=LOW_RAM,.pc=pending.thunk,.flags=2,.x87_control=0x37f,
                       .have_segments=1,.fs_base=base+0x1000,.trace=&trace};
            zx_bind(&cpu,&state);
            cpu.mapped=mapped;cpu.size=MAP_END;cpu.service=service;cpu.io_read=read_device;cpu.io_write=write_device;
            wr32(&cpu,cpu.fs_base+4,tls_end);
            wr32(&cpu,base+0x28,tls_end-pending.tls);
            cpu.r[4]=esp;
            wr32(&cpu,esp+4,pending.entry);wr32(&cpu,esp+8,pending.context);
            fprintf(stderr,"start %x %x %x\n",cpu.pc,pending.entry,pending.context);
            pending.handle=0;depth=0;
        } else if(!cpu.fault && rc>=0 && (!rc || wait_until)){
            if(rc)park(depth,wait_until);
            wait_until=0;
            if(!schedule(&depth))break;
            rc=1;
        }
    }
    fprintf(stderr,"DMA %u %u %u %x %x %x %x\n",jumps,packets,methods,nv[0x800044/4],nv[0x800040/4],trap,halted);
    fprintf(stderr,"stop %x steps %u services %u rc %d depth %u fault %u\n",cpu.pc,steps,services,rc,depth,cpu.fault);
    for(int i=0;i<8;i++)fprintf(stderr,"%x ",(u32)cpu.r[i]);
    fprintf(stderr,"\n");
    for(int i=0;i<32;i++)fprintf(stderr,"%x ",history[(steps+i)&31]);
    fprintf(stderr,"\n");
    fprintf(stderr,"NV %u %u %x %x %x\n",nvreads,nvwrites,nv[0x1804/4],nv[0x2210/4],nv[0x400780/4]);
    fprintf(stderr,"USB %u %u %x %x %u\n",usb_reads,usb_writes,xid_read_mmio(0x18),xid_read_mmio(0xc),xid_irq());
    for (unsigned i=0;i<2;i++) {
        ZXFile *f=&state.files[i];
        fprintf(stderr,"stream %u %u\n",i,f->size);
        if(f->size<=f->capacity) fwrite(ram+f->buffer,1,f->size,stderr);
        fprintf(stderr,"\n");
    }
#ifdef ZX_VULKAN
    zxvk_close(gpu);
#endif
    EVP_MD_CTX_free(sha.state);
#ifdef COLD_REF
    FILE *out=fopen("executed.bin","wb");
    if(!out || fwrite(executed,1,sizeof executed,out)!=sizeof executed || fclose(out))return 9;
#endif
    return 0;
}
