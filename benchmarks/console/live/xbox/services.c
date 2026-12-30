/* Exercise actual imports with opt-in devices. */
#define Z_CONSOLE_SERVICES 1
#include "replay.h"
#include <openssl/evp.h>
#include <stdio.h>
enum { SP=0x1fff000, P=0x1000000, Q=P+0x400, H=P+0x2000 };
typedef struct { u32 load,load_end,site,resume,slot,token,reg,pop; } Probe;
#define CHECK(c) do { if (!(c)) {fprintf(stderr,"site %x line %u: %s\n",p->site,__LINE__,#c); return __LINE__;} } while (0)
static int init(void *ctx) { return !EVP_DigestInit_ex(ctx,EVP_sha1(),NULL); }
static int update(void *ctx,const u8 *buf,u32 size) { return !EVP_DigestUpdate(ctx,buf,size); }
static int finish(void *ctx,u8 *out) { return !EVP_DigestFinal_ex(ctx,out,NULL); }

static int test(u8 *ram,u32 len,const Probe *p,const char *name,EVP_MD_CTX *md) {
    CPU state={.mem=ram,.size=len,.pc=p->load}, *s=&state;
    const ZXStatistics stats={16384,8192,65536,131072,7,16,8,500};
    ZXDrives drives={0};
    ZXDisplay display={0};
    ZXDebug debug={0};
    ZXSha sha={md,init,update,finish,0};
    ZXbox x={.counter=0x100000001ULL,.counter_hz=1000000,.time_100ns=300,
             .heap_base=H,.heap_physical=0x100000,.heap_bytes=0x10000,
             .display=&display,.debug=&debug,.sha=&sha,.statistics=&stats,.drives=&drives,.link_type=1};
    zx_bind(s,&x);
    const ZModule *z=zmodule();
    CHECK(z && z->abi==1 && z->cpu_size==sizeof(CPU) && z->step && md);
    const ZXSignature *sig=zx_lookup(name);
    CHECK(sig && sig->code==(p->token&0xffff) && sig->cleanup==p->pop);
    CHECK(p->reg<8 && p->reg!=4 && p->pop<=24 && len>SP+32);
    memset(ram+P,0,0x1000);
    memset(ram+SP-4,0,36);
    s->r[4]=SP;
    u32 a[6]={0};
    switch(sig->code) {
    case 3: a[0]=0xfd000000; a[2]=1; a[3]=0x12; a[4]=2560; a[5]=0x100000; break;
    case 8: a[0]=0x203473; a[1]=P; memcpy(ram+P,"guest %s",9); break;
    case 99: a[2]=P; wr64(s,P,0ULL-40); break;
    case 126: case 127: break;
    case 166: a[0]=5000; a[2]=UINT32_MAX; a[3]=0x1000; a[4]=4; break;
    case 173:
        CHECK(!zx_kernel(s,&x,165,(u32[]){4096}) && s->r[0]==H);
        a[0]=H+64; break;
    case 181: a[0]=P; wr32(s,P,36); break;
    case 205: case 234:
        CHECK(!zx_kernel(s,&x,189,(u32[]){P,0,1,1}));
        a[0]=rd32(s,P);
        if(sig->code==205) a[1]=Q;
        break;
    case 208:
        drives.slot[4].length=2;
        wr32(s,P,0xfffffffd); wr32(s,P+8,0x40);
        CHECK(!zx_kernel(s,&x,201,(u32[]){P+16,P}));
        a[0]=rd32(s,P+16); a[1]=Q; a[2]=16; a[3]=1; a[4]=P+24;
        break;
    case 289: a[0]=P; a[1]=Q; memcpy(ram+Q,"E:",3); break;
    case 336:
        CHECK(!zx_kernel(s,&x,335,(u32[]){P,0,0}));
        a[0]=P; a[1]=Q; a[2]=p->site==0x1dd358?256:p->site==0x1dd3e6?4:8;
        for (u32 i=0;i<a[2];i++) ram[Q+i]=(u8)i;
        break;
    default: return __LINE__;
    }
    for(u32 i=0;i<6;i++) wr32(s,SP+4*i,a[i]);
    unsigned depth=1;
    u32 budget=8;
    CHECK(!s->fault && rd32(s,p->slot)==p->token);
    CHECK(z->step(s,&depth,&budget)==1 && !s->fault && s->pc==p->load_end);
    CHECK(s->r[p->reg]==p->token && depth==1 && s->r[4]==SP);
    s->pc=p->site;
    CHECK(z->step(s,&depth,&budget)==1 && !s->fault && depth==1);
    CHECK(s->pc==p->resume && rd32(s,SP-4)==p->resume && s->r[4]==SP+p->pop);
    switch(sig->code) {
    case 3: CHECK(!s->r[0] && display.changes==1 && display.framebuffer==a[5] && display.pitch==a[4]); break;
    case 8: CHECK(!s->r[0] && !strcmp(debug.text,"guest %s") && rd32(s,SP)==a[0]); break;
    case 99: CHECK(x.time_100ns==340 && !s->r[0]); break;
    case 126: CHECK(s->r[0]==1 && s->r[2]==1); break;
    case 127: CHECK(s->r[0]==1000000 && !s->r[2]); break;
    case 166: CHECK(s->r[0]==H && x.blocks[0].size==8192); break;
    case 173: CHECK(s->r[0]==0x100040); break;
    case 181: CHECK(!s->r[0] && rd32(s,P+8)==8192 && rd32(s,P+32)==500); break;
    case 205: case 234:
        CHECK(!s->r[0] && !x.handles[0].count && rd32(s,Q)==(sig->code==205)); break;
    case 208: CHECK(!s->r[0] && rd32(s,P+24)==5 && rd16(s,Q)==2 && rd16(s,Q+12)==0x3a45); break;
    case 289: CHECK(rd16(s,P)==2 && rd16(s,P+2)==3 && rd32(s,P+4)==Q); break;
    case 336: {
        unsigned char expected[EVP_MAX_MD_SIZE];
        unsigned size=0;
        CHECK(EVP_Digest(ram+Q,a[2],expected,&size,EVP_sha1(),NULL) && size==20);
        CHECK(!zx_kernel(s,&x,337,(u32[]){P,Q+256,0}) && !memcmp(expected,ram+Q+256,size));
        break;
    }
    }
    CHECK(!s->fault);
    return 0;
}

int check_import(u8 *ram,u32 len,const Probe *p,const char *name) {
    EVP_MD_CTX *md=EVP_MD_CTX_new();
    int result=test(ram,len,p,name,md);
    EVP_MD_CTX_free(md);
    return result;
}
