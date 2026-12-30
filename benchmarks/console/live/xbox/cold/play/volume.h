/* A packed, read-only namespace. File contents never come from a guest path.
 * Reuse an inactive descriptor when the sixteen kernel file slots are full. */
#include <strings.h>
struct MediaEntry { u32 path,len,buffer,size; };
static struct MediaEntry media[1024];
static u32 media_count;

static int read_assets(void) {
    /* Session-local replay file. No guest file names reach the host OS. */
    static const char replay[]="\\Device\\CdRom0\\Neverball\\Replays\\Last.nbr";
    memcpy(ram+0x2800500,replay,sizeof replay-1);
    state.files[5]=(ZXFile){.path=0x2800500,.length=sizeof replay-1,
                          .buffer=0x5300000,.capacity=0x400000,.writable=true};
    u32 off=0x6100000;
    static const char prefix[]="\\Device\\CdRom0\\Neverball\\";
    if(fread(&media_count,4,1,stdin)!=1 || media_count>1024)return 0;
    for(unsigned i=0;i<media_count;i++){
        u32 n,len,path=0x6001000+512*i;
        if(fread(&n,4,1,stdin)!=1 || !n || n>448 ||
           fread(&len,4,1,stdin)!=1 || len>LOW_RAM-off)return 0;
        memcpy(ram+path,prefix,sizeof prefix-1);
        if(fread(ram+path+sizeof prefix-1,1,n,stdin)!=n ||
           fread(ram+off,1,len,stdin)!=len)return 0;
        media[i]=(struct MediaEntry){path,n+sizeof prefix-1,off,len};
        off+=len;
    }
    return 1;
}

static void mount_file(CPU *s,u32 addr,u32 len) {
    if(len<3 || memcmp(s->mem+addr,"D:\\",3))return;
    for(u32 i=0;i<media_count;i++){
        struct MediaEntry f=media[i];
        if(f.len!=len+12 || strncasecmp((char*)ram+f.path+14,(char*)ram+addr+2,len-2))continue;
        for(unsigned j=6;j<16;j++){
            unsigned busy=0;
            for(unsigned k=0;k<sizeof state.handles/sizeof state.handles[0];k++)
                busy|=state.handles[k].kind==ZX_FILE && state.handles[k].file==j;
            if(busy)continue;
            state.files[j]=(ZXFile){.path=f.path,.length=f.len,.buffer=f.buffer,
                                    .size=f.size,.capacity=f.size};
            return;
        }
        fprintf(stderr,"no free file slot\n");
        exit(19);
    }
}
