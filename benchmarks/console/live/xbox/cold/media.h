/* A single read-only configuration file, no access to the host filesystem. */
#define XB_DATA_DIR 0x102
static const char data_path[]="D:\\Neverball";
static const char cfg_name[]="neverballrc";

static int data_dir(CPU *s,ZXbox *x,u32 id,u32 *a,u32 addr,u32 len) {
    const char *dirs[]={"D:\\Neverball\\Replays","D:\\Neverball\\Scores",
                        "D:\\Neverball\\Screenshots","D:\\Neverball\\Downloads"};
    for(size_t i=0;i<4;i++){
        if(len!=strlen(dirs[i]) || memcmp(s->mem+addr,dirs[i],len))continue;
        if(id==190 && a[7]==2 && a[8]==0x21 && zx_out(s,a[3],8))
            return zx_io(s,a[3],0xc0000035,4);
        if(id==210 && zx_out(s,a[1],52)){
            memset(s->mem+a[1],0,52);
            wr32(s,a[1]+48,0x10);
            return zx_status(s,0);
        }
        if(id==202 && a[5]==0x21 && zx_out(s,a[0],4) && zx_out(s,a[3],8)){
            u32 h=zx_new_handle(x,(ZXHandle){.kind=XB_DATA_DIR,.owner=i+1});
            if(!h)return 1;
            wr32(s,a[0],h);
            return zx_io(s,a[3],0,1);
        }
        return 1;
    }
    size_t n=sizeof data_path-1;
    if(!((len==n || (len==n+1 && s->mem[addr+n]=='\\')) &&
            !memcmp(s->mem+addr,data_path,n)))return -1;
    if(id==210){
        if(!zx_out(s,a[1],52))return 1;
        memset(s->mem+a[1],0,52);wr32(s,a[1]+48,0x10);
        return zx_status(s,0);
    }
    if(!zx_out(s,a[0],4) || !zx_out(s,a[3],8))return 1;
    if(id==190 && a[8]&0x40)return zx_io(s,a[3],0xc00000ba,0);
    if(id!=202 || a[1]!=0x100001 || a[5]!=0x21)return 1;
    u32 h=zx_new_handle(x,(ZXHandle){.kind=XB_DATA_DIR});
    if(!h)return 1;
    wr32(s,a[0],h);
    return zx_io(s,a[3],0,1);
}

static int query_dir(CPU *s,ZXbox *x,u32 sp) {
    if(!zx_ptr(s,sp,44))return 1;
    u32 a[10];
    for(unsigned i=0;i<10;i++)a[i]=rd32(s,sp+4+4*i);
    ZXHandle *h=zx_handle(x,a[0]);
    u32 buf=a[5],n=sizeof cfg_name-1,pattern=a[8];
    if(!h || h->kind!=XB_DATA_DIR || a[1] || a[2] || a[3] ||
        !zx_out(s,a[4],8) || a[6]<64+n || !zx_out(s,buf,a[6]) || a[7]!=1)return 1;
    if(pattern){
        if(!zx_ptr(s,pattern,8))return 1;
        u32 p=rd32(s,pattern+4),k=rd16(s,pattern);
        if(k && (!zx_ptr(s,p,k) || k!=1 || rd8(s,p)!='*'))return 1;
    }
    if(a[9])h->position=0;
    s->r[4]=sp+44;
    if(h->owner || h->position)return zx_io(s,a[4],0x80000006,0);
    h->position=1;
    memset(s->mem+buf,0,64+n);
    wr64(s,buf+40,x->files[2].size);
    wr64(s,buf+48,x->files[2].size);
    wr32(s,buf+56,1);wr32(s,buf+60,n);
    memcpy(s->mem+buf+64,cfg_name,n);
    return zx_io(s,a[4],0,64+n);
}
