/* Test-only immutable files supplied by the caller. */
static const char *const assets[]={
    "gui\\neverputt-modern-256.png","gui\\cursor.png","png\\part.png",
    "png\\shadow.png","icon\\neverball.png","ttf\\DejaVuSans-Bold.ttf"
};
static int read_assets(void){
    u32 off=0x6100000;
    for(unsigned i=0;i<sizeof assets/sizeof *assets;i++){
        u32 len;
        if(fread(&len,4,1,stdin)!=1 || len>1048576)return 0;
        if(!len)continue;
        u32 path=0x6001000+256*i;
        int n=snprintf((char *)ram+path,256,"\\Device\\CdRom0\\Neverball\\%s",assets[i]);
        if(n<=0 || n>=256 || fread(ram+off,1,len,stdin)!=len)return 0;
        state.files[5+i]=(ZXFile){.path=path,.length=n,.buffer=off,.size=len,.capacity=len};
        off+=len;
    }
    return 1;
}
