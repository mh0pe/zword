/* A ready codec link and two stopped bus-master channels. No sample DMA. */
static struct {
    u32 descriptor;
    u8 control, last;
} audio[2];
static int ac97(u32 addr,u32 size,u64 *v,bool write) {
    if (!write && size==4 && addr==0xfec0012cu) { *v=2; return 1; }
    if (!write && size==4 && addr==0xfec00130u) { *v=0x100; return 1; }
    if (write && size==4 && addr==0xfec00100u && *v==0) return 1;
    for(int i=0;i<2;i++){
        const u32 base=i?0xfec00170u:0xfec00110u;
        if(addr==base+5 && size==1){
            if(!write)*v=audio[i].last;
            else if(*v<32)audio[i].last=*v;
            else return 0;
            return 1;
        }
        if(addr==base+11 && size==1) {
            if(!write)*v=audio[i].control;
            else if(*v&~0x1fu)return 0;
            else audio[i].control=(*v&2)?0:(u8)*v;
            return 1;
        }
        if(write && addr==base+6 && size==1 && *v==255)return 1;
        if(write && addr==base && size==4 && *v==(i?0x275d68:0x275e68)) {
            audio[i].descriptor=*v;
            return 1;
        }
    }
    return 0;
}
