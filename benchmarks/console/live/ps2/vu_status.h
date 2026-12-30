// A CTC2 zero clears sticky flags. For a straight-line chain of VSUBs
// followed by the VU pipeline drain, all operands remain live at CFC2
// provided no source overlaps any destination. Reject any other
// sequence instead of returning the prior block's status.
static int vector_status(CPU* s, u32 image_first, u32 image_end) {
    if(s->pc>=image_end || s->pc<image_first+20)return 1;
    u32 op=rd32(s,s->pc);
    if((op&0xffe0ffff)!=0x48408000)return 1;
    u32 begin=s->pc;
    unsigned drain=0;
    while(begin>=image_first+4 && rd32(s,begin-4)==0x4a0002ff){
        begin-=4; ++drain;
    }
    if(drain<4)return 1;
    u32 tail=begin;
    while(begin>=image_first+4 && (rd32(s,begin-4)&0xfe00003fu)==0x4a00002cu)
        begin-=4;
    if(begin==tail || begin<image_first+4 || rd32(s,begin-4)!=0x48c08000)return 1;
    u32 reads=0,writes=0,sticky=0,current=0;
    for(u32 pc=begin;pc<tail;pc+=4){
        op=rd32(s,pc);
        unsigned a=(op>>11)&31,b=(op>>16)&31,d=(op>>6)&31;
        reads|=(1u<<a)|(1u<<b);
        if(d)writes|=1u<<d;
        if(reads & writes)return 1;
        current=0;
        for(unsigned i=0;i<4;++i){
            if(!(op&(1u<<(24-i))))continue;
            u32 bits=ee_asu(ee_v(s,a,i)-ee_v(s,b,i));
            if((bits&0x7f800000u)==0x7f800000u)return 1;
            if((bits&0x7fffffffu)==0)current|=1;
            if(bits&0x80000000u)current|=2;
        }
        sticky|=current;
    }
    if(s->fault)return 1;
    s->ee_vu_status=current|(sticky<<6);
    return 0;
}
