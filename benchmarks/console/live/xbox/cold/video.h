/* NXDK 14d5ee97 pbkit startup only. The register file ends where a GPU
 * would need to execute rendering commands. Never synthesize a frame. */
#define NV_BASE 0xfd000000u
#define NV_END  0xfd801000u
static u32 nv[0x801000/4], nvreads, nvwrites, shutdown_record;
static void nv_reset(void){
    nv[0x680500/4]=0x11c01;
    nv[0x100200/4]=3;
    nv[0x3214/4]=nv[0x2400/4]=0x10;
}
static u32 jumps, packets, methods, values[8][2048], trap, halted;
static u32 gpu_word(u32 addr){
    u32 x;
    memcpy(&x,ram+addr,4);
    return x;
}
static int method(u32 ch,u32 op,u32 data){
    if(ch>=8 || op>=8192 || (op&3))return 0;
    if(op && !values[ch][0])return 0;
    if(!op && data!=13 && data!=14 && data!=16 && data!=17)return 0;
    if (values[ch][0]==13){
        if(op==0x1d8c)nv[0x401a88/4]=data;
        if(op==0x1d90)nv[0x40186c/4]=data;
        if(op==0x100 && data){
            nv[0x400704/4]=op|(ch<<13);
            nv[0x400708/4]=data;
            nv[0x400108/4]=1;
            nv[0x400100/4]|=0x100000;
            nv[0x100/4]|=0x1000;
            trap=data;
            fprintf(stderr,"trap %x %x %x\n",data,nv[0x401a88/4],nv[0x40186c/4]);
        }
        if((op==0x17fc && data) || op==0x1d94 || op==0x1810 ||
            op==0x1818 || op==0x1800 || op==0x1808) {
            fprintf(stderr,"needs-renderer %x %x\n",op,data);
            halted=op;
            return 0;
        }
    }
    values[ch][op/4]=data;
    methods++;
    return 1;
}

static int consume(u32 from, u32 to){
    if ((from|to)&3 || from>=0x4000000 || to>=0x4000000)return 0;
    for(unsigned i=0;i<100000 && from!=to;++i) {
        u32 w=gpu_word(from);
        if ((w&3)==1 || (w&0xe0000003)==0x20000000){
            u32 dst=(w&3)==1 ? w&~3u : w&0x1ffffffc;
            if(dst>=0x4000000||dst==from)return 0;
            fprintf(stderr,"jump %x %x %x\n",from,w,dst);
            jumps++;from=dst;
        }else{
            if (w&0xa0030003u)return 0;
            u32 count=(w>>18)&0x7ff, sub=(w>>13)&7, op=w&0x1ffc, step=(w&0x40000000)?0:4;
            if(!count || (count+1)*4>0x4000000-from || (to>from && (count+1)*4>to-from))return 0;
            fprintf(stderr,"packet %x %x %x",from,w,sub);
            for(u32 k=0;k<count;k++)fprintf(stderr," %x",gpu_word(from+4+k*4));
            fprintf(stderr,"\n");
            for(u32 k=0;k<count;k++,op+=step){
                if (!method(sub,op,gpu_word(from+4+k*4)))return halted!=0;
                if (trap && k+1!=count)return 0;
            }
            packets++;
            from+=4*(count+1);
        }
        nv[0x800044/4]=from;
        if(trap)return 1;
    }
    return from==to;
}
static int nv_access(u32 a,u32 n,u64 *value,bool write){
    if(a<NV_BASE || (n!=4 && n!=1) || a>NV_END-n || (a&(n-1)))return 0;
    u32 off=a-NV_BASE, *reg=&nv[off/4];
    if(!write){
        nvreads++;
        *value=n==1?(*reg>>(8*(off&3)))&255:*reg;
        return 1;
    }
    nvwrites++;
    if(n==1){
        u32 shift=8*(off&3);
        *reg=(*reg&~(255u<<shift))|(((u32)*value&255)<<shift);
        return 1;
    }
    switch(off){
    case 0x100: case 0x2100: case 0x600100: case 0x9100:
        *reg&=~(u32)*value;break;
    case 0x400100:
        *reg&=~(u32)*value;
        if(!*reg)nv[0x100/4]&=~0x1000u;
        break;
    case 0x100410:
        atomic_thread_fence(memory_order_seq_cst);
        *reg=(u32)*value&~0x10000u;break;
    case 0x800040:
        fprintf(stderr,"PUT %x %x\n",*reg,(u32)*value);
        *reg=(u32)*value;
        return consume(nv[0x800044/4],*reg);
    default:*reg=(u32)*value;
    }
    return 1;
}
