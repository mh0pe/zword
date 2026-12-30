/* One PFIFO channel and one outstanding deferred callback. The guest owns
 * the vector, the routine, the context and acknowledgment. No nested IRQs. */
static u32 irq_phase, prior_thread, prior_depth, prior_irql, queued, handled;
static CPU suspended;
static int queue_dpc(CPU *s){
    u32 sp=s->r[4];
    if(irq_phase!=1 || !zx_ptr(s,sp,16))return 1;
    u32 p=rd32(s,sp+4);
    if(!zx_out(s,p,28) || rd16(s,p)!=0x13 ||
       !zx_isr(s,&state,rd32(s,p+12)) || (queued && queued!=p))return 1;
    s->r[4]=sp+16;
    if(queued || rd8(s,p+2))return zx_status(s,0);
    queued=p;
    wr8(s,p+2,1);wr32(s,p+20,rd32(s,sp+8));wr32(s,p+24,rd32(s,sp+12));
    return zx_status(s,1);
}
static void irq_start(unsigned *depth,u32 pc,u32 n,u32 *args){
    cpu=suspended;
    cpu.pc=pc;
    cpu.r[4]=0x6000000-4*(n+1);
    wr32(&cpu,cpu.r[4],0);
    for(unsigned i=0;i<n;i++)wr32(&cpu,cpu.r[4]+4+4*i,args[i]);
    *depth=0;
    fprintf(stderr,"irq %u %x %x %x\n",irq_phase,pc,args[0],args[1]);
}
#ifdef ZX_PLAY
#include "play/input.h"
#endif
static int interrupt(unsigned *depth,int ret){
    if(!irq_phase){
        ZXInterrupt b;
        if(!trap || !nv[0x140/4] || !(nv[0x100/4]&0x1001000) ||
           !zx_interrupt_target(&cpu,state.irq[3].vector,&b) || b.bus!=3 ||
           state.irql>=b.irql)return -1;
        suspended=cpu;prior_thread=active;prior_depth=*depth;prior_irql=state.irql;
        state.irql=b.irql;
        active=17;
        irq_phase=1;
        irq_start(depth,b.routine,2,(u32[]){b.object,b.context});
    }else if(ret==0){
#ifdef ZX_PLAY
        if(irq_phase==3){
            fprintf(stderr,"queued %u %x\n",frames,(u32)cpu.r[0]);
            if(cpu.r[0]!=1)return -1;
            cpu=suspended;active=prior_thread;*depth=prior_depth;irq_phase=0;
            return 1;
        }
#endif
        if(irq_phase==1){
            if(!queued || !(cpu.r[0]&255) || !rd8(&cpu,queued+2))return -1;
            u32 p=queued;
            queued=0;
            state.irql=2;
            wr8(&cpu,p+2,0);
            irq_phase=2;
            irq_start(depth,rd32(&cpu,p+12),4,(u32[]){p,rd32(&cpu,p+16),rd32(&cpu,p+20),rd32(&cpu,p+24)});
        }else{
            if(nv[0x400100/4]&0x100000 || !nv[0x140/4])return -1;
            cpu=suspended;active=prior_thread;*depth=prior_depth;state.irql=prior_irql;
#ifdef ZX_VULKAN
            if(wait_vblank)return -1;
#ifdef ZX_PLAY
            int captured=pulsed;
#endif
            if(pulsed){
                cpu.r[0]=0;
                pulsed=false;
                if(!capture())return -1;
            }
#endif
            irq_phase=0;handled++;trap=0;
            if(!consume(nv[0x800044/4],nv[0x800040/4]))return -1;
#ifdef ZX_PLAY
            if(captured && !trap)return keyboard(depth);
#endif
        }
    }
    return 1;
}
