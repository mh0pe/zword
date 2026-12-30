#include "zxvk.h"
#include "frame.inc"
#include "gpu/vk_loader.hpp"
#include <memory>
#include <cstdio>
#include <cstdlib>
namespace {
#include "cap.inc"
}
using namespace systems::xbox;
struct zxvk{
    Vk vk;
    Nv2aState n;
    Nv2aVkRenderer r;
    uint64_t notifications=0;
    bool trace=false;
    bool level=false, initialized=false;
    ~zxvk() {
        if (vk.device) {
            vkDeviceWaitIdle(vk.device);
            if (initialized) r.destroy();
            destroy_target(vk);
            vkDestroyFence(vk.device,vk.fence,nullptr);
            vkDestroyCommandPool(vk.device,vk.pool,nullptr);
            vkDestroyRenderPass(vk.device,vk.pass,nullptr);
            vkDestroyDevice(vk.device,nullptr);
        }
        if(vk.instance) vkDestroyInstance(vk.instance,nullptr);
    }
};
zxvk *zxvk_open(void *ram, uint32_t bytes, uint32_t base) try {
    if(!ram || (uintptr_t(ram)&3) || (bytes!=64u<<20 && bytes!=128u<<20)
        || (base&4095) || base>bytes-Nv2aState::PRAMIN_SIZE) return nullptr;
    auto d=std::make_unique<zxvk>();
    auto &n=d->n; auto &r=d->r; auto &v=d->vk;
    n.ram_bytes=bytes; n.pramin_ram=static_cast<uint8_t*>(ram);
    n.pramin_ram_base=base; n.pramin_ram_size=n.PRAMIN_SIZE;
    n.irq_user=d.get(); n.irq_callback=[](void*u,bool l){static_cast<zxvk*>(u)->level=l;};
    const char *trace=std::getenv("ZXVK_TRACE_TRAPS");
    d->trace=trace && *trace=='1';
    n.gpu_pusher=true;
    r.cpu_puller=false; r.gpu_cost=false;
    r.set_present_params(present_params_for(PresentPreset::Raw));
    if(!init_vulkan(v,"") || !r.init(v.device,v.physical,v.queue,v.family,v.pass,v.caps))return nullptr;
    d->initialized=true;
    if(!r.attach_guest_ram(n.pramin_ram,bytes))return nullptr;
    n.pusher_sync_user=d.get();
    n.pusher_sync=[](void*u){auto*d=static_cast<zxvk*>(u);run_gpu_pusher(d->r,d->n);};
    n.rdi_user=&r;
    n.rdi_const_read=[](void*u,uint32_t i){return static_cast<Nv2aVkRenderer*>(u)->vsh_const_read(i);};
    n.rdi_const_write=[](void*u,uint32_t i,uint32_t x){static_cast<Nv2aVkRenderer*>(u)->vsh_const_write(i,x);};
    return d.release();
} catch(...) {return nullptr;}
void zxvk_close(zxvk *d){delete d;}
static bool valid(uint32_t a,unsigned w){
    return (w==4||w==2||w==1)&&!(a&(w-1))&&a>=0xfd000000&&a<0xfe000000;
}
int zxvk_read(zxvk *d,uint32_t a,unsigned w,uint32_t*v) try {
    if(!d||!v||!valid(a,w))return 0;
    *v=nv2a_read(a,w,&d->n); return 1;
} catch(...) {return 0;}
int zxvk_write(zxvk *d,uint32_t a,unsigned w,uint32_t v) try {
    if(!d||!valid(a,w))return 0;
    // W1C can resume CACHE1 and raise another notification while the guest
    // DPC is still active. Observe the acknowledged one before it is replaced.
    auto& pg=d->n.pgraph_regs;
    if(a==0xfd400100 && w==4 && (v&pg[pgraph_ctl::INTR/4]&pgraph_ctl::INTR_ERROR)
       && pg[pgraph_ctl::NSOURCE/4]==1 && d->n.pgraph_trap_pending){
        ++d->notifications;
        if(d->trace)std::fprintf(stderr,"zxvk-ack %x %x %x\n",
                pg[pgraph_ctl::TRAPPED_DATA_LOW/4],pg[0x1a88/4],pg[0x186c/4]);
    }
    nv2a_write(a,v,w,&d->n); return 1;
} catch(...) {return 0;}
int zxvk_sync(zxvk*d) try {
    if(!d) return -1;
    run_gpu_pusher(d->r,d->n);
    if(d->n.pusher_error()||vkDeviceWaitIdle(d->vk.device)!=VK_SUCCESS)return -1;
    return d->n.pgraph_trap_pending?1:0;
} catch(...) {return -1;}
uint64_t zxvk_notifications(const zxvk*d){return d?d->notifications:0;}
int zxvk_irq3(const zxvk*d){return d&&d->level;}
void zxvk_tick(zxvk*d,uint32_t ticks){if(d)while(ticks--)d->n.tick_timer();}
int zxvk_av(zxvk*d,uint32_t mode,uint32_t fmt,uint32_t pitch){
    if(!d||(pitch&3)||pitch>4096*4)return 0;
    d->n.av_mode=mode;d->n.av_format=fmt;d->n.av_pitch=pitch;
    return 1;
}
int zxvk_rgba(zxvk*d,uint32_t w,uint32_t h,void*out,uint32_t cap) try{
    if(!out||!w||!h||w>4096||h>4096||w*h*4>cap||zxvk_sync(d)<0)return 0;
    update_display(d->r,d->n);
    std::vector<uint8_t> rgba;
    if(!capture_scanout(d->vk,d->r,w,h,rgba))return 0;
    memcpy(out,rgba.data(),rgba.size());return 1;
} catch(...) {return 0;}
