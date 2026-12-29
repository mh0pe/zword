/* Compile against the generated PS2 replay.h. Exercise the service ABI used
 * by emitted C, including sign-extended immediate selectors and PC-based
 * CACHE decoding. No host game files or BIOS images required. */
#ifndef Z_CONSOLE_SERVICES
#define Z_CONSOLE_SERVICES 1
#endif
#include "replay.h"
#undef NDEBUG
#include <assert.h>
#include <stdio.h>

static int syscall_ee(CPU *s, i32 nr, u32 a, u32 b, u32 c, u32 d) {
    s->r[3] = ee_sx((u32)nr);
    s->r[4] = ee_sx(a);
    s->r[5] = ee_sx(b);
    s->r[6] = ee_sx(c);
    s->r[7] = ee_sx(d);
    return s->service(s, "ee.syscall", (u32)s->r[3]);
}

static void registration(CPU *s, ZEE *e) {
    s->r[28] = 0x9000;
    assert(!ze_handler(s, 0, 2, 0));
    assert(!syscall_ee(s, 0x10, 2, 0x140, 0, 8) && ee_ret(s) == 1);
    assert(!syscall_ee(s, 0x10, 2, 0x180, UINT32_MAX, 9) && ee_ret(s) == 2);
    assert(!syscall_ee(s, 0x10, 2, 0x160, 2, 10) && ee_ret(s) == 3);
    const ZEHandler *h = ze_handler(s, 0, 2, 0);
    assert(h && h->pc == 0x140 && h->gp == 0x9000 && h->arg == 8 && h->next == 3);
    h = ze_handler(s, 0, 2, h->next);
    assert(h && h->pc == 0x160 && h->next == 2);
    h = ze_handler(s, 0, 2, h->next);
    assert(h && h->pc == 0x180 && !h->next);
    assert(!ze_handler(s, 0, 3, 1) && !ze_handler(s, 1, 2, 1));
    assert(!ze_handler(s, 0, 2, UINT32_MAX) && !ze_handler(s, 2, 0, 0));
    assert(!syscall_ee(s, 0x12, 2, 0x220, 0, 23) && ee_ret(s) == 1);
    assert(ze_handler(s, 1, 2, 1)->arg == 23);
    assert(!syscall_ee(s, 0x11, 2, 3, 0, 0) && ee_ret(s) == 2);
    assert(!ze_handler(s, 0, 2, 3) && ze_handler(s, 0, 2, 1)->next == 2);
    assert(!syscall_ee(s, 0x11, 2, 3, 0, 0) && ee_ret(s) == UINT64_MAX);
    assert(!syscall_ee(s, 0x13, 2, 1, 0, 0) && ee_ret(s) == 0);
    assert(!ze_handler(s, 1, 2, 0) && ze_handler(s, 0, 2, 0)->pc == 0x140);
    assert(syscall_ee(s, 0x12, 12, 0x200, 0, 0));
    assert(syscall_ee(s, 0x10, 2, 0x201, 0, 0));
    assert(!syscall_ee(s, 0x10, 2, 0x200, 256, 0) && ee_ret(s) == UINT64_MAX);
    assert(syscall_ee(s, 0x10, 2, s->size, 0, 0) && s->fault == 1);
    s->fault = 0;
    assert(ze_handler(s, 0, 2, 0)->pc == 0x140);
    assert(!syscall_ee(s, 0x14, 2, 0, 0, 0) && ee_ret(s) == 1 && e->intc_mask == 4);
    assert(!syscall_ee(s, 0x14, 2, 0, 0, 0) && ee_ret(s) == 0);
    assert(!syscall_ee(s, 0x15, 2, 0, 0, 0) && ee_ret(s) == 1 && !e->intc_mask);
    s->ee_d_stat = 0x8001;
    assert(!syscall_ee(s, -0x1c, 5, 0, 0, 0) && s->ee_d_stat == 0x208001);
    assert(!syscall_ee(s, 0x16, 5, 0, 0, 0) && ee_ret(s) == 0);
    assert(!syscall_ee(s, -0x1d, 5, 0, 0, 0) && s->ee_d_stat == 0x8001);
    assert(syscall_ee(s, 0x17, 32, 0, 0, 0) && s->ee_d_stat == 0x8001);
}

static bool unchanged_code(const CPU *s) {
    const u8 original[] = {0x00, 0x00, 0x18, 0xbd};
    return !memcmp(s->mem + s->pc, original, sizeof(original));
}

static void caches(CPU *s, ZEE *e) {
    s->pc = 0x100;
    s->r[2] = 0xdeadbeef;
    e->tag[1][0] = 0x1060;
    e->tag[1][1] = 0x2060;
    s->r[6] = 0x40;
    wr32(s, s->pc, 0xbcd00001);
    assert(!s->service(s, "ee.cache", s->pc) && s->ee_taglo == 0x2060);
    wr32(s, s->pc, 0xbcd40001);
    assert(!s->service(s, "ee.cache", s->pc) && e->tag[1][1] == 0x2000);
    assert(e->writebacks == 1 && e->invalidations == 1 && e->tag[1][0] == 0x1060);
    wr32(s, s->pc, 0xbd180000);
    s->r[8] = 0x2040;
    assert(!s->service(s, "ee.cache", s->pc) && e->invalidations == 1);
    s->r[8] = 0x1040;
    assert(!s->service(s, "ee.cache", s->pc) && e->tag[1][0] == 0x1000);
    assert(e->writebacks == 2 && e->invalidations == 2);
    e->tag[1][0] = e->tag[63][1] = 0x1060;
    assert(!syscall_ee(s, 0x64, 0, 0, 0, 0) && ee_ret(s) == 0xdeadbeef);
    assert(e->writebacks == 4 && e->tag[1][0] == 0x1020 && e->tag[63][1] == 0x1020);
    assert(syscall_ee(s, 0x64, 3, 0, 0, 0) && e->invalidations == 2);
    e->revalidate = unchanged_code;
    assert(!syscall_ee(s, 0x64, 2, 0, 0, 0) && e->icache_invalidations == 1);
    assert(e->invalidations == 2);
    wr8(s, s->pc, 1);
    assert(syscall_ee(s, 0x64, 3, 0, 0, 0) && e->icache_invalidations == 1);
    assert(e->invalidations == 2);
    wr8(s, s->pc, 0);
    assert(!syscall_ee(s, 0x64, 3, 0, 0, 0) && e->icache_invalidations == 2);
    assert(e->invalidations == 4);
    e->tag[1][0] = 0x1060;
    s->r[6] = 0x40;
    wr32(s, s->pc, 0xbcd60000);
    assert(!s->service(s, "ee.cache", s->pc) && e->tag[1][0] == 0x1000);
    assert(e->writebacks == 4 && e->invalidations == 5);
    e->tag[1][1] = 0x2060;
    assert(!syscall_ee(s, -0x68, 1, 0, 0, 0) && e->tag[1][1] == 0x2000);
    assert(e->writebacks == 4 && e->invalidations == 6);
    assert(syscall_ee(s, 0x64, 4, 0, 0, 0));
    wr32(s, s->pc, 0);
    assert(s->service(s, "ee.cache", s->pc));
    assert(s->service(s, "ee.cache", 0));
}

static void status_reads(CPU *s, ZEE *e) {
    static const ZEVUSample samples[] = {{0x110, 0x321}, {0x110, 0xfff}, {0x110, 0x1000}};
    e->vu = samples;
    e->vu_count = 3;
    s->pc = 0x114;
    s->ee_vu_status = 123;
    s->r[9] = 456;
    ee_read_vu_status(s, 9);
    assert(s->fault == 10 && s->r[9] == 456 && !e->vu_next && s->ee_vu_status == 123);
    s->fault = 0;
    s->pc = 0x110;
    ee_read_vu_status(s, 9);
    assert(!s->fault && s->r[9] == 0x321 && e->vu_next == 1);
    ee_read_vu_status(s, 9);
    assert(!s->fault && s->r[9] == 0xfff && e->vu_next == 2);
    ee_read_vu_status(s, 9);
    assert(s->fault == 10 && s->r[9] == 0xfff && e->vu_next == 2);
    s->fault = 0;
    e->vu_count = 2;
    ee_read_vu_status(s, 9);
    assert(s->fault == 10 && e->vu_next == 2);
    s->fault = 0;
}

static void semaphores(CPU *s, ZEE *e) {
    wr32(s, 0x304, 1);
    wr32(s, 0x308, 0);
    assert(!syscall_ee(s, 0x40, 0x300, 0, 0, 0) && ee_ret(s) == 1);
    assert(syscall_ee(s, 0x44, 1, 0, 0, 0) && !e->sema[1].count);
    assert(!syscall_ee(s, -0x43, 1, 0, 0, 0) && e->sema[1].count == 1);
    assert(syscall_ee(s, 0x42, 1, 0, 0, 0) && e->sema[1].count == 1);
    assert(!syscall_ee(s, 0x44, 1, 0, 0, 0) && !e->sema[1].count);
    assert(!syscall_ee(s, 0x41, 1, 0, 0, 0) && ee_ret(s) == 1);
    assert(!syscall_ee(s, 0x42, 1, 0, 0, 0) && ee_ret(s) == UINT64_MAX);
    wr32(s, 0x308, 2);
    assert(syscall_ee(s, 0x40, 0x300, 0, 0, 0) && !e->sema[1].max);
    assert(syscall_ee(s, 0x40, s->size - 4, 0, 0, 0) && s->fault == 1);
    s->fault = 0;
}

static void sif_dma(CPU *s, ZEE *e) {
    u8 iop[64] = {0};
    u8 empty[64] = {0};
    assert(syscall_ee(s, 0x77, 0x400, 1, 0, 0));
    e->iop = iop;
    e->iop_size = sizeof(iop);
    assert(syscall_ee(s, 0x77, 0x400, UINT32_MAX, 0, 0));
    assert(syscall_ee(s, 0x76, 1, 0, 0, 0));
    wr32(s, 0x400, 0x500);
    wr32(s, 0x404, 0x20);
    wr32(s, 0x408, 16);
    wr32(s, 0x410, 0x510);
    wr32(s, 0x414, 0);
    wr32(s, 0x418, 32);
    wr32(s, 0x41c, 2); /* No IOP interrupt model. */
    for (u32 i = 0; i < 48; ++i) wr8(s, 0x500 + i, (u8)(i + 1));
    assert(syscall_ee(s, 0x77, 0x400, 2, 0, 0));
    wr32(s, 0x41c, 0);
    wr32(s, 0x414, 0xfffffff0);
    assert(syscall_ee(s, 0x77, 0x400, 2, 0, 0));
    wr32(s, 0x414, 0);
    wr32(s, 0x410, s->size - 16);
    assert(syscall_ee(s, 0x77, 0x400, 2, 0, 0) && s->fault == 1);
    s->fault = 0;
    assert(!memcmp(iop, empty, sizeof(iop)) && !e->dma_completed);
    wr32(s, 0x410, 0x510);
    assert(!syscall_ee(s, -0x77, 0x400, 2, 0, 0) && ee_ret(s) == 1);
    assert(!memcmp(iop, s->mem + 0x510, 32) && !memcmp(iop + 32, s->mem + 0x500, 16));
    assert(!syscall_ee(s, 0x76, 1, 0, 0, 0) && ee_ret(s) == UINT64_MAX);
    assert(syscall_ee(s, -0x76, 2, 0, 0, 0));
    assert(!syscall_ee(s, 0x77, 0x400, 1, 0, 0) && ee_ret(s) == 2);
    assert(!syscall_ee(s, -0x76, 2, 0, 0, 0) && ee_ret(s) == UINT64_MAX);
    e->iop = NULL;
    e->iop_size = 0;
}

int main(void) {
    u8 ram[65536] = {0};
    CPU s = {.mem = ram, .size = sizeof(ram)};
    ZEE e = {0};
    ze_bind(&s, &e);
    assert(!rd32(&s,0x10000800u) && s.fault==1);
    s.fault=0;
    e.timer2_valid=true; e.timer2=0x8123;
    assert(rd32(&s,0x10000800u)==0x8123 && !s.fault);
    assert(!rd32(&s,0x10000810u) && s.fault==1);
    s.fault=0;
    assert(!rd16(&s,0x10000800u) && s.fault==1);
    s.fault=0;
    assert(ze_supports(0x64) && ze_supports(-0x43) && !ze_supports(0x43));
    assert(!ze_supports(0x74) && syscall_ee(&s, 0x74, 0, 0, 0, 0));
    assert(s.service(&s, "ee.unknown", 0));
    assert(!ze_io_write(&s,0x10000800u,4,0));
    assert(ze_supports(0x78) && syscall_ee(&s,0x78,0,0,0,0));
    e.register_io=true;
    e.timer1_mode=0xc00;
    wr32(&s,0x10000800u,0x10024);
    wr32(&s,0x10000810u,0x682);
    wr32(&s,0x10000820u,0x13579);
    assert(!s.fault && rd32(&s,0x10000800u)==0x24);
    assert(rd32(&s,0x10000810u)==0xa82 && rd32(&s,0x10000820u)==0x3579);
    assert(!ze_io_write(&s,0x10000810u,4,0x1000) && e.timer1_mode==0xa82);
    assert(!ze_io_write(&s,0x10000800u,2,2) && e.timer2==0x24);
    s.ee_d_stat=0x218021;
    wr32(&s,0x1000e010u,0x200020);
    assert(!s.fault && rd32(&s,0x1000e010u)==0x18001);
    assert(!ze_io_write(&s,0x1000e010u,4,0x80000000) && s.ee_d_stat==0x18001);
    assert(syscall_ee(&s,0x78,0,0,0,0));
    e.iop=ram+32768; e.iop_size=16384;
    assert(rd32(&s,0x1000c000u)==0 && !syscall_ee(&s,0x78,0,0,0,0));
    assert(rd32(&s,0x1000c000u)==0x104u && !s.fault);
    assert(syscall_ee(&s,-0x78,0,0,0,0));
    e.iop=NULL; e.iop_size=0; e.register_io=false; s.ee_d_stat=0;
    registration(&s, &e);
    caches(&s, &e);
    status_reads(&s, &e);
    semaphores(&s, &e);
    sif_dma(&s, &e);
    assert(!syscall_ee(&s, 0x7f, 0, 0, 0, 0) && ee_ret(&s) == sizeof(ram));
    assert(syscall_ee(&s, 0x3e, 0, 0, 0, 0));
    assert(syscall_ee(&s, 0x3d, 0x1000, UINT32_MAX, 0, 0));
    wr64(&s, 0x200, UINT64_MAX);
    s.r[8] = 0x110;
    assert(!syscall_ee(&s, 0x3c, 0x1234, UINT32_MAX, 0x2000, 0x200));
    assert(!rd64(&s, 0x200) && ee_ret(&s) == 0xed60);
    assert(e.stack_base == 0xd000 && e.gp == 0x1234 && e.root == 0x110);
    assert(!syscall_ee(&s, 0x3d, 0x1000, UINT32_MAX, 0, 0) && ee_ret(&s) == 0xd000);
    assert(syscall_ee(&s, 0x3d, 0xfffffff0, 0x40, 0, 0));
    assert(!syscall_ee(&s, 0x3e, 0, 0, 0, 0) && ee_ret(&s) == 0xd000);
    assert(syscall_ee(&s, 0x32, 0, 0, 0, 0));
    e.wake_count = 1;
    assert(!syscall_ee(&s, 0x32, 0, 0, 0, 0) && !e.wake_count && ee_ret(&s) == 1);
    assert(syscall_ee(&s, 0x4b, 0x200, 0, 0, 0));
    wr32(&s, 0x204, 0xf123abcd);
    assert(!syscall_ee(&s, 0x4a, 0x204, 0, 0, 0));
    assert(!syscall_ee(&s, 0x4b, 0x200, 0, 0, 0) && rd32(&s, 0x200) == 0xf123abcd);
    assert(syscall_ee(&s, 0x7a, 0x80000002, 0, 0, 0));
    assert(!syscall_ee(&s, 0x79, 0x80000002, 0xffff0000, 0, 0) && !ee_ret(&s));
    assert(!syscall_ee(&s, 0x7a, 0x80000002, 0, 0, 0) && ee_ret(&s) == ee_sx(0xffff0000));
    assert(syscall_ee(&s, 0x79, 1, 2, 0, 0));
    assert(!syscall_ee(&s, 0x23, 0, 0, 0, 0) && s.fault == 16 && !e.thread);
    s.fault = 0;
    assert(!syscall_ee(&s, 4, 42, 0, 0, 0) && s.fault == 15 && e.exit_status == 42);
    puts("PS2 services passed");
    return 0;
}
