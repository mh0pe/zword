/* Opt-in EE replay. Bind one zeroed ZEE per CPU. This profile runs one
 * thread, with an empty startup argv, coherent direct-mapped RAM and no
 * asynchronous events. Guest addresses are never host function pointers.
 * See ps2dev/ps2sdk ee/kernel/include/{kernel.h,syscallnr.h,sifdma.h},
 * the EE Core Instruction Set Manual (CACHE), and the syscall behavior
 * in jpd002/Play- Source/ee/PS2OS.cpp. */
#include <stdatomic.h>

typedef struct { u32 pc, gp, arg, next, line; } ZEHandler;
typedef struct { u32 pc, value; } ZEVUSample;
typedef struct {
    /* Handler IDs start at 1, in separate INTC and DMAC namespaces. */
    ZEHandler handlers[2][128];
    u32 head[2][16], intc_mask;
    struct { u32 count, max; } sema[256];
    u32 thread, stack_base, stack_size, gp, root, wake_count, exit_status;
    /* Optional frozen T1_COUNT (historical field name timer2, second timer). */
    bool timer2_valid;
    u16 timer2;
    /* Opt-in timer programming and synchronous idle SIF0 register model. */
    bool register_io, sif0_listening;
    u16 timer1_mode, timer1_compare;
    u32 heap_end, osd, sif[3], sif_valid;
    bool heap_valid, osd_valid;

    /* Optional synchronous SIF DMA. Supply a separate IOP RAM image, with
     * no aliases into EE memory. Only raw memory transfers are accepted.
     * IDs are local opaque handles for completed transfers in this replay. */
    u8 *iop;
    u32 iop_size, dma_completed;

    /* All stores already reach RAM. Cache tags start cold, or can be
     * seeded by a caller with a coherent snapshot. No automatic fills.
     * Instruction invalidation requires an explicit whole-code guard.
     * Return true only if generated code still matches guest memory. */
    u32 tag[64][2], writebacks, invalidations, icache_invalidations;
    bool (*revalidate)(const CPU *);
    const ZEVUSample *vu;
    size_t vu_count, vu_next;
} ZEE;

static inline int ze_return(CPU *s, u32 value) {
    s->r[2] = ee_sx(value);
    return 0;
}

static inline bool ze_line(u32 dmac, u32 line) {
    return dmac == 0 ? line < 15 :
           dmac == 1 && (line < 10 || (line >= 13 && line < 16));
}

/* A caller can walk the chain starting at ID zero (head). Delivering an
 * interrupt, checking code identity and selecting an executable translation
 * remain responsibilities of the event source. */
static inline const ZEHandler *ze_handler(const CPU *s, u32 dmac, u32 line, u32 id) {
    const ZEE *e = (const ZEE *)s->platform;
    if (!e || !ze_line(dmac, line)) return NULL;
    if (!id) id = e->head[dmac][line];
    if (!id || id >= 128) return NULL;
    const ZEHandler *h = &e->handlers[dmac][id];
    return h->pc && h->line == line ? h : NULL;
}

static inline int ze_register(CPU *s, ZEE *e, u32 dmac, bool remove) {
    u32 line = (u32)s->r[4], pc = (u32)s->r[5];
    u32 before = remove ? pc : (u32)s->r[6];
    if (!ze_line(dmac, line)) return 1;
    if (remove && (!before || before >= 128)) return ze_return(s, UINT32_MAX);
    if (!remove && (!pc || (pc & 3) || !z_in(s, pc, 4))) return 1;
    ZEHandler *table = e->handlers[dmac];
    u32 *link = &e->head[dmac][line];
    /* Zero inserts at head, -1 at tail. Positive IDs insert before the
     * specified member of this line. Validate before committing. */
    if (before) {
        for (u32 n = 0; *link && *link != before; ++n) {
            if (n >= 127 || !ze_handler(s, dmac, line, *link)) return 1;
            link = &table[*link].next;
        }
        if (before != UINT32_MAX && *link != before) return ze_return(s, UINT32_MAX);
    }
    if (*link && !ze_handler(s, dmac, line, *link)) return 1;
    if (remove) {
        *link = table[before].next;
        table[before] = (ZEHandler){0};
        u32 remaining = 0;
        for (u32 id = 1; id < 128; ++id)
            if (table[id].pc && table[id].line == line) ++remaining;
        return ze_return(s, remaining);
    }
    for (u32 id = 1; id < 128; ++id) {
        if (table[id].pc) continue;
        table[id] = (ZEHandler){pc, (u32)s->r[28], (u32)s->r[7], *link, line};
        *link = id;
        return ze_return(s, id);
    }
    return ze_return(s, UINT32_MAX);
}

static inline int ze_mask(CPU *s, ZEE *e, u32 dmac, bool enable) {
    u32 line = (u32)s->r[4];
    if (!ze_line(dmac, line)) return 1;
    u32 *mask = dmac ? &s->ee_d_stat : &e->intc_mask;
    u32 bit = 1u << (line + (dmac ? 16 : 0));
    u32 old = *mask;
    *mask = enable ? old | bit : old & ~bit;
    return ze_return(s, *mask != old);
}

static inline int ze_sema(CPU *s, ZEE *e, i32 call, u32 arg) {
    if (call == 0x40) { /* CreateSema, 24-byte ee_sema_t. */
        if ((arg & 3) || !z_in(s, arg, 24)) return 1;
        u32 max = rd32(s, arg + 4), initial = rd32(s, arg + 8);
        if (!max || max > INT32_MAX || initial > max) return 1;
        for (u32 id = 1; id < 256; ++id) {
            if (e->sema[id].max) continue;
            e->sema[id].max = max;
            e->sema[id].count = initial;
            return ze_return(s, id);
        }
        return ze_return(s, UINT32_MAX);
    }
    if (!arg || arg >= 256 || !e->sema[arg].max) return ze_return(s, UINT32_MAX);
    u32 *count = &e->sema[arg].count;
    switch (call) {
    case 0x41: e->sema[arg].max = *count = 0; break; /* DeleteSema */
    case 0x42: case -0x43: /* SignalSema, iSignalSema */
        if (*count >= e->sema[arg].max) return 1;
        ++*count;
        break;
    case 0x44: /* WaitSema. A blocking wait needs a scheduler. */
        if (!*count) return 1;
        --*count;
        break;
    default: return 1;
    }
    return ze_return(s, arg);
}

static inline void ze_cache_line(ZEE *e, u32 *tag, bool writeback, bool invalidate) {
    if (!(*tag & 0x20u)) return;
    if (writeback && (*tag & 0x40u)) {
        *tag &= ~0x40u;
        ++e->writebacks;
    }
    if (invalidate) {
        *tag &= ~0x60u;
        ++e->invalidations;
    }
}

static inline int ze_flush(CPU *s, ZEE *e, u32 mode) {
    if (mode > 3) return 1;
    if (mode & 2) {
        if (!e->revalidate || !e->revalidate(s)) return 1;
        ++e->icache_invalidations;
    }
    if (mode != 2)
        for (u32 i = 0; i < 64; ++i)
            for (u32 w = 0; w < 2; ++w)
                ze_cache_line(e, &e->tag[i][w], mode == 0, mode != 0);
    atomic_thread_fence(memory_order_seq_cst);
    return 0; /* FlushCache is void. */
}

static inline int ze_cache(CPU *s, ZEE *e, u32 pc) {
    if (s->pc != pc || (pc & 3) || !z_in(s, pc, 4)) return 1;
    u32 insn = rd32(s, pc);
    if (insn >> 26 != 47) return 1;
    u32 a = (u32)ee_lo(s, (insn >> 21) & 31) + (u32)(i32)(i16)insn;
    u32 *ways = e->tag[(a >> 6) & 63], *tag = &ways[a & 1];
    switch ((insn >> 16) & 31) {
    case 0x10: s->ee_taglo = *tag; break; /* DXLTG */
    case 0x14: ze_cache_line(e, tag, true, true); break; /* DXWBIN */
    case 0x16: ze_cache_line(e, tag, false, true); break; /* DXIN */
    case 0x18: /* DHWBIN. Only direct addresses have known physical tags. */
        if (!z_in(s, a & ~63u, 64)) return 1;
        for (u32 w = 0; w < 2; ++w)
            if ((ways[w] >> 12) == (a >> 12)) ze_cache_line(e, &ways[w], true, true);
        break;
    default: return 1;
    }
    atomic_thread_fence(memory_order_seq_cst);
    return 0;
}

static inline int ze_start(CPU *s, ZEE *e) {
    u32 base = (u32)s->r[5], size = (u32)s->r[6], args = (u32)s->r[7];
    if (s->base || s->size < 4096 || size < 0x2a0 || (args & 3)) return 1;
    if (base == UINT32_MAX) {
        if (size > s->size - 4096) return 1;
        base = s->size - 4096 - size;
    }
    if (base > s->size || size > s->size - base || ((base + size) & 15)) return 1;
    if (!z_in(s, args, 8)) return 1;
    wr32(s, args, 0);
    wr32(s, args + 4, 0);
    e->thread = 1;
    e->gp = (u32)s->r[4];
    e->root = (u32)s->r[8];
    e->stack_base = base;
    e->stack_size = size;
    e->heap_valid = false;
    return ze_return(s, base + size - 0x2a0);
}

static inline int ze_dma(CPU *s, ZEE *e, u32 table, u32 count) {
    struct { u32 src, dst, size; } xfers[32];
    if (!e->iop || !count || count > 32 || (table & 3) || e->dma_completed >= INT32_MAX)
        return 1;
    if (!z_in(s, table, count * 16)) return 1;
    /* Require full quadwords, direct addresses and no flags. Reject a
     * whole batch before writing if any descriptor needs interrupts,
     * padding, command handling, an unmapped address or a longer chain. */
    for (u32 i = 0; i < count; ++i) {
        u32 p = table + i * 16;
        u32 src = rd32(s, p), dst = rd32(s, p + 4), size = rd32(s, p + 8);
        if (rd32(s, p + 12) || ((src | dst | size) & 15) || !size || size > 0xffff0u ||
            size > e->iop_size || dst > e->iop_size - size || !z_in(s, src, size)) return 1;
        xfers[i].src = src - s->base;
        xfers[i].dst = dst;
        xfers[i].size = size;
    }
    for (u32 i = 0; i < count; ++i)
        memcpy(e->iop + xfers[i].dst, s->mem + xfers[i].src, xfers[i].size);
    return ze_return(s, ++e->dma_completed);
}

/* This predicate recognizes the selector only. Arguments, permissions and
 * any required external state are checked on each actual invocation. */
static inline int ze_supports(i32 selector) {
    switch (selector) {
    case 4: case 0x10: case 0x11: case 0x12: case 0x13:
    case 0x14: case 0x15: case 0x16: case 0x17:
    case -0x1a: case -0x1b: case -0x1c: case -0x1d:
    case 0x23: case 0x2f: case -0x2f: case 0x32: case 0x3c: case 0x3d: case 0x3e:
    case 0x40: case 0x41: case 0x42: case -0x43: case 0x44:
    case 0x4a: case 0x4b: case 0x64: case -0x68:
    case 0x76: case -0x76: case 0x77: case -0x77: case 0x78: case 0x79: case 0x7a: case 0x7f:
        return 1;
    default: return 0;
    }
}

static inline int ze_syscall(CPU *s, ZEE *e, i32 call) {
    u32 a = (u32)s->r[4], b = (u32)s->r[5];
    switch (call) {
    case 4: e->exit_status = a; s->fault = 15; return 0; /* KExit */
    case 0x10: case 0x11: case 0x12: case 0x13:
        return ze_register(s, e, (call >> 1) & 1, call & 1);
    case 0x14: case -0x1a: return ze_mask(s, e, 0, true);
    case 0x15: case -0x1b: return ze_mask(s, e, 0, false);
    case 0x16: case -0x1c: return ze_mask(s, e, 1, true);
    case 0x17: case -0x1d: return ze_mask(s, e, 1, false);
    case 0x23: e->thread = 0; s->fault = 16; return 0; /* ExitThread */
    case 0x2f: case -0x2f: return e->thread ? ze_return(s, e->thread) : 1;
    case 0x32:
        if (!e->thread || !e->wake_count) return 1;
        --e->wake_count;
        return ze_return(s, e->thread);
    case 0x3c: return ze_start(s, e);
    case 0x3d: /* SetupHeap */
        if (b == UINT32_MAX) {
            if (!e->thread || a > e->stack_base) return 1;
            b = e->stack_base - a;
        }
        if (!b || b > UINT32_MAX - a || !z_in(s, a, b)) return 1;
        e->heap_end = a + b;
        e->heap_valid = true;
        return ze_return(s, e->heap_end);
    case 0x3e: return e->heap_valid ? ze_return(s, e->heap_end) : 1;
    case 0x40: case 0x41: case 0x42: case -0x43: case 0x44:
        return ze_sema(s, e, call, a);
    case 0x4a: case 0x4b: /* Set/GetOsdConfigParam */
        if ((a & 3) || (call == 0x4b && !e->osd_valid) || !z_in(s, a, 4)) return 1;
        if (call == 0x4a) {
            e->osd = rd32(s, a);
            e->osd_valid = true;
        } else wr32(s, a, e->osd);
        return 0;
    case 0x64: case -0x68: return ze_flush(s, e, a);
    case 0x76: case -0x76: /* SifDmaStat, iSifDmaStat */
        if (!e->iop || !a || a > e->dma_completed) return 1;
        return ze_return(s, UINT32_MAX);
    case 0x77: case -0x77: return ze_dma(s, e, a, b);
    case 0x78: /* SifSetDChain, normal context only. Play! PS2OS.cpp
                * has no return value or transfer until the IOP posts data. */
        if (!e->register_io || !e->iop || !e->iop_size) return 1;
        e->sif0_listening = true;
        return 0;
    case 0x79: case 0x7a: { /* Software SIF registers only. */
        u32 index = a - 0x80000000u;
        if (index >= 3) return 1;
        if (call == 0x79) {
            e->sif[index] = b;
            e->sif_valid |= 1u << index;
            return ze_return(s, 0);
        }
        if (!(e->sif_valid & (1u << index))) return 1;
        return ze_return(s, e->sif[index]);
    }
    case 0x7f: return !s->base && s->mem && s->size ? ze_return(s, s->size) : 1;
    default: return 1;
    }
}

static inline int ze_service(CPU *s, const char *name, u32 param) {
    ZEE *e = (ZEE *)s->platform;
    if (!e || !name || s->fault) return 1;
    if (!strcmp(name, "ee.syscall")) return ze_syscall(s, e, (i32)param);
    if (!strcmp(name, "ee.cache")) return ze_cache(s, e, param);
    if (!strcmp(name, "ee.vu_status")) {
        if (!e->vu || e->vu_next >= e->vu_count) return 1;
        const ZEVUSample *sample = &e->vu[e->vu_next];
        if (sample->pc != s->pc || sample->value > 4095) return 1;
        s->ee_vu_status = sample->value;
        ++e->vu_next;
        return 0;
    }
    return 1;
}

static inline bool ze_io_read(CPU *s,u32 a,u32 n,u64 *value) {
    const ZEE *e=(const ZEE *)s->platform;
    if (!e || n!=4) return false;
    if (a==0x10000800u && e->timer2_valid) { *value=e->timer2; return true; }
    if (!e->register_io) return false;
    switch (a) {
    case 0x10000810u: *value=e->timer1_mode; return true;
    case 0x10000820u: *value=e->timer1_compare; return true;
    case 0x1000e010u: *value=s->ee_d_stat; return true;
    /* The synchronous profile never schedules incoming IOP packets. */
    case 0x1000c000u:
        if (!e->iop || !e->iop_size) return false;
        *value=e->sif0_listening ? 0x104u : 0u;
        return true;
    default: return false;
    }
}

/* See Play! Source/ee/{Timer,DMAC}.cpp. Timer flags acknowledge ones.
 * The timer count stays frozen until another explicit write. */
static inline bool ze_io_write(CPU *s,u32 a,u32 n,u64 value) {
    ZEE *e=(ZEE *)s->platform;
    if (!e || !e->register_io || n!=4) return false;
    u32 v=(u32)value;
    switch (a) {
    case 0x10000800u: e->timer2=(u16)v; e->timer2_valid=true; return true;
    case 0x10000810u:
        if (v & ~0xfffu) return false;
        e->timer1_mode=(u16)((e->timer1_mode & 0xc00u & ~v) | (v & 0x3ffu));
        return true;
    case 0x10000820u: e->timer1_compare=(u16)v; return true;
    case 0x1000e010u:
        if (v & ~0x63ffe3ffu) return false;
        s->ee_d_stat=(s->ee_d_stat ^ (v & 0xffff0000u)) & ~(v & 0xffffu);
        return true;
    default: return false;
    }
}

static inline void ze_bind(CPU *s, ZEE *state) {
    s->platform = state;
    s->mapped = NULL;
    s->io_write = ze_io_write;
    s->io_read = ze_io_read;
    s->service = ze_service;
}
