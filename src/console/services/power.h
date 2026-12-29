/* GameCube / Wii single-core replay in coherent RAM. See IBM 750CL User's
 * Manual sections 2.1 and 4.5.10, and devkitPro/libogc v1.8.23,
 * libogc/{cache_asm,system_asm,exception_handler}.S.
 *
 * Zero a ZPower per CPU. On Wii set wii and seed CPU.ppc_hid4 with H4A
 * (0x80000000). For code invalidation and sc supply an immutable snapshot
 * of CPU.mem at load time, its byte count, and every DOL text span (guest
 * addresses). Set libogc_sync only for a program using libogc's sync vector.
 * Keep the state and snapshot alive for the entire replay. */
#include <stdatomic.h>

typedef struct {
  int wii, libogc_sync;
  const u8 *reference;
  u32 reference_size, text_base[7], text_size[7];
  u32 dec, mmcr0, mmcr1, pmc[4];
  int dec_valid;
  /* Opt-in, register-only libogc real-mode boot. No general MMU. */
  bool mem1_boot;
  u32 bat[32], sr[16];
  u64 ic_invalidations, dc_invalidations, l2_invalidations, sync_calls;
} ZPower;

/* Validate the whole text map even when only one line is invalidated.
 * Only instruction bytes must match. A line may straddle text and data. */
static inline int zp_unchanged(const CPU *s, const ZPower *p, u32 addr,
                               u32 size, int require_text) {
  const u64 end = (u64)addr + size, limit = (u64)s->base + s->size;
  if (!s->mem || !p->reference || p->reference == s->mem ||
      p->reference_size != s->size || limit > UINT64_C(0x100000000) ||
      !size || addr < s->base || end > limit) return 0;
  int mapped = 0, covered = 0;
  for (unsigned i = 0; i < 7; ++i) {
    if (!p->text_size[i]) continue;
    u32 first = p->text_base[i];
    u64 last = (u64)first + p->text_size[i];
    if (first < s->base || last > limit || (first & 3u)) return 0;
    mapped = 1;
    if (first <= addr && end <= last) covered = 1;
    if (first < addr) first = addr;
    if (last > end) last = end;
    if (first < last && memcmp(s->mem + (first - s->base),
                               p->reference + (first - s->base),
                               (size_t)(last - first))) return 0;
  }
  return mapped && (!require_text || covered);
}

static inline int zp_sync_vector(const CPU *s, const ZPower *p) {
  /* The libogc vector saves r9/r10 to SPRG2/3, sets HID0[ABE], issues
   * isync/sync, restores HID0 and both GPRs, then executes rfi. */
  static const u8 handler[] = {
    0x7d,0x32,0x43,0xa6, 0x7d,0x53,0x43,0xa6, 0x7d,0x30,0xfa,0xa6,
    0x61,0x2a,0x00,0x08, 0x7d,0x50,0xfb,0xa6, 0x4c,0x00,0x01,0x2c,
    0x7c,0x00,0x04,0xac, 0x7d,0x30,0xfb,0xa6, 0x7d,0x32,0x42,0xa6,
    0x7d,0x53,0x42,0xa6, 0x4c,0x00,0x00,0x64
  };
  static const u8 empty[sizeof handler] = {0};
  const u32 vector = 0x80000c00u;
  if (vector < s->base || (u64)(vector - s->base) + sizeof handler > s->size)
    return 0;
  const u8 *live = s->mem + (vector - s->base);
  if (!memcmp(live, handler, sizeof handler)) return 1;
  /* A DOL-only snapshot omits startup's copy to the exception table.
   * Permit this only when the vector is pristine, the explicit profile
   * was requested and the exact implementation exists in original text. */
  if (memcmp(live, empty, sizeof empty) ||
      memcmp(p->reference + (vector - s->base), empty, sizeof empty)) return 0;
  for (unsigned i = 0; i < 7; ++i) {
    if (p->text_size[i] < sizeof handler) continue;
    u32 offset = p->text_base[i] - s->base;
    for (u32 j = 0; j <= p->text_size[i] - sizeof handler; j += 4)
      if (!memcmp(p->reference + offset + j, handler, sizeof handler) &&
          !memcmp(s->mem + offset + j, handler, sizeof handler)) return 1;
  }
  return 0;
}

static inline int zp_sync(CPU *s, ZPower *p, u32 pc) {
  /* No alternate exception prefix, tracing, power saving, little endian,
   * write gathering, locked cache or pending DMA in this RAM model. */
  if (!p->libogc_sync || pc != s->pc || (pc & 3u) ||
      (s->ppc_msr & 0x00050641u) || (s->ppc_hid2 & 0x5f000000u) ||
      !zp_unchanged(s, p, pc, 4, 1) || rd32(s, pc) != 0x44000002u ||
      !zp_sync_vector(s, p)) return 1;
  s->ppc_srr0 = pc + 4;
  s->ppc_srr1 = s->ppc_msr & 0x87c0ffffu;
  s->ppc_srr_valid = 3;
  s->ppc_sprg[2] = s->r[9];
  s->ppc_sprg[3] = s->r[10];
  u32 saved = s->ppc_hid0;
  s->ppc_hid0 = saved | 8u;
  atomic_thread_fence(memory_order_seq_cst);
  s->ppc_hid0 = saved;
  s->ppc_tb += 11u * s->ppc_tb_step;
  ++p->sync_calls;
  return 0;
}

static inline int zp_hid0(CPU *s, ZPower *p, u32 value) {
  /* L1 enable/lock, flash invalidation, speculation and ABE. Cache
   * residency and lock affect timing only in coherent RAM. Each flash
   * request self-clears only while the corresponding cache is enabled. */
  u32 change = value ^ s->ppc_hid0;
  u32 flash = value & (value >> 4) & 0x0c00u;
  if ((change & ~0x0000fe08u) ||
      (((flash & 0x0800u) || (change & 0x8000u)) &&
       !zp_unchanged(s, p, s->base, s->size, 0))) return 1;
  if (flash & 0x0800u) ++p->ic_invalidations;
  if (flash & 0x0400u) ++p->dc_invalidations;
  s->ppc_hid0 = value & ~flash;
  atomic_thread_fence(memory_order_seq_cst);
  return 0;
}

static inline int zp_l2cr(CPU *s, ZPower *p, u32 value) {
  /* libogc disables L2, requests L2I, polls L2IP, then clears L2I.
   * Complete synchronously. Never invent completion of an in-flight
   * request imported from an external CPU snapshot. */
  u32 old = s->ppc_l2cr;
  if ((old & 1u) || ((old ^ value) & ~0x80200000u)) return 1;
  if (value & 0x00200000u) {
    if ((old | value) & 0x80000000u) return 1;
    if (!(old & 0x00200000u)) ++p->l2_invalidations;
  }
  s->ppc_l2cr = value;
  atomic_thread_fence(memory_order_seq_cst);
  return 0;
}

/* Permit disabled counters and frozen selectors only. Active hardware
 * events, sampling and performance interrupts need a timing model. */
static inline int zp_perf_valid(u32 mmcr0, u32 mmcr1) {
  return !(mmcr0 & ~0x80001fffu) && !(mmcr1 & ~0xffc00000u) &&
         ((mmcr0 & 0x80000000u) || !(mmcr0 | mmcr1));
}

/* The boot block maps cached MEM1 for code and data, and a second
 * uncached data alias. Wii also initializes the high BAT bank. Only
 * continue into original MEM1 code. Data accesses remain bounded. */
static inline int zp_restore_translation(CPU *s, ZPower *p, u32 msr) {
  if (!p->mem1_boot || s->ppc_msr!=0x40u || msr!=0x70u ||
      (s->ppc_srr_valid&3u)!=3u || s->ppc_srr1!=msr ||
      s->base!=0x80000000u || s->size>0x1800000u ||
      (s->ppc_srr0&3u) || !zp_unchanged(s,p,s->ppc_srr0,4,1)) return 1;
  u32 expected[32]={0};
  expected[0]=expected[8]=0x80001fffu;
  expected[1]=expected[9]=2;
  expected[10]=0xc0001fffu;
  expected[11]=0x2a;
  if (p->wii) {
    if (s->ppc_hid4!=0x82000000u) return 1;
    expected[16]=expected[24]=0x90001fffu;
    expected[17]=expected[25]=0x10000002u;
    expected[26]=0xd0001fffu;
    expected[27]=0x1000002au;
  }
  for (unsigned i=0;i<16;++i)
    if (p->sr[i]!=0x80000000u) return 1;
  /* Disabled BATs may retain unrelated lower halves. */
  for (unsigned i=0;i<32;i+=2)
    if (p->bat[i]!=expected[i] ||
        (expected[i] && p->bat[i+1]!=expected[i+1])) return 1;
  p->mem1_boot=false;
  return 0;
}

static inline int zp_service(CPU *s, const char *name, u32 param) {
  ZPower *p = (ZPower *)s->platform;
  if (!p || !name || s->fault || (s->ppc_msr & 1u)) return 1;
  if (!strcmp(name,"ppc.rfi.translation"))
    return zp_restore_translation(s,p,param);
  if (!strncmp(name,"ppc.mtsr.",9)) {
    if (!p->mem1_boot || s->ppc_msr!=0x40u) return 1;
    const char *n=name+9;
    if (*n<'0' || *n>'9') return 1;
    unsigned i=(unsigned)(*n-'0');
    if (n[1]) {
      if (i!=1 || n[1]<'0' || n[1]>'5' || n[2]) return 1;
      i=10u+(unsigned)(n[1]-'0');
    }
    p->sr[i]=param;
    return 0;
  }
  if (!strcmp(name, "ppc.sc")) return zp_sync(s, p, param);
  if (!strcmp(name, "ppc.icbi")) {
    if ((param & 31u) || !zp_unchanged(s, p, param, 32, 0)) return 1;
    atomic_thread_fence(memory_order_seq_cst);
    ++p->ic_invalidations;
    return 0;
  }

  /* Generated wrappers pass a value to mtspr and a GPR number to mfspr. */
  int write = !strncmp(name, "ppc.mtspr.", 10);
  if (!write && (strncmp(name, "ppc.mfspr.", 10) || param >= 32)) return 1;
  const char *digits = name + 10;
  u32 spr = 0;
  if (*digits == '0') return 1;
  for (; *digits; ++digits) {
    if (*digits < '0' || *digits > '9' || spr > 102u) return 1;
    spr = spr * 10u + (u32)(*digits - '0');
  }
  if (!write && spr >= 936 && spr <= 942) spr += 16;
  else if (s->ppc_msr & 0x4000u) return 1;
  if (spr == 22) {
    /* DEC only runs on a frozen guest clock. A positive-to-negative
     * transition on mtspr would schedule an unsupported exception. */
    if (s->ppc_tb_step) return 1;
    if (write) {
      if ((param & 0x80000000u) && (!p->dec_valid || !(p->dec & 0x80000000u)))
        return 1;
      p->dec = param;
      p->dec_valid = 1;
    } else {
      if (!p->dec_valid) return 1;
      s->r[param] = p->dec;
    }
    return 0;
  }
  if (write) {
    if (p->mem1_boot && s->ppc_msr==0x40u) {
      if (spr>=528 && spr<=543) { p->bat[spr-528]=param; return 0; }
      if (p->wii && spr>=560 && spr<=575) { p->bat[spr-544]=param; return 0; }
      /* Early libogc initializes the coherent boot cache profile prior
       * to installing BATs. Do not apply this exception after boot. */
      if (spr==1008 && param==0x00910c64u && !s->ppc_hid0 &&
          zp_unchanged(s,p,s->base,s->size,0)) {
        s->ppc_hid0=param;
        atomic_thread_fence(memory_order_seq_cst);
        return 0;
      }
      if (spr==1011 && p->wii && param==0x82000000u && s->ppc_hid4==0x80000000u) {
        s->ppc_hid4=param;
        return 0;
      }
    }
    switch (spr) {
    case 1008: return zp_hid0(s, p, param);
    case 1017: return zp_l2cr(s, p, param);
    case 920:
      /* Enable paired singles and quantized loads/stores only. No write
       * gather pipe, locked-cache partition, errors or DMA queue. */
      if (((param | s->ppc_hid2) & ~0xa0000000u) || (s->ppc_hid2 & ~param))
        return 1;
      s->ppc_hid2 = param;
      return 0;
    case 1011:
      /* Wii's libogc cache setup sets SR0, LPE and L2CFI. Changes
       * to BAT addressing and HID4 access are outside this profile. */
      if (!p->wii || !(s->ppc_hid4 & 0x80000000u) ||
          ((s->ppc_hid4 ^ param) & ~0x01900000u) || (s->ppc_hid4 & ~param))
        return 1;
      s->ppc_hid4 = param;
      return 0;
    }
  }
  u32 *reg;
  switch (spr) {
  case 952: reg = &p->mmcr0; break;
  case 956: reg = &p->mmcr1; break;
  case 953: case 954: reg = &p->pmc[spr - 953]; break;
  case 957: case 958: reg = &p->pmc[spr - 955]; break;
  default: return 1;
  }
  if (!zp_perf_valid(write && spr == 952 ? param : p->mmcr0,
                     write && spr == 956 ? param : p->mmcr1)) return 1;
  if (write) *reg = param;
  else s->r[param] = *reg;
  return 0;
}

static inline void zp_bind(CPU *s, ZPower *state) {
  s->platform = state;
  s->mapped = NULL;
  s->io_write = NULL;
  s->io_read = NULL;
  s->service = zp_service;
}
