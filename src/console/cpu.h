/* Bounded CPU replay. Initialize all fields to zero, then supply live registers
 * and a writable guest memory window. No implicit host addresses or MMIO. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <math.h>
#include <string.h>
#include <limits.h>
#include <float.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t i8; typedef int16_t i16; typedef int32_t i32; typedef int64_t i64;
typedef struct CPU CPU;
struct CPU {
#if Z_BIG
  u32 r[32]; double f[32][2];
#else
  u64 r[32], hi[32]; double f[32];
#endif
  float v[32][4];
  u32 pc, fault, base, size; u8 *mem;
  u32 cr, lr, ctr, xer, gqr[8];
  u64 lo0, hi0, lo1, hi1;
  u32 ee_f[32], ee_cc, ee_sa; float ee_acc, ee_q, ee_i, acc[4]; u16 ee_vi[16];
  u32 flags, top, depth, x87_status, x87_control; long double st[8];
  u32 fs_base, gs_base, have_segments;
  u32 ee_clip,ee_rand,ee_status,ee_d_stat,ee_d_pcr,ee_cause,ee_epc,ee_bd;
  u32 ee_vu_status,ee_wired,ee_random,ee_taglo;
  u32 ppc_dsisr,ppc_srr_valid,ppc_hid4;
  u32 ppc_hid0,ppc_hid2,ppc_l2cr,ppc_srr0,ppc_srr1,ppc_dar,ppc_fpscr,ppc_fp_dirty;
  u32 ppc_msr,ppc_sprg[4]; u64 ppc_tb,ppc_tb_step;
  int (*service)(CPU *,const char *name,u32 param);
};

static inline int z_in(CPU *s, u32 a, u32 n) {
  if (s->fault) return 0;
  if (!s->mem || a < s->base || n > s->size || a - s->base > s->size - n ||
      a > UINT32_MAX - (n-1u)) {s->fault=1;return 0;}
  return 1;
}
static inline u64 z_read(CPU *s,u32 a,u32 n) {
  if (!z_in(s,a,n)) return 0;
  u64 v=0;
  for(u32 i=0;i<n;++i) v|=(u64)s->mem[a-s->base+i] << (8u*(Z_BIG ? n-i-1u:i));
  return v;
}
static inline void z_write(CPU *s,u32 a,u32 n,u64 v) {
  if (!z_in(s,a,n)) return;
  for(u32 i=0;i<n;++i) s->mem[a-s->base+i]=(u8)(v >> (8u*(Z_BIG ? n-i-1u:i)));
}
#define Z_ACCESS(N) \
static inline u##N rd##N(CPU *s,u32 a){return (u##N)z_read(s,a,N/8);} \
static inline void wr##N(CPU *s,u32 a,u##N v){z_write(s,a,N/8,v);}
Z_ACCESS(8)
Z_ACCESS(16)
Z_ACCESS(32)
Z_ACCESS(64)
#undef Z_ACCESS
