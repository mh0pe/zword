/* Build against the generated PowerPC replay.h for either Nintendo DOL. */
#ifndef Z_CONSOLE_SERVICES
#define Z_CONSOLE_SERVICES 1
#endif
#include "replay.h"
#undef NDEBUG
#include <assert.h>
#include <stdio.h>

#define RAM 0x80000000u
static u8 image[0x4000], ram[sizeof image];
static CPU s;
static ZPower p;

static void reset(void) {
  s = (CPU){ .mem = ram, .base = RAM, .size = sizeof ram };
  memset(ram, 0, sizeof ram);
  memset(image, 0, sizeof image);
  p = (ZPower){ .reference = image, .reference_size = sizeof image,
                .text_base = { RAM + 0x3104, RAM + 0x3400 },
                .text_size = { 0x104, 0x100 } };
  zp_bind(&s, &p);
  assert(s.service == zp_service && s.platform == &p);
}

static void test_cache(void) {
  reset();
  const u32 line = RAM + 0x3100;
  /* First four bytes are writable data. Only changed executable bytes
   * in the requested line are fatal for a line invalidation. */
  wr32(&s, line, 0xdeadbeefu);
  wr32(&s, line + 32, 1);
  assert(!s.service(&s, "ppc.icbi", line));
  assert(s.service(&s, "ppc.icbi", line + 32));
  assert(s.service(&s, "ppc.icbi", line + 1));
  assert(s.service(&s, "ppc.icbi", RAM + sizeof ram));
  assert(!s.service(&s, "ppc.mtspr.1008", 0x0c00));
  assert(s.service(&s, "ppc.mtspr.1008", 0xcc00));
  assert(s.ppc_hid0 == 0x0c00 && !p.dc_invalidations && p.ic_invalidations == 1);
  wr32(&s, line + 32, 0);
  wr32(&s, p.text_base[1], 7);
  assert(s.service(&s, "ppc.mtspr.1008", 0x8000));
  wr32(&s, p.text_base[1], 0);
  assert(!s.service(&s, "ppc.mtspr.1008", 0xfe08));
  assert(s.ppc_hid0 == 0xf208 && p.ic_invalidations == 2 && p.dc_invalidations == 1);
  assert(s.service(&s, "ppc.mtspr.1008", 0x200000));
  assert(s.ppc_hid0 == 0xf208);
  p.reference = ram;
  assert(s.service(&s, "ppc.icbi", line));
  p.reference = image;
  --p.reference_size;
  assert(s.service(&s, "ppc.icbi", line));
  ++p.reference_size;
  p.text_size[1] = UINT32_MAX;
  assert(s.service(&s, "ppc.icbi", line));
  p.text_size[0] = p.text_size[1] = 0;
  assert(s.service(&s, "ppc.icbi", line));
  assert(p.ic_invalidations == 2);

  assert(!s.service(&s, "ppc.mtspr.1017", 0x80000000u));
  assert(s.service(&s, "ppc.mtspr.1017", 0x00200000));
  assert(s.ppc_l2cr == 0x80000000u && !p.l2_invalidations);
  assert(!s.service(&s, "ppc.mtspr.1017", 0));
  assert(!s.service(&s, "ppc.mtspr.1017", 0x00200000));
  assert(s.ppc_l2cr == 0x00200000 && p.l2_invalidations == 1);
  assert(!s.service(&s, "ppc.mtspr.1017", 0));
  assert(!s.ppc_l2cr && s.service(&s, "ppc.mtspr.1017", 1));
}

static void test_platform(void) {
  reset();
  assert(!s.service(&s, "ppc.mtspr.920", 0xa0000000u));
  assert(s.service(&s, "ppc.mtspr.920", 0xe0000000u));
  assert(s.service(&s, "ppc.mtspr.920", 0xb00f0000u));
  assert(s.ppc_hid2 == 0xa0000000u);
  s.ppc_hid4 = 0x80000000u;
  assert(s.service(&s, "ppc.mtspr.1011", 0x81900000u));
  p.wii = 1;
  assert(!s.service(&s, "ppc.mtspr.1011", 0x81900000u));
  assert(s.service(&s, "ppc.mtspr.1011", 0x83900000u));
  assert(s.ppc_hid4 == 0x81900000u);
  assert(s.service(&s, "ppc.mfspr.921", 0));
  assert(s.service(&s, "ppc.mtspr.921", 0));
  assert(s.service(&s, "ppc.mtspr.022", 8));
  assert(s.service(&s, "ppc.mtspr.22junk", 8));
  assert(s.service(&s, "ppc.mtspr.4294967318", 8));
  assert(s.service(&s, "other", 0));
  assert(s.service(&s, NULL, 0));
  s.fault = 7;
  assert(s.service(&s, "ppc.mtspr.22", 8) && s.fault == 7 && !p.dec_valid);
}

static void test_counters(void) {
  reset();
  assert(s.service(&s, "ppc.mfspr.22", 5));
  assert(!s.service(&s, "ppc.mtspr.22", 0x7fffffff));
  assert(s.service(&s, "ppc.mtspr.22", 0x80000000u));
  assert(!s.service(&s, "ppc.mfspr.22", 5) && s.r[5] == 0x7fffffff);
  s.ppc_tb_step = 1;
  assert(s.service(&s, "ppc.mtspr.22", 10));
  assert(s.service(&s, "ppc.mfspr.22", 5));
  assert(p.dec == 0x7fffffff);
  assert(!s.service(&s, "ppc.mtspr.952", 0x80000000u));
  assert(!s.service(&s, "ppc.mtspr.956", 0x08400000u));
  assert(s.service(&s, "ppc.mtspr.952", 0));
  assert(p.mmcr0 == 0x80000000u);
  assert(!s.service(&s, "ppc.mtspr.956", 0));
  assert(!s.service(&s, "ppc.mtspr.952", 0));
  assert(s.service(&s, "ppc.mtspr.952", 1));
  assert(s.service(&s, "ppc.mtspr.952", 0x04000000u));
  assert(!s.service(&s, "ppc.mtspr.953", 10));
  assert(!s.service(&s, "ppc.mtspr.954", 20));
  assert(!s.service(&s, "ppc.mtspr.957", 30));
  assert(!s.service(&s, "ppc.mtspr.958", 40));
  assert(!s.service(&s, "ppc.mfspr.958", 31) && s.r[31] == 40);
  s.ppc_msr = 0x4000;
  assert(s.service(&s, "ppc.mtspr.953", 42));
  assert(s.service(&s, "ppc.mfspr.953", 5));
  assert(s.service(&s, "ppc.mfspr.937", 32));
  assert(!s.service(&s, "ppc.mfspr.937", 5) && s.r[5] == 10);
  assert(!s.service(&s, "ppc.mfspr.938", 5) && s.r[5] == 20);
  assert(!s.service(&s, "ppc.mfspr.941", 5) && s.r[5] == 30);
  assert(!s.service(&s, "ppc.mfspr.942", 5) && s.r[5] == 40);
}

static void test_sync(void) {
  reset();
  const u32 vector = RAM + 0xc00, source = p.text_base[1];
  const u32 words[] = {0x7d3243a6, 0x7d5343a6, 0x7d30faa6, 0x612a0008,
                       0x7d50fba6, 0x4c00012c, 0x7c0004ac, 0x7d30fba6,
                       0x7d3242a6, 0x7d5342a6, 0x4c000064};
  s.pc = p.text_base[0];
  wr32(&s, s.pc, 0x44000002);
  memcpy(image, ram, sizeof ram);
  p.libogc_sync = 1;
  assert(s.service(&s, "ppc.sc", s.pc));
  for (unsigned i = 0; i < sizeof words / 4; ++i)
    wr32(&s, source + 4*i, words[i]);
  memcpy(image, ram, sizeof ram);
  p.libogc_sync = 0;
  assert(s.service(&s, "ppc.sc", s.pc));
  p.libogc_sync = 1;
  s.ppc_msr = 0x8032;
  s.ppc_hid0 = 0xc000;
  s.ppc_tb_step = 2;
  s.r[9] = 15;
  s.r[10] = 21;
  assert(!s.service(&s, "ppc.sc", s.pc));
  assert(s.ppc_sprg[2] == 15 && s.ppc_sprg[3] == 21);
  assert(s.r[9] == 15 && s.r[10] == 21 && s.ppc_hid0 == 0xc000);
  assert(s.ppc_srr0 == s.pc + 4 && s.ppc_srr1 == s.ppc_msr && s.ppc_srr_valid == 3);
  assert(s.ppc_tb == 22 && p.sync_calls == 1);
  wr32(&s, source, 0);
  assert(s.service(&s, "ppc.sc", s.pc));
  memcpy(ram + (vector - RAM), image + (source - RAM), sizeof words);
  assert(!s.service(&s, "ppc.sc", s.pc));
  assert(s.service(&s, "ppc.sc", s.pc + 4));
  s.ppc_msr |= 0x40;
  assert(s.service(&s, "ppc.sc", s.pc));
  s.ppc_msr &= ~0x40u;
  wr32(&s, vector, 0);
  assert(s.service(&s, "ppc.sc", s.pc));
  assert(s.ppc_tb == 44 && p.sync_calls == 2);
}

int main(void) {
  test_cache();
  test_platform();
  test_counters();
  test_sync();
  puts("PowerPC services passed");
  return 0;
}
