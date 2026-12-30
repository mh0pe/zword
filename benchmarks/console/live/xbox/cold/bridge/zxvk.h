/* Single caller, one device. RAM is the caller's contiguous physical store
 * for the lifetime of the device. MMIO addresses are absolute. */
#ifndef ZX_VK_H
#define ZX_VK_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct zxvk zxvk;
zxvk *zxvk_open(void *ram, uint32_t bytes, uint32_t pramin_pa);
void zxvk_close(zxvk *d);
int zxvk_read(zxvk *d, uint32_t pa, unsigned width, uint32_t *v);
int zxvk_write(zxvk *d, uint32_t pa, unsigned width, uint32_t v);
/* Sync returns -1 on fault, 1 on pending software trap, 0 otherwise.
 * A suspended FIFO can have outstanding work. Check GET separately. */
int zxvk_sync(zxvk *d);
/* Acknowledged PGRAPH notifications. One ISR can acknowledge several.
 * GET reports the DMA fetch address, not the last executed method. */
uint64_t zxvk_notifications(const zxvk *d);
int zxvk_irq3(const zxvk *d);
/* 600 ticks per virtual vblank. PTIMER follows steady host time. */
void zxvk_tick(zxvk *d, uint32_t ticks);
/* AvSetDisplayMode fields. pitch=0 reverts to VGA CRTC programming.
 * PCRTC_START remains separately writable at 0xfd600800. */
int zxvk_av(zxvk *d, uint32_t mode, uint32_t format, uint32_t pitch);
int zxvk_rgba(zxvk *d, uint32_t width, uint32_t height, void *bytes, uint32_t capacity);
#ifdef __cplusplus
}
#endif
#endif
