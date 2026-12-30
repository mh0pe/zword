# Synchronous NV2A bridge smoke test

This experiment embeds Xermu's GPU without starting an Xbox CPU, guest executable or emulator main loop. It uses [Xermu f828f7b](https://github.com/PatrickvL/Xermu/tree/f828f7b8e4d0a02dccb636791710b0d418c1b913) under GPLv3. The scripts extract selected headers, GPU and logging sources and build the GLSL shaders in a temporary working tree. Keep the resulting libraries and generated sources out of version control and respect upstream licensing for any redistribution.

## Build

Use an isolated directory containing just these scripts and C/C++ sources on Ubuntu 24.04 x86-64 with GCC 13, CMake, curl, a Vulkan loader and libLLVM 20. The scripts use about two CPU cores. Ubuntu packages are unpacked locally and no system installation is performed.

```sh
bash prepare.sh
bash build.sh
bash test.sh
```

The first step needs package indexes, Ubuntu mirrors and GitHub codeload access. `test.sh` selects Mesa llvmpipe, runs the CPU pushbuffer parser and uses Vulkan offscreen rendering. A cold shader cache takes longer. All test data is generated in memory.

## Attach

For a separate C executable link `-I. -Lbuild -lzxvk` with the library after the objects. Source `env.sh` from this directory to select the local Mesa ICD and the library. For the smoke-test settings export `XERMU_PUSHER=cpu XERMU_VK_STATE_SLOTS=1`.

- Keep one device on one host caller. Pass one contiguous physical RAM allocation to `zxvk_open`. The test uses 64 MiB of RAM and a linear 1 MiB PRAMIN aperture at physical offset 0x03f00000. The caller must keep the aperture reserved from other allocations.
- Submit absolute MMIO addresses. After USER DMA PUT, call `zxvk_sync`. GET tracks DMA fetches and can reach PUT before all prefetched methods execute. Inspect pending errors separately. A software trap requires a guest acknowledgment and another sync. The bridge exposes IRQ 3 as a level. A guest handler can acknowledge multiple notifications before returning. Count these with `zxvk_notifications`. Setting `ZXVK_TRACE_TRAPS=1` emits `zxvk-ack` with method data and parameters A and B in hex for each PGRAPH notification acknowledged with a 32-bit write. The caller owns ISR and deferred callback dispatch.
- Advance 600 test ticks per vblank. PTIMER follows the host monotonic clock. For scanout, program VGA CRTC and PCRTC_START, or supply the current AV mode via `zxvk_av` plus PCRTC_START. Call `zxvk_rgba` with a caller-owned RGBA8 buffer.
- Close the bridge before releasing guest RAM. The synchronous model has no concurrent CPU/GPU memory tracking or guest scheduler. MMIO acceptance only checks the aperture, alignment and width. Xermu supplies individual register semantics.

## Scope of evidence

The synthetic C client checks PRAMIN visibility, vblank IRQ assertion and acknowledgment, two 64 × 32 full color clears, every RAM and scanout pixel, command GET and PUT, two software method parameters, IRQ 3, a blocked clear and resumption after acknowledgment. It then submits four additional notifications and a clear in one DMA submission. Each acknowledgment must expose the next pair of parameters. Only the fourth acknowledgment can release the clear. The AV test also checks the first pixel of a 640 × 480 readback. No game or textured geometry is tested. Upstream source line selections in `build.sh` and `link.sh` are specific to the pinned revision.
