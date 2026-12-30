# Xbox SDL device callbacks

[The previous census](../../next/checks.json) lists 58 unobserved Neverball calls in the SDL range 0xf5000 through 0xfcfff. [The probe](video.py) repeats the [video lifecycle](../../closure/sdl/README.md) and samples the actual device after SDL initialization and again after window creation. Both stages produced the same [per-site results](video.json). Guest code created every function pointer. For each register probe the host supplied the live device base or used the release's global event slot.

| Call PCs | Device offset | Result |
|---|---|---|
| 0xf7dda | 0x20 | Called 0x13ede0 |
| 0xf90da | 0x88 | Called 0x17bf50 |
| 0xf91c5, 0xfb9db, 0xfba64 | 0x8c, 0xe8 | Three live memory operands, separately tested by the [memory probe](../memory/) |
| 52 other calls | Multiple | Original null checks branched around dispatch |
| 0xf9c3d | 0xb8 | Empty GL slot. The actual window failed the GL flag check on the attach path. Detaching a context remains unverified. |

The NXDK SDL [device interface](https://github.com/XboxDev/nxdk-sdl/blob/nxdk/src/video/SDL_sysvideo.h) and [video implementation](https://github.com/XboxDev/nxdk-sdl/blob/nxdk/src/video/SDL_video.c) explain the three-argument display-mode call, five-argument framebuffer creation and GL context path. These sources are a reference for the API. The pinned XBE and its own runtime table determine every address.

The [two new pairs](xbox.json) come from instruction slices in Unicorn. Each slice checks the live callback register, first stack argument, destination and return link. The device table agrees with eight in-game [Cxbx snapshots](../../next/xbox/registrations.json) for every tested offset within their range. Those snapshots record in-image pointers below offset 0x120. They cannot distinguish zero from an external pointer at a missing offset. The zero checks use the actual guest object in Unicorn. The event filter and methods at offset 0x120 have no snapshot comparison.

The 53 empty cases cover 31 distinct device fields and the global event filter. These observations apply only to this driver and the sampled initialization states. No placeholder destination is credited. This test checks dispatch and never runs the destination bodies in its conditional probes.

Run from the Zword root with the dependencies of the previous video test, Pillow, a release fixture and the generated module directory.

```sh
s=benchmarks/console/bindings/sdl
python3 "$s/video.py" "$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe" "$build" "$scratch/sdl"
cmp "$s/xbox.json" "$scratch/sdl/xbox.json"
cmp "$s/video.json" "$scratch/sdl/video.json"
```
