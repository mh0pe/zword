# Xbox software renderer callbacks

Run at the Zword root with Python 3, a C compiler, Unicorn 2.1.4 and Capstone 5.0.9. The sole release input is the pinned Neverball executable.

```sh
python3 path/to/xbox_renderer.py path/to/neverball-nxdk-v0.2.0-alpha.2.xbe results --bench benchmarks/console
```

This CPU probe directly invokes the XBE's linked SDL routines through their stack ABI. The console adapter provides guest RAM, TLS and kernel services. Unicorn handles CPUID and RDTSC. SDL creates the surfaces, renderer, textures and command queues and installs the callback tables. Host inputs consist of scalar arguments, coordinates, test colors and generated pixels written through a guest texture lock or supplied to UpdateTexture. The probe verifies that executable sections are unchanged.

The 64 by 48 ARGB surface test validates clear color, rectangle interiors, every pixel of an 8 by 8 ramp and its horizontal mirror, and a separate texture render target. It compares full guest readbacks with surface RAM. Three scaled blend modes and nine additional surface formats exercise width-dependent drawing loops. The smaller format tests check for nonuniform readbacks and record hashes. For seven formats the probe also directly calls the linked SDL_BlendFillRects surface helper with blending disabled. The regular renderer normally takes a faster path for this operation.

The checked run completed 1,104,570 instructions. It observed 5,311 transfers across 225 distinct pairs at 99 sites. Of those pairs, 60 were indirect calls and 165 were jumps, including intra-function branches. The xbox.json manifest contains the observed pairs bound to the executable digest. The renderer.json receipt includes stage totals, readback hashes and transfer frequencies. This tests guest software rendering under CPU emulation. It does not demonstrate a visible window, GPU support, or that the game's normal path selects this renderer.
