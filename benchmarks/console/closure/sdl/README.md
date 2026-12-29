# Xbox SDL video lifecycle

Run from the Zword repository root with Python 3, Unicorn 2.1.4, Capstone 5.0.9 and a C compiler.

```sh
python3 path/to/xbox_sdl_video.py path/to/neverball-nxdk-v0.2.0-alpha.2.xbe results --bench benchmarks/console
```

This test exercises guest SDL video initialization, window creation and destruction, and shutdown. The host supplies the cached display mode read by XVideoGetMode at data address 0x2738a0, using 640 by 480, 32 bits per pixel and 60 Hz. It supplies the window title and stack arguments. The Xbox adapter provides kernel services. Unicorn executes CPUID and RDTSC. The guest builds its own runtime dispatch tables. No function pointers are supplied by the test, and it verifies unchanged executable sections.

The pinned run returned success from SDL_Init and a guest window pointer from SDL_CreateWindow. It completed all four calls in 65,168 guest instructions with 109 indirect transfers, 26 pairs and 14 sites. See sdl.json for per-operation counts and xbox.json for the digest-bound manifest. The cached mode substitutes for hardware mode setting. This headless CPU test does not verify rendering or a visible window.
