# Xbox PNG callback observations

Run from the Zword repository root with Python 3, a C compiler, Pillow, Unicorn 2.1.4 and Capstone 5.0.9. Use the pinned Neverball release executable. No game data files are needed.

```sh
python3 path/to/xbox_png.py path/to/neverball-nxdk-v0.2.0-alpha.2.xbe results --bench benchmarks/console
```

The harness invokes Neverball's image_load at 0x15a80 and image_save_png at 0x16670. It also calls the linked libpng memory APIs directly. The Xbox adapter in uc_xbox.py provides kernel services. FileGuest implements open for reading and writing, read, write, flush and close at the game's file API boundary with one in-memory stream. Input arrays, output buffers and stack arguments are supplied by the host. The guest sets its own callback targets. The harness checks that executable sections remain byte-identical to the release.

Twelve 17 by 13 input patterns cover grayscale, RGB, indexed color with transparency, grayscale with alpha and RGBA. They include packed samples, 16-bit samples, split IDAT chunks and Adam7 interlacing. Python zlib compresses the generated inputs. The guest decodes them. The comparison checks dimensions, channel count and every output byte after expansion, 16-to-8 conversion and row reversal. Pillow supplies the palette reference and cross-checks the other inputs below 16 bits. A guest save and reload checks bottom-up RGB output. Four further cases encode and decode in memory with the guest's libpng and compare the encoded image through Pillow.

The checked run completed all 18 cases in 3,766,922 guest instructions. It recorded 5,905 indirect transfers across 58 distinct site and destination pairs at 28 sites. The png.json receipt records per-case hashes, counts and transfer frequencies. The xbox.json manifest contains the observed pairs bound to the release SHA-256. These are CPU emulation observations for specific routines. They do not measure gameplay, rendering or translated C performance.
