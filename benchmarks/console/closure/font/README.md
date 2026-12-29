# Xbox font callbacks

This probe executes the SDL_ttf and FreeType code linked into the unmodified Neverball NXDK v0.2.0-alpha.2 XBE. The only additional input is the matching `Neverball/ttf/DejaVuSans-Bold.ttf` from the local release. Both digests are verified. No game files or rendered images are included.

## Reproduce

Use the Zword repository root, a C compiler, Python 3, Unicorn 2.1.4 and Capstone 5.0.9. In this example `runner` holds `xbox_freetype.py` and `release` holds the local inputs.

```sh
python3 runner/xbox_freetype.py \
  release/neverball-nxdk-v0.2.0-alpha.2.xbe \
  release/Neverball/ttf/DejaVuSans-Bold.ttf \
  results --bench benchmarks/console
```

The driver initializes the existing Xbox CPU profile with memory, TLS and kernel services. It copies the checked font bytes into guest RAM and calls the original SDL_RWFromConstMem. The executable's own export directory supplies SDL_ttf entry points. The driver exercises font initialization, face creation, UTF-8 text measurement, blended rasterization, SDL surface format conversion, disposal and shutdown. Labels and the 28-point size are controlled test inputs. Conversion uses the channel masks from Neverball's `share/image.c`. Unicorn handles the CPU feature query.

The probe verifies that raster dimensions match the measured dimensions and that every test surface has both visible and fully transparent pixels. It checks that the original loaded text and font bytes remain intact. Any extra OpenGL texture submission, full menu composition and display are outside this test.

`freetype.json` contains per-stage instruction and transfer counts, measured text metrics, service counts and transfer observations. `xbox.json` contains the unique digest-bound pairs. Each pair associates an executed near indirect transfer with its next executed guest PC. Every recorded site is re-decoded from the XBE and each destination must be in executable text.
