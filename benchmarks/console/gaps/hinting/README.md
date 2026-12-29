# Xbox TrueType hinting and variation observations

Run from the Zword root with Python 3, a C compiler, fonttools 4.69.1, Unicorn 2.1.4 and Capstone 5.0.9. The executable is the only release input.

```sh
python3 path/to/xbox_hinting.py path/to/neverball-nxdk-v0.2.0-alpha.2.xbe results --bench benchmarks/console
```

The probe creates a triangular test glyph with TrueType instructions for measuring, moving, aligning and rounding points. It calls the linked SDL_ttf and FreeType routines with a memory stream, different pixel sizes and a weight change. The weight probes invoke two complete TrueType driver routines using entry points read from the release's multi-masters service record. These entry choices are harness calls and do not count as observed transfers. Guest code initializes all runtime objects and callback tables. The CPU adapter supplies kernel services. Unicorn handles CPUID and RDTSC. Both the executable and input font are checked for modifications after the run.

The checked run executed 439,071 instructions and 1,649 indirect transfers at 196 sites with 253 unique pairs. A solid 9 by 17 indexed raster contained 16 foreground pixels. The xbox.json manifest records in-image runtime transfers. The hinting.json receipt includes call counts, the pixel digest and both outlines.

## Observed disagreement

The guest correctly returned the three default control points. At weight 750 the driver reported success and produced a changed outline. Its unscaled points differ from an independent FontTools instantiation of the same input, rounded to the nearest design unit.

| Point | Default | Guest at 750 | FontTools at 750 |
| --- | --- | --- | --- |
| 0 | (80, 0) | (-9, 35) | (80, 0) |
| 1 | (310, 700) | (317, 700) | (310, 735) |
| 2 | (540, 0) | (540, 0) | (547, 0) |

## Encoding control

The driver at 0x18daf0 reads the packed point list. The two calls to 0x18dc50 at 0x18f59b and 0x18f5a8 decode the X and Y deltas. The test records the remaining bytes at each input cursor and all seven signed results, including four phantom points, before the guest applies them to the outline.

Both inputs encode the same variation, with identical point-list and delta bytes. Only the tuple metadata indicating a shared or private point list and the required checksums differ. FontTools decodes identical variations and produces the same reference outline for both inputs.

With the shared all-points list, the original guest starts both the point count and X deltas with ten bytes remaining. It interprets the zero count as a delta control and the next byte 0x81 as signed −127. The first three X deltas are (−127, 10, 0) and Y deltas are (50, 0, 0). With a private list, the X decoder starts with nine bytes remaining at control 0x81. It returns X deltas (0, 0, 10) and Y deltas (0, 50, 0). All three resulting outline points now match FontTools exactly.

The script requires exact agreement for the private encoding and separately verifies reproduction of the shared-encoding discrepancy. The latter remains an observed incompatibility of the emulated guest path. No guest code or callback values were changed. Both runs must produce the same 253 observed pairs. The gvar.json receipt records both results. The original shared-case hinting.json and xbox.json remain unchanged. This comparison does not test generated C.
