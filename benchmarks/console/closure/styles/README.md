# Xbox font styles and unsupported-format cleanup

Use Python 3, a C compiler, Unicorn 2.1.4 and Capstone 5.0.9. Run from the Zword repository root.

```sh
python3 path/to/xbox_font_styles.py release/neverball-nxdk-v0.2.0-alpha.2.xbe release/Neverball/ttf/DejaVuSans-Bold.ttf results --bench benchmarks/console
```

The script verifies both file digests. It uses the Xbox kernel and memory adapter in uc_xbox.py and permits guest CPUID and RDTSC under Unicorn. The only host inputs after initialization are font bytes, UTF-8 labels, stack arguments and scalar parameters such as colors and style flags. The release's SDL code creates both stream objects and the loaded font. Its own routines install the callbacks.

The first stage expects the pinned build to reject a small generated BDF bitmap font. That stage measures error handling. The next stages open the release's TrueType font at 22 points, select normal or monochrome hinting, set outline and style, and exercise both solid and shaded text. All four indexed surfaces must have plausible dimensions, channel widths and a mixture of zero and nonzero pixels. The script records hashes of the visible rows, frees the surfaces and font, and verifies unchanged guest text and original TrueType bytes.

The checked run completed 3,365,527 guest instructions. It observed 13,627 indirect transfers across 270 distinct pairs at 195 sites. The manifest contains every distinct observed pair, including overlaps with the baseline font test. The font_styles.json receipt includes call counts, pixel hashes and per-stage traces. This is a CPU test of the linked libraries and does not exercise display output.
