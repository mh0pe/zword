# Xbox font container readers

Run from the Zword repository root with Python 3, a C compiler, fonttools 4.69.1, Unicorn 2.1.4 and Capstone 5.0.9. The executable is the sole release input.

```sh
python3 path/to/xbox_containers.py path/to/neverball-nxdk-v0.2.0-alpha.2.xbe results --bench benchmarks/console
```

The harness generates a two-glyph TrueType font and packages it in resource forks, AppleSingle, AppleDouble and MacBinary containers. It directly invokes the linked FreeType initialization, face loading and disposal routines. The Xbox adapter provides kernel services. A read-only memory file service implements fopen, fseek, ftell, fread and fclose at their guest API boundaries. No host filesystem lookups are performed on guest paths. The guest library selects its own font drivers, searches for sidecars and creates its own callback objects.

Eight valid layouts must return a single face in the Test family with two glyphs. A ninth unsupported input must return the unknown format error. The harness checks closed file handles, successful disposal and unchanged guest text. This CPU test measures linked library behavior separately from gameplay.

The checked run executed 498,496 instructions and 3,406 indirect transfers spanning 193 pairs at 172 sites. The containers.json receipt includes attempted paths, parsed attributes, hashes and per-call counts. The xbox.json manifest contains every observed pair bound to the release digest.
