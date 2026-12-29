# Xbox archive reader callbacks

Run at the Zword root with a C compiler, Python 3 with zlib and bzip2 support, Unicorn 2.1.4 and Capstone 5.0.9. The only release input is the pinned XBE.

```sh
python3 path/to/xbox_archive.py path/to/neverball-nxdk-v0.2.0-alpha.2.xbe results --bench benchmarks/console
```

Python creates small stored and deflated members, ZIP64 end records and streamed archives. The standard library verifies their contents. The executable's own miniz routines initialize archive objects in memory and from a file name, validate the central directory and members, extract to the heap and files, and iterate over data in 157-byte chunks. The test compares every output byte to the generated input. Negative checks cover a past-end member index and a valid BZIP2 member unsupported by this build.

The console adapter supplies kernel services. A host memory stream implements fopen, fclose, fseek, ftell, fread and fwrite at their guest API boundaries. The script supplies no callback pointers. The library installs allocation, input and output callbacks and performs its own decompression. The harness checks executable bytes against the release after all calls. This probe tests library behavior under CPU emulation, including rejection paths.

The verified run completed 2,252,333 instructions and 222 indirect transfers at 45 sites with 60 unique pairs. See archive.json for hashes, service counts, stages and transfer frequencies. The xbox.json manifest contains all observed pairs bound to the executable digest.
