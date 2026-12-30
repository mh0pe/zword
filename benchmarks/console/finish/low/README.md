# Xbox indirect sites below 0x110000

Run from the repository root with a local copy of the pinned Neverball XBE and the generated Xbox module. Use the same Unicorn, Capstone, Pillow and kernel adapter dependencies as the console probes.

```sh
python3 benchmarks/console/finish/low/examine.py "$XBE" "$BUILD" "$OUT"
```

The probe hashes the release executable before and after the run, checks loaded executable sections, and checks site membership in `xbox.mod/nodes.bin`. All fixtures are generated from scalars or color ramps. No assets or audio output are needed.

* `xbox.json` holds executed indirect transfers. `observations.json` identifies their producers. The compression case runs the PNG encoder setup and checks the guest compressed byte against Python zlib. The bit packing cases use the original wrappers with 3 and 11 bits. The PNG header error test passes a signature only and verifies that the XBE handles the failed read and returns to its caller.
* The seek wrapper tests stop after entering the shared helper, keep the guest stack argument, and resume at its load near the indirect call. The PNG warning and error tests start at their field loads using the guest's initialized PNG reader. These are isolated binding checks. They stop at the callee and make no claim of gameplay reachability.
* `empty.json` records zero slots or counts and the actual branch past each optional transfer. The PNG writer runs all 13 rows. Other checks resume at the relevant guard with an initialized object, frame or startup state. These checks describe the tested configurations. They do not prove that other callers cannot install a callback.
