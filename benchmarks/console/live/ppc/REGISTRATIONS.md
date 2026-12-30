# Wiicross callback registration audit

Run from the repository root against the two original DOL files. The last command only needs the checked-in receipts.

```sh
for platform in gamecube wii; do
    test -d "benchmarks/console/live/$platform" || continue
    python3 benchmarks/console/live/ppc/registrations.py "$fixtures/ppc" "$platform" --check
done
python3 benchmarks/console/live/ppc/test_registrations.py
```

The audit checks both image hashes and joins the 31 GameCube and 39 Wii PCs to the independent paths in each platform's `checks.json` and `paths.json`. It decodes every aligned text word in each DOL, including code outside the translated module. All addresses in the output are guest addresses. No image bytes are included.

- Four direct loader sequences construct 0x80001800. The other two load through an r13 slot. Each slot has two direct stores, a clear and a setter with one direct caller. That caller supplies the same loader address. The destination lies outside both text sections.
- Both RFI instructions receive the next instruction's cached address at their sole direct caller. The code clears its top two bits before loading SRR0 and disables instruction translation. The actual PCs are 0xa430 and 0xc930. The recorded aliases do not count as virtual destinations.
- Each constructor walk encounters the initial 0xffffffff sentinel. Each destructor loop compares an unsigned index against a zero count derived from its two linker addresses. The image contains no entries for those loops to invoke at initialization.
- The conditional records give the scope of the static check. A direct r13 record shows the small-data slot, its initial value, all immediate word loads and any overlapping D-form stores. The indexed and exit-list records check initial table contents. Argument records identify callable entry points where applicable. Object records list nearby loads with the expected displacement. They count stores with matching displacements anywhere in text, including unrelated objects. The digest covers sorted big-endian store PCs for the matching word stores. The USB displacement names the list head.

The store scan covers ordinary byte, halfword, word, multiple and floating-point D-form stores including update forms. It cannot rule out writes via indexed addressing, adjusted bases, bulk copies, callbacks, devices or code outside the DOL. A matching displacement alone does not identify an owner. The scan cannot establish that every conditional callback remains empty throughout execution. Only a guest-produced in-image destination observed at the transfer qualifies as a new binding. This audit adds none.
