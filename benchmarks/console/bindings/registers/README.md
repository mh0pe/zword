# Neverball register calls and jumps

[The probe](objects.py) uses the [original Xbox fixture and build](../memory/README.md) and the release's own instructions. It checks the JPEG memory manager, registration stores and global slots, writer arguments, object fields, archive operations, game states and indexed jumps. In particular it verifies that the range guard rejects a selector outside its table. For a conditional transfer the host can supply ordinary arguments, object storage and a starting instruction. Each destination must come from an actual guest instruction, field or table. Calls must push the correct return address. The probe compares the executable section with the original and checks the XBE digest again at the end.

For the game state tests the host selects table bases captured by Cxbx. The original code loads the method from each table. The RWops probe substitutes scratch space for the allocator return. The encoder caller at 0x9f80f is decoded from the original executable outside the earlier node set.

For the game state tests the host selects table bases captured by Cxbx. The original code loads the method from each table. The RWops probe substitutes scratch space for the allocator return. The encoder caller at 0x9f80f is decoded from the original executable outside the earlier node set.

[Observations](observations.json) describe how the individual pairs were obtained. Reaching target entry from a controlled path does not imply a full callback ran or that this path occurred during gameplay. Some paths expose additional sites on the next translation pass.

Run from the repository root with the dependency versions in the memory probe.

```sh
set -eu
d=benchmarks/console/bindings/registers
xbe="$fixtures/xbox/neverball-nxdk-v0.2.0-alpha.2.xbe"
out=$(mktemp -d)
python3 "$d/objects.py" "$xbe" "$previous_build" "$out"
cmp "$out/xbox.json" "$d/xbox.json"
cmp "$out/observations.json" "$d/observations.json"
```

Two new state switches also match the earlier spill detector. The [range checks](spill.json) cover all 29 indices and both default branches. Starting one instruction later than objects.py, the independent detector must reproduce the exact archived results plus these 17 distinct pairs. The ledger counts each pair once.
