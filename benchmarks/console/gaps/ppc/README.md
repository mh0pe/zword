# Additional PowerPC callback tests

Use Python 3 and Unicorn 2.1.4. The first argument is the console closure directory
with sites.csv and ppc_ee/recover.py. The second is the fixture root containing
ppc/gamecube.dol and ppc/wii.dol. Both image digests must match the original
controlled manifests.

```bash
python3 -B ppc.py "$closure" "$fixtures" out
python3 -B rfi.py "$closure" "$fixtures" out
python3 -B verify.py "$closure" "$fixtures" out
```

| Image | Additional sites | Distinct source and target pairs |
|---|---:|---:|
| GameCube | 73 | 92 |
| Wii | 53 | 71 |

The two primary manifests contain observed in-text transfers only. The tests
exercise original guest code with controlled object addresses and selectors.
They do not establish that ordinary gameplay reaches every case. The harness
runs initializers such as newlib stream setup, the FAT device-table copy and
the Vorbis file wrapper. It also runs shorter slices from the original guest
to materialize registers or store callbacks before executing the load, mtctr
and branch. The parser runs use in-range input bytes. Each transfer checks
the live CTR against the source and observes the actual next instruction PC.
No script injects a chosen callee or modifies mapped DOL bytes.

The evidence file records per-case provenance. Repeated calls, table slots
with shared destinations and repeated stores are deduplicated by site and
target in the manifests. Six additional sites materialize a loader address
outside both DOL text ranges. Both constructor walks see an end sentinel
and both destructor walks compute zero entries. These ten cases stay
outside the transfer manifests.

The RFI receipts are separate. In both cases the caller materializes
a virtual address, the guest masks it to physical space and writes the two
save/restore registers. The receipt samples r3 immediately before each
mtspr and the machine state register before and after rfi. A read-only
physical mapping of the original text confirms the first fetched PC and
instruction. The observed physical PC and the corresponding DOL virtual
address are both recorded. No alias is silently promoted to a normal
in-text edge.
