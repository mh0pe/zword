# Wiicross callback exclusions and extended play

These receipts concern the pinned homebrew releases, the checked-in synchronous
cold hosts, and a closed set of indirect edges. They do not establish
unreachability on every Wii or GameCube hardware configuration.

| Check | GameCube | Wii |
|---|---:|---:|
| Reviewed conditional transfers | 24 | 34 |
| No path in the synchronous model | 4 | 16 |
| Guard and owner exclusions within the model | 20 | 18 |
| New observed destinations | 0 | 0 |
| Cold translated guest instructions | 1,320,359,993 | 1,338,003,087 |
| BCTR and BCTRL steps replayed by Unicorn | 57,519 | 57,564 |
| Gameplay frames | 796 | 796 |
| Distinct framebuffers | 429 | 443 |
| Positions visited | 170 | 170 |
| Cell array changes | 79 | 79 |

## Execution

The longer controller schedule retains the 38-frame baseline, then adds a
serpentine traversal with marks and sustained directional input. The generated
PowerPC C starts at the original DOL entry, follows the physical startup
module, and uses the existing cold host services. Only the host input length
and host tracing change. Both original digests and the 38-frame pixel and cell
prefixes must match. The two full cell streams also match. Pixel streams
differ between systems. The guest's internal frame timer wraps during the
longer session, so receipt validation checks it against the logged timer
separately from the presentation index.

The extended trace records CTR, LR, CR and PC before each cached indirect
transfer. Unicorn executes each BCTR or BCTRL instruction from the original
text and compares the branch destination, preserved registers and link
semantics with the generated C trace. The two physical transitions are checked
separately. This extends the generated C trace and the Unicorn branch replay.
The prior Dolphin reference covers the original prefix only. No pending
callback was observed. Five of the pending guards ran 16,422 times per
system. The longer schedule expanded gameplay coverage but reached no
additional indirect branch pairs. The cold run alone cannot prove a callback
dead.

## Static evidence

The per-PC `flow.json` rows retain direct reachability before any guard cuts.
The verifier decodes every aligned word of the single DOL text segment. It
includes conditional successors, call continuations, the generated graph's
registered destinations, the cold transfer records and all 43 checked switch
entries on each platform. Calls may return and BLR returns are represented at
call continuations. The physical phase rejoins at the observed cached entry.
The base roots include the DOL entry and every executed text PC.

* `sync` models the checked-in host services, including the main-thread
  handoff. Unavailable threads and absent devices do not generate new roots.
* `original` restores guest bodies in place of the host services.
* `linked` adds trace roots and every known in-image indirect destination.
* `wide` adds literal in-image text pointers at every byte offset in the DOL,
  including unaligned offsets. This deliberately overestimates possible entry
  points. It cannot enumerate arbitrary computed addresses.

A `no-sync-path` result requires the transfer PC to be absent from the entire
synchronous walk, even with both successors of all direct conditional branches
available. Other build and device profiles may admit a path. A
`producer-cut` result requires the audited input to force the equality branch
and a reverse walk to find no route from the widened roots to the site when
only that guard is restricted. Other conditional branches stay unrestricted.
Every guard used for a producer exclusion has the expected comparison and EQ
condition field. The verifier checks for alternate entries between operand
setup and guard. The one extra predecessor per build selects another PNG
allocation size. The alternate path preserves the null callback in r0.
The checked producer patterns and default-owner assumptions are as follows.

* The PNG constructors receive null hooks from direct application callers.
  The wrapper and field checks use the ordinary ABI, independent PNG owner
  and metadata records, standard zero initialization and the verified reset
  paths. The numeric metadata setters operate on separate objects.
* The audio object is cleared before use. Indexed listener tables start empty.
  The registration scans cover recognized address forms and direct stores.
* The GameCube disc paths read the zero SDA slot at r13+0x208. The Wii IPC
  operand comes from the direct request initializer under normal request
  ownership, with no intervening asynchronous writer.
* The exit-list pointer starts null. The only non-stack D-form write overlapping
  +0x148 is a doubleword in the contiguous floating-point register context save.
  Thread context storage is independent of the C library reentrancy object.

The other unbound CTR instructions encountered during the synchronous walk
are the two GameCube loader sites (0x80007d44 and 0x800098a0, both targeting
0x80001800) and the two constructor sentinels (0x8007d190 and 0x80098af4).
The existing registration checks cover those separately. Five Wii sites still
lack a path after adding literal and trace roots (0x800263d4, 0x80026410,
0x800264ac, 0x80026874 and 0x80029538). The wider graph can bypass the
original guard at 0x80027ce4 via an alternate entry from 0x80028160.
The Wii site 0x80027cf8 consequently has only the synchronous exclusion.

These checks depend on conventional function entry and returns, valid typed
objects, the scanned producer forms and the specified indirect edges. Indexed
or shifted-base aliases, outside registration, firmware events and arbitrary
computed calls are outside the proof. Existing callback guards and unbound
dispatch remain intact. No null target or invented guest destination is added.

## Reproduction

Use the combined module and graph build described in the live README, a C11
compiler, Python 3 and Unicorn 2.1.4. Keep DOLs, generated code, raw traces,
images and frame data private. The scripts use the prior `cold.py`,
`cold.c`, `providers.py`, `registrations.py` and platform receipts.

```sh
set -eu
p=benchmarks/console/live
z=target/debug/zword-console
tmp=$(mktemp -d)
for k in gamecube wii
do
    mod="$build/$k.mod"
    dol="$fixtures/ppc/$k.dol"
    python3 -B "$p/ppc/extend.py" "$k" "$mod" "$dol" "$tmp/$k" --translator "$z"
    python3 -B "$p/ppc/proof.py" "$k" "$dol" "$tmp/$k" "$mod" > "$tmp/$k/extended.json"
    python3 -B "$p/ppc/flow.py" "$k" "$dol" "$build/$k.graph" "$tmp/$k" > "$tmp/$k/flow.json"
    cmp "$tmp/$k/flow.json" "$p/$k/flow.json"
done
python3 -B "$p/ppc/test_extended.py"
```

Compare `extended.json` against each stored file separately. Its `module`
digest identifies the exact local shared object and may differ with another
compiler. The checked-in receipts contain aggregate data only.
