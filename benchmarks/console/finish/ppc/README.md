# Wiicross optional callbacks

[recover.py](recover.py) exercises original PowerPC instructions at 24 GameCube and 31 Wii conditional callback sites. It checks the DOL digest and code section before and after the probes. The guest runs in Unicorn with a separate stack and temporary objects. The host supplies no function address.

The [GameCube checks](gamecube-checks.json) and [Wii checks](wii-checks.json) record start address, controlling branch, observed destination and the number of guest instructions per path. Several trials can cover the same PC. Each verifies a bypass only under the stated condition. No call was observed on these paths, so the two independent manifests contain no new edges. Do not merge an empty manifest over an earlier set of recovered calls.

## Reproduction

With Unicorn 2.1.4 installed, run the following commands from the repository root. Set `fixtures` to the directory containing the private `ppc` subdirectory.

```sh
set -eu
d=benchmarks/console/finish/ppc
out=$(mktemp -d)
for k in gamecube wii; do
    python3 "$d/recover.py" "$k" "$fixtures/ppc/$k.dol" "$out"
    cmp "$d/$k.json" "$out/$k.json"
    cmp "$d/$k-checks.json" "$out/$k-checks.json"
done
```

## What the paths establish

* For libpng the read and write callers supply the default arguments. The probe starts with nonzero incoming arguments and an allocation filled with 0xff. Guest code selects the built-in allocator, clears the structure and assigns the error and memory callbacks. The host supplies the allocation result and a normal return from setjmp. Probes then enter the individual consumer blocks against this initial state. The default deallocator wrapper clears its own argument.
* The serial listener loop walks every BSS entry. Both channel paths read the linked data table with each relevant index. The exit tests follow the linked runtime data pointer to its empty list, a common guard for all three exit calls on each console. The startup sequence supplies the small-data base for the remaining global fields. Hardware transactions are outside these probes.
* The Wii HCI initializer clears a 92-byte allocation. The synchronous IPC caller clears a 20-byte block before its completion logic. Those two tests substitute scratch allocations initially filled with 0xff. They exercise the state before any subsequent registration.
* Records labeled `empty scratch` assume absent fields in a test object. They establish the branch behavior for that input only. They cannot establish the value held by a live object.

A different registration, active device or later lifecycle state may reach a callback. A bypass alone cannot determine its target or prove the call unreachable in gameplay.
