# Wiicross callbacks

These [PowerPC probes](routes.py) use the [level selection checkpoints](../../next/nintendo/README.md) for the GameCube and Wii releases. The verifier checks the original DOL and the checkpoint. Unicorn maps the captured RAM read-only and uses a separate area for scratch stacks and objects. The probe exercises original guest registration, loads and transfers. It checks the destination and link state, stopping at target entry. For the reset list it also checks the links and sentinel and supplies a success result before moving to the next record.

The [GameCube](gamecube-checks.json) and [Wii](wii-checks.json) records identify the producers, slots or list entries for the conditional executions. A captured table establishes which callbacks were registered at that point. It does not establish that the calls ran during gameplay. Neither guest memory snapshots nor game images are in the repository.

Use the original DOLs and the corresponding local checkpoints from the capture procedure linked above. Set each checkpoint directory to contain memory.bin, registers.bin and events.json. From the repository root run the following with Unicorn 2.1.4 installed.

```sh
set -eu
d=benchmarks/console/bindings/nintendo
for k in gamecube wii; do
    python3 "$d/routes.py" "$k" "$fixtures/ppc/$k.dol" "$scratch/$k-private" "$scratch/probes"
    cmp "$scratch/probes/$k.json" "$d/$k.json"
    cmp "$scratch/probes/$k-checks.json" "$d/$k-checks.json"
done
```

A fresh capture can differ in timing or placement. Compare the checkpoint digest before interpreting differences. The [additional Wii paths](../wii_extra/README.md) use the executable without this checkpoint.
