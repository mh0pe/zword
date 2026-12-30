# Wiicross Wii cold callback probes

Run `python recover.py /path/to/wii.dol /path/to/new-output-directory` with
Unicorn 2 installed. Use an empty directory to keep the incremental
`wii.json` separate from the snapshot-based manifest.

The probe rejects any other DOL digest. It loads the sections read-only,
uses scratch space for the stack, globals and objects, then runs original
PowerPC instruction ranges for registration and dispatch. The host supplies
no callback address. Each transfer must reach the value stored by guest code
and have the expected link-register effect. The run stops at target entry.

* At 0x80032450 the shutdown path calls the default callback 0x80031c8c
  installed at 0x800337dc. The probe assumes no intervening replacement.
* At 0x8001f428 the controller disconnect path calls 0x8001c2c0 for event 4.
  The guest caller supplies the callback to the constructor. The probe
  substitutes a zeroed allocation and skips unrelated setup and pending work.

These are conditional block executions. Neither transfer proves ordinary
gameplay reachability or that the set of possible targets is complete.

## Unresolved conditional branches

The same script checks four bypass paths on the original DOL. The [guard records](wii-checks.json) include the start, controlling branch and observed successor. A return to zero ends the empty device test. These
trials are separate from the two recorded transfers. No bypass counts as a
recovered target.

| Site | Condition exercised | Observed guard |
| --- | --- | --- |
| 0x8001ce84 | Execute startup at 0x80004108 to derive r13, then enter the matched-device path at 0x8001ce4c with status 0x14 | 0x8001ce78 returns because 0x8045de2c is in zero-initialized BSS |
| 0x80023330 | Start at 0x80023300 with an empty queue, then repeat with one zeroed request | 0x80023328 skips the loop, or 0x8002336c falls through if request offset 16 is zero |
| 0x8001d80c | Execute the game's call at 0x80004ab4 through 0x8001d834 and exercise the successful poll branch at 0x8001d804 | 0x8001d804 skips the callback because the caller supplied zero in r4 |

These branches could still execute under different conditions. In particular,
zero-initialized BSS does not rule out indirect writes during gameplay.
