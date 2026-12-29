# Controlled branch recovery for GameCube, Wii and PS2

`recover.py` reads the original Wiicross DOLs and Dungeon Game ELF. Inputs are
pinned by the pre-existing gameplay checks. The script only publishes
site-target pairs from the checks' unobserved-site lists. These runs are
controlled instruction tests. They do not claim gameplay reachability,
exhaustiveness or full console emulation.

## Reproduce

Use Python 3.11 or newer and Unicorn 2.1.4. The fixtures root contains
`ppc/gamecube.dol`, `ppc/wii.dol` and
`ps2/source/demos/bin/dungeon_game.elf`. The second argument is the
original `gameplay/checks.json` file, before adding controlled observations.

```bash
python3 recover.py "$fixtures" "$checks" output
python3 verify.py "$fixtures" "$checks" output
```

The verifier checks the branch encodings, text membership, static table
words, per-case counts and unresolved-site complement before repeating
the runs and comparing all ten generated JSON files byte for byte.

## How to interpret the outputs

- `static/` records data-backed dispatches and initialized callback slots.
  They are conditional on the documented structure, slot or initializer.
- `controlled/` records actual CPU transitions under fixture inputs,
  including the previous static set. Never add the two categories together.
- `evidence/` identifies the code locations, data slots, table sizes, source
  instructions and sort call sites. `summary.json` lists the remaining PCs.
- The harness neither treats a callback field as a complete destination
  set nor injects a chosen destination at an indirect branch. Each accepted
  target must land inside the pinned image's text.

## Test boundaries

The jump table pass checks the PowerPC relative or MIPS absolute table
lookup sequence, compare, guard, scaled index and all text targets. Every
in-range slot was exercised in Unicorn starting at the index-to-address
instructions. Where a PowerPC base was inherited, its original lis/addi
pair ran first. Some earlier game conditions can limit which slots occur
during gameplay. Slot coverage is local to the dispatch sequence.

Sorting starts before the original caller materializes its comparator.
Seven deterministic pointer arrays, including duplicates, must come back
ordered with a preserved permutation. All guest comparator bodies execute.
PowerPC uses Unicorn. The PS2 guest requires R5900 three-operand MULT,
so its sort uses a small integer interpreter with explicit delay slots and
branch-likely semantics. Unknown opcodes, invalid data accesses and an
exhausted instruction budget are errors. The raw sort counts retain
previously observed edges for audit. Only newly tested sites enter the
controlled manifest.

Callback tests execute selected guest instructions from a constructor,
initializer or table getter, then the original load and branch sequence.
The records name those instruction addresses. Tests use isolated memory
for stream objects, arrays and stack data. The original mapped image stays
read-only. These slices end on entering the callee. User-supplied object
types, populated structures and argument values are controlled inputs.
This includes both concrete camera implementations and both vxprintf
callers. A source-level type allows a fixture but does not prove that a
specific game session constructed it on that path.
