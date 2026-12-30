# Dungeon Game callback paths

The pinned PS2 game leaves 48 instructions without an observed in-image destination. Of these, 46 have a verified conditional bypass and two require an input supplied by a caller. All 48 stay out of the concrete target set. The original ELF and the file-backed part of the guard harness's guest image compared equal before and after execution.

| JALR sites | What the release does | Check |
|---:|---|---|
| 43 image decoder | The memory loader clears the read pointer and refill flag. | Each site's own disabled branch cuts all paths from its routine's entry to the JALR in the local control-flow model. The generated C and Unicorn reached the same bypass. |
| 2 image APIs | The first argument points to a 12-byte callback structure. | Paired MIPS loads and stores copy the three pointers onto the stack. The branch operand comes from its first word. No caller supplied this table. |
| 2 sound handlers | The SDK has functions for registering CD stop and fill buffer callbacks. | Only those functions have matching direct stores to the callback slots. Both slots stayed zero in the gameplay samples. |
| 1 SDK exit loop | The exit count starts at zero. | The initial decrement produces negative one and takes the exit branch. The ELF has no named atexit registrar and no matching immediate store. The count stayed zero in all samples. |

## Data and limits

[Source mode](source_mode.json) checks 48 files from the [pinned source](https://github.com/glampert/ps2-homebrew/tree/602441a6877a3136709d6320664340d52e3027a1/source). The [texture wrapper](https://github.com/glampert/ps2-homebrew/blob/602441a6877a3136709d6320664340d52e3027a1/source/framework/texture.cpp#L461) defines STBI_NO_STDIO. There is no linked stdio table to reuse. Across the 18 application and framework compilation units and scanned headers, the sole reader reference outside stb_image.h is stbi_load_from_memory. This is a lexical check of pinned files. SDK code, asset headers and macros generated elsewhere require separate evidence.

[The binary audit](audit.json) indexes the 48 sites by PC. The immediate scan checks the exact API entry, SDK slot and exit table low halves against ADDI, ADDIU, ORI, DADDI, DADDIU and high-opcode memory forms. It checks matching GP displacements separately. It finds no incoming direct branch or recorded indirect destination anywhere inside the two callback APIs or the two audio registrars. Four byte sequences matching interior addresses occur in one named embedded sample resource. None matches a function entry. The scan cannot exclude computed pointers, out-of-band writes or a different caller of the public APIs.

Each cfg_counts array gives the number of reachable instruction addresses with ordinary branch alternatives and with one specific guard forced to its recorded bypass. Calls may return. Jump tables use the module's recorded destinations. The walk starts at the function entry and treats delay slots as part of the branch. A cut establishes the conditional control dependency under this model. It does not prove a whole-program invariant for arbitrary external contexts. The [earlier guards](../../gaps/ps2/README.md) are replayed with Unicorn. The C comparison initializes both memory entry points on a scratch stack prefilled with nonzero bytes and checks the resulting zero fields. It runs each slice to its expected successor. Neither a callback address nor an extra path is inserted into the game.

## Live comparison

[Game and decoder results](play.json) extend the [earlier gameplay test](../../next/ps2/README.md) to execute the image routines at 0x1025e0 through 0x10e53f in generated C. The guest runs its own input, menu, level, player and drawing logic with Play! providing the remaining platform and graphics services. The observer reads the live argument and branch registers in both engines. Each run must reject unexpected registration or callback API entry, enabled reader guards and nonzero SDK slots at main or world update. The observer has no guest writes.

| Input | Generated steps | Generated transfers | Distinct pairs from C | Matching player samples | Matching images |
|---|---:|---:|---:|---:|---:|
| Idle | 216,393,251 | 23,748 | 19 | 104/104 | 4/4 |
| Move and attack | 216,658,472 | 23,775 | 23 | 104/104 | 4/4 |

All generated transfer frequencies matched Play!. Fourteen pairs per run moved from emulator execution into C. They were already observed in the previous whole-game trace. The attack run retained one SDK frequency difference at 0x12abb4 to 0x12adac, with 5,119 mixed and 5,131 Play! transfers. Idle had no count differences.

Each of four processes observed 29 memory-loader entries from the game's texture wrapper. The read guard at 0x1063e8 was disabled in all 88 visits and the skip guard at 0x109548 was disabled in all 89 visits per process. The other 41 decoder guard checks came from controlled slices. Each process sampled the three SDK globals and compared all loaded text bytes once at main and on 779 world updates. The test ends in gameplay. It does not exercise shutdown or continuously watch for transient writes.

## Reproduction

For the offline checks, run `python3 test_ps2.py` in this directory. For the full comparison, start with the [original releases and generated modules](../../next/README.md) and the [Play! build prerequisites](../../next/ps2/README.md). Set absolute paths for the console directory, fixture root, build directory, full pinned source checkout and an empty Play! working directory containing src, play_libretro.so and libretro.h. The source check needs the full pinned checkout, including Makefile and the third-party headers. The binary audit needs GNU nm, a C compiler, Capstone 5.0.7 and Unicorn 2.1.4. The published gameplay run uses the same PS2 module as the previous four-system run.

```sh
set -eu
here="$PWD"
elf="$fixtures/ps2/source/demos/bin/dungeon_game.elf"
python3 -B source_mode.py "$checkout" >"$work/source-check.json"
cmp source_mode.json "$work/source-check.json"
python3 -B audit.py "$elf" "$build/ps2.mod" --console "$console" >"$work/audit-check.json"
cmp audit.json "$work/audit-check.json"
cd "$work"
python3 -B "$here/observe.py" "$elf" "$build/ps2.mod" --console "$console" >receipt.json
```

The gameplay verifier checks the complete generated pair sets, visit counts, player samples, frame hashes and integrity constraints before writing its receipt. Timing and SDK transfer frequencies can change. Use `--check-only` on a previously completed run directory to recheck the private logs and frames.
