# Console replay on the 6,376 original candidates

**553 of the original 4,421 rejections now compile independently in strict mode.** All 1,955 original successes still compile. The other 3,868 entries produce C in a shared module and require live dispatch, platform services or both. There were no unlifted instruction locations in the measured graphs. This is a property of the four fixture builds, with their library code and the current guest model.

| Platform | Identified starts | Original 512 | New 512 | New strict including larger graphs | Newly static | Dynamic only | Service only | Both |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| [GameCube](gamecube.csv) | 918 | 268 | 359 | 376 | 108 | 105 | 139 | 298 |
| [Wii](wii.csv) | 1,183 | 325 | 450 | 490 | 165 | 121 | 251 | 321 |
| [Xbox](xbox.csv) | 3,494 | 1,046 | 1,175 | 1,249 | 203 | 358 | 63 | 1,824 |
| [PS2](ps2.csv) | 781 | 316 | 344 | 393 | 77 | 37 | 208 | 143 |
| Total | 6,376 | 1,955 | 2,328 | 2,508 | 553 | 621 | 661 | 2,586 |

The first two compilation columns hold the 512-node cap fixed. Another 180 graphs were independently retranslated with `--limit 65536 --strict` and compiled to nonempty objects. The largest used 6,532 nodes. Compiling does not guarantee normal return, a valid signature or a game that runs end to end.

[Machine-readable coverage](summary.json) · [Selected comparisons and tools](comparisons.json) · [GameCube sites](gamecube-sites.csv) · [Wii sites](wii-sites.csv) · [Xbox sites](xbox-sites.csv) · [PS2 sites](ps2-sites.csv)

## What was checked

* [Original baseline](https://github.com/mh0pe/zword/tree/9c324567aa8ff848b0586b21126e01d0e960626b/benchmarks/console), [performance branch](https://github.com/mh0pe/zword/commit/a51edee5642d8952e76d1fd3471ee4dc45012695) and [Thumb reconstruction](https://github.com/mh0pe/zword/commit/ca7f4eeb00176ba815d32b93b31a44c9f4a68222) were integrated. The new CLI also amortizes translation across repeated callees. There was no controlled comparison of the performance branch alone.
* The pinned Wiicross builds each passed 152,732 observations. Dungeon Game passed 20,480 and Neverball passed 384. These 326,328 comparisons cover 17 selected complete routines and six inline regions. The original [fixture notes](../README.md) identify library functions, source adaptations and emulator checks.
* Four compatible x86 operations matched [upstream LeanNative](https://github.com/lfglabs-dev/lean-native/tree/07bd0faa51ddc63f005b31b05f3efc2033a89ff6/verification/machine-code/x86-64/coverage) state checksums over 128 cases with no defined-flag mismatches. Across the separate 126-item native x86-64 probe, all instruction lengths matched and Zword classified 40 as exact IR and 86 as opaque.
* PowerPC handles additional machine state, time base, reversed accesses, cache effects and traps. The EE path models delay-slot traps, additional COP0, MMI and VU0 behavior. Xbox adds implicit operands, repeated strings, integer operations, x87 forms and explicit faults. The original Xbox guest profile treats XGETBV as an invalid opcode. Trapping is counted as a modeled terminal instruction.
* Constant propagation excludes competing entries and call barriers. An alternate root can invalidate a constant. An absent weak symbol now follows the actual guarded path on Nintendo and PS2. On Xbox a 12-byte indexed record previously yielded a false code pointer from a non-pointer field. The new scanner accounts for the scaled index. Mutable tables remain candidates.

## Dynamic execution

The fixed population stays at 6,376 addresses. Starting with those roots, a probe initialized each image's file-backed RAM and stack and ran each entry with otherwise zero arguments and a budget of 4,096. A miss supplied an additional root only when the destination fell inside the executable file bytes and satisfied instruction alignment. We repeated the probe, adding 40, 10, 6 and 6 unique roots. The last full rebuild included 62 supplemental roots and 612,328 instruction nodes. Closure counts for the original entries exclude supplemental roots.

The primary census and the final replay are different checks. The individual comparisons compile and run a selected routine or region. The shared dispatcher also passed [315,776 checks](linked.json) on the 17 complete selections grouped by image. The remaining 10,552 inline checks use explicit exits in the single-entry harness. These rows overlap the original comparisons and must not be added to the total.

For every dynamic site the test harness established two synthetic states, each selecting a different translated guest PC. A one-step budget isolates the destination update, including EE delay-slot effects. This checks transfer behavior, not which pointer a game normally supplies. The [XBE pointer test](table_replay.json) independently checked 1,215 site and destination pairs from 115 guarded sites using the original file words and Capstone. Interpreter selection never assumes those words remain intact in guest memory.

Only an executed service can satisfy an external dependency. A kernel name and stack layout alone cannot emulate its effects. For register-loaded imports the handler is eligible only when the guest register and the current slot both still match the verified original ordinal token. An overwritten slot falls back to guest dispatch. The harness checks successful cleanup, missing handler and wrong cleanup for each import site, and also tries a patched slot at every register alias.

All 3,310 injected transfers across 1,655 dynamic sites passed. Xbox also passed 720 kernel protocol checks across 227 direct sites and 13 register aliases, plus 13 checks on patched slots. These checks validate the invocation protocol only.

At the end of the synthetic run, 119 entries reached a PC outside the translated graph. Those destinations comprised 116 null values and three values outside executable sections. No further executable PC was observed with these inputs. This does not establish that other inputs cannot reach new code.

| Probe result | Meaning |
|---|---|
| 0 | Returned within budget under the supplied state. No source comparison is implied. |
| 1 | Memory, alignment, missing machine state or unsupported execution mode |
| 2 | Budget exhausted |
| 3 | Unmapped guest PC or failed target guard |
| 8, 9 | Arithmetic exception or guest trap |
| 10 | Unbound or failed service |
| 11, 12 | Undefined double-shift count or missing segment base |
| 13, 14 | Guest breakpoint or invalid instruction on the Xbox profile |

Of the original 4,421 rejections, 2,002 returned under the synthetic inputs. This probe is separate from the oracle checks. Many entries require a valid object, allocator, descriptor, stack frame, interrupt state or other game-specific input. An entry can have complete instruction coverage and still fault immediately with those inputs missing. This run neither starts a game nor measures frame rate.

## Runtime requirements

The dispatcher reads guest state at the actual transfer. The graph labels each entry using the union of direct and proven control-flow dependencies. “Dynamic only” means no external service was seen before a dynamic boundary. A callback can still reach a service. An entry can have both kinds of dependency. No runtime register, callback object, or guest pointer is treated as a host code address.

`CPU.service` has the C signature `int (*)(CPU *, const char *, u32)`. Initialize the CPU and supply valid RAM and register contents. A zero response means the handler applied all required effects. Absence or failure stops with fault 10 unless the handler already raised a fault. Do not install a success-only stub for actual gameplay.

| Guest operation | What the handler receives |
|---|---|
| Xbox kernel thunk | A verified ordinal, signature and slot address. The handler performs register and memory effects, pops the guest return address and applies the required cleanup. The generated code checks the return word and final ESP. |
| Xbox CPUID, RDTSC, WBINVD or HLT | Site PC. Provide appropriate machine state and synchronous device behavior. |
| EE syscall, cache, VU status | System call number from r3, instruction PC for cache handling or previous VU status. A status handler must return a fresh 12-bit sample through the CPU. |
| Nintendo system call, I-cache or SPR access | PC, cache block, destination GPR index or source word, according to the operation. SRR state must be valid to resume from an interrupt. |

Machine-state and math limitations matter. A stale PowerPC FPSCR read or an unsupported FP mode faults. A guest cache operation can require code revalidation. The Xbox repeated-string loop shares the execution budget with the caller. Guest memory is synchronous and private to the CPU. The x87 F2XM1 approximation differed by up to three units in the last place in a 4,097-input host comparison. No complete device model, JIT invalidation, system loader or asynchronous VU execution is assumed.

## Reproduce

Use Bash and the [fixture setup](../README.md#reproduce) first. Run these commands from the repository root on Linux, with fresh output paths. `$fixtures` and `$ZWORD_CONSOLE` refer to the same images and executable as in the setup. The additional rounds include executable destinations seen in the prior rounds. The original population remains fixed.

```sh
d=$(mktemp -d)
bench=benchmarks/console
python3 "$bench/module_test.py" "$ZWORD_CONSOLE"
python3 "$bench/power.py" --bin "$ZWORD_CONSOLE" --cache "$fixtures/ppc" --linked
python3 "$bench/ps2.py" "$ZWORD_CONSOLE" "$fixtures/ps2" --linked
python3 "$bench/xbox.py" "$ZWORD_CONSOLE" "$fixtures/xbox" --linked
python3 "$bench/coverage_sample.py" "$ZWORD_CONSOLE" "$fixtures" --count 10000 > "$d/current.json"
python3 "$bench/corpus.py" "$ZWORD_CONSOLE" "$fixtures" "$d/round0"
python3 "$bench/check_static.py" "$ZWORD_CONSOLE" "$fixtures" "$d/round0" "$d/current.json" > "$d/large.jsonl"
prior=()
for i in 1 2 3 4; do
    prior+=(--extend-from "$d/round$((i-1))")
    python3 "$bench/corpus.py" "$ZWORD_CONSOLE" "$fixtures" "$d/round$i" "${prior[@]}"
done
python3 "$bench/table_replay.py" "$fixtures"/xbox/*.xbe "$d/round4"
```

For the baseline, build `zword-console` at `9c324567aa8ff848b0586b21126e01d0e960626b` in a separate worktree. Run the baseline version of `coverage_sample.py` with the same arguments and write its output to `$d/original.json`. Then run the comparison from this branch.

```sh
python3 "$bench/reconcile.py" "$d/original.json" "$d/current.json" "$d/round4" "$d/large.jsonl" "$d/receipts"
```

Each per-entry CSV records the address, original and new 512-node compilation result, shared-graph requirements, strict node count where available, and the synthetic run's status and final PC. Each sites CSV lists the transfer PC and available evidence. These are measurements of the pinned inputs. Binaries, guest memory and generated game C stay out of the repository.
