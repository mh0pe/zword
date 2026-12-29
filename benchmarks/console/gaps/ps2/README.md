# PS2 open callback audit

The verifier reads the 48 sites remaining after the JPEG resampler pass. Its inputs are the closure directory containing `ppc_ee/recover.py` and `resample/evidence.json`, plus the exact unstripped Dungeon Game ELF pinned in the script. Reproduce with Python 3, GNU nm, Capstone 5.0.7 and Unicorn 2.1.4.

```sh
python -B verify.py /path/to/benchmarks/console/closure /path/to/dungeon_game.elf /tmp/ps2-check
cmp sites.csv /tmp/ps2-check/sites.csv
cmp evidence.json /tmp/ps2-check/evidence.json
```

The CSV contains one row per unresolved JALR. Look up its hexadecimal PC in the JSON sites map for the executed path or caller-copy references. Instruction references index the instructions map, which records the original word and disassembly. The last PC of each trace is the stop reached before execution. Only an entry exactly matched by the caller scan receives a reference.

* 43 decoder dispatches. The texture loader's JAL at `0x102f94` calls `stbi_load_from_memory`. Both memory entry points execute their original initializers through entry to the first decoder. Their stores clear the read pointer and refill flag. Local guard runs use the resulting load context as the base register. For branch-likely delay-slot loads the verifier selects the exhausted-buffer predecessor by setting the buffer comparison result to zero. It executes the guard and checks the actual bypass successor. For skip and bulk read paths, the additional length branch leading toward JALR is listed separately and only checked statically. The zero read pointer disables the guarded path even when skip or EOF slots have no explicit zero store.
* Two callback API entries. The original instructions copy the supplied structure from the first argument. The scan found no direct caller of either entry. No callback structure was supplied to make these calls run.
* Two audsrv callbacks. The original handlers each test a zero initial slot. The corresponding registration functions contain stores to the slots, with no direct references found to these registration entries.
* One SDK exit loop. The initial exit count is zero. The original prologue decrements it to minus one and branches past the indirect call.

The scan covers aligned J, JAL, integer conditional branches and common REGIMM branch encodings in the executable text. It lists aligned 32-bit words equal to entry addresses in the file-backed load segment following text. These are potential references, not evidence of execution. Indirect calls, constructed addresses, alternate entry points, dynamically installed handlers and later stores remain possible. The local runs use Unicorn's little-endian MIPS64 CPU and scratch stack, with no device model or whole-game path claim. No dispatch is marked resolved and no callback target is synthesized.
