# Project batch formats in 0.3.0-rc.1

Each native store is a project. **Opening a project never converts it.**
New batches follow the format already selected for that store. A new
project uses BLAKE3 for checks on the bytes of each stored section.
An older project with SHA-256 sections keeps writing SHA-256, including
when another binary is added.

## Inspect or convert a project

Use the standard build. The optional native SHA-256 implementation works
alongside either batch format.

```sh
cargo build --release --locked --bin zword --features native-sha256
zword=target/release/zword
"$zword" hash-info
"$zword" hash-info --store /path/to/project
"$zword" migrate --store /path/to/project --dry-run
```

Without a path, the report describes the new-project default. With a
native store, read `batch_sections.write_format` and
`batch_sections.algorithm`. The top-level SHA-256 scheme describes
content identities. Package version 0.3.0-rc.1 retains the 0.2.6 analyzer
identity, so the storage change preserves existing sweep keys and pins.

Close other clients and make a separate backup before converting.
Budget at least the reported `input_bytes` in additional space, plus
filesystem overhead. The dry run checks the files and reports `planned`.
The following commands are alternatives.

| Intent | Command |
| --- | --- |
| Upgrade to BLAKE3 | `zword migrate --store /path/to/project` |
| Verify and plan a downgrade | `zword migrate --to 03 --dry-run --store /path/to/project` |
| Restore the SHA-256 layout for 0.2.6 | `zword migrate --to 03 --store /path/to/project` |

Use `--to 04` to select BLAKE3 explicitly. An older executable cannot
read 04 packs. Downgrade with the current build before using 0.2.6 again.
A successful migration changes the active filenames and per-section
checks. It leaves compressed bytes, analysis results, manifests and pins
intact. Repeating a completed migration converts zero files.

## Selection rules

| Format | Section check | Behavior |
| --- | --- | --- |
| ZWDBAT02 | CRC-32 | Read only. Retained during conversion. The compatible writer for an older project is 03. |
| ZWDBAT03 | SHA-256 | Existing SHA-256 projects stay here until migrated. |
| ZWDBAT04 | BLAKE3, 32 bytes | Default for new projects in a standard build. |

For a new SHA-256 project, set `ZWORD_BATCH_FORMAT=03` when creating
the first batch. The setting only selects the default for a project
without a batch format. Later changes to the environment do not override
the project. The build option `--no-default-features` omits the BLAKE3
reader as well as the writer. Use the standard build to downgrade a
BLAKE3 store.

The format marker is `objects/.zword-batch-format`. A project predating
the marker is recognized from its existing pack footers. For a mixture
of unmarked layouts the writer favors 03 if any 02 or 03 pack is present.
A project without batches or a marker has no section format yet.
Do not edit the marker. A reader verifies each pack according to its own
footer and the SHA-256 in its filename.

## Recovery and scope

Migration accepts a private, ordinary native store registered as local
to this installation. Received stores and capsule wrappers are excluded.
On Unix, the command also requests an exclusive directory lock. Older
clients and external programs may ignore advisory locks. Keep the store
offline for the conversion on every platform.

The migrator validates the input packs before writing, checks existing
backup names, records a pending target and writes each replacement to
a private staging file. It syncs and verifies the new pack before retiring
the old name. Sibling `.zwb.v3` and `.zwb.v4` backups retain the original
bytes outside the active listing. A conflicting backup causes an error.
An exact backup from a prior conversion can be reused.

The conversion is restartable per pack. If interrupted, address the
reported cause and rerun the same command with the same target. While
the journal is present, ordinary project access refuses to proceed.
The upgrade does not silently finish on launch. Never remove the journal
to force a reader past an incomplete conversion.
