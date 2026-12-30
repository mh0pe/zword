# Recounting console dispatch evidence

Use a working tree with the four platform branches combined. From the repository root run

~~~sh
python3 -B benchmarks/console/live/audit_sites.py all
python3 -B benchmarks/console/live/test_audit_sites.py
~~~

For one branch, replace `all` with `gamecube`, `wii`, `ps2` or `xbox`. No game media or emulator is needed. The verifier checks the original site ledger, the current manifests, individual callback evidence, graph and differential counts. It does not rerun a game.

Each site counts once per platform. Additional destinations at a previously bound instruction increase the pair count only. External, conditional and caller-supplied outcomes remain outside the in-image count. Empty fields do not prove that a callback is unreachable.

When `xbox/cold/receipt.json` is present, `supplemental.xbox` reports cold-run and status-selector pairs separately and as a deduplicated union. The switch receipt must include 32 distinct destinations at `0x7ce82` and two default controls. New targets are grouped by sites with prior targets, tracked sites without targets and newly encountered PCs. Kernel transfers and other addresses outside the pinned text mapping are listed separately. These observations do not change graph totals until the manifests are updated, rebuilt and verified.

Optional vulkan.json and media.json receipts add their confirmed observations to the same union. The profiles section lists each trace separately. All traces must have the same 32 valid status-table destinations. A black scanout provides evidence for dispatch only.
