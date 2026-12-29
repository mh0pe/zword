"""Filter 32-bit guest exception samples in the pinned Neverball release.

Run replay.sh again in a clean work directory with WINEDEBUG=-all,+seh,
timeout 40 and stderr in a private file. Pass that file and the bound Xbox
module's nodes.bin. No host memory or registers are emitted.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("private_log", type=Path)
parser.add_argument("nodes", type=Path)
args = parser.parse_args()
nodes = {pc for pc, in struct.iter_unpack("<I", args.nodes.read_bytes())}
counts = Counter()
with args.private_log.open("rb") as log:
    for line in log:
        m = re.search(rb":seh:dispatch_exception eip=([0-9a-fA-F]{8}) ", line)
        if m:
            pc = int(m.group(1), 16)
            if 0x11000 <= pc < 0x1de000:
                counts[pc] += 1
print(json.dumps({
    "events": sum(counts.values()),
    "distinct_text_pcs": len(counts),
    "matched": len(nodes.intersection(counts)),
    "outside_module": sorted(map(hex, counts.keys() - nodes)),
    "pc_counts": {hex(a): n for a, n in sorted(counts.items())}
}, indent=2))
