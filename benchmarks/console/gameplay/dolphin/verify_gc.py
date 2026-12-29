"""Recount DOL-validated branch steps from the local Dolphin trace."""
from collections import Counter
from pathlib import Path
import argparse
import hashlib
import json
import struct


def verify(image, steps, manifest):
    payload = image.read_bytes()
    data = json.loads(manifest.read_text())
    sha = hashlib.sha256(payload).hexdigest()
    if sha != data['sha256'] or data['platform'] != 'gamecube':
        raise ValueError('wrong guest image')
    header = struct.unpack_from('>54I', payload)
    sections = tuple(zip(header[:7], header[18:25], header[36:43]))

    def word(pc):
        for start, address, size in sections:
            if pc % 4 == 0 and address <= pc <= address + size - 4:
                return struct.unpack_from('>I', payload, start+pc-address)[0]
        return None

    counts = Counter()
    rejects = Counter()
    for row in steps.read_text().splitlines():
        if row.startswith('unexpected'):
            raise ValueError(row)
        if not row.startswith('0x'):
            continue
        pc, before, after = [int(s, 16) for s in row.split()]
        op = word(pc)
        if op not in (0x4e800421, 0x4e800420, 0x4e800021):
            raise ValueError('unexpected source opcode at ' + hex(pc))
        if after != before:
            rejects['pc_mismatch'] += 1
        elif word(after) is None:
            rejects['outside_text'] += 1
        else:
            counts[pc, after, 'call' if op & 1 else 'jump'] += 1
    wanted = {(e['site'],e['target'],e['kind']) for e in data['edges']}
    if not wanted or len(wanted) != len(data['edges']) or wanted != counts.keys():
        raise ValueError('manifest does not match recorded steps')
    return dict(sha256=sha, confirmed_steps=sum(counts.values()), rejects=dict(rejects),
                sites=len({pc for pc,_,_ in counts}), distinct_edges=len(counts),
                kinds=dict(Counter(kind for _,_,kind in counts)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image','steps','manifest'):
        parser.add_argument(name,type=Path)
    print(json.dumps(verify(**vars(parser.parse_args())), sort_keys=True))
