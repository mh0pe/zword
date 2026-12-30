"""Aggregate cold-run observations after guest execution has finished."""
from collections import Counter
import hashlib
import json
import struct


def check(ok, why):
    if not ok:
        raise ValueError(why)


def summarize(tmp, folder, log, reference, base, physical_steps, expected_steps):
    """Compare the frozen ledger with every execution of its indirect PCs."""
    review = json.loads((folder/"checks.json").read_bytes())
    check(review["sha256"] == reference["original_sha256"], "trace image")
    history = [(int(x[1],16),int(x[2],16),int(x[3])) for x in log if x[0]=="T"]
    hits = [x for x, in struct.iter_unpack("=I",(tmp/"hits.bin").read_bytes())]
    check(sum(hits) + physical_steps == expected_steps, "instruction accounting")
    def at(pc):
        offset = int(pc, 16) - base
        check(0 <= offset < len(hits)*4 and not offset%4, "invalid text PC")
        return hits[offset//4]
    manifest = json.loads((folder/(folder.name+".json")).read_bytes())
    check(manifest["sha256"] == review["sha256"], "wrong cold manifest")
    witnessed = set(history)
    for row in manifest["edges"]:
        check((row["site"],row["target"],int(row["kind"]=="call")) in witnessed, "unobserved edge")
    seen = []
    for r in review["sites"]:
        pc = int(r["site"],16)
        visits = at(r["site"])
        targets = Counter(hex(b) for a,b,_ in history if a==pc)
        check(sum(targets.values()) == visits, "missing branch trace")
        if r["kind"]=="physical":
            check(targets=={r["target"]:1}, "physical transfer")
        else:
            check(not targets, "new callback requires review")
        seen.append(dict(site=r["site"],kind=r["kind"],visits=visits,
                         transfers=dict(targets),guard_visits={g:at(g) for g in r.get("guards",[])}))
    data = (tmp/"results.bin").read_bytes()
    stride = 0xb80 + 640*480*2
    check(len(data)==38*stride, "records")
    def series(start,end):
        return hashlib.sha256(b"".join(data[n+start:n+end] for n in range(0,len(data),stride))).hexdigest()
    return dict(cells_sha256=series(0,225*8), pixels_sha256=series(0xb80,stride),
                former_sites=seen, transfers=[dict(site=hex(a),target=hex(b),link=bool(l),count=v)
                for (a,b,l),v in sorted(Counter(history).items())],
                physical_steps=physical_steps, distinct_text_pcs=sum(bool(n) for n in hits))
