"""Audit PPC callback producers in both pinned Wiicross DOL text sections.

Reads the unmodified files and the independent live path receipts. Does not
promote an external transfer, a physical PC or a conditional to an image edge.
"""
import argparse
from collections import defaultdict, Counter
from hashlib import sha256
import json
from pathlib import Path
import struct

LIVE = Path(__file__).resolve().parents[1]
BASE = 0x80000000
SHA = {"gamecube": "ea9d0577523c1b476bcd3be98dcb4e1612c5d689e7617ecd27cd69cc042c2e30",
       "wii": "c1787aa5410f0a66d03bd2eee3e20375d4eb5d755267ec05ebc97d5a18d8c57b"}


def check(truth, detail):
    if not truth:
        raise ValueError(detail)


def signed(n, bits=16):
    return (n & ((1 << bits) - 1)) - ((n >> (bits-1) & 1) << bits)


def branch(pc, word):
    op = word >> 26
    if op in (16, 18):
        return ((0 if word & 2 else pc) + signed(word & ~3, 16 if op == 16 else 26)) & 0xffffffff


def address(hi, lo, reg):
    """Decode lis + ori/addi in the same GPR."""
    check(hi >> 16 == 0x3c00 | reg << 5, "lis")
    check((lo >> 16 & 1023) == reg*33, "register pair")
    check(lo >> 26 in (14, 24), "addi or ori")
    return ((hi << 16) + (signed(lo) if lo >> 26 == 14 else lo & 65535)) & 0xffffffff


def scan(words):
    # Decode every aligned instruction, including code outside the lifted graph.
    # Track D-form stores by byte range, not just their first displacement.
    incoming, writes, reads, forms = (defaultdict(list) for _ in range(4))
    for pc, w in words.items():
        op, reg, base, off = w >> 26, w >> 21 & 31, w >> 16 & 31, signed(w)
        dest = branch(pc, w)
        if dest is not None:
            incoming[dest].append(pc)
        if op in (14, 24):
            forms[w & 65535].append(pc)
        if op in (32, 33):
            reads[base, off].append(pc)
        width = {36:4, 37:4, 38:1, 39:1, 44:2, 45:2, 47:4*(32-reg),
                 52:4, 53:4, 54:8, 55:8}.get(op, 0)
        if width:
            for slot in range(off & ~3, off+width, 4):
                writes[base, slot].append(pc)
    return incoming, writes, reads, forms


def audit(platform, raw, checks, paths):
    gc = platform == "gamecube"
    digest = sha256(raw).hexdigest()
    check(digest == SHA[platform] == checks["sha256"] == paths["sha256"], "input image")
    check(checks["platform"] == paths["platform"] == platform, "wrong platform")
    h = struct.unpack_from(">57I", raw)
    check(not any(h[37:43]) and h[56] == h[18], "expected one text section")
    start, size = h[18], h[36]
    words = dict(zip(range(start, start+size, 4), struct.unpack_from(f">{size//4}I", raw, h[0])))
    callers, writes, reads, forms = scan(words)

    def initial(a):
        for i in range(18):
            if h[i+18] <= a <= h[i+18]+h[i+36]-4:
                return struct.unpack_from(">I", raw, h[i]+a-h[i+18])[0]
        check(h[54] <= a <= h[54]+h[55]-4, ("unmapped", hex(a)))
        return 0

    def sequence(a, *expected):
        check(all(words[a+i*4] == w for i, w in enumerate(expected)), ("sequence", hex(a)))

    def single_caller(a):
        pcs = callers[a]
        check(len(pcs) == 1 and words[pcs[0]] & 1, ("direct callers", hex(a), pcs))
        return pcs[0]

    sd = address(words[start+0x110], words[start+0x114], 13)
    fields = {0x1b228:0x168, 0x1b24c:0x164, 0x1fcf4:0x208, 0x1fee8:0x208,
              0x20ba0:0x208, 0x2f958:0x34c} if gc else {0x69b00:0x460, 0x1ce84:0x20c}
    zero = {0x168:0x1b878, 0x164:0x1b87c} if gc else {}
    by_pc = {row["site"]:row for row in paths["sites"]}
    expected = 31 if gc else 39
    check(len(by_pc) == len(checks["sites"]) == len(paths["sites"]) == expected, "site count")
    out = {}
    for row in checks["sites"]:
        site, kind = row["site"], row["kind"]
        pc = int(site, 16)
        q = pc-BASE
        path = by_pc[site]
        check(site not in out and path["test"] == kind, "site identity")
        check(words[pc] in (0x4e800420, 0x4e800421, 0x4c000064), site)
        result = out[site] = dict(site=site, kind=kind)
        if kind in ("physical", "external"):
            check(path["transfers"] == {row["target"]:1}, ("missing transfer", site))
        else:
            check(not path["transfers"], ("new transfer", site))
        if kind == "physical":
            caller = single_caller(pc-20)
            sequence(pc-20, 0x546300be, 0x7c7a03a6, 0x7c6000a6, 0x54630732,
                     0x7c7b03a6, 0x4c000064)
            alias = address(words[caller-8], words[caller-4], 3)
            target = alias & 0x3fffffff
            check(alias == pc+4 and alias in words and not row["ir_enabled"], "RFI alias")
            check(hex(target) == row["target"] and hex(alias) == row["cached_alias"], "RFI target")
            result.update(caller=hex(caller), target=hex(target), cached_alias=hex(alias))
        elif kind == "external":
            if words[pc] & 1:
                target = address(words[pc-12], words[pc-8], 9)
                sequence(pc-4, 0x7d2903a6)
                caller = pc-12
            else:
                off = 0x2dc if gc else 0x28c
                caller = single_caller(pc+20)
                target = address(words[caller-8], words[caller-4], 3)
                sequence(pc-28, 0x812d0000+off, 0x2c090000, 0x41820018)
                sequence(pc-12, 0x7d2903a6)
                sequence(pc+24, 0x906d0000+off)
                check(writes[13,off] == [pc-128, pc+24], "other loader store")
                sequence(pc-140, 0x39200000)
                sequence(pc-128, 0x912d0000+off)
                check(initial(sd+off) == 0, "loader default")
                result.update(slot=hex(sd+off), writers=list(map(hex, writes[13,off])))
            check(target == 0x80001800 and target not in words and hex(target) == row["target"]
                  and hex(caller) == row["source"], "loader")
            result.update(source=hex(caller), target=hex(target))
        elif kind == "constructor-end":
            slot = address(words[pc-36], words[pc-32], 31)-4
            sequence(pc-28, 0x813ffffc, 0x2c09ffff, 0x4182002c)
            check(initial(slot) == 0xffffffff, "constructor sentinel")
            result.update(slot=hex(slot), sentinel=hex(initial(slot)))
        elif kind == "empty-destructor-list":
            end = address(words[pc-92], words[pc-84], 9)
            begin = address(words[pc-88], words[pc-80], 30)
            sequence(pc-72, 0x7fde4850)
            sequence(pc-60, 0x7fde1670, 0x3bdeffff)
            sequence(pc-48, 0x7c09f040)
            sequence(pc-28, 0x4080002c)
            check(end-begin == 4, "destructor bounds")
            result.update(begin=hex(begin), end=hex(end), count=(end-begin)//4-1)
        elif kind == "conditional":
            check(path["guards"] and set(row["guards"]) <= path["guards"].keys(), "missing guard")
            if q in fields:
                off = fields[q]
                check(initial(sd+off) == 0 and reads[13,off], "SDA slot")
                stores = writes[13,off]
                if off in zero:
                    sequence(BASE+0x1b828, 0x39400000)
                    sequence(BASE+zero[off], 0x914d0000+off)
                check(stores == ([BASE+zero[off]] if off in zero else []), ("SDA writers", site, stores))
                result.update(scope="direct-r13", slot=hex(sd+off), loads=list(map(hex,reads[13,off])),
                              writers=list(map(hex,stores)), initial=0)
            else:
                result.update(other(platform, q, pc, words, writes, forms, initial, single_caller, sequence, callers))
        else:
            raise ValueError(kind)
    return dict(platform=platform, sha256=digest, text_words=len(words), sda=hex(sd),
                counts=dict(Counter(r["kind"] for r in out.values())), sites=list(out.values()))


def other(platform, q, pc, words, writes, forms, initial, single_caller, sequence, callers):
    """Describe indexed tables, explicit call arguments and object fields."""
    gc = platform == "gamecube"
    channel = (0x2c858, 0x2dea8) if gc else (0x44018, 0x45668)
    serial = 0x24b90 if gc else 0x34a08
    if q in channel or q == serial:
        table = ((0x8047f390 if gc else 0x8050a150) if q == serial else
                 (0x80404744 if gc else 0x8041fe90))
        n = 4 if q == serial else (3 if q == channel[0] else 2)
        check(all(initial(table+4*i) == 0 for i in range(n)), "populated table")
        return dict(scope="indexed", table=hex(table), empty_slots=n,
                    address_low_half_matches=list(map(hex,forms[table & 65535])))

    delta = 0 if gc else 0x1c098
    if q-delta in (0x73a1c, 0x73a60, 0x73a78):
        entry = BASE+0x73944+delta
        seq = words[entry+4]
        check(words[entry] >> 16 == 0x3d20 and seq >> 16 == 0x8369, "exit root")
        addr = ((words[entry] << 16)+signed(seq)) & 0xffffffff
        sequence(entry+16, 0x83bb0148, 0x2c1d0000, 0x41820050)
        slot = initial(addr)+0x148
        check(initial(slot) == 0, "exit list present")
        return dict(scope="exit-list", root_pointer=hex(addr), slot=hex(slot), initial=0)

    delta = 0 if gc else 0x6d40
    png = {0x40dd8:0x104, 0x40f58:0x100, 0x4151c:0x30c, 0x41640:0x308,
           0x41e80:0x258, 0x47a1c:0x118, 0x49984:0x2dc, 0x4f460:0x25c, 0x50bc8:0x11c}
    if q-delta in (0x41570, 0x4170c):
        entry = BASE+delta+(0x41540 if q-delta == 0x41570 else 0x416d0)
        sequence(entry+(16 if q-delta == 0x41570 else 24), 0x7c802378)
        sequence(pc-4, 0x7c0903a6)
        check(callers[entry], "missing PNG callers")
        return dict(scope="argument", register="r4", entry=hex(entry),
                    direct_callers=list(map(hex, callers[entry])))
    if q == 0x35234:
        caller = single_caller(BASE+0x35128)
        sequence(BASE+0x36cec, 0x39400000, 0x38800004, 0x915f0000)
        sequence(caller-8, 0x7fe4fb78)
        sequence(BASE+0x3513c, 0x7c9e2378)
        sequence(BASE+0x351e4, 0x839e0000)
        sequence(BASE+0x3521c, 0x7f8903a6)
        return dict(scope="ipc", direct_caller=hex(caller), initializer="0x80036cf4",
                    load="0x800351e4", initial=0)
    if q == 0x1d80c:
        sequence(pc-8, 0x4192000c, 0x7f0903a6)
        return dict(scope="argument", register="r24", guard_register="r4")
    # A store at the same displacement does not by itself establish aliasing.
    # Keep unknown writers visible and report absence only for the stated forms.
    obj = {0x185f4:0xc18, 0x1ac94:0xc18, 0x22d98:16, 0x23004:16, 0x23330:16,
           0x263d4:0x48, 0x26410:0x50, 0x264ac:0x58, 0x26874:0x3c, 0x27cf8:0x3c,
           0x28388:0x34, 0x28b20:0x34, 0x29538:0x34, 0x39790:0x304}
    field = png[q-delta] if q-delta in png else obj[q]
    # Locate the exact field read on the dispatch path, treating the queue
    # traversal that jumps backwards to its call separately.
    low, high = ((pc+32, pc+36) if q == 0x23330 else (pc-96, pc))
    candidates = [p for p in range(low,high,4)
                  if words[p] >> 26 in (32,33) and signed(words[p]) == field]
    pool = [p for r in range(32) for p in writes[r,field]]
    same = sorted(p for p in pool if words[p] >> 26 in (36,37) and signed(words[p]) == field)
    return dict(scope="object" if q != 0x39790 else "usb-list-head", displacement=hex(field),
                nearby_loads=list(map(hex, candidates)), overlapping_d_form=len(pool), word_stores=len(same),
                stores_sha256=sha256(b"".join(struct.pack(">I",p) for p in same)).hexdigest())


def run(images, platform, live=LIVE):
    folder = live/platform
    return audit(platform, (images/(platform+".dol")).read_bytes(),
                 json.loads((folder/"checks.json").read_bytes()),
                 json.loads((folder/"paths.json").read_bytes()))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("images", type=Path)
    ap.add_argument("platform", choices=tuple(SHA))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    record = run(args.images, args.platform)
    if args.check:
        check(record == json.loads((LIVE/args.platform/"registrations.json").read_bytes()),
              "registration evidence changed")
        print(args.platform, len(record["sites"]), "verified")
    else:
        print(json.dumps(record, indent=2))
