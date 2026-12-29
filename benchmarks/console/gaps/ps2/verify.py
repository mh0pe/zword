"""Audit unresolved PS2 callback conditions without adding a target."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import capstone
import unicorn
from unicorn import mips_const as r


def check(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('closure', 'elf', 'out'):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.closure / 'ppc_ee'))
    from recover import Guest
    m = Guest('ps2', args.elf.read_bytes())
    check(m.sha == '25faee2f98483f7f86d0dd7043e7b506c998728989347c8a38ae8af49c0a1af4', 'wrong ELF')
    evidence = json.loads((args.closure / 'resample/evidence.json').read_bytes())
    sites = sorted(int(x, 0) for x in evidence['remaining'])
    check(len(set(sites)) == len(sites) == 48, 'site set changed')
    nm = subprocess.check_output(['nm', '-n', '-C', str(args.elf)], text=True, errors='replace')
    sym = {int(line[:8], 16): line[11:] for line in nm.splitlines()
           if re.match('^[0-9a-f]{8} [tTwWdDrRbB]', line)}
    owner = lambda pc: max(a for a in sym if a <= pc)
    w = m.word
    rs = lambda op: (op >> 21) & 31
    rt = lambda op: (op >> 16) & 31
    simm = lambda op: ((op & 65535) ^ 32768) - 32768
    dest = lambda pc: pc + 4 + 4 * simm(w(pc))
    dec = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS64 | capstone.CS_MODE_LITTLE_ENDIAN)
    instructions = {}

    def ref(pc):
        ins = next(dec.disasm(m.raw(pc), pc))
        instructions[hex(pc)] = f'{w(pc):08x} {ins.mnemonic} {ins.op_str}'.strip()
        return hex(pc)

    entries = {owner(pc) for pc in sites} | {0x102610, 0x102ce0, 0x12ea28, 0x12ea40}
    callers = {hex(a): dict(symbol=sym[a], direct=[], data_words=[]) for a in sorted(entries)}
    for pc in range(*m.text[0], 4):
        word = w(pc)
        op = word >> 26
        if op in (2, 3):
            address = ((pc+4) & 0xf0000000) | ((word & 0x3ffffff) << 2)
        elif op in (4,5,6,7,20,21,22,23) or (op == 1 and rt(word) in (0,1,2,3,16,17,18,19)):
            address = dest(pc)
        else:
            continue
        if address in entries:
            callers[hex(address)]['direct'].append(dict(pc=ref(pc), source=sym[owner(pc)]))
    lo, hi = m.text[0][1], m.segments[0][1]
    for ix, (value,) in enumerate(struct.iter_unpack('<I', m.raw(lo, hi-lo))):
        if value in entries:
            callers[hex(value)]['data_words'].append(hex(lo+4*ix))
    for pc in (0x102780, 0x102dc0, 0x12ea28, 0x12ea40):
        check(not callers[hex(pc)]['direct'], f'new direct reference to {pc:x}')
    check(w(0x102f94) == 0x0c000000 | (0x102610 >> 2), 'texture caller changed')

    machine = m.mapped()
    stack = 0x17e0000
    history = []
    stop = 0
    def trace(uc, pc, size, _):
        history.append(pc)
        if pc == stop or pc in sites:
            uc.emu_stop()
    machine.hook_add(unicorn.UC_HOOK_CODE, trace)
    def run(start, end):
        nonlocal stop
        history.clear()
        stop = end
        machine.emu_start(start, 0, count=90)
        check(history[-1] == end and not set(history).intersection(sites),
              f'{start:x} stopped at {history[-1]:x} expected {end:x}')
        return [ref(a) for a in history]
    def word(a):
        return struct.unpack('<I', bytes(machine.mem_read(a,4)))[0]

    contexts = []
    for start, end in [(0x102ce0, 0x104200), (0x102610, 0x1035b8)]:
        machine.reg_write(r.UC_MIPS_REG_SP, stack)
        path = run(start, end)
        sp = machine.reg_read(r.UC_MIPS_REG_SP)
        stores = {}
        for offset in (16,32):
            sw, = [a for a in history[:-1] if w(a) == 0xafa00000 | offset]
            check(word(sp+offset) == 0, 'unexpected nonzero reader field')
            stores[hex(offset)] = dict(pc=ref(sw), value=word(sp+offset))
        contexts.append(dict(entry=hex(start), name=sym[start], stores=stores, stop=hex(end)))
    check(machine.reg_read(r.UC_MIPS_REG_A0) == sp+0xc0 and word(sp+0xc0) == sp,
          'JPEG context mismatch')

    # Callback path after a separate remaining-length test.
    lengths = {0x104c10:(0x1049c8,0x1049cc,0x1049e0), 0x105e5c:(0x105890,0x105894,0x1058a8),
               0x105e74:(0x1056c8,0x1056cc,0x1056e4), 0x10648c:(0x1063e4,0x1063e8,0x10640c),
               0x106b60:(0x106b20,0x106b28,0x106b40), 0x1095a0:(0x109544,0x109548,0x109560)}
    def guards(pc, ld):
        if pc in lengths:
            yield lengths[pc]
            return
        for h in range(owner(pc),pc,4):
            op = w(h) >> 26
            if op not in (4,5,20,21) or rt(w(h)) or not rs(w(h)):
                continue
            active = dest(h) if op in (5,21) else h+8
            if not (ld-12 <= active <= ld or dest(h) == pc and h+4 == ld):
                continue
            for p in range(owner(pc),h,4):
                v = w(p)
                if v >> 26 != 35 or rs(v) != rs(w(ld)) or rt(v) != rs(w(h)):
                    continue
                if simm(v) != (16 if simm(w(ld)) == 24 else 32):
                    continue
                if h-p<=12 or (w(p-4)>>26 == 20 and dest(p-4) == h):
                    yield p,h,None

    rows = []
    paths = {}
    for pc in sites:
        n = owner(pc)
        check(w(pc) == 0xf809 | (rs(w(pc)) << 21), 'expected JALR')
        # EOF target load is the taken delay slot before a disjoint basic block.
        ld = {0x1036f8:0x1036b4, 0x1077e0:0x107780}.get(pc, max(
            k for k in range(n,pc,4) if w(k)>>26 == 35 and rt(w(k)) == rs(w(pc))))
        check(rt(w(ld)) == rs(w(pc)) and w(ld)>>26 == 35, 'wrong JALR input')
        row = dict(site=ref(pc), owner=sym[n], entry=hex(n), callback='', load=ref(ld),
                   classification='', guard_load='', guard='', observed_successor='', reason='')
        if pc in (0x1027f8, 0x102e24):
            copy = 0x1027c0 if pc == 0x1027f8 else 0x102dec
            check([w(copy+4*i)>>26 for i in range(6)] == [26,27,35,44,45,43], 'caller structure')
            paths[hex(pc)] = dict(copy=[ref(x) for x in range(copy, copy+24,4)])
            row.update(callback='io.read', classification='caller_supplied',
                       reason='Copies $a0 callback structure to stack. No direct input API caller found.')
        elif pc < 0x110000:
            options = list(guards(pc,ld))
            check(len(options)==1, f'{pc:x}: guards {options}')
            (p,h,secondary), = options
            field = simm(w(p))
            check(field in (16,32) and rt(w(p)) == rs(w(h)), 'wrong guard input')
            begin = p
            if h-p > 12:
                begin -= 4
                check(rt(w(begin)) == 0, 'unexpected predecessor')
                # Model the exhausted-buffer edge, taking the original branch-likely.
                machine.reg_write(r.UC_MIPS_REG_0+rs(w(begin)), 0)
            machine.reg_write(r.UC_MIPS_REG_0+rs(w(p)), sp)
            disabled = dest(h) if w(h)>>26 in (4,20) else h+8
            path = run(begin, disabled)
            check(p in history and h in history and machine.reg_read(r.UC_MIPS_REG_0+rs(w(h))) == 0,
                  f'guard producer missing at {pc:x}')
            paths[hex(pc)] = dict(trace_through_stop=path)
            if secondary:
                check(ld-20 <= dest(secondary) <= ld, 'length branch')
                paths[hex(pc)]['length_test'] = ref(secondary)
            row.update(callback={16:'io.read',20:'io.skip',24:'io.eof'}[simm(w(ld))],
                       classification='memory_reader_disabled', guard_load=ref(p), guard=ref(h),
                       observed_successor=hex(disabled),
                       reason=('read_from_callbacks' if field == 32 else 'io.read') +
                              ' is zero in the memory context. Guard bypasses this dispatch.')
        else:
            p,h,end,slot,entry = {
                0x1287b8:(0x128794,0x12879c,0x1287c8,0x4c9184,None),
                0x12ead8:(0x12eabc,0x12eac0,0x12eac8,0x4c97f4,0x12ea28),
                0x12eb10:(0x12eaf4,0x12eaf8,0x12eb00,0x4c97fc,0x12ea40)}[pc]
            machine.reg_write(r.UC_MIPS_REG_SP,stack)
            path = run(n,end)
            check(word(slot) == 0 and p in history and h in history, 'guard changed')
            check(machine.reg_read(r.UC_MIPS_REG_0+rs(w(h))) & 0xffffffff ==
                  (0 if entry else 0xffffffff), 'guard value')
            paths[hex(pc)] = dict(trace_through_stop=path, slot=hex(slot), symbol=sym[slot], value=0)
            if entry:
                paths[hex(pc)].update(registrar=hex(entry), stores=[ref(k) for k in
                                      ([0x12ea30] if pc == 0x12ead8 else [0x12ea70,0x12ea84])])
            else:
                paths[hex(pc)].update(loop_load=ref(0x1287c4), table=hex(0x4de700))
            row.update(callback=sym[slot if entry else 0x4de700], guard_load=ref(p), guard=ref(h),
                       observed_successor=hex(end), classification='initially_unregistered' if entry else 'empty_exit_list',
                       reason=(sym[entry] + ' has no direct reference. Initial slot is zero.' if entry else
                               '__stdlib_exit_index is initially zero. The decremented index is negative.'))
        rows.append(row)

    counts = dict(Counter(row['classification'] for row in rows))
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / 'sites.csv').open('w',newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    receipt = dict(sha256=m.sha, counts=counts, contexts=contexts, callers=callers,
                   sites=paths, instructions=instructions, added_edges=0)
    (args.out/'evidence.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(counts)


if __name__ == '__main__':
    main()
