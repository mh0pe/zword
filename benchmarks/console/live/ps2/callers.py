"""Exercise enabled EE callback contracts without counting test callers as bindings."""
import argparse
from collections import Counter
import csv
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from unicorn import UC_HOOK_CODE, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UcError
from unicorn.mips_const import UC_MIPS_REG_0, UC_MIPS_REG_PC

HERE = Path(__file__).resolve().parent
SP = 0x17e0000
CONTEXT = 0x1601000
USER = 0x1602000
TABLE = 0x1603000
BUFFER = 0x1604000
MASK = 0xffffffff


def check(ok, note):
    if not ok:
        raise RuntimeError(note)


def run(args):
    console = args.console.resolve()
    sys.path[:0] = [str(console/"closure/ppc_ee"), str(console/"bindings/ps2")]
    from recover import Guest
    from audit import ELF_SHA, rs, direct
    game = Guest('ps2', args.elf.read_bytes())
    check(game.sha == ELF_SHA, 'wrong ELF')
    lo, hi, _ = game.segments[0]
    data = game.raw(lo, hi-lo)
    code = game.raw(lo, game.text[0][1]-lo)
    with (console/'gaps/ps2/sites.csv').open() as stream:
        rows = list(csv.DictReader(stream))
    check(len(rows) == len({r['site'] for r in rows}) == 48, 'site set changed')
    evidence = json.loads((console/'gaps/ps2/evidence.json').read_text())
    module = args.module.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        so = Path(tmp)/'callers.so'
        subprocess.run(['cc', '-O2', '-std=c11', '-I', module, '-I', console/'bindings/ps2',
                        '-shared', '-fPIC', HERE/'callers.c', module/'guest.so', '-o', so], check=True)
        z = ctypes.CDLL(str(so))
    for name in ('regval', 'read_word', 'step_pc'):
        getattr(z, name).restype = ctypes.c_uint32
    check(z.load_image(data, len(data)), 'guest provenance')
    uc = game.mapped()
    uc.mem_protect(0x4c9000, 0x20000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(0x1800000, 0x1000, UC_PROT_ALL)
    history = []

    def visit(machine, pc, size, _):
        history.append(pc)
    uc.hook_add(UC_HOOK_CODE, visit)

    def put(addr, *values):
        uc.mem_write(addr, game.pack(*values))
        for i, value in enumerate(values):
            check(z.poke(addr+4*i, value), hex(addr))

    def get(addr):
        n = z.read_word(addr)
        check(uc.mem_read(addr, 4) == game.pack(n), f'memory mismatch at {addr:x}')
        return n

    def pair(start, end, init, site=None):
        history.clear()
        z.start(start)
        for reg in range(1, 32):
            n = init.get(reg, SP if reg == 29 else 0)
            uc.reg_write(UC_MIPS_REG_0+reg, n)
            z.setreg(reg, n)
        try:
            uc.emu_start(start, end, count=120)
        except UcError as exc:
            raise RuntimeError([hex(a) for a in history[-10:]]) from exc
        check(uc.reg_read(UC_MIPS_REG_PC) == end, (hex(start), [hex(a) for a in history[-10:]]))
        pc = start
        executed = []
        # Generated C steps a branch and its delay slot as a single unit.
        for _ in range(120):
            if pc == end:
                break
            check(game.code(pc), f'bad PC {pc:x}')
            executed.append(pc)
            op = game.word(pc)
            nxt = z.step_pc()
            if direct(pc, op) is not None or op & 0xfc00003e == 8:
                if not (op >> 26 in (20,21,22,23) and nxt == pc+8):
                    executed.append(pc+4)
            check(nxt, f'generated failure {pc:x}')
            pc = nxt
        check(pc == end and executed == history, (hex(start), list(map(hex,executed)), list(map(hex,history))))
        for reg in range(32):
            expected = uc.reg_read(UC_MIPS_REG_0+reg) & MASK
            check(z.regval(reg) == expected, f'{start:x} r{reg}: {z.regval(reg):x} != {expected:x}')
        if site is not None:
            check(history[-2:] == [site, site+4] and z.regval(31) == site+8, f'bad call at {site:x}')
        return len(history)

    # Read until the backing stream returns zero. This exercises the actual
    # get8 refill, byte advance, EOF transition and subsequent disabled path.
    def refill(read):
        return_pc = 0x1800800
        put(CONTEXT+0xa8, BUFFER, BUFFER)
        put(CONTEXT+0x20, 1, 128)
        init = {4:CONTEXT,31:return_pc}
        for result, payload, output in [(2,0x4331,0x31),(0,0xdd,0)]:
            pair(0x106308, read, init, 0x106374)
            check(tuple(z.regval(r) for r in (4,5,6)) == (USER, CONTEXT+0x28,128), "refill arguments")
            if result:
                put(CONTEXT+0x28, payload)
            cont = {r:z.regval(r) for r in range(32)}
            pair(cont[31], return_pc, {**cont, 2:result})
            check(z.regval(2)==output and z.regval(29)==SP, "result or stack mismatch")
            check(get(CONTEXT+32) == int(bool(result)), "reader flag mismatch")
            check(get(CONTEXT+0xa8)==CONTEXT+0x29, "cursor mismatch")
            if result:
                pair(0x106308, return_pc, init)
                check(z.regval(2)==0x43 and get(CONTEXT+0xa8)==CONTEXT+0x2a, "buffered byte")
            else:
                pair(0x106308, return_pc, init)
                check(z.regval(2)==0 and not get(CONTEXT+32), "read after EOF")

    results = {}
    # Independent, aligned tokens terminate each run before instruction
    # fetch. No code is installed at a token, and none can be an ELF PC.
    for bank in (0, 1):
        verified = set()
        read, skip, eof, stop, fill, empty = [0x1800000 + bank*256 + 16*k for k in range(6)]
        hooks = {'io.read':read, 'io.eof':eof, 'io.skip':skip, 'on_cdda_stop':stop,
                 'on_fillbuf':fill, '__stdlib_exit_func':empty}
        put(TABLE, read, skip, eof)
        for row in rows:
            label = row['site']
            site = int(label, 16)
            entry = int(row['entry'], 16)
            tag = row['classification']
            role = row['callback']
            start = entry
            init = {}
            if tag == 'caller_supplied':
                init = {4:TABLE, 5:USER}
            elif tag == 'memory_reader_disabled':
                trace = evidence['sites'][label]['trace_through_stop']
                start = int(trace[0], 16)
                guard = int(row['guard_load'], 16)
                init[rs(game.word(guard))] = CONTEXT
                # The same reader table has already passed through both API
                # prologues. Present an exhausted buffer and a nonzero request.
                put(CONTEXT+0x24,128)
                put(CONTEXT+0xa8, BUFFER, BUFFER)
                if site == 0x105e5c:
                    init[20] = 19
                if site == 0x105e74:
                    put(SP+0x20,19)
                if site == 0x10648c:
                    init.update({5:BUFFER+512, 18:19, 19:BUFFER+512})
                if site == 0x106b60:
                    init[2] = 21
                if site == 0x1095a0:
                    put(SP+0x410,19)
            elif tag == 'empty_exit_list':
                put(0x4c9184, 1)
                put(0x4de700, empty)
            else:
                check(tag == 'initially_unregistered', label)
                slot = int(evidence['sites'][label]['slot'],16)
                stop_pc = 0x1800800
                if site == 0x12ead8:
                    pair(0x12ea28,stop_pc,{4:stop,5:USER,31:stop_pc})
                else:
                    # Execute both sides of the real SDK register call around
                    # the IOP request. Data here describes the request result.
                    pair(0x12ea40,0x12e0d0,{4:4096,5:fill,6:USER,31:stop_pc})
                    check(not get(slot) and not get(slot+4),'expected empty fill callback')
                    continuation = {r:z.regval(r) for r in range(32)}
                    check(continuation[31]==0x12ea7c and continuation[4]==8, 'RPC call')
                    # Successful and failed RPC completions must install different state.
                    pair(continuation[31], stop_pc, {**continuation,2:1})
                    check(not get(slot) and not get(slot+4) and z.regval(2)==1, 'RPC failure')
                    pair(continuation[31], stop_pc, {**continuation,2:0})
                check(get(slot)==hooks[role] and get(slot+4)==USER,'audio registration')
            n = pair(start, hooks[role], init, site)
            if tag == 'caller_supplied':
                context = z.regval(29)
                copied = [get(context+i) for i in (16,20,24,28,32)]
                check(copied == [read,skip,eof,USER,1], f'bad context {copied}')
                put(CONTEXT+16, *copied)
            if tag != 'empty_exit_list':
                check(z.regval(4) == USER, f'{label} wrong argument')
            if tag == 'memory_reader_disabled':
                check(int(row['guard'], 16) in history and int(row['load'],16) in history, label)
            result = dict(operand=role, start=hex(start), instructions=n)
            if role == 'io.read':
                base = z.regval(29) if tag == 'caller_supplied' else CONTEXT
                dst, length = (BUFFER+512,19) if site == 0x10648c else (base+0x28,128)
                check(z.regval(5)==dst and z.regval(6)==length, f'{label} read arguments')
                result['bytes'] = length
            elif role == 'io.skip':
                length = 9 if site == 0x104c10 else 19
                check(z.regval(5)==length, f'{label} skip argument')
                result['bytes'] = length
            verified.add(label)
            if bank:
                check(results[label] == result, f'{label} different path')
            else:
                results[label] = result
        check(len(verified)==48,'failed site')
        refill(read)
    check(bytes(uc.mem_read(lo,len(code))) == code and z.same_text(code,len(code)), 'changed text')
    check(game.data==args.elf.read_bytes(), 'changed ELF')
    print(json.dumps(dict(sha256=game.sha, module=hashlib.sha256((module/'guest.so').read_bytes()).hexdigest(),
                          trials=len(verified)*2, game_targets_added=0, refill_sequences=2,
                          operands=dict(Counter(row['callback'] for row in rows)), sites=results), indent=2))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('elf', type=Path)
    ap.add_argument('module', type=Path)
    ap.add_argument('--console', type=Path, default=HERE.parents[1])
    run(ap.parse_args())
