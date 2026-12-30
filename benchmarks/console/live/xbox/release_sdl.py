"""Check SDL and platform callback producers in the linked release."""
import argparse
from collections import defaultdict
from pathlib import Path
from hashlib import sha256
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
DEVICE = 0x273d1c
SIGNALS = (2, 4, 6, 8, 11, 15)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def address(value):
    return value & 0xffffffff


def contiguous(fields):
    """Build byte-level overlap lookup, including pointer arrays."""
    result = {}
    for pc, field in fields.items():
        name = field["via"]
        if "address" not in field:
            continue
        count = {"cleanup array": 64, "TLS allocator": 64, "signal setter": 6}.get(name, 1)
        start = int(field["address"], 0)
        for i in range(count*4):
            result[start+i] = start
    for base in (DEVICE, 0x276050, 0x276054):
        for i in range(4):
            result[base+i] = base
    return result


def ints(values):
    return [hex(x) for x in sorted(values)]


class Program:
    def __init__(self, xbe, build, startup, live):
        sys.path.insert(0, str(live.parents[1]))
        from dispatch_xbox import Xbe
        self.digest = sha256(xbe.read_bytes()).hexdigest()
        read = lambda name: json.loads((live/(name+".json")).read_bytes())
        prior, graph = read("vacant"), read("roots")
        require(self.digest == prior["sha256"] == graph["sha256"], "release")
        omit = set(graph["widened"]["absent"])
        self.fields = {pc:r for pc,r in prior["sites"].items() if pc not in omit}
        require(len(self.fields) == 82, "optional site list")
        self.prior = prior
        nodes = set(map(lambda v: int(v, 0), graph["extra_pcs"]))
        self.edges = defaultdict(set)
        self.entries = set()
        for prefix in (build/"xbox", startup/"extra"):
            module = graph["modules"][prefix.name]
            payload = (prefix.with_suffix(".mod")/"nodes.bin").read_bytes()
            require(sha256(payload).hexdigest() == module["sha256"], "wrong module")
            nodes.update(i for i, in struct.iter_unpack("<I", payload))
            cfg = json.loads(prefix.with_suffix(".graph").read_bytes())
            self.entries.update(cfg.get("trace_roots", []))
            for site, target in cfg["fixed_targets"].items():
                self.edges[int(site)].add(target)
            for k in ("runtime_bindings", "guarded_targets"):
                for site, targets in cfg[k].items():
                    self.edges[int(site)].update(targets)
        for name in ("receipt", "vulkan", "media"):
            data = read("cold/"+name)
            require(data["sha256"] == self.digest, "cold identity")
            if name=="media":
                self.entries.add(int(data["entry"],0))
            for site, target in data["cold_pairs"] + data["selector_pairs"]:
                self.edges[int(site, 0)].add(int(target, 0))
        self.nodes = nodes
        self.image = Xbe(xbe)
        self.ram = bytearray(0x280000)
        for pc, data, _ in self.image.sections:
            self.ram[pc:pc+len(data)] = data
        self.global_words = contiguous(self.fields)
        self.direct = defaultdict(list)
        self.loads = defaultdict(list)
        self.stores = defaultdict(list)
        self.literal = defaultdict(list)
        self.read_only = defaultdict(list)

    def word(self, addr):
        return struct.unpack_from("<I", self.ram, addr)[0]

    def ins(self, pc):
        return next(self.image.decoder.disasm(bytes(self.ram[pc:pc+15]),pc,count=1))

    def at(self, pc, name, operand):
        op = self.ins(pc)
        require((op.mnemonic, op.op_str) == (name, operand), (hex(pc), op.mnemonic, op.op_str))
        return op

    def census(self):
        """Index direct word references in both modules and their graph predecessors."""
        from capstone import CS_AC_WRITE
        from capstone.x86 import X86_OP_IMM, X86_OP_MEM
        by_byte = self.global_words
        require(all(self.word(x) == 0 for x in by_byte if x % 4 == 0), "nonzero initial slot")
        for pc in sorted(self.nodes):
            op = self.ins(pc)
            if op.mnemonic.startswith(("call", "j", "loop")):
                v = op.operands[0]
                if v.type == X86_OP_IMM:
                    self.direct[address(v.imm)].append(pc)
                continue
            for v in op.operands:
                if v.type == X86_OP_IMM and address(v.imm) in by_byte:
                    self.literal[by_byte[address(v.imm)]].append(pc)
                if v.type != X86_OP_MEM:
                    continue
                start = address(v.mem.disp)
                if start < 0x200000:
                    continue
                covers = {by_byte[q] for q in range(start, start+v.size) if q in by_byte}
                for slot in covers:
                    if op.mnemonic == "lea":
                        self.literal[slot].append(pc)
                    elif v.access & CS_AC_WRITE:
                        self.stores[slot].append(pc)
                    else:
                        self.loads[slot].append(pc)
        for base, data, flags in self.image.sections:
            if flags & 4:
                continue
            for offset in range(len(data)-3):
                v = struct.unpack_from("<I", data, offset)[0]
                if v in by_byte:
                    self.read_only[by_byte[v]].append(base+offset)


    def video(self):
        # All successful initializations use the same bootstrap, regardless of driver name.
        published = set()
        for pc in (0xf52d2,0xf52ed,0xf52de,0xf52fd):
            entry = 0x2132d0 if pc in (0xf52d2,0xf52ed) else 0x2132d4
            self.at(pc, "call", f"dword ptr [{entry:#x}]")
            callback = self.word(entry)
            require(self.edges[pc] == {callback}, ("linked video target", hex(pc)))
            if entry == 0x2132d4:
                published.add(callback)
        require(published == {0x13ec10}, "another video constructor")
        self.at(0xf530e, "mov", "dword ptr [0x273d1c], eax")
        self.at(0xf576d, "mov", "dword ptr [0x273d1c], 0")
        require(self.stores[DEVICE] == [0xf530e,0xf576d], "unexpected device pointer store")
        self.at(0x13ec11, "push", "0x3e4")
        self.at(0x13ec16, "push", "1")
        self.at(0x13ec18, "call", "0x12e260")
        self.at(0x13ec20, "test", "eax, eax")
        self.at(0x13ec22, "je", "0x13ec74")
        pc, writes = 0x13ec24, {}
        while pc < 0x13ec72:
            op = self.ins(pc)
            dst, src = op.operands
            require(op.mnemonic == "mov" and dst.type == 3 and dst.size == 4 and
                    op.reg_name(dst.mem.base) == "eax" and not dst.mem.index and
                    dst.mem.disp % 4 == 0 and src.type == 2 and src.imm in self.nodes,
                    ("driver assignment",hex(pc)))
            writes[dst.mem.disp] = src.imm
            pc += op.size
        require(pc == 0x13ec72 and len(writes)==9, "constructor coverage")
        self.at(pc, "pop", "esi")
        self.at(pc+1, "ret", "")
        offsets = {int(r["offset"],0) for r in self.fields.values() if r["via"]=="SDL video"}
        require(not offsets.intersection(writes), "constructor populated optional method")
        return {hex(k):hex(v) for k,v in sorted(writes.items())}


    def no_extra_callers(self, slot, expected):
        require(self.direct[slot] == expected, ("direct users",hex(slot)))
        require(all(slot not in dst for dst in self.edges.values()), ("indirect registration",hex(slot)))
        # Check literal materialization including unaligned data and all code,
        # even if the generated instruction list omits that instruction.
        require(struct.pack("<I",slot) not in self.ram, ("literal provider",hex(slot)))
        for a, data, flags in self.image.sections:
            if not flags & 4:
                continue
            refs = [a+j for j, byte in enumerate(data[:-4])
                    if byte in (0xe8, 0xe9) and address(a+j+5+self.word(a+j+1)) == slot]
            require(refs == expected, ("rel32 references",hex(slot)))


    def registers(self):
        for addr, calls in self.prior["direct_call_or_jump"].items():
            self.no_extra_callers(int(addr,0), [int(site,0) for site in calls])
        self.at(0x1a45c0, "push", "0")
        self.at(0x1a45c2, "call", "0x117ad0")
        self.at(0x117af9, "mov", "ecx, dword ptr [esp + 8]")
        self.at(0x117b14, "mov", "dword ptr [esi*4 + 0x27565c], ecx")
        self.at(0x15966a, "push", "0")
        self.at(0x15966c, "push", "esi")
        self.at(0x15966d, "call", "0x19ddb0")
        self.at(0x159668, "je", "0x15969a")
        self.at(0x147d6f, "mov", "ebp, dword ptr [esp + 0x18]")
        self.at(0x147d88, "mov", "dword ptr [esi + 4], ebp")
        self.at(0x147b76, "call", "dword ptr [ebp + 4]")
        self.at(0xfa92f, "push", "0xc")
        self.at(0xfa931, "push", "0")
        self.at(0xfa933, "push", "0x27412c")
        self.at(0xfa938, "call", "0x102400")
        self.at(0x17e2bd, "mov", "dword ptr [0x276070], 0")
        self.at(0x17e2c7, "mov", "dword ptr [0x276074], 0")
        checked = self.prior["registration"]["usb"]
        require(len(checked) == 10, "USB registration closure")
        wrappers = {"0x1804e0":"0x213398","0x17f9d0":"0x213388"}
        closure = {(), *[(x,) for x in wrappers.values()],
                   tuple(wrappers.values()), tuple(reversed(wrappers.values()))}
        require({(tuple(st),src) for st,src,_ in checked} ==
                {(s, w) for s in closure for w in wrappers}, "missing USB transition")
        for start, source, nxt in checked:
            v = wrappers[source]
            require(nxt == (start if v in start else start+[v]) and tuple(nxt) in closure, "USB fixed point")


    def pointer_uses(self, seeds, limit):
        """Trace direct register copies and constant field addresses across CFG joins.

        The first pointer is in a register at the start of the given instruction.
        C ABI calls preserve EBX, ESI, EDI and EBP. Pointer arguments to callees
        and stack aliases are separate ownership assumptions.
        """
        from capstone import CS_AC_WRITE
        queue = list(seeds)
        seen, writes, dynamic, uses = set(), set(), set(), set()
        while queue:
            pc, reg, delta = queue.pop()
            if (pc,reg,delta) in seen or pc not in self.nodes:
                continue
            seen.add((pc,reg,delta))
            require(len(seen)<50000, "unexpected pointer loop")
            op = self.ins(pc)
            args = op.operands
            for val in args:
                if val.type != 3 or val.mem.base != reg:
                    continue
                pos = val.mem.disp + delta
                if val.access & CS_AC_WRITE and op.mnemonic != "lea":
                    if val.mem.index:
                        dynamic.add(pc)
                    elif -val.size < pos < limit:
                        writes.add((pc, pos, val.size))
                elif not val.mem.index:
                    uses.add((pc,pos))
            if op.mnemonic in ("ret","int3","ud2","iretd"):
                continue
            after = set()
            if op.mnemonic=="call":
                if op.reg_name(reg) in ("ebx","esi","edi","ebp"):
                    after.add((reg,delta))
            elif reg not in op.regs_access()[1] or op.mnemonic.startswith("cmov"):
                after.add((reg,delta))
            if len(args)==2 and args[0].type == 1:
                dst, src = args
                if src.type == 1 and src.reg == reg and (op.mnemonic=="mov" or op.mnemonic.startswith("cmov")):
                    after.add((dst.reg,delta))
                elif op.mnemonic=="lea" and src.mem.base==reg and not src.mem.index:
                    after.add((dst.reg,delta+src.mem.disp))
                elif op.mnemonic in ("add","sub") and dst.reg==reg and src.type==2:
                    after.add((reg,delta+(src.imm if op.mnemonic=="add" else -src.imm)))
            targets = [] if op.mnemonic=="jmp" else [pc+op.size]
            if op.mnemonic.startswith("j"):
                if args[0].type==2:
                    targets.append(args[0].imm)
                else:
                    targets.extend(self.edges.get(pc, ()))
            for nxt in targets:
                queue.extend((nxt,r,offset) for r,offset in after if -limit<offset<limit)
        return writes, dynamic, uses, len(seen)


    def globals_check(self):
        want = {0x272bac:[0xd200c], DEVICE:[0xf530e,0xf576d], 0x27565c:[0x117b14],
                0x276070:[0x17e2bd], 0x276074:[0x17e2c7], 0x276050:[0x17e56c],
                0x276260:[0x19dde1,0x19dded,0x19ddf9,0x19de18,0x19de24,0x19de30]}
        require(dict(self.stores)==want, "new or missing global writer")
        for pc in self.stores[0x276260]:
            src = self.ins(pc)
            require(src.mnemonic=="mov" and src.op_str.endswith(", ecx"), "signal source")
        self.at(0x19ddb0, "mov", "ecx, dword ptr [esp + 8]")
        self.at(0x17f9d0, "push", "0x213388")
        self.at(0x1804f4, "push", "0x213398")
        self.at(0x17e56c, "mov", "dword ptr [eax*4 + 0x276050], ecx")
        self.at(0xd2000, "mov", "eax, dword ptr [0x272bac]")
        self.at(0xd2005, "test", "eax, eax")
        self.at(0xd2007, "je", "0xd201b")
        self.at(0xd2009, "lea", "ecx, [eax - 1]")
        self.at(0xd200c, "mov", "dword ptr [0x272bac], ecx")
        self.at(0x1dd1ef, "mov", "esi, 0x20f5e8")
        self.at(0x1dd203, "cmp", "esi, 0x20f5ec")
        self.at(0x1dd20f, "je", "0x1dd200")
        self.at(0x1dd200, "add", "esi, 4")
        for pc in self.literal[0x20f5e8]:
            if pc != 0x1dd1ef:
                op = self.ins(pc)
                require(op.mnemonic=="lea" and op.operands[1].mem.disp==0x20f5e6, ("sentinel reference",hex(pc),op.op_str))
        require(self.read_only=={0x276260:[0x1f9dd0+i*4 for i in SIGNALS]}, "data pointer")
        require({k:v for k,v in self.literal.items() if k!=0x20f5e8} ==
                {0x27412c:[0xfa933],0x276050:[0x17e2b0]}, "escaped global address")
        for i in range(4):
            guard = 0x1dd4f6+0x80*i
            self.at(guard,"cmp","dword ptr [edi*4 + 0x276660], 0")
            self.at(guard+8,"je",hex(guard-6))
            self.at(guard+0x2e,"call","dword ptr [edi*4 + 0x276660]")


    def narrow(self, live):
        self.globals_check()
        self.registers()
        constructs = self.video()
        eax = self.ins(0xf5dd0).operands[0].reg
        seeds = [(pc+self.ins(pc).size,self.ins(pc).operands[0].reg,0)
                 for pc in self.loads[DEVICE] if self.ins(pc).mnemonic=="mov"]
        seeds.extend((a+5,eax,0) for a in self.direct[0xf5dd0])
        seeds.append((0xf530e,eax,0))
        writes, dyn, uses, n = self.pointer_uses(seeds, 0x124)
        require(not dyn and {o for _,o,_ in writes} == {0,0x88,0x8c,0x90}, "video writes")
        require(self.edges[0x12e282] == {0xce410} and self.word(0x213088)==0xce410, "allocator")
        providers = json.loads((live/"providers.json").read_bytes())
        slots = {}
        for pc, row in self.fields.items():
            if row["via"] != "SDL video":
                continue
            addr = int(providers[pc]["from_pc"],0)
            off = int(row["offset"],0)
            require((addr,off) in uses and all(k+size <= off or k >= off+4 for _,k,size in writes),
                    ("video use",pc))
            slots[pc] = hex(addr)
        self.at(0x100970,"push","0x9c")
        self.at(0x100975,"push","0")
        self.at(0x100977,"push","0x274fd4")
        self.at(0x10097c,"call","0x102400")
        self.at(0x100a20,"mov","eax, 0x274fd4")
        mouse = [(a+5,eax,0) for a in self.direct[0x100a20]]
        for addr in (0x100a35,0x100a65,0x100a96,0x100ad6,0x100b16,0x100b55):
            mouse.append((addr+4,self.ins(addr).operands[0].reg,0))
        mw, md, mu, mn = self.pointer_uses(mouse,0x9c)
        require(not md and len(mw)==7 and min(o for _,o,_ in mw)==0x60, "mouse writer")
        emit = lambda w: {hex(pc):hex(pos) for pc,pos,size in sorted(w)}
        return dict(video=dict(seeds=len(seeds), states=n, methods=constructs,
                               changes=emit(writes), verified_loads=slots),
                    mouse=dict(seeds=len(mouse), states=mn, changes=emit(mw)),
                    absolute_stores={hex(k):ints(v) for k,v in sorted(self.stores.items())})


def check(xbe, build, startup, live):
    program = Program(xbe, build, startup, live)
    program.census()
    result = program.narrow(live)
    sites = {pc:dict(via=r["via"], exclusion="linked registration model")
             for pc,r in program.fields.items()}
    require(sha256(xbe.read_bytes()).hexdigest() == program.digest, "image changed")
    return dict(sha256=program.digest, instructions=len(program.nodes), sites=sites, **result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("xbe","build","startup"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--live",type=Path,default=HERE)
    print(json.dumps(check(**vars(parser.parse_args())),indent=2))

