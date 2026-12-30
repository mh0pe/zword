"""Prove which callback values the linked application supplies to libpng."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from registrations import BASE, LIVE, SHA, address, branch, check, scan, signed


class Text:
    def __init__(self, platform, raw):
        self.platform = platform
        self.raw = raw
        check(sha256(raw).hexdigest() == SHA[platform], "wrong DOL")
        h = struct.unpack_from(">57I", raw)
        check(not any(h[37:43]), "multiple text sections")
        self.w = {h[18]-BASE+i:struct.unpack_from(">I",raw,h[0]+i)[0] for i in range(0,h[36],4)}
        self.refs, self.writes, self.reads, self.forms = scan(self.w)
        self.entries = {}

    def require(self, pc, *words):
        for i, expected in enumerate(words):
            p = pc+4*i
            check(self.w[p] == expected, (hex(p),hex(self.w[p]),hex(expected)))

    def callers(self, entry, expected):
        actual = self.refs[entry]
        check(sorted(actual) == sorted(expected), ("additional direct caller",hex(entry),actual))
        # Search the complete raw image (including unaligned data) for literal
        # pointers, plus every lis + addi/ori pair up to 16 instructions apart.
        addr = BASE+entry
        check(addr.to_bytes(4,"big") not in self.raw, ("literal pointer",hex(entry)))
        for pc in self.forms[addr & 65535]:
            w = self.w[pc]
            addi = w >> 26 == 14
            r = w >> (16 if addi else 21) & 31
            if addi and r == 0:
                continue
            hi = (addr + (32768 if addi else 0)) >> 16
            for p in range(pc-64,pc,4):
                check(self.w.get(p) != 0x3c000000 | r << 21 | hi,
                      ("materialized pointer",hex(entry),hex(p),hex(pc)))
        self.entries[hex(addr)] = [hex(BASE+p) for p in actual]

    def png(self, write):
        d = 0 if self.platform == "gamecube" else 0x6d40
        wrap = (0x4f918 if write else 0x42bc4)+d
        init = (0x4f688 if write else 0x42890)+d
        app = ((0x6b94 if write else 0x3fcc) if not d else (0x7da4 if write else 0x5088))
        self.callers(wrap, [app])
        self.callers(init, [wrap+12])
        # The only application branch clears the error context and both
        # handler arguments. The sole direct wrapper clears all allocator args.
        self.require(app-16, 0x38c00000)
        check(self.w[app-12] >> 16 == 0x3863, "version pointer register")
        self.require(app-8, 0x38a00000, 0x38800000)
        self.require(wrap, 0x38e00000, 0x39000000, 0x39200000)
        check(self.w[app] >> 26 == self.w[wrap+12] >> 26 == 18, "direct entry")
        # Stack slots for the six arguments, before the first nested call.
        # r4 at allocation is the old r8, which was zero in the wrapper.
        self.require(init, 0x9421ff70, 0x7c0802a6, 0x90610060, 0x38600001,
                     0x90810064, 0x7d044378, 0x90a10068, 0x7ce53b78, 0x91210078,
                     0x93a10084, 0x90010094, 0x90e10070, 0x91010074, 0x90c1006c)
        alloc = init+0x38
        check(branch(alloc,self.w[alloc]) == 0x416d0+d, "allocation")
        # Follow the non-null allocation and successful setjmp successors.
        # The only intervening writes affect the owner dimensions and two
        # saved owner pointers. Neither aliases the saved argument slots.
        self.require(init+0x3c, 0x7c691b79, 0x418201c4 if write else 0x4182022c,
                     0x3c00000f, 0x91210058, 0x60004240, 0x90090328, 0x90090324, 0x9121005c)
        self.require(init+0x60, 0x2f830000, 0x409e01e4 if write else 0x409e0284)
        self.require(init+0x68, 0x80810070, 0x80a10074, 0x80c10078, 0x80610058)
        self.require(init+0x7c, 0x80610058, 0x80810064, 0x80a10068, 0x80c1006c)
        return dict(api="write" if write else "read", application=hex(BASE+app),
                    wrapper=hex(BASE+wrap), constructor=hex(BASE+init),
                    allocation=hex(BASE+alloc), memory_setter=hex(BASE+init+0x78),
                    error_setter=hex(BASE+init+0x8c), callback_arguments=[0,0,0,0])

    def png_sources(self):
        d = 0 if self.platform == "gamecube" else 0x6d40
        def require(pc, *words):
            self.require(pc+d, *words)

        roots = [self.png(write) for write in (False,True)]
        def direct(entry, pcs):
            self.callers(entry+d,[p+d for p in pcs])

        direct(0x40c78,[0x4291c,0x4f714])
        direct(0x4144c,[0x42908,0x4f700])
        require(0x40c78,0x2c030000,0x4d820020,0x90c30104,0x90830108,0x90a30100,0x4e800020)
        require(0x4144c,0x2c030000,0x4d820020,0x90c3030c,0x90830304,0x90a30308,0x4e800020)
        # The allocator's other two inputs are the default thunk and the
        # allocation function from the parent PNG context for an info record.
        direct(0x416d0, [0x40b38,0x41770,0x428c8,0x4f6c0])
        require(0x41768,0x38800000,0x38a00000)
        require(0x40b30,0x80830308,0x38600002)
        require(0x4174c,0x3be00348)
        require(0x41718,0x7fe5fb78,0x38800000)
        # The paired deallocator gets zero, the saved wrapper argument,
        # or the value kept across cleanup in a nonvolatile register.
        rd = [0x41af4,0x41b28,0x41b40]
        wr = [0x4f170,0x4f194,0x4f1f4]
        direct(0x41540,[0x415a0,0x42ba0]+rd+wr)
        require(0x41598,0x38800000,0x38a00000)
        require(0x42b98,0x80810078,0x80a10070)
        for load, reg, uses in [(0x41a98,25,rd),(0x4f120,27,wr)]:
            require(load,0x801f030c | reg << 21)
            for pc in uses:
                require(pc-8,0x7c040378 | reg << 21 | reg << 11)

        # Verify preservation of the three optional fields over both resets.
        for block, owner, saved in [(0x41990,31,29),(0x4f07c,29,28)]:
            for r, off, pre, post in [(saved,0x100,0,32),(saved-1,0x104,4,36),
                                      (saved-3,0x30c,20,52)]:
                args = r<<21 | owner<<16 | off
                require(block+pre,0x80000000 | args)
                require(block+post,0x90000000 | args)
            require(block+8,0x38800000)
            require(block+16,0x38a00348)
            clear = block+28+d
            check(branch(clear,self.w[clear]) == branch(0x41720+d,self.w[0x41720+d]), "clear")

        # A second structure has an eight-word numeric setter on r4. Keep it
        # visible separately. Matching offsets alone cannot prove aliasing.
        require(0x4d0b8,0x90a40100,0x90c40104,0x90e40108,0x9104010c,
                0x91840110,0x93e40114,0x93c40118,0x93a4011c)
        # Four apparent callback writes inside this block are numeric. Each
        # contributing register must be nonnegative in a signed comparison,
        # whereas all valid DOL text addresses have their top bit set.
        for i, reg in enumerate((5,6,7,8,12,10,30,29)):
            p = 0x4d004+8*i
            require(p,0x2f800000 | reg<<16,0x419c0000 | (0x4d188-p-4))
        for p in range(0x4d008+d,0x4d0d8+d,4):
            check(not self.refs[p], ("alternate direct entry",hex(p)))
            if p < 0x4d044+d:
                continue
            w = self.w[p]
            op = w >> 26
            check(op in (15,27,36,48,50,59,63), ("unmodeled numeric instruction",hex(p)))
            if op in (15,27):
                dest = (w >> (21 if op==15 else 16)) & 31
                check(dest not in (5,6,30,29), "signed operand clobbered")
        expected = {0x104:[0x40c80,0x419b4,0x4d0bc,0x4f0a0],
                    0x100:[0x40c88,0x419b0,0x4d0b8,0x4f09c],
                    0x308:[0x4145c], 0x30c:[0x41454,0x419c4,0x4f0b0],
                    0x258:[],0x25c:[],0x118:[0x4d0d0],0x11c:[0x4d0d4],0x2dc:[]}
        stores = {}
        lo, hi = 0x40488+d, 0x54100+d
        for off, pcs in expected.items():
            found = sorted(p for r in range(32) if r != 1 for p in self.writes[r,off] if lo<=p<hi)
            check(found == [p+d for p in pcs], ("new store",hex(off)))
            stores[hex(off)] = [hex(BASE+p) for p in found]
        sites = [0x40dd8,0x40f58,0x4151c,0x41570,0x41640,0x4170c,
                 0x41e80,0x47a1c,0x49984,0x4f460,0x50bc8]
        return dict(sites=[hex(BASE+d+p) for p in sites], constructors=roots,
                    scanned_interval=[hex(BASE+lo),hex(BASE+hi)], nonstack_stores=stores,
                    numeric_block=hex(BASE+d+0x4d0b8),
                    numeric_store_max={"0x100":0x7fffffff,"0x104":0x7fffffff,
                                       "0x118":0x7fffffff,"0x11c":0x7fffffff},
                    allocator_sources={"zero":3,"parent_context":1},
                    deallocator_sources={"zero":1,"argument_saved_on_stack":1,"saved_context":6})

    def tables(self):
        gc = self.platform == "gamecube"
        serial = 0x8047f390 if gc else 0x8050a150
        channel = 0x80404744 if gc else 0x8041fe90
        d = 0 if gc else 0xfe78
        e = 0 if gc else 0x177c0
        # Audit every matching low-half addi/ori, including the preincrement
        # form pointing one word before a table, and all absolute D-form stores.
        expected = {serial-4:[0x24b68+d,0x24f3c+d],serial:[0x24f8c+d],
                    channel:[0x2c720+e,0x2c840+e,0x2de90+e]}
        for base in [serial,channel]:
            for addr in range(base-4,base+(16 if base==serial else 12),4):
                check(self.forms[addr & 65535] == expected.get(addr,[]),("address form",hex(addr)))
                if addr>=base:
                    check(all(not self.writes[r,signed(addr)] for r in range(32)), "direct table store")
        for pc,pre,r in [(0x24b68,8,28),(0x24f3c,8,7),(0x24f8c,8,10)]:
            addr = address(self.w[pc+d-pre],self.w[pc+d],r)
            check(addr == serial-(0 if r==10 else 4),"serial table")
        self.require(0x24f90+d,0x39000000,0x7d0a492e)
        self.require(0x24b78+d,0x853c0004)
        self.require(0x24f4c+d,0x850a0004)
        for pc,pre,r,at,dst,idx in [(0x2c720,8,8,8,6,7),(0x2c840,8,10,4,9,9),
                                   (0x2de90,4,9,4,9,28)]:
            check(address(self.w[pc+e-pre],self.w[pc+e],r) == channel,"channel table")
            self.require(pc+e+at,0x7c00002e | dst<<21 | r<<16 | idx<<11)
        return dict(sites=[hex(BASE+0x24b90+d),hex(BASE+0x2c858+e),hex(BASE+0x2dea8+e)],
                    materializations={hex(a):[hex(BASE+p) for p in pcs] for a,pcs in expected.items()},
                    serial_clear=hex(BASE+0x24f94+d))

    def poll(self):
        self.callers(0x1d788,[0x4acc,0x1d8c8,0x1d8e0,0x1d900])
        self.require(0x4abc,0x38800000,0x38600000,0x9001002c,0x93e10024)
        self.require(0x1d788,0x2c03ffff)
        self.require(0x1d79c,0x7c982378)
        self.require(0x1d7b4,0x4182010c)
        self.require(0x1d7dc,0x2e040000)
        self.require(0x1d804,0x4192000c,0x7f0903a6,0x4e800421)
        self.require(0x1d8d8,0x7f04c378)
        self.require(0x1d8ec,0x7f04c378)
        return dict(sites=["0x8001d80c"], application="0x80004acc", channel=0,
                    callback=0, recursive_selector=-1)

    def audio(self):
        gc = self.platform == "gamecube"
        pc = 0x185f4 if gc else 0x1ac94
        self.require(pc-32,0x813f0c18,0x93bf0c14,0x2c090000,0x41820020)
        self.require(pc-4,0x7d2903a6,0x4e800421)
        check(all(not self.writes[r,0xc18] for r in range(32)), "direct audio store")
        check(self.forms[0xc18] == ([0x4c00c] if gc else []),"audio address materialization")
        other = []
        if gc:
            # The only other addi/ori at this exact displacement completes
            # an absolute address in the data section, not a field address.
            ptr = address(self.w[0x4c008],self.w[0x4c00c],4)
            h = struct.unpack_from(">57I",self.raw)
            check(any(h[18+i] <= ptr < h[18+i]+h[36+i] for i in range(7,18)), "audio alias")
            other.append(hex(ptr))
        return dict(sites=[hex(BASE+pc)], load=hex(BASE+pc-32), displacement="0xc18",
                    overlapping_d_form_stores=0, same_immediate_data_addresses=other)

    def report(self):
        output = dict(platform=self.platform, sha256=SHA[self.platform],
                      png=self.png_sources(), tables=self.tables(), audio=self.audio())
        if self.platform == "wii":
            output["poll"] = self.poll()
        output["direct_callers"] = self.entries
        return output


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("images", type=Path)
    ap.add_argument("platform", choices=tuple(SHA))
    ap.add_argument("--check",action="store_true")
    args = ap.parse_args()
    report = Text(args.platform,(args.images/(args.platform+".dol")).read_bytes()).report()
    if args.check:
        check(report == json.loads((LIVE/args.platform/"providers.json").read_bytes()),"receipt changed")
        print(args.platform, "verified")
    else:
        print(json.dumps(report,indent=2))
