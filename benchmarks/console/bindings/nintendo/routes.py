"""Recover conditional PPC callback pairs by executing original guest blocks.

Uses a private copy of Dolphin RAM protected read-only, with an independent
scratch buffer for objects and a stack. No function pointer may be supplied by
the host. End each dispatch at the first instruction of the target.
"""
import json
from pathlib import Path
import struct
import sys

import unicorn as uc
from unicorn import ppc_const as p

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "next" / "nintendo"))
from verify import BASE, IMAGE, prepare, check


def recover(k, image, checkpoint):
    _, text, _, state = prepare(image, checkpoint, k)
    text_base = struct.unpack_from(">I", image.read_bytes(), 72)[0]
    regs = struct.unpack(">39I", (checkpoint / "registers.bin").read_bytes())
    ram = (checkpoint / "memory.bin").read_bytes()
    m = uc.Uc(uc.UC_ARCH_PPC, uc.UC_MODE_PPC32 | uc.UC_MODE_BIG_ENDIAN)
    m.mem_map(BASE, len(ram))
    m.mem_write(BASE, ram)
    m.mem_protect(BASE, len(ram), uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    data = 0x1600000
    m.mem_map(data, 0x10000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    obj, args, sd, stack = data+0x1000, data+0x2000, data+0x4000, data+0xf000
    rows = []
    trace = []

    def reset():
        m.mem_write(data, bytes(0x10000))
        for i, r in enumerate(regs[:32]):
            put(i, r)
        put(1, stack)
        m.reg_write(p.UC_PPC_REG_LR, regs[35])
        m.reg_write(p.UC_PPC_REG_CTR, regs[36])
        trace.clear()

    def word(a):
        return struct.unpack(">I", m.mem_read(a, 4))[0]

    def put(i, v):
        m.reg_write(p.UC_PPC_REG_0+i, v)

    def get(i):
        return m.reg_read(p.UC_PPC_REG_0+i)

    def addr(off):
        return BASE + off

    def hook(machine, pc, size, _):
        trace.append(pc)
        if pc == stop:
            machine.emu_stop()

    stop = None
    m.hook_add(uc.UC_HOOK_CODE, hook)

    def run(a, b, count=200):
        nonlocal stop
        stop = addr(b)
        m.emu_start(addr(a), 0, count=count)
        check(trace[-1] == stop and m.reg_read(p.UC_PPC_REG_PC) == stop,
              ("failed guest path", hex(a), hex(b), hex(trace[-1])))
        trace.pop()

    def dispatch(site, target, source, **where):
        pc = addr(site)
        op = word(pc)
        check(op in (0x4e800420, 0x4e800421), "branch word")
        check(text_base <= target < text_base+len(text) and target % 4 == 0, "outside text")
        check(m.reg_read(p.UC_PPC_REG_CTR) == target, "wrong CTR")
        lr = m.reg_read(p.UC_PPC_REG_LR)
        run(site, target-BASE, 3)
        check(trace[-1] == pc and m.reg_read(p.UC_PPC_REG_LR) == (pc+4 if op&1 else lr), "LR or PC")
        rows.append(dict(site=pc, kind="call" if op&1 else "jump", target=target,
                         source=source, steps=len(trace), **where))

    if k == "gamecube":
        # Construct a DVD command through the release's own initializer.
        # Copy the small-data base to scratch for the in-progress marker.
        for start, site in ((0x20e4c, 0x20e7c), (0x20eac, 0x20edc),
                            (0x20f24, 0x20f4c), (0x20fa8, 0x20fd8)):
            reset()
            put(3, obj)
            put(4, args)
            put(13, sd)
            run(0x21610, 0x1fd14)
            check(get(4) == obj and word(obj+8) == 14, "command setup")
            target = word(obj+44)
            if site == 0x20f4c:
                put(9, 0)
                put(3, word(obj+24))
            run(start, site)
            check(get(4) == obj and word(obj+44) == target, "lost DVD callback")
            dispatch(site, target, "dvd", producer=addr(0x21610), store=addr(0x21650),
                     slot=44, start=addr(start))
    else:
        # Callback set by the device manager. Run its setter with the same
        # argument as the guest, then compare with the live slot in Dolphin.
        reset()
        put(13, sd)
        run(0x1df44, 0x1df50)
        target = word(sd+0x238)
        check(target == word(regs[13]+0x238), "event registration")
        put(30, args)
        put(29, 0)
        run(0x296a8, 0x296d0)
        dispatch(0x296d0, target, "event", producer=addr(0x1df44), store=addr(0x296fc),
                 slot=0x238, start=addr(0x296a8), live=regs[13]+0x238)

        # BT connection error. The caller passes a real completion callback
        # in r5. The returned channel data is scratch space.
        reset()
        put(3, obj)
        put(30, args)
        run(0x1f608, 0x24780)
        run(0x24790, 0x247a0)
        target = word(obj+44)
        put(31, obj)
        run(0x22f00, 0x22f1c)
        check(get(4)==obj and get(5)==250, "BT connection failure")
        dispatch(0x22f1c, target, "connect", producer=addr(0x1f608), store=addr(0x2479c),
                 slot=44, start=addr(0x22f00))

        # L2CAP disconnection. Run the release's setter, and supply
        # matching device addresses (all-zero in the scratch configuration).
        reset()
        put(30, obj)
        run(0x22e70, 0x22e80)
        target = word(obj+68)
        put(31, obj)
        put(30, args)
        run(0x29604, 0x29698)
        check(get(4) == obj and get(5) == 0, "disconnect arguments")
        dispatch(0x29698, target, "disconnect", producer=addr(0x22e70),
                 store=addr(0x29808), slot=68, start=addr(0x29604))

        # Read request callback. Enter the call with the link-up flag
        # set and a scratch receive buffer. Supply only the allocator's
        # return address. Completion uses the original callback slot.
        reset()
        m.mem_write(obj+48, struct.pack(">I",16))
        put(3, obj)
        put(30, args)
        run(0x210f8, 0x217e0)
        put(3, obj+0x400)
        run(0x217e4, 0x2181c)
        target = word(obj+0x440)
        put(30, obj+0x400)
        put(3, obj)
        run(0x22b78, 0x22bac)
        check(get(4) == args and get(5) == 0, "request completion")
        dispatch(0x22bac, target, "request", producer=addr(0x210f8),
                 store=addr(0x217f8), slot=64, start=addr(0x22b78))

        # The USB device close path forwards the guest-supplied
        # completion after the synchronous removal result.
        reset()
        run(0x2ac04, 0x2ac0c)
        run(0x2ac18, 0x3b6f0)
        target = get(30)
        put(3, 0)
        run(0x3b6f8, 0x3b72c)
        dispatch(0x3b72c, target, "usb-close", producer=addr(0x2ac18),
                 start=addr(0x3b6f8))

        # USB device removal notification. Build the actual device entry
        # via the guest initializer and its command path. The fake device
        # ID is an ordinary input, no function pointer is supplied.
        reset()
        def number(at, value):
            m.mem_write(at, struct.pack(">I", value))
        put(13, sd)
        put(28, args)
        number(args+24, 33)
        number(sd+0x3f4, obj)
        number(obj, 33)
        run(0x3ea78, 0x3a844)
        target = word(obj+0x180)
        check(word(obj+0x184) == args and word(obj+0x188) == 33, "device slot")
        for start, site in ((0x3b510, 0x3b5c8), (0x395e0, 0x39724)):
            if start == 0x3b510:
                put(3, 33)
            else:
                put(3, 0)
                put(4, obj)
            run(start, site)
            check(get(3) == 0 and get(4) == args, "USB removal arguments")
            dispatch(site, target, "usb-removal", producer=addr(0x3ea78),
                     store=addr(0x3a838), slot=0x180, start=addr(start))

        # The same Wii remote manager that started the connection has a
        # distinct registered close handler at offset 0x30.
        reset()
        put(3, obj)
        run(0x1f5f8, 0x24ac8)
        run(0x24ad8, 0x24adc)
        put(31, obj)
        run(0x23300, 0x233a0)
        target = word(obj+48)
        dispatch(0x233a0, target, "disconnect-notify", producer=addr(0x1f5f8),
                 store=addr(0x24ad8), slot=48, start=addr(0x23300))

        # Use the initialized controller registry's device address in
        # guest byte order and status 0x15. No raw device bytes are saved.
        reset()
        m.mem_write(args, ram[0x4a06e7:0x4a06ed][::-1])
        put(3, args)
        put(4, 0x15)
        run(0x1cdb4, 0x1ce68)
        target = word(regs[13]+16)
        check(get(3) == 0, "device index")
        dispatch(0x1ce68, target, "controller-event", start=addr(0x1cdb4), live=regs[13]+16)

        # Walk the release's device descriptors. Assume the active partition
        # test succeeds for the selected slot and call the getter. Return
        # normally through the getter to the shutdown dispatch.
        for index in range(4):
            reset()
            put(3, 0)
            run(0x12af8, 0x12b20)
            entry = get(31)+8*index
            put(31, entry)
            run(0x12b20, 0x12b48)
            put(3, 1)
            run(0x12b60, 0x12b6c)
            target = word(entry+4)
            dispatch(0x12b6c, target, "getter", start=addr(0x12af8), entry=entry)
            run(target-BASE, 0x12b88)
            desc = get(3)
            dispatch(0x12b88, word(desc+28), "shutdown", start=target, entry=entry, descriptor=desc, slot=28)

    # Original two-channel voice setup. Only the descriptor's mutable
    # data page is writable here. Input sizes and metadata live in scratch.
    gc = k == "gamecube"
    dsp = 0 if gc else 0x3a1a8
    producer = 0x3d54 if gc else 0x4f04
    voice = addr(0x487ac0 if gc else 0x516d60)

    def writable_page(a):
        page = a & ~4095
        check(text_base + len(text) <= page <= BASE + len(ram)-4096, "data page")
        m.mem_protect(page, 4096, uc.UC_PROT_WRITE | uc.UC_PROT_READ)

    def data_word(a, v):
        check(not text_base <= v < text_base + len(text), "unexpected code pointer")
        m.mem_write(a, struct.pack(">I", v))

    for reg, site in ((29, 0x2fdf0+dsp), (9, 0x30458+dsp)):
        reset()
        put(reg, voice)
        run(site-16, site)
        dispatch(site, word(voice+56), "live-voice", start=addr(site-16),
                 slot=56, descriptor=voice)

    writable_page(voice)
    reset()
    put(31, obj)
    put(29, args+0x3eb8)
    data_word(obj+0x128, obj+0x400)
    data_word(obj+0x404, 2)
    data_word(obj+0x408, 48000)
    data_word(obj+0x140, 255)
    data_word(args+4, 64)
    run(producer, 0x306a4+dsp)
    check(get(31) == 3 and get(27) == 0, "voice format")
    # Skip the cache flush and division helper. They preserve the stack
    # argument and r27, which are the inputs of the descriptor transfer.
    put(4, 0)
    run(0x306e8+dsp, 0x306fc+dsp)
    run(0x3070c+dsp, 0x30774+dsp)
    target = word(voice+56)
    check(get(3) == voice and target == word(stack+8), "voice registration")
    for reg, site in ((29, 0x2fdf0+dsp), (9, 0x30458+dsp)):
        put(reg, voice)
        run(site-16, site)
        dispatch(site, target, "voice", start=addr(site-16), producer=addr(producer),
                 slot=56, store=addr(0x3075c+dsp), descriptor=voice)

    # Exercise queue delivery through EXILock and EXIUnlock. Select the
    # contention path with the original initialized free list. Do not
    # execute interrupt mask changes, device I/O or callback bodies.
    exi = 0 if gc else 0x175e0
    caller = 0x22034 if gc else 0x31ea8
    channel = addr(0x480a00 if gc else 0x50fca0)
    free = channel+0x2c0
    reset()
    writable_page(channel)
    node = word(free)
    check(word(channel+0x30) == channel+0x34 and word(channel+0x38) == channel+0x30 and
          word(channel+0x1c) == 0 and node != free+4, "EXI initial lists")
    data_word(channel+24, word(channel+24) | 16)
    run(caller, 0x2a254+exi)
    target = get(5)
    run(0x2a264+exi, 0x2a2fc+exi)
    check(word(channel+0x30) == node and target == word(node+12) and
          word(channel+28) == 1, "EXI enqueue")
    put(29, 0)
    put(30, channel)
    put(31, 0)
    run(0x2a4ec+exi, 0x2a578+exi)
    check(word(channel+0x30) == channel+0x34 and word(channel+28) == 0 and
          get(3) == 0 and get(4) == 1 and word(free+8) == node, "EXI dequeue")
    dispatch(0x2a578+exi, target, "EXI", producer=addr(caller), store=addr(0x2a2e8+exi),
             slot=12, start=addr(0x2a4ec+exi), node=node)


    # Walk the actual reset registrations out of the captured list.
    # The callback bodies do not execute. Advance from the original
    # return address with a success result and verify the end sentinel.
    reset()
    site = 0x21fb0 if k == "gamecube" else 0x31c08
    head = addr(0x47f248 if k == "gamecube" else 0x50a008)
    put(3, 0)
    run(site-80, site)
    link = head
    seen = set()
    while True:
        node = get(31)
        check(node == word(link) and word(node+4) == link and node not in seen, "list links")
        seen.add(node)
        dispatch(site, word(node+8), "reset", start=addr(site-80), head=head, node=node, slot=8)
        put(3, 1)
        if word(node) == head+4:
            run(site+4, site+32)
            check(get(31) == head+4 and word(head+8) == node, "list end")
            break
        run(site+4, site)
        link = node

    return dict(checkpoint_sha256=state, observations=rows)


if __name__ == "__main__":
    _, k, dol, capture, dest = sys.argv
    proof = recover(k, Path(dol), Path(capture))
    pairs = sorted({(r["site"], r["kind"], r["target"]) for r in proof["observations"]})
    edges = [dict(site=pc, kind=kind, target=target) for pc, kind, target in pairs]
    out = Path(dest)
    out.mkdir(parents=True, exist_ok=True)
    for name, data in ((k, dict(version=1, platform=k, sha256=IMAGE[k], edges=edges)),
                       (k+"-checks", proof)):
        (out / (name+".json")).write_text(json.dumps(data, indent=2)+"\n")
    print(k, len({pc for pc, _, _ in pairs}), "sites", len(pairs), "pairs")
