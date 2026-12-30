"""Audit optional callback providers in the pinned Xbox benchmark."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
COUNTS = {"SDL video": 53, "SDL mouse": 20, "SDL_SetEventFilter": 1,
          "USB class registrar": 6, "USB callback registrar": 2, "exit array": 1,
          "cleanup array": 4, "signal setter": 1, "TLS allocator": 1,
          "timer registration store": 1, "renderer": 1, "exit guard": 1}
SIGNALS = (2, 4, 6, 8, 11, 15)
PAYLOAD = "b746337a5472c458d07b07f6fbdf02d369be0e9ef75fd9fcc7ee6c19b2e9f891"


def require(test, detail):
    if not test:
        raise ValueError(detail)


def inventory(live):
    video = json.loads((live.parents[1]/"bindings/sdl/video.json").read_text())["sites"]
    providers = json.loads((live/"providers.json").read_text())
    groups = {pc: row["via"] for pc, row in providers.items() if row["via"] in COUNTS}
    groups["0x1dd211"] = "exit guard"
    require(Counter(groups.values()) == COUNTS, "site drift")
    usb = sorted((pc for pc, k in groups.items() if k == "USB class registrar"), key=lambda p:int(p, 0))
    fields = {}
    for pc, k in groups.items():
        if k == "SDL video":
            slot = 12 if pc == "0xfd177" else int(video[pc]["slot"], 0)
        elif k in ("SDL mouse", "SDL_SetEventFilter", "USB callback registrar"):
            slot = int(providers[pc]["field"], 0)
        elif k == "USB class registrar":
            slot = 0x276058 + 4*usb.index(pc)
        else:
            slot = {"exit guard": 0x20f5e8, "exit array": 0x272bac, "cleanup array": 0x276660,
                    "signal setter": 0x276260, "TLS allocator": 0x27565c,
                    "renderer": 12, "timer registration store": 4}[k]
        fields[pc] = {"via": k, "offset" if k in ("SDL video", "renderer",
                      "timer registration store") else "address": hex(slot)}
    return fields


def slots(fields, group):
    return sorted({int(v.get("address") or v["offset"], 0) for v in fields.values()
                   if v["via"] == group})


def globals_to_watch(fields):
    addresses = set()
    for k in ("SDL mouse", "SDL_SetEventFilter", "exit guard", "exit array",
              "USB callback registrar", "USB class registrar"):
        addresses.update(slots(fields, k))
    for k, size in [("signal setter", 6), ("cleanup array", 64), ("TLS allocator", 64)]:
        base, = slots(fields, k)
        addresses.update(base+4*i for i in range(size))
    return sorted(addresses)


def monitor(fields):
    """Generate read-only checks over host RAM at generated step boundaries."""
    fixed = globals_to_watch(fields)
    video = slots(fields, "SDL video")
    expr = lambda slots, base: " | ".join(f"watch32({base}{p:#x})" for p in slots)
    return f"""
static unsigned checked, with_device, class_count;
static inline u32 watch32(u32 addr){{
    u32 word;
    memcpy(&word, ram+addr, 4);
    return word;
}}
static void watch_slots(void){{
    ++checked;
    u32 d=watch32(0x273d1c);
    if(d){{
        ++with_device;
        if(d>LOW_RAM-0x124 || ({expr(video, 'd+')})){{
            fprintf(stderr,"unexpected device field %x %u\\n",d,steps);
            exit(21);
        }}
    }}
    if(watch32(0x276050) && watch32(0x276054))++class_count;
    if({expr(fixed, '')}){{
        fprintf(stderr,"unexpected global field %u\\n",steps);
        exit(22);
    }}
}}
"""


def replay(live, module, device, vulkan, proof, payload, fields):
    cold = live/"cold"
    media = json.loads((cold/"media.json").read_text())
    require(hashlib.sha256(payload.read_bytes()).hexdigest() == PAYLOAD, "payload identity")
    src = (cold/"cold.c").read_text()
    edits = [
        ("static u32 steps, history[32], services, counts[1100];", None),
        ("while(!cpu.fault && budget && rc>0 && !halted){", "watch_slots();"),
        ('fprintf(stderr,"DMA %u', 'watch_slots();fprintf(stderr,"checked %u %u %u\\n",checked,with_device,class_count);')]
    for token, edit in edits:
        require(src.count(token) == 1, "cold host changed")
        src = src.replace(token, edit+token if token.startswith("fprintf") else
                          token+(edit or monitor(fields)))
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        host = work/"observe.c"
        host.write_text(src)
        run = work/"observe"
        subprocess.run(["cc", "-std=c11", "-O2", "-I", module, "-I", cold, host, device,
                        module/"guest.so", "-DZX_VULKAN", "-DZX_ASSETS", "-DZX_EVENT_CLOCK",
                        "-I", vulkan, "-L", vulkan/"build", "-lzxvk", "-lm", "-ldl",
                        "-lcrypto", "-o", run], check=True)
        result = subprocess.run([run, proof/"extra.mod/extra.so"], input=payload.read_bytes(),
                                cwd=work, capture_output=True, timeout=300)
    require(result.returncode == 0, (result.returncode, result.stderr[-200:]))
    log = result.stderr.decode().splitlines()
    require(result.stdout == (proof/"reference.edges").read_bytes(), "different transfers")
    require(hashlib.sha256(result.stdout).hexdigest() == media["ordered_transfers_sha256"],
            "ordered transfer mismatch")
    observed = {hex(int(line.split()[0],16)) for line in result.stdout.splitlines()}
    require(not observed.intersection(fields), "previously unbound dispatch")
    prefixes = ("call ", "path ", "start ", "USB ", "NV ", "DMA ", "sync ", "trap ",
                "startup: ", "irq ", "pulse ", "scanout ")
    records = "".join(row+"\n" for row in log if row.startswith(prefixes))
    require(hashlib.sha256(records.encode()).hexdigest() == media["ordered_records_sha256"],
            "service or video mismatch")
    line, = (line for line in log if line.startswith("checked "))
    checked, devices, classes = map(int, line.split()[1:])
    require(checked == media["generated_steps"]+1 and devices and classes, "partial observation")
    return dict(payload_sha256=PAYLOAD, observations=checked, device_present=devices,
                both_usb_classes_present=classes, global_words=len(globals_to_watch(fields)),
                device_words=len(slots(fields,"SDL video")), transfers=media["transfers"],
                transfer_digest=media["ordered_transfers_sha256"],
                records_digest=media["ordered_records_sha256"], stop=media["stop_pc"])


def registrations(image, ram, fields, nodes):
    """Check all literal references and near calls, including undecoded text."""
    def ins(pc):
        return next(image.decoder.disasm(ram[pc:pc+15], pc, count=1))

    def word(pc):
        return struct.unpack_from("<I", ram, pc)[0]

    # Search the whole executable extent, including bytes outside nodes.bin.
    # This deliberately overapproximates rel32 call/jump references.
    executable, = [(a, a+len(d)) for a,d,f in image.sections if f & 4]
    lo, hi = executable

    def refs(addr):
        return [i for i in range(lo, hi-4) if ram[i] in (232,233)
                and (i+5+word(i+1)) & 0xffffffff == addr]

    def literals(addr):
        return [i.start() for i in re.finditer(re.escape(struct.pack("<I", addr)), ram)]

    require(all(word(p)==0 for p in globals_to_watch(fields)), "initial table nonzero")
    require(sorted(word(0x1f9dd0+i*4) for i in SIGNALS)==list(range(0x276260,0x276278,4)),
            "signal slots")
    require(all(int(pc,0) in nodes and image.transfer(int(pc,0)).mnemonic in ("call","jmp")
                for pc in fields), "manifest transfer")
    for pc, row in fields.items():
        row["operand"] = image.transfer(int(pc,0)).op_str
    require(literals(0x272bac)==[0xd2001,0xd200e] and
            ins(0xd2007).mnemonic=="je" and ins(0xd2007).operands[0].imm==0xd201b,
            "exit array references")
    require(literals(0x20f5e8)==[0x1dd1f0] and ins(0x1dd203).operands[1].imm==0x20f5ec
            and ins(0x1dd20f).operands[0].imm==0x1dd200, "exit sentinel")
    require(ins(0x1a45c0).op_str=="0" and ins(0x15966a).op_str=="0", "non-null setter")
    providers = {0xfbc60: [], 0x17e3f0: [], 0x17e4b0: [0x17f9d5,0x1804f9],
                 0x117ad0:[0x1a45c2], 0x19ddb0:[0x15966d], 0x13fcc0:[], 0x147cf0:[]}
    for pc, expected in providers.items():
        require(refs(pc)==expected and not literals(pc), ("unexpected user",hex(pc),refs(pc),literals(pc)))
    for i in range(4):
        pc = 0x1dd524 + i*0x80
        op = ins(pc).operands[0]
        require(op.mem.scale==4 and op.mem.disp==0x276660, "cleanup array location")
    for slot in range(0x276664,0x276760,4):
        for addr in literals(slot):
            for start in range(addr-14,addr+1):
                if start in nodes:
                    op = ins(start)
                    require(not any((a.type==2 and a.imm==slot) or (a.type==3 and a.mem.disp==slot)
                                    for a in op.operands), ("cleanup alias", hex(start), op.op_str))
    for addr in literals(0x276660):
        op = ins(addr-3)
        require(op.mnemonic in ("cmp","call") and op.operands[0].mem.disp==0x276660,
                "cleanup writer")
    require(ins(0x147d88).operands[0].mem.disp == 4 and
            ins(0x147b76).operands[0].mem.disp == 4, "timer slot")
    return {hex(p): list(map(hex, incoming)) for p,incoming in providers.items()}


def exercise(bench, xbe, fields):
    sys.path[:0] = [str(bench/k) for k in (".", "closure", "bindings/memory")]
    import uc_xbox as U
    import memory as M

    require(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "wrong image")
    image = U.Xbe(xbe)
    with tempfile.TemporaryDirectory() as td:
        adapter = U.kernel(Path(td), bench.parents[1]/"src/console")
        guest = M.emulation(U, image, adapter)
        try:
            struct.pack_into("<4I", guest.ram, 0x2738a0, 640, 480, 32, 60)
            require(guest.invoke(0xfdbc0, 0x20)==0, "video initialization")
            dev = guest.invoke(0xf5dd0)
            require(dev and guest.word(0x273d1c)==dev, "video pointer")
            require(not any(guest.word(dev+p) for p in slots(fields,"SDL video")), "video slot")
            require(not any(guest.word(p) for p in slots(fields,"SDL mouse")), "mouse slot")
            surface = guest.invoke(0xf37e0,0,64,48,32,0xff0000,0xff00,0xff,0xff000000)
            renderer = guest.invoke(0x13fcc0, surface)
            require(surface and renderer and not guest.word(renderer+12), "renderer")
            for sig in SIGNALS:
                require(guest.invoke(0x19ddb0, sig, 0)==0, "signal setter")
        finally:
            guest.close()

        # Compute the finite closure of both linked USB registrars. Restore
        # each state by replaying its shortest word on a fresh initialized VM.
        usb = {0x1804e0:0x213398, 0x17f9d0:0x213388}
        queue, seen, transitions = [()], {(): ()}, []
        while queue:
            state = queue.pop(0)
            for wrapper, desc in usb.items():
                guest = M.emulation(U, image, adapter)
                try:
                    seq = seen[state] + (wrapper,)
                    for pc in seq:
                        require(guest.invoke(pc)==0, "USB registration")
                    full = [guest.word(0x276050+4*i) for i in range(8)]
                    nxt = state if desc in state else state+(desc,)
                    require(full==list(nxt)+[0]*(8-len(nxt)), ("USB order",hex(wrapper),full))
                    transitions.append([list(map(hex,state)),hex(wrapper),list(map(hex,nxt))])
                    if nxt not in seen:
                        queue.append(nxt)
                        seen[nxt] = seq
                finally:
                    guest.close()
        require(len(seen)==5 and len(transitions)==10, "USB fixed point")
    return dict(usb=transitions, video_initialized=True, software_renderer_initialized=True,
                signal_reset=list(SIGNALS))


EVIDENCE = {
    "SDL video": "Zero at guest initialization and at every observed step with a device.",
    "SDL mouse": "Zero at guest initialization and throughout replay.",
    "SDL_SetEventFilter": "No direct or literal setter reference. Filter stays zero.",
    "USB class registrar": "Unoccupied in all five reachable class tables under the two linked wrappers.",
    "USB callback registrar": "No direct or literal setter reference. Slot stays zero.",
    "exit array": "Only pop and test reference the count directly. Count stays zero.",
    "cleanup array": "All 64 slots stay zero. Direct base references compare or dispatch.",
    "signal setter": "The only direct setter call passes zero. All six signal slots stay zero.",
    "TLS allocator": "The only direct allocator call passes zero. All 64 destructor slots stay zero.",
    "exit guard": "Read-only one-word range contains a zero sentinel.",
    "renderer": "Guest software renderer constructor leaves this method unset.",
    "timer registration store": "No direct or literal reference to the timer registrar. No observed dispatch.",
}


def report(fields, replayed, refs, emulation):
    for pc,row in fields.items():
        row["evidence"] = EVIDENCE[row["via"]]
    return dict(sha256="10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47",
                scope="Linked registration paths, guest constructors and six-file event-clock replay.",
                exhaustive_gameplay=False, bindings={}, sites=fields, replay=replayed,
                direct_call_or_jump=refs, registration=emulation)


def package(ram, config, assets, out):
    """Rebuild trial.py's private stdin from the already supplied files."""
    from zipfile import ZipFile

    def pack(data):
        require(0 < len(data) <= 1048576, "size")
        return struct.pack("<I",len(data)) + data

    payload = ram + pack(config.read_bytes())
    names = ("gui/neverputt-modern-256.png", "gui/cursor.png", "png/part.png",
             "png/shadow.png", "icon/neverball.png", "ttf/DejaVuSans-Bold.ttf")
    with ZipFile(assets) as z:
        for name in names:
            entry, = [i for i in z.namelist() if i.endswith("/data/"+name)]
            require(z.getinfo(entry).file_size <= 1048576, "asset length")
            payload += pack(z.read(entry))
    require(hashlib.sha256(payload).hexdigest()==PAYLOAD, "input digest")
    with out.open("xb") as f:
        f.write(payload)


def run(bench, xbe, module, device, vulkan, proof, payload, output, assets=None):
    live = bench/"live/xbox"
    sys.path.insert(0, str(live/"cold"))
    import trial
    fields = inventory(live)
    ram = trial.image_bytes(xbe)
    if assets:
        package(ram,proof.parent/"neverballrc",assets,payload)
    require(payload.read_bytes()[:len(ram)] == ram, "payload image")
    nodes = {pc for pc, in struct.iter_unpack("<I", (module/"nodes.bin").read_bytes())}
    refs = registrations(trial.Xbe(xbe), ram, fields, nodes)
    emulation = exercise(bench, xbe, fields)
    replayed = replay(live, module, device, vulkan, proof, payload, fields)
    require(ram == trial.image_bytes(xbe), "changed image")
    output.write_text(json.dumps(report(fields,replayed,refs,emulation),indent=2)+"\n")


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for k in ("xbe", "module", "device", "vulkan", "proof", "payload", "output"):
        parser.add_argument(k, type=lambda p:Path(p).resolve())
    parser.add_argument("--bench", type=Path, default=HERE.parents[1])
    parser.add_argument("--assets", type=Path, help="Build the private replay input using the local archive")
    run(**vars(parser.parse_args()))

