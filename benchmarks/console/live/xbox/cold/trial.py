"""Start a matching release image under generated C and Unicorn with Cxbx OHCI."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from zipfile import ZipFile

import unicorn

import table

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[2]
sys.path.insert(0, str(BENCH))
from dispatch_xbox import Xbe

PIN = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
MOD = "e7a6bdbbee7600be22c22e2098447dcb65731266721639d0e9b47be1bce1d508"


def image_bytes(image):
    release = image.read_bytes()
    if hashlib.sha256(release).hexdigest() != PIN:
        raise ValueError("release mismatch")
    if struct.unpack_from("<I", release, 0x128)[0] ^ 0xa8fc57ab != 0x1dd010:
        raise ValueError("entry mismatch")
    ram = bytearray(3 << 20)
    ram[0x10000:0x11000] = release[:4096]
    for start, data, _ in Xbe(image).sections:
        if start < 0x11000 or start + len(data) > len(ram):
            raise ValueError("section range")
        ram[start:start + len(data)] = data
    return bytes(ram)


def compile_reference(out):
    root = BENCH.parents[1]
    kernel = (root/"src/console/xbox/kernel.rs").read_text()
    rows = re.findall(r'(\d+) => "([^"]+)"', kernel)
    with (out/"imports.h").open("w") as f:
        print('static const char *imports[512]={', file=f)
        for ordinal, name in rows:
            print(f'[{ordinal}]="xboxkrnl!{ordinal}:{name}",', file=f)
        print('};', file=f)
    lib = Path(unicorn.__path__[0])
    return ["-DCOLD_REF", "-I", out, "-I", lib/"include", lib/"lib/libunicorn.so.2",
            "-Wl,-rpath," + str(lib/"lib")]


def execute(out, ref, module, device, ram, others, vulkan=None, assets=False, instruction_clock=False):
    base = "reference" if ref else "generated"
    exe = out/base
    extra = compile_reference(out) if ref else [module/"guest.so"]
    if vulkan:
        extra += ["-DZX_VULKAN", "-I", vulkan, "-L", vulkan/"build", "-lzxvk"]
    if assets:
        extra += ["-DZX_ASSETS"]
        if not instruction_clock:
            extra += ["-DZX_EVENT_CLOCK"]
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-I", module, HERE/"cold.c",
                    device, *extra, "-lm", "-ldl", "-lcrypto", "-o", exe], check=True)
    log = out/(base+".log")
    with log.open("wb") as f:
        edges = subprocess.check_output([exe, *([] if ref else others)], input=ram,
                                        stderr=f, cwd=out, timeout=300)
    (out/(base+".edges")).write_bytes(edges)
    rows = [tuple(int(i,16) for i in line.split()) for line in edges.splitlines()]
    if not all(0x11000 <= a < 0x1de000 and 0x11000 <= b < 0x1de000 for a,b in rows):
        raise ValueError(base+" invalid transfer")
    return rows, log.read_text().splitlines()


def supplement(binary, image, module, out, pcs):
    nodes = {i for i, in struct.iter_unpack("<I", (module/"nodes.bin").read_bytes())}
    missing = sorted(set(pcs) - nodes)
    if not missing:
        return []
    roots = out/"roots"
    roots.write_text("".join(f"{pc:#x}\n" for pc in missing))
    temp = out/"extra.mod"
    with (out/"extra.graph").open("w") as f:
        subprocess.run([binary, "xbox", image, "--entries", roots, "--module-dir", temp],
                       stdout=f, check=True)
    # This entry set pulls in a large portion of the already linked game.
    # Compile the root-containing shards. An omitted PC still fails closed.
    nodes = [i for i, in struct.iter_unpack("<I", (temp/"nodes.bin").read_bytes())]
    shard = {pc: i//768 for i,pc in enumerate(nodes)}
    selected = sorted({shard[root] for root in missing})
    include = '#include "replay.h"'
    dispatcher = [include]
    for part in selected:
        dispatcher.append(f'int zpart{part}(CPU *,unsigned *,u32 *);')
    dispatcher.append("static int step(CPU *s,unsigned *d,u32 *b) { int rc=-1;")
    for part in selected:
        dispatcher.append(f"if (rc<0) rc=zpart{part}(s,d,b);")
    dispatcher.append("return rc; }")
    dispatcher.extend(["const ZModule *zmodule(void){",
                       f'static const ZModule extra={{1,sizeof(CPU),"{MOD}",step}};',
                       'return &extra; }'])
    if f'#define Z_IMAGE "{MOD}"' not in (temp/"dispatch.c").read_text():
        raise ValueError("image identity mismatch")
    unit=temp/"needed.c"
    unit.write_text("\n".join(dispatcher)+"\n")
    extra = temp/"extra.so"
    subprocess.run(["cc", "-std=c11", "-ffp-contract=off", "-O0", "-fPIC",
                    "-shared", "-Wl,-z,defs", unit, *[temp/f"zpart{i}.c" for i in selected],
                    "-lm", "-o", extra], check=True)
    return [extra]

def run(binary, image, module, device, out, vulkan=None, assets=None, instruction_clock=False):
    out.mkdir(parents=True)
    ram = image_bytes(image)
    config = (out.parent/"neverballrc").read_bytes()
    if hashlib.sha256(config).hexdigest() != "16f49cf02fd00b630feec59164d34dd0de1097134829e09b6bfe1953e9800144":
        raise ValueError("bad config")
    switches = table.check(module, ram, out)
    payload = ram + config
    media={}
    if assets:
        if not vulkan:
            raise ValueError("--assets requires --vulkan")
        names=("gui/neverputt-modern-256.png","gui/cursor.png","png/part.png",
               "png/shadow.png","icon/neverball.png","ttf/DejaVuSans-Bold.ttf")
        def pack(data):
            if not 0<len(data)<=1048576:
                raise ValueError("unexpected media size")
            return struct.pack("<I",len(data))+data
        payload=ram+pack(config)
        with ZipFile(assets) as z:
            for name in names:
                entry,=[n for n in z.namelist() if n.endswith("/data/"+name)]
                if z.getinfo(entry).file_size>1048576:
                    raise ValueError(name)
                data=z.read(entry)
                media[name]=hashlib.sha256(data).hexdigest()
                payload+=pack(data)
    ref_edges, ref_log = execute(out, True, module, device, payload, [], vulkan, assets, instruction_clock)
    observed = (out/"executed.bin").read_bytes()
    if len(observed) != 0x1de000:
        raise ValueError("invalid reference coverage")
    others = supplement(binary, image, module, out, [i for i,b in enumerate(observed) if b])
    edges, log = execute(out, False, module, device, payload, others, vulkan, assets, instruction_clock)
    entries = (compare_vk(edges, log, ref_edges, ref_log, switches, media, instruction_clock) if vulkan
               else compare(edges, log, ref_edges, ref_log, switches))
    if image_bytes(image) != ram:
        raise ValueError("release changed during replay")
    print(json.dumps(entries, indent=2))


def compare(edges, log, ref_edges, ref_log, switches):
    if edges != ref_edges:
        raise ValueError("ordered transfers differ")
    def records(lines):
        prefixes=("call ", "path ", "start ", "USB ", "NV ", "DMA ", "PUT ", "jump ",
                  "packet ", "trap ", "startup: ", "irq ", "needs-renderer ")
        return [s for s in lines if s.startswith(prefixes)]
    calls=records(log)
    if calls != records(ref_log):
        raise ValueError("ordered service, thread, file, USB or graphics results differ")
    def count(key):
        return sum(s.startswith(key+" ") for s in calls)
    def one(key):
        matches=[s for s in calls if s.startswith(key+" ")]
        if len(matches)!=1:
            raise ValueError(key+" count")
        return matches[0]
    def stop(lines):
        stops=[i for i in lines if i.startswith("stop ")]
        if len(stops)!=1 or "main 68640 steps 3497" not in lines or "startup: video_init" not in lines:
            raise ValueError("missing entry, video initialization or final state")
        m=re.fullmatch(r"stop 10acac steps (\d+) services 11407 rc 1 depth \d+ fault 0",stops[0])
        if not m or int(m[1]) < 23000000:
            raise ValueError("did not reach the expected GPU boundary")
        return int(m[1])
    steps,reference_steps=stop(log),stop(ref_log)
    sel=[(int(i["site"],16),int(i["target"],16)) for i in switches]
    if (len(edges)!=2123 or len(set(edges))!=141 or len(sel)!=32 or
        count("call")!=11407 or count("start")!=2 or count("path")!=60 or
        one("USB")!="USB 2027 2038 1130000 4 1" or one("NV")!="NV 591 12799 4 3000100 110a" or
        one("jump")!="jump 0 11b2001 11b2000" or count("packet")!=316 or
        one("DMA")!="DMA 1 315 528 11b2d2c 11b2d34 0 1d94" or count("trap")!=23 or
        count("irq")!=46 or one("needs-renderer")!="needs-renderer 1d94 f1" or
        calls.count("irq 1 10e2a0 2751b0 0")!=23 or calls.count("irq 2 10e160 275114 0")!=23):
        raise ValueError("unexpected replay coverage")
    def pairs(trace):
        return [[hex(a),hex(b)] for a,b in sorted(set(trace))]
    def fingerprint(rows):
        return hashlib.sha256(("\n".join(rows)+"\n").encode()).hexdigest()
    return dict(sha256=PIN,module=MOD,entry="0x1dd010",main="0x68640",release_unchanged=True,
                stop_pc="0x10acac",boundary="first clear submitted, awaiting NV2A execution",
                rendered=False,gameplay=False,generated_steps=steps,unicorn_steps=reference_steps,
                transfers=len(edges),services=count("call"),threads_started=count("start"),
                file_requests=count("path"),usb_reads=2027,usb_writes=2038,hcca="0x1130000",
                nv_reads=591,nv_writes=12799,submissions=count("PUT"),packets_submitted=count("packet"),packets_consumed=315,
                methods=528,interrupts=23,deferred_callbacks=23,dma_get="0x11b2d2c",dma_put="0x11b2d34",
                ordered_transfers_sha256=fingerprint([f"{a:x} {b:x}" for a,b in edges]),
                ordered_records_sha256=fingerprint(calls),selector_inputs=32,default_controls=2,
                cold_pairs=pairs(edges),selector_pairs=pairs(sel))



def compare_vk(edges, log, ref_edges, ref_log, switches, assets, instruction_clock=False):
    if not edges or edges!=ref_edges:
        raise ValueError("Vulkan ordered transfers differ")
    def selected(lines):
        prefixes=("call ", "path ", "start ", "USB ", "NV ", "DMA ", "sync ", "trap ",
                  "startup: ", "irq ", "pulse ", "scanout ")
        return [s for s in lines if s.startswith(prefixes)]
    calls=selected(log)
    if calls!=selected(ref_log):
        raise ValueError("Vulkan service, file, interrupt or presentation traces differ")
    count=lambda k:sum(s.startswith(k+' ') for s in calls)
    def final_state(lines):
        stops=[s for s in lines if s.startswith("stop ")]
        if len(stops)!=1 or "main 68640 steps 3497" not in lines or "startup: main_preload" not in lines:
            raise ValueError("incomplete entry or preload")
        m=re.fullmatch(r"stop 10ab50 steps (\d+) services (\d+) rc 1 depth \d+ fault 0",stops[0])
        if not m or int(m[1])<23000000 or int(m[2])!=count("call"):
            raise ValueError(stops)
        return int(m[1])
    steps,refsteps=final_state(log),final_state(ref_log)
    scans=[]
    for row in calls:
        if row.startswith("scanout "):
            _,n,address,lit,changes,digest=row.split()
            if (int(n)!=len(scans)+1 or not 0<int(address,16)<0x4000000 or
                not 0<=int(lit)<=640*480 or not 0<=int(changes)<640*480 or
                not re.fullmatch("[0-9a-f]{64}",digest)):
                raise ValueError(row)
            scans.append(dict(index=int(n),base="0x"+address,nonblack=int(lit),
                              unlike_first_pixel=int(changes),rgba_sha256=digest))
    if (not scans or count("pulse")!=len(scans) or count("start")<2 or count("sync")<50 or
        count("irq")<2 or count("irq")%2 or not any(s.startswith("trap fab ") for s in calls) or
        any(s.startswith("sync -") for s in calls) or count("NV")!=1 or count("USB")!=1 or
        count("DMA")!=1 or not any(s.endswith(" 0 600800") and s.startswith("DMA ") for s in calls)):
        raise ValueError("incomplete graphics replay")
    if not assets and (len(scans)!=1 or len(edges)!=2155 or count("call")!=11401):
        raise ValueError("unexpected minimal media results")
    if assets and not instruction_clock:
        if (len(scans)!=2 or scans[0]["nonblack"]!=0 or scans[1]["nonblack"]==0 or
            scans[1]["unlike_first_pixel"]==0 or count("call")!=31300 or len(edges)!=152220):
            raise ValueError("missing non-uniform second display or partial trace")
    return dict(sha256=PIN, module=MOD, entry="0x1dd010", release_unchanged=True, media=assets,
                stop_pc="0x10ab50", boundary="guest vblank event delivered", gameplay=False,
                clock="event" if assets and not instruction_clock else "instruction",
                generated_steps=steps, unicorn_steps=refsteps, transfers=len(edges),
                services=count("call"),file_requests=count("path"),interrupts=count("irq")//2,
                synchronizations=count("sync"),scanouts=scans,
                ordered_records_sha256=hashlib.sha256(("\n".join(calls)+"\n").encode()).hexdigest(),
                ordered_transfers_sha256=hashlib.sha256("".join(f"{a:x} {b:x}\n" for a,b in edges).encode()).hexdigest(),
                selector_inputs=32,default_controls=2,
                cold_pairs=[[hex(a),hex(b)] for a,b in sorted(set(edges))],
                selector_pairs=[[s["site"],s["target"]] for s in switches])


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("binary","image","module","device","out"):
        parser.add_argument(name, type=lambda p: Path(p).resolve())
    parser.add_argument("--instruction-clock",action="store_true",help="also use instruction time for the six-file run")
    parser.add_argument("--vulkan",type=lambda p: Path(p).resolve())
    parser.add_argument("--assets",type=lambda p: Path(p).resolve())
    run(**vars(parser.parse_args()))
