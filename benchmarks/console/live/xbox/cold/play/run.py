"""Cold-start the original release in the two independent CPU runners."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
COLD = HERE.parent
CONFIG = "16f49cf02fd00b630feec59164d34dd0de1097134829e09b6bfe1953e9800144"
NAMES = [
    "gui/neverputt-modern-256.png", "gui/cursor.png", "png/part.png", "png/shadow.png",
    "icon/neverball.png", "ttf/DejaVuSans-Bold.ttf", "sets.txt", "set-easy.txt",
    "map-easy/easy.sol", "gui/classic/theme.txt",
    "gui/classic/back-hilite.png", "gui/classic/back-hilite-focus.png",
    "gui/classic/back-plain.png", "gui/classic/back-plain-focus.png",
]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def pack(ram, config, root, expanded=False):
    names = set(NAMES)
    if expanded:
        for mask in ("textures/**/*","geom/*/*","item/*/*","ball/basic-ball/*",
                     "map-back/clouds.sol","back/land.png"):
            for p in root.glob(mask):
                if p.suffix.lower() in {".sol",".png",".jpg"}:
                    names.add(p.relative_to(root).as_posix())
        require(len(names) == 269, "unexpected expanded media set")
    require(digest(config) == CONFIG, "configuration digest")
    for key, val in [(b"background", b"0"), (b"textures", b"2"), (b"mipmap", b"0")]:
        config = re.sub(rb"(?m)^("+key+rb" +)\d+", rb"\g<1>"+val, config)
    payload = bytearray(ram)
    payload.extend(struct.pack("<I", len(config))+config+struct.pack("<I", len(names)))
    for item in sorted(names):
        data = (root/item).read_bytes()
        require(data, "empty asset "+item)
        path = item.replace("/", "\\").encode()
        payload.extend(struct.pack("<II", len(path), len(data))+path+data)
    return bytes(payload)


def host_header(header, expanded=False):
    if expanded:
        # The port creates a synchronization object for each file open.
        # Large volumes exercise more concurrent handles than the default host.
        for old, new in [
            ("ZXHandle handles[64]", "ZXHandle handles[512]"),
            ("handle/4>64", "handle/4>512"),
            ("i<64;i++) if (!x->handles", "i<512;i++) if (!x->handles"),
            ("j<64;j++) {", "j<512;j++) {"),
        ]:
            require(header.count(old)==1, "handle layout")
            header = header.replace(old,new)

    # One possible contiguous allocation per 4 KiB page. Only the host
    # descriptor array changes. Keep the heap size and policy intact.
    start = header.index("static inline int zx_memory(")
    end = header.index("\n}", start)
    fn = header[start:end]
    require(fn.count("i<128") == 3 and fn.count("i==128") == 1, "allocator layout")
    require(header.count("ZXBlock blocks[128]") == 1, "descriptor array")
    wider = fn.replace("i<128", "i<4096").replace("i==128", "i==4096")
    return (header[:start].replace("ZXBlock blocks[128]", "ZXBlock blocks[4096]")
            + wider + header[end:])


def run(image, binary, module, device, bridge, config, data, startup, out, expanded=False, batch=False, diagnostics=False):
    sys.path.insert(0, str(COLD))
    import trial
    out.mkdir()
    ram = trial.image_bytes(image)
    payload = pack(ram, config.read_bytes(), data, expanded)
    (out/"replay.h").write_text(host_header((module/"replay.h").read_text(), expanded))
    for name in ("reference", "generated"):
        ref = name == "reference"
        flags = trial.compile_reference(out) if ref else [module/"guest.so"]
        if batch:
            flags = [*flags,"-DZX_BATCH_PUT"]
        exe = out/name
        subprocess.run(["cc", "-std=c11", "-O2", "-DZX_PLAY", "-DZX_ASSETS",
                        "-DZX_VULKAN", "-DZX_EVENT_CLOCK", "-I", out, "-I", bridge,
                        "-I", module, COLD/"cold.c", *flags, device, "-L", bridge/"build",
                        "-lzxvk", "-ldl", "-lcrypto", "-lm", "-o", exe], check=True)
        args = [exe]
        if not ref:
            args.append(startup/"extra.mod/extra.so")
            known = {int(a,0) for a in (startup/"roots").read_text().split()}
            bitmap = (out/"executed.bin").read_bytes()
            fresh = [i for i,b in enumerate(bitmap) if b and i not in known]
            args.extend(trial.supplement(binary, image, module, out, fresh))
        with (out/(name+".log")).open("wb") as log, (out/(name+".edges")).open("wb") as edges:
            subprocess.run(args, input=payload, stdout=edges, stderr=log, check=True,
                           cwd=out, timeout=3600)
        require(trial.image_bytes(image) == ram, "original image changed")
    require(pack(ram,config.read_bytes(),data,expanded)==payload,"play inputs changed")
    from compare import compare, coverage
    result = compare(out, "reference", "generated", digest(payload),
                     digest((data/"map-easy/easy.sol").read_bytes()), diagnostics)
    result.update(coverage(out/"generated.edges", module.with_suffix(".graph"), COLD))
    result.update(expanded=expanded, batch=batch)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("image","binary","module","device","bridge","config","data","startup","out"):
        parser.add_argument(arg, type=lambda name: Path(name).resolve())
    parser.add_argument("--expanded", action="store_true")
    parser.add_argument("--diagnostics", action="store_true")
    parser.add_argument("--batch", action="store_true")
    print(json.dumps(run(**vars(parser.parse_args())), indent=2))
