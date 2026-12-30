"""Exercise a longer unmodified Wiicross game via the original cold hosts."""
import argparse
import importlib.util
import os
from hashlib import sha256
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
LIVE = HERE.parent


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(data):
    return sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def controls():
    play = [0,0,0,2,0,4,0,512,512,0,2,0,256,256,0,2,0,512,512,0,1,0,4,0,256,0,
            2,0,2,0,4,0,4,0,256,256,0,0]
    for row in range(15):
        for col in range(15):
            if (row+col) % 3 == 0:
                play.extend((512, 0))
            play.extend((2 if not row%2 else 1, 0))
        play.extend((4, 0))
    for mask in (8, 1, 4, 2):
        play.extend([mask]*30 + [0, 0])
    return play


def launch(k, module, image, work):
    folder = LIVE/k
    original = image.read_bytes()
    check(digest(original) == load(folder/"checks.json")["sha256"], "wrong DOL")
    gc = k == "gamecube"
    src = (folder/"cold.c").read_text()
    plan = controls()
    if gc:
        seq = [str(len(plan)), "H 0", "H 0", "H 256"] + [f"P {b}" for b in plan]
        (work/"inputs.txt").write_text("\n".join(seq)+"\n")
        (work/"guards.h").write_text("")
        args = [image, "./physical.so"]
    else:
        prefix = "static const u32 play[]={"
        start = src.index(prefix) + len(prefix)
        src = src[:start]+",".join(map(str, plan))+src[src.index("};",start):]
        check(src.count("count==38") == 2, "Wii presentation gate")
        src = src.replace("count==38", f"count=={len(plan)}")
        args = ["./phys.so", "ram"]
    # Emit the current architectural state before every indirect transfer.
    # A cold service is never replaced with a new callback.
    before = "int status=m->step" if gc else "int status=(pc<BASE?"
    start = src.index(before)
    pcvar = "p" if gc else "pc"
    src = src[:start]+f"""
        if ({pcvar} >= BASE) {{
            u32 op = rd32(s, {pcvar});
            if ((op & 0xfc0007fe) == 0x4c000420) {{
                printf("IROOT %08x %08x %08x %08x\\n",{pcvar},s->ctr,s->lr,s->cr);
            }}
        }}
        """ + src[start:]
    (work/"extend.c").write_text(src)
    subprocess.run(["cc", "-std=c11", "-O3", "-I", module, "extend.c",
                    module/"guest.so", "-lm", "-ldl", "-o", "extend"], cwd=work, check=True)
    with (work/"trace").open("w") as fp:
        subprocess.run(["./extend", *args], stdout=fp, cwd=work, check=True, timeout=1800)
    check(image.read_bytes()==original, "DOL changed")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("platform", choices=("wii","gamecube"))
    for key in ("module", "image", "work"):
        ap.add_argument(key, type=Path)
    ap.add_argument("--translator", type=Path, help="compile the boot modules in work")
    args = ap.parse_args()
    if args.translator:
        args.work.mkdir(parents=True, exist_ok=True)
        spec = importlib.util.spec_from_file_location("cold", LIVE/args.platform/"cold.py")
        cold = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cold)
        if args.platform == "gamecube":
            cold.generate(args.translator.resolve(),args.image.resolve(),args.work.resolve(),
                          args.module.resolve(),os.getenv("CC","cc"))
        else:
            cold.compile_runner(args.translator.resolve(),args.image.resolve(),
                                args.module.resolve(),args.work.resolve())
    launch(args.platform,args.module.resolve(),args.image.resolve(),args.work.resolve())
