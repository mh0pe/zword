"""Exercise the release's SDL video lifecycle in an emulated Xbox CPU."""
from collections import Counter
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

DIGEST = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"

def check(value, message):
    if not value:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()



def run(U, image, kernel):
    class VideoGuest(U.Guest):
        def observe(self, u, pc, size, opaque):
            if self.buf[pc] == 15 and self.buf[pc + 1] in (0x31, 0xa2):
                # Permit Unicorn to execute RDTSC and CPUID as part of SDL init.
                check(self.last is None, "unexpected transfer")
                self.count += 1
                self.end_return = False
                return
            super().observe(u, pc, size, opaque)

    m = VideoGuest(image, kernel)
    cases = []

    def invoke(label, pc, *args):
        begin = len(m.edges)
        m.put(U.SP, 0)
        for i, value in enumerate(args):
            m.put(U.SP + (i + 1) * 4, value)
        ret = m.execute(pc, 2000000, U.SP)
        check(ret["reason"] == "return" and m.u.reg_read(U.x.UC_X86_REG_ESP) == U.SP + 4,
              (hex(pc), ret))
        events = m.edges[begin:]
        cases.append(dict(label=label, pc=pc, instructions=ret["count"],
                          transfers=len(events), pairs=len(set(events))))
        return m.u.reg_read(U.x.UC_X86_REG_EAX)

    try:
        m.init()
        # XVideoGetMode reads these four fields from the platform's cached mode.
        struct.pack_into("<4I", m.ram, 0x2738a0, 640, 480, 32, 60)
        check(invoke("SDL_Init", 0xfdbc0, 0x20) == 0, "video init")
        m.ram[0x400000:0x400006] = b"title\0"
        window = invoke("SDL_CreateWindow", 0xf6fa0, 0x400000, 0, 0, 640, 480, 4)
        check(0x1de000 <= window < len(m.ram), "window pointer")
        invoke("SDL_DestroyWindow", 0xf7630, window)
        invoke("SDL_Quit", 0xfdda0)

        for base, text, flags in image.sections:
            if flags & 4:
                check(m.ram[base:base + len(text)] == text, "guest text changed")
        rows = []
        for (site, kind, dest), hits in sorted(Counter(m.edges).items()):
            check(image.transfer(site).mnemonic == ("call" if kind == "call" else "jmp"),
                  "opcode")
            check(image.read(dest, 1, True), "outside guest text")
            rows.append(dict(site=site, kind=kind, target=dest, count=hits))
        check(sum(r["transfers"] for r in cases) == len(m.edges), "missing events")
        return dict(xbe_sha256=DIGEST, samples=cases, transfers=len(m.edges), pairs=len(rows),
                    sites=len(set(a for a, _, _ in m.edges)), services=dict(m.calls),
                    instructions=sum(c["instructions"] for c in cases), observations=rows)
    finally:
        m.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--bench", type=Path, default=Path("benchmarks/console"))
    args = parser.parse_args()
    bench = args.bench.resolve()
    sys.path.insert(0, str(bench))
    import uc_xbox as U
    check(sha(args.image.read_bytes()) == DIGEST, "wrong executable")
    with tempfile.TemporaryDirectory() as temp:
        kernel = U.kernel(Path(temp), bench.parents[1] / "src/console")
        result = run(U, U.Xbe(args.image), kernel)
    edges = [dict(site=r["site"], target=r["target"], kind=r["kind"])
             for r in result["observations"]]
    manifest = dict(version=1, platform="xbox", sha256=DIGEST, edges=edges)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "xbox.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (args.out / "sdl.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
