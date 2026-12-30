"""Replay conditional callbacks in the pinned Neverball Xbox executable."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile


def run(xbe, build, output, bench):
    bench = bench.resolve()
    sys.path[:0] = list(map(str, [bench/"bindings/memory", bench, bench/"closure"]))
    import memory as M
    from memory import check, STACK
    import uc_xbox as U

    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "image")
    image = U.Xbe(xbe)
    nodes = {p for p, in struct.iter_unpack("<I", (build/"xbox.mod/nodes.bin").read_bytes())}
    empty, observations = {}, []

    def begin(**registers):
        M.reset(m, U)
        for name, value in registers.items():
            m.u.reg_write(getattr(U.x, "UC_X86_REG_"+name.upper()), value)

    def probe(pc, start, slot, source):
        check({pc, start} <= nodes, (hex(pc), hex(start)))
        M.between(m, U, start, pc)
        M.step(m, U, pc, m.word(slot), source, slot)
        observations.append(dict(m.rows.pop(), start=hex(start), kind="call"))

    with tempfile.TemporaryDirectory() as td:
        adapter = U.kernel(Path(td), bench.parents[1]/"src/console")
        m = M.emulation(U, image, adapter)
        try:
            device = 0x490000
            for capture, target, sites in [
                    (1, 0xf1220, [(0xf3170, 0xf317a), (0xf31a1, 0xf31ac)]),
                    (0, 0xf1170, [(0xf32e0, 0xf32e6)])]:
                begin(esi=capture, ebx=device)
                M.between(m,U,0xf263d,0xf2652)
                slot = device+0x2c
                check(m.word(slot)==target and m.word(device+0x30)==device, "default callbacks")
                for start, pc in sites:
                    begin(edi=device)
                    if capture:
                        M.between(m,U,0xf2f9a,0xf2fa4)
                        check(m.u.reg_read(U.x.UC_X86_REG_EBX)==target, "capture reload")
                    else:
                        M.between(m,U,0xf31cb,0xf31d8)
                        check(m.word(STACK+4)==target, "playback reload")
                    probe(pc,start,slot,"SDL default capture" if capture else "SDL default playback")
                    observations[-1].update(producer="0xf263d",store="0xf264c",selector=capture,
                                            consumer="0xf2f9a" if capture else "0xf31cb")
            for addr, data, flags in image.sections:
                if flags & 4:
                    check(m.ram[addr:addr+len(data)] == data, "XBE code changed")
        finally:
            m.close()
    pairs = sorted({(int(r["pc"],0),int(r["target"],0),r["kind"]) for r in observations})
    sites = {hex(s) for s,t,kind in pairs}
    check(not sites.intersection(empty), "duplicate disposition")
    check((len(sites), len(pairs), len(empty)) == (3, 3, 0), "cohort changed")
    manifest = dict(version=1, platform="xbox", sha256=M.DIGEST,
                    edges=[dict(site=s,target=t,kind=kind) for s,t,kind in pairs])
    check(hashlib.sha256(xbe.read_bytes()).hexdigest() == M.DIGEST, "image changed")
    output.mkdir(parents=True,exist_ok=True)
    for filename, data in (("xbox.json",manifest),("observations.json",observations),("empty.json",empty)):
        (output/filename).write_text(json.dumps(data,indent=2)+"\n")
    print([(hex(s),hex(t)) for s,t,kind in pairs], list(empty))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("xbe","build","output"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--bench",type=Path,default=Path(__file__).resolve().parents[2])
    run(**vars(parser.parse_args()))
