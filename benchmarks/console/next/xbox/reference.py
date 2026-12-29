"""Collect ordered observations from raw guest x86 execution in Unicorn."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[1]
sys.path[:0] = [str(BENCH / path) for path in
                (".", "closure/controller", "gameplay/physics", "gaps/xid")]
import run_guest
import xbox_controller as pad
import xbox_physics as physics
import json
import struct


def digest(edges):
    h = sha256()
    for site, kind, dest in edges:
        h.update(struct.pack("<I?I", site, kind == "call", dest))
    return h.hexdigest()


def main(device, image, level, out):
    old_rows, old_irq = physics.edge_rows, pad.Interrupts
    facts = []

    class ObserveIRQ(old_irq):
        def __init__(self, kernel):
            super().__init__(kernel)
            facts.append(dict(registrations=[], traces=[]))

        def invoke(self, name, regs, pc):
            ordinal = int(name.split(b"!")[1].split(b":")[0])
            if ordinal in (107,109):
                facts[-1]["registrations"].append([ordinal, pc, self.m.word(regs[4]+8)])
            return super().invoke(name,regs,pc)

    def collect(events):
        facts[-1]["traces"].append(digest(events))
        return old_rows(events)

    args = sys.argv
    try:
        physics.edge_rows = collect
        pad.Interrupts = ObserveIRQ
        sys.argv = [run_guest.__file__, device, str(BENCH/"closure/controller"),
                    image, level, out, "--bench", str(BENCH), "--physics", str(BENCH/"gameplay/physics")]
        run_guest.main()
    finally:
        physics.edge_rows, pad.Interrupts = old_rows, old_irq
        sys.argv = args
    pad.require(len(facts)==3 and all(len(r["traces"])==3 for r in facts), "trace groups")
    (Path(out)/"order.json").write_text(json.dumps(facts,indent=2)+"\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
