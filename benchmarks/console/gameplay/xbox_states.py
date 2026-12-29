"""Additional Neverball state-dispatch inputs for Unicorn.

The initial state and time are test inputs. Guest code selects the callback
from the pinned XBE. These are CPU probes, independent of Cxbx boot progress.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
import corpus
import services
from uc_xbox import Guest, Xbe, SP, kernel


def call(machine, pc, *args):
    machine.put(SP, 0)
    for i, x in enumerate(args):
        machine.put(SP + 4 * (i + 1), x)
    return machine.execute(pc, 65536, SP)


def probes(image_path, output):
    digest = hashlib.sha256(image_path.read_bytes()).hexdigest()
    if digest != services.HASHES["xbox"]:
        raise ValueError("expected pinned Neverball XBE")
    image = Xbe(image_path)
    spans = corpus.executable("xbox", image_path)
    data = list(corpus.segments("xbox", image_path))
    states = sorted({arg for _, _, arg, _ in services.contexts("xbox", data, spans)})
    checks = Counter()
    hits = Counter()
    samples = []
    tick, = struct.unpack("<I", struct.pack("<f", 1 / 60))
    with tempfile.TemporaryDirectory() as temp:
        adapter = kernel(Path(temp), BENCH.parents[1] / "src/console")
        for state in states:
            for mode in ("enter", "paint", "timer", "back"):
                guest = Guest(image, adapter)
                try:
                    guest.init()
                    if mode == "timer":
                        # Draw a blank first frame. st_paint sets state_drawn,
                        # and the guest's st_timer checks it on the next call.
                        if call(guest, 0x32100, 0)["reason"] != "return" or \
                           call(guest, 0x32260, 0)["reason"] != "return" or \
                           guest.word(0x23b61c) != 1:
                            raise ValueError("blank frame did not return")
                    init = 0 if mode == "enter" else state
                    if call(guest, 0x32100, init)["reason"] != "return" or guest.word(0x23b614) != init:
                        raise ValueError("guest state initialization")
                    if mode == "paint":
                        # The control has no video driver or MMU. Reserve a
                        # private submission buffer in the profile's guest RAM.
                        head = 0x275094
                        ring = 0x1400000
                        if guest.word(head) != 0:
                            raise ValueError("unexpected pbkit state")
                        guest.put(head, ring)
                        puts = []
                        def read_pfb(u, off, size, _):
                            if off != 0x410 or size != 4:
                                raise ValueError("unexpected PFB read")
                            return 0
                        def flush(u, off, size, value, _):
                            if off != 0x410 or size != 4 or value != 0x10000:
                                raise ValueError("unexpected PFB write")
                        def no_read(u, off, size, _):
                            raise ValueError("unexpected DMA read")
                        def put(u, off, size, value, _):
                            if off != 0x40 or size != 4 or not ring <= value <= ring + 0x100000:
                                raise ValueError("unexpected DMA PUT")
                            puts.append(value)
                        guest.u.mmio_map(0xfd100000, 4096, read_pfb, None, flush, None)
                        guest.u.mmio_map(0xfd800000, 4096, no_read, None, put, None)
                    entry, arg = {"enter": (0x32110, state), "back": (0x32230, 0),
                                  "paint": (0x32260, tick), "timer": (0x32330, tick)}[mode]
                    guest.edges.clear()
                    result = call(guest, entry, arg)
                    checks[mode + "/" + result["reason"]] += 1
                    events = []
                    for site, kind, target in guest.edges:
                        if target and all(any(lo <= pc < hi for lo, hi in spans) for pc in (site, target)):
                            hits[site, target, kind] += 1
                            events.append([site, target, kind])
                    samples.append(dict(mode=mode, state=state, outcome=result, events=events,
                                        dma_puts=len(puts) if mode == "paint" else 0))
                finally:
                    guest.close()
    output.mkdir(parents=True, exist_ok=True)
    manifest = dict(platform="xbox", version=1, sha256=digest, edges=[
        dict(site=a, target=b, kind=k) for a, b, k in sorted(hits)])
    (output / "xbox.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (output / "cases.json").write_text(json.dumps(samples) + "\n")
    print(json.dumps(dict(states=len(states), contexts=len(samples), exits=checks,
                          pairs=len(hits), events=sum(hits.values())), indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    probes(args.image, args.output)
