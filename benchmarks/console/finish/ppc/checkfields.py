"""Summarize pre-level field values, without replaying hypothetical calls."""
from argparse import ArgumentParser
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/"next/nintendo"))
from verify import prepare, check, BASE


def summarize(platform, image, private, probes):
    _, text, _, digest = prepare(image, private, platform)
    mem = (private/"memory.bin").read_bytes()
    regs = struct.unpack(">39I",(private/"registers.bin").read_bytes())
    def word(address):
        check(BASE <= address <= BASE+len(mem)-4, hex(address))
        return struct.unpack_from(">I",mem,address-BASE)[0]

    rows = []
    for probe in json.loads(probes.read_bytes())["skips"]:
        case = probe["case"]
        site = int(probe["site"],0)
        slot = int(probe["slot"] or "0",0)
        if case=="HCI after guest initialization":
            offsets = {0x800263d4:0x48,0x80026410:0x50,0x800264ac:0x58,0x80026874:0x3c}
            obj = word(regs[13]+0x234)
            check(obj>=BASE and slot-0x1601000==offsets[site],"controller field")
            slot = obj+offsets[site]
        elif slot<BASE:
            continue
        if case=="no registered exit list":
            check(word(slot)==0,"exit list changed")
        if case in ("video pre","video post","disc completion","post-update"):
            check(0<slot-regs[13]<0x1000,"unexpected global")
        for i in range(probe.get("slots",1)):
            field = slot+4*i
            rows.append(dict(site=hex(site),field=hex(field),value=hex(word(field))))
    return dict(checkpoint_sha256=digest,platform=platform,
                distinct_sites=len({r["site"] for r in rows}),fields=rows)


if __name__=="__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("platform",choices=["gamecube","wii"])
    parser.add_argument("image",type=Path)
    parser.add_argument("private",type=Path)
    args=parser.parse_args()
    print(json.dumps(summarize(**vars(args),probes=HERE/(args.platform+"-checks.json")),indent=2))
