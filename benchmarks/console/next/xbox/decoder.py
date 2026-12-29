"""Repeat guest object-slice tests over the expanded JPEG graph."""
from pathlib import Path
import argparse
import hashlib
import json
import struct
import sys
import tempfile

BENCH=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BENCH),str(BENCH/"closure")]
from object_slices import U, FileGuest, RANGES, check, match, trial, HASHES, fixture, save


def main(xbe, build, output):
    digest=hashlib.sha256(xbe.read_bytes()).hexdigest()
    check(digest==HASHES["xbox"],"wrong XBE")
    image=U.Xbe(xbe)
    nodes={a for a, in struct.iter_unpack("<I",(build/"xbox.mod/nodes.bin").read_bytes())}
    missing=json.loads((BENCH/"gaps/checks.json").read_text())["xbox"]["all_missing_pcs"]
    # This pair becomes reachable through the marker reader discovered
    # in the first expansion. The second call holds cinfo in EDX.
    for extra in (0xed487,0xed565):
        if extra in nodes and hex(extra) not in missing:
            missing.append(hex(extra))
    sites={}
    for addr in missing:
        pc=int(addr,0)
        if any(lo<=pc<hi for lo,hi in RANGES) and (entry:=match(image,nodes,pc)):
            sites[pc]=entry
    if 0xed565 in nodes:
        pattern = [(i.mnemonic,i.op_str) for i in image.decoder.disasm(
                   image.read(0xed552,0x15,True),0xed552)]
        check(pattern==[('mov','edx, dword ptr [ebp + 8]'),('mov','eax, dword ptr [edx]'),
                        ('mov','eax, dword ptr [eax + 4]'),('mov','ecx, esp'),
                        ('mov','dword ptr [ecx], edx'),('mov','dword ptr [ecx + 4], 4'),
                        ('call','eax')], "marker mismatch")
        sites[0xed565]=(0xed552,0,4,7,None)
    pairs=set()
    records={}
    with tempfile.TemporaryDirectory() as d:
        adapter=U.kernel(Path(d),BENCH.parents[1]/"src/console")
        for mode,prog in [("RGB",False),("RGB",True),("L",False)]:
            m=FileGuest(image,adapter)
            try:
                m.init()
                check(m.load(fixture(mode,prog,2))["reason"]=="return","load")
                for pc,target,kind in trial(m,sites):
                    image.read(target,1,True)
                    pairs.add((pc,target,kind))
                    start,field,slot,steps,cache=sites[pc]
                    row=records.setdefault(hex(pc),dict(start=hex(start),field=field,
                        slot=slot,steps=steps,cache=hex(cache) if cache else None,examples=[]))
                    row['examples'].append([mode,prog,hex(target)])
                check(m.ram[0x11000:0x1dd800]==image.read(0x11000,0x1cc800,True),"text")
            finally:
                m.close()
    output.mkdir(exist_ok=True)
    save(output/"xbox.json",digest,pairs)
    (output/"examples.json").write_text(json.dumps(records,indent=2)+"\n")
    print(len(sites),len(records),len(pairs))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ["xbe","build","output"]:
        p.add_argument(name,type=Path)
    main(**vars(p.parse_args()))
