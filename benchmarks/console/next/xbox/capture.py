"""Sample only named Neverball guest registrations under the Cxbx fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import time

# Visible game globals in the pinned release. No guest writes.
GLOBALS = [0x2141ec,0x2141f0,0x23b860,0x24c9c4,0x274ff0,0x274ff4,*range(0x273c8c,0x273ca0,4)]
VIDEO = 0x273d1c
IMAGE = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"


def attached(folder):
    guest = folder/"guest/default.xbe"
    raw = guest.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=IMAGE:
        raise ValueError("wrong release")
    pids = subprocess.run(["pgrep","-x","cxbxr-ldr.exe"],capture_output=True,text=True).stdout.split()
    for pid in pids:
        proc=Path("/proc")/pid
        if ((proc/"cwd").resolve()!=folder/"cx"
                or (proc/"fd/1").resolve()!=folder/"display-results/emu.log"
                or not any(s.lower().endswith(b"\\default.xbe")
                           for s in (proc/"cmdline").read_bytes().split(b"\0"))):
            continue
        with (proc/"mem").open("rb",buffering=0) as stream:
            def read(addr):
                return struct.unpack("<I",os.pread(stream.fileno(),4,addr))[0]
            if os.pread(stream.fileno(),10,0x320d0)!=raw[0x220d0:0x220da]:
                continue
            state = read(0x23b614)
            device = read(VIDEO)
            row = dict(image=IMAGE,state=state,global_slots={},video_slots={})
            for addr in GLOBALS:
                value = read(addr)
                if 0x11000 <= value < 0x1dd800:
                    row["global_slots"][hex(addr)] = value
            if 0x8000000 <= device < 0x40000000:
                for offset in range(0,0x120,4):
                    value = read(device+offset)
                    if 0x11000 <= value < 0x1dd800:
                        row["video_slots"][hex(offset)] = value
            if device==read(VIDEO) and state==read(0x23b614):
                return row


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("folders",type=Path,nargs="+")
    parser.add_argument("--seconds",type=int,default=240)
    opts=parser.parse_args()
    seen=[]
    end=time.monotonic()+opts.seconds
    while time.monotonic()<end:
        for folder in opts.folders:
            try:
                result = attached(folder.resolve())
                if result and result not in seen:
                    seen.append(result)
                    opts.output.write_text(json.dumps(seen,indent=2)+"\n")
            except (OSError,struct.error):
                continue
        time.sleep(.75)


if __name__=="__main__":
    main()
