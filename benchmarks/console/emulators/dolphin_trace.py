"""Observe guest indirect branches in Dolphin 5.0-17995 via its local debugger.
No guest memory writes. Instructions are checked against the input DOL, and
an edge is recorded only after the next PC matches the pre-branch register.
"""
from pathlib import Path
from collections import Counter
import argparse
import hashlib
import json
import socket
import struct
import time


class Dolphin:
    def __init__(self, path, timeout=30):
        self.c = socket.socket(socket.AF_UNIX)
        self.c.settimeout(timeout)
        for _ in range(300):
            try:
                self.c.connect(str(path))
                break
            except (ConnectionRefusedError, FileNotFoundError):
                time.sleep(.1)
        else:
            raise RuntimeError("no emulator session")
        self.stream = self.c.makefile("rb")

    def read(self):
        b = self.stream.read(1)
        if not b:
            raise EOFError()
        return b

    def cmd(self, request):
        msg = request.encode()
        self.c.sendall(b"$"+msg+f"#{sum(msg)&255:02x}".encode())
        ack = self.read()
        if ack != b"+":
            raise ValueError((ack,request))
        if self.read() != b"$":
            raise ValueError(request)
        buf = bytearray()
        while (b := self.read()) != b"#":
            buf.extend(b)
        if int(self.stream.read(2),16) != sum(buf)&255:
            raise ValueError("checksum")
        self.c.sendall(b"+")
        return buf.decode()

    def bp(self,pc,enable):
        answer = self.cmd(f"{'Z' if enable else 'z'}0,{pc:x},4")
        if answer != "OK":
            raise ValueError(answer)


def main(k, image, graph, channel, out, gameplay=False):
    binary = image.read_bytes()
    header = struct.unpack_from(">54I", binary)
    digest = hashlib.sha256(binary).hexdigest()
    if gameplay:
        # The original graph can miss whole callbacks. Watch all matching
        # instructions in the executable sections, even outside that graph.
        sites = [pc for base, n in zip(header[18:25], header[36:43])
                 for pc in range(base, base + n - 3, 4)]
    else:
        sites = json.loads(graph.read_text())["indirect_sites"]
    def word(pc):
        for off,addr,n in zip(header[:7],header[18:25],header[36:43]):
            if addr<=pc<=addr+n-4:
                return struct.unpack_from(">I",binary,off+pc-addr)[0]
        return None
    table = {a:word(a) for a in sites if word(a) in (0x4e800421,0x4e800420,0x4e800021)}
    edges, visits = Counter(), Counter()
    c = Dolphin(channel, 180 if gameplay else 30)
    print(k, "start",c.cmd("p40"),len(table),flush=True)
    for a in table:
        c.bp(a,True)
    print(k,"armed",flush=True)
    start = time.monotonic()
    limit, cap = (240, 24) if gameplay else (105, 6)
    try:
        while time.monotonic()-start < limit:
            stop = c.cmd("c")
            pc = int(c.cmd("p40"),16)
            if pc not in table:
                print("unexpected",stop,hex(pc),flush=True)
                break
            ins = table[pc]
            actual = int(c.cmd(f"m{pc:x},4"),16)
            if actual != ins:
                raise ValueError(f"changed instruction at {pc:x}: {actual:x}")
            target = int(c.cmd("p43" if ins==0x4e800021 else "p44"),16) & 0xfffffffc
            c.bp(pc,False)
            c.cmd("s")
            after = int(c.cmd("p40"),16)
            print(hex(pc),hex(target),hex(after),flush=True)
            visits[pc]+=1
            if after==target and word(target) is not None:
                edges[pc,target,"call" if ins&1 else "jump"]+=1
            if visits[pc] < cap:
                c.bp(pc,True)
            out.write_text(json.dumps(dict(version=1,platform=k,sha256=digest,edges=[
                dict(site=p,target=t,kind=kind) for p,t,kind in sorted(edges)]))+"\n")
    except (TimeoutError,EOFError) as e:
        print(type(e).__name__)
    print(k,"executable",len(edges),"hits",sum(visits.values()),flush=True)


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform",choices=["gamecube","wii"])
    for name in ("image","graph","socket","output"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--gameplay", action="store_true",
                        help="scan all text sections, recording up to 24 visits per site")
    args=parser.parse_args()
    main(args.platform,args.image,args.graph,args.socket,args.output,args.gameplay)
