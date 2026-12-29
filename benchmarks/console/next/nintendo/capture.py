"""Collect private MEM1 checkpoints and SDK observations in Dolphin's local debugger."""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import threading

from PIL import ImageGrab
from traceplay import Dolphin
from keys import X, xt, d, press, focus

IMAGE = {"gamecube":"ea9d0577523c1b476bcd3be98dcb4e1612c5d689e7617ecd27cd69cc042c2e30",
         "wii":"c1787aa5410f0a66d03bd2eee3e20375d4eb5d755267ec05ebc97d5a18d8c57b"}
BASE = 0x80000000


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def key(name, state):
    focus()
    code = X.XKeysymToKeycode(d, X.XStringToKeysym(name.encode()))
    check(code, name)
    xt.XTestFakeKeyEvent(d, code, state, 0)
    X.XFlush(d)
    time.sleep(.08)


class Observer(Dolphin):
    def read_memory(self, addr, length):
        buf = bytearray()
        for start in range(addr, addr+length, 4096):
            size = min(addr+length-start, 4096)
            cmd = f"m{start:x},{size:x}".encode()
            self.c.sendall(b"$"+cmd+f"#{sum(cmd)&255:02x}".encode())
            check(self.stream.read(2) == b"+$", "read command")
            head = self.stream.read(4)
            check(head not in (b"E00#", b"E01#"), (hex(start), head))
            data = head+self.stream.read(size*2-4)
            check(self.read()==b"#" and sum(data)&255 == int(self.stream.read(2),16), "checksum")
            self.c.sendall(b"+")
            buf.extend(bytes.fromhex(data.decode()))
        return bytes(buf)

    def regs(self):
        return struct.unpack(">32I",bytes.fromhex(self.cmd("g")))

    def reg(self, idx):
        return int(self.cmd(f"p{idx:x}"),16)


def run(platform, path, out):
    image = path.read_bytes()
    check(hashlib.sha256(image).hexdigest()==IMAGE[platform], platform)
    gc = platform == "gamecube"
    level = 0xc524 if gc else 0xe6ac
    points = ([0xd78c,0xd7a0,0xd83c,0xe38c,0xe3bc] if gc else
              [0xfc20,0xfc34,0xfcdc,0x10d58,0x10d88])
    before, after, pad, video, clock = [p+BASE for p in points]
    title = threading.Event()
    def navigate():
        for _ in range(480):
            if title.wait(.25): return
            im = ImageGrab.grab(xdisplay=os.environ["DISPLAY"]).crop((0,0,640,480))
            thumb = im.resize((32,24))
            colors = list(getattr(thumb, "get_flattened_data", thumb.getdata)())
            if (sum(r>170 and g<95 and b<85 for r,g,b in colors)>3 and
                sum(b>170 and g>90 and r<125 for r,g,b in colors)>80):
                print("title")
                break
        if title.wait(5): return
        actions = ("Return Return Return Return Return Return Return Return" if gc else
                   "Right Return Left Up Return . Left Return Return . Return . Right Return . Return Return")
        for i, name in enumerate(actions.split()):
            if title.is_set():return
            if name != ".": press(name)
            if title.wait(2.6):return
    c = Observer(out/"user/ppc.socket")
    print("start", hex(c.reg(64)))
    c.bp(level+BASE, True)
    threading.Thread(target=navigate,daemon=True).start()
    c.cmd("c")
    title.set()
    check(c.reg(64)==level+BASE, "level")
    c.bp(level+BASE, False)
    r=c.regs()
    print("reached",hex(level+BASE),r[3],hex(r[25]),hex(r[1]))
    state = [*r,*[c.reg(i)for i in range(64,71)]]
    (out/"registers.bin").write_bytes(struct.pack(">39I",*state))
    print("reading")
    mem = c.read_memory(BASE,24<<20)
    if not gc: check(mem[0x46bab8:0x46babc]==b"\x00\x00\x00\x02", "GC pad not selected")
    (out/"memory.bin").write_bytes(mem)
    print("captured")
    help_pad=BASE+(0xe64c if gc else 0x12558)
    branch=BASE+(0xd4f4 if gc else 0xf894)
    for p in (before,after,pad,video,clock,help_pad,branch): c.bp(p,True)
    help_count=0
    active=None
    events=[]
    plan=[None,None,"Right",None,"Down",None,"BackSpace","BackSpace",None,"Right",None,"Return","Return",None,"Right",None,"BackSpace","BackSpace",None,"Left",None,"Down",None,"Return",None,"Right",None,"Right",None,"Down",None,"Down",None,"Return","Return",None,None,None]
    tick=0
    while tick<len(plan):
        c.cmd("c")
        pc = c.reg(64)
        r = c.regs()
        if pc==branch:
            check(c.cmd(f"m{pc:x},4").lower()=="4e800420", "bctr")
            dst = c.reg(68)&~3
            c.bp(pc,False)
            c.cmd("s")
            check(c.reg(64)==dst, "branch target")
            c.bp(pc,True)
            events.append(["branch",pc,dst])
            continue
        if pc==help_pad:
            help_count+=1
            if r[3]&0x100: key("Return",0)
            elif help_count==2: key("Return",1)
            row=["help",r[3]]
        elif pc in (before,after,clock):
            row = ["clock",*r[3:5]]
        elif pc==pad:
            row = ["pad",r[26 if gc else 23],r[22 if gc else 21],r[3]]
        elif pc==video:
            fb = r[3]&0xbfffffff
            board = c.read_memory(r[25],0xb80)
            pix = c.read_memory(fb,640*480*2)
            (out/f"board{tick}").write_bytes(board)
            row = ["video",r[3],hashlib.sha256(board).hexdigest(),hashlib.sha256(pix).hexdigest()]
            tick+=1
            if active:key(active,0)
            active=plan[tick-1]
            if active:key(active,1)
        else:raise ValueError(hex(pc))
        print(hex(pc),tick,row)
        events.append(row)
        (out/"events.json").write_text(json.dumps(events))
        c.bp(pc,False)
        c.cmd("s")
        c.bp(pc,True)
    if active:key(active,0)


if __name__=="__main__":
    run(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
