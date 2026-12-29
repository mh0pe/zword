"""Run the generated PowerPC module and compare all events against a private trace."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
BOARD = 0xb80
PIXELS = 640 * 480 * 2
IMAGE = {"gamecube":"ea9d0577523c1b476bcd3be98dcb4e1612c5d689e7617ecd27cd69cc042c2e30",
         "wii":"c1787aa5410f0a66d03bd2eee3e20375d4eb5d755267ec05ebc97d5a18d8c57b"}
BASE = 0x80000000


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(data):
    return sha256(data).hexdigest()


def branches(events):
    return [(e[1],e[2]) for e in events if e[0]=="branch"]


def prepare(dol, private, platform):
    image = dol.read_bytes()
    check(digest(image) == IMAGE[platform], "wrong original DOL")
    hdr = struct.unpack_from(">54I", image)
    text = image[hdr[0]:hdr[0]+hdr[36]]
    start = hdr[18]-BASE
    mem = (private/"memory.bin").read_bytes()
    check(len(mem)==24<<20 and mem[start:start+len(text)] == text, "modified text")
    registers = (private/"registers.bin").read_bytes()
    r = struct.unpack(">39I", registers)
    check(r[32]==(0x8000c524 if platform=="gamecube" else 0x8000e6ac), "level entry")
    events = json.loads((private/"events.json").read_text())
    for pc,target in branches(events):
        check(pc==(0x8000d4f4 if platform=="gamecube" else 0x8000f894), "switch")
        check(mem[pc-BASE:pc-BASE+4] == bytes.fromhex("4e800420"), "indirect branch")
        check(0<=target-hdr[18]<len(text) and target%4==0, "target outside text")
    check(branches(events), "missing switch")
    return events, text, r[3], digest(mem+registers)


def parse_events(events):
    frames = [e for e in events if e[0]=="video"]
    keys = {"pad":"P","clock":"C","help":"H"}
    controls = [keys[row[0]]+" "+" ".join(map(str,row[1:])) for row in events if row[0] in keys]
    check(sum(e[0]=="pad" for e in events)==len(frames)==38, "incomplete capture")
    check(sum(e[0]=="clock" for e in events)==len(frames)+1,"clock count")
    check(events[-1][0]=="video", "not stopped at presentation")
    return frames, "\n".join([str(len(frames))]+controls)+"\n"


def verify_board(board):
    def u32(a):
        return struct.unpack_from(">I",board,a)[0]
    values = [u32(8*i) for i in range(225)]
    states = [u32(8*i+4) for i in range(225)]
    check(set(values)=={0,1} and all(s in {0,1,2} for s in states), "invalid puzzle")
    return dict(x=u32(0xb50),y=u32(0xb54),frame=u32(0xae4),errors=u32(0xae8),
                filled=u32(0xaec), marked=sum(s!=0 for s in states))


def verify(events, text, private, tmp, lines):
    expected, _ = parse_events(events)
    actual = [(int(p[1],16),int(p[2],16)) for p in lines if p[0]=="T"]
    check(actual==branches(events), "indirect trace")
    check((tmp/"text.bin").read_bytes()==text, "text modification")
    results = (tmp/"results.bin").read_bytes()
    frame_addr = [int(p[2],16) for p in lines if p[0]=="FRAME"]
    check([r[1] for r in expected]==frame_addr,"XFB sequence")
    check(len(results)==len(expected)*(BOARD+PIXELS), "frame count")
    moves, hashes, prev = [], [], None
    for i, (_,addr,bh,ph) in enumerate(expected):
        start = i*(BOARD+PIXELS)
        board = results[start:start+BOARD]
        pix = results[start+BOARD:start+BOARD+PIXELS]
        check(digest(board)==bh and board==(private/f"board{i}").read_bytes(), ("state",i))
        check(digest(pix)==ph and len(set(pix))>16, ("pixels",i))
        state = verify_board(board)
        check(state["frame"]==i, "game frame")
        changed = {k:v for k,v in state.items() if k!="frame"}
        if prev!=changed:
            moves.append(state)
        prev = changed
        hashes.append([hex(addr),bh,ph])
    check(state["filled"]>0 and state["errors"]>0 and state["marked"]>1, "no game progress")
    check(len({row[2] for row in hashes})>2, "static framebuffer")
    return dict(
        presentations=len(expected), states_verified=len(expected), states_bytes=BOARD,
        xfb_bytes=PIXELS, xfb_verified=len(expected), changes=moves,
        unique_xfb_images=len({row[2] for row in hashes}),
        branch_order_verified=len(actual),
        branch_histogram=[dict(site=pc,target=dst,count=count,kind="jump")
                          for (pc,dst),count in sorted(Counter(actual).items())],
        sequence_sha256=digest(json.dumps(hashes,separators=(",",":")).encode()),
        branch_order_sha256=digest(b"".join(struct.pack(">II", *row) for row in actual)))


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("platform", choices=IMAGE)
    p.add_argument("dol", type=Path)
    p.add_argument("module", type=Path)
    p.add_argument("private", type=Path)
    p.add_argument("report", type=Path)
    a = p.parse_args()
    events, text, level, checkpoint = prepare(a.dol, a.private, a.platform)
    mod = a.module.resolve()
    _, inputs = parse_events(events)
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        for filename in ("registers.bin", "memory.bin"):
            (tmp/filename).symlink_to((a.private/filename).resolve())
        (tmp/"inputs.txt").write_text(inputs)
        subprocess.run([os.environ.get("CC","cc"),"-std=c11","-O3","-Wall",
                        "-I",mod,f"-DWII={int(a.platform=='wii')}", HERE/"replay.c",
                        mod/"guest.so","-lm","-o",tmp/"replay"],check=True)
        start = time.perf_counter()
        result = subprocess.run([tmp/"replay"],cwd=tmp,text=True,stdout=subprocess.PIPE,
                                check=True,timeout=180)
        elapsed = time.perf_counter()-start
        lines = [s.split() for s in result.stdout.splitlines()]
        checked = verify(events,text,a.private,tmp,lines)
        _,frames,clear,retraces,steps,help_polls = lines[-2]
        _,cpu,play = lines[-1]
        check(int(frames)==checked["presentations"] and int(help_polls)>0,"totals")
    check(digest(a.dol.read_bytes())==IMAGE[a.platform],"DOL changed")
    report = dict(platform=a.platform, original_sha256=IMAGE[a.platform],
                  module_sha256=digest((mod/"guest.so").read_bytes()),
                  unmodified_text_sha256=digest(text), checkpoint_sha256=checkpoint,
                  input_sha256=digest(inputs.encode()), level=level, help_polls=int(help_polls),
                  guest_steps=int(steps), clears=int(clear), retraces=int(retraces),
                  cpu_seconds=float(cpu), gameplay_cpu_seconds=float(play),
                  wall_seconds=round(elapsed,6), **checked)
    a.report.write_text(json.dumps(report,indent=2)+"\n")
    print(a.platform, frames, "frames", report["changes"][-1], elapsed)


if __name__=="__main__":
    main()
