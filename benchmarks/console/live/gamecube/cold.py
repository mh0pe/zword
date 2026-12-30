"""Exercise the released Wiicross DOL from entry and compare with Dolphin."""
from argparse import ArgumentParser
from collections import Counter
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/"next/nintendo"))
sys.path.insert(0, str(HERE.parent/"ppc"))
from evidence import summarize
from verify import BASE, BOARD, PIXELS, IMAGE, check, digest, verify_board


def controller():
    # Controller schedule from next/nintendo/capture.py, where the new key
    # takes effect after presentation. Return is A, BackSpace is B.
    a,b,right,left,down = 0x100,0x200,2,1,4
    plan = [0,0,0,right,0,down,0,b,b,0,right,0,a,a,0,right,0,b,b,0,left,0,down,0,a,
            0,right,0,right,0,down,0,down,0,a,a,0,0]
    controls = ["38","H 0","H 0",f"H {a}"]
    controls.extend(f"P {held}" for held in plan)
    return "\n".join(controls)+"\n"


def generate(binary, image, tmp, modules, cc):
    def translate(name, roots, *options):
        folder = tmp/(name+".mod")
        path = tmp/(name+".roots")
        path.write_text("".join(f"{pc:#x}\n" for pc in sorted(set(roots))))
        graph = json.loads(subprocess.check_output([
            binary,"gamecube",image,"--entries",path,"--module-dir",folder,*options]))
        check(not graph["gaps"],graph["gaps"])
        subprocess.run([cc,"-std=c11","-shared","-fPIC",*sorted(folder.glob("*.c")),
                        "-lm","-o",tmp/(name+".so")],check=True)
        return folder

    def nodes(path):
        return {pc for pc, in struct.iter_unpack("<I",(path/"nodes.bin").read_bytes())}

    def table(start,count):
        offsets = struct.unpack_from(f">{count}i",data,h[7]+start-h[25])
        for offset in offsets:
            pc = start+offset
            check(pc%4==0 and h[18]<=pc<h[18]+h[36],hex(pc))
            yield pc

    data = image.read_bytes()
    h = struct.unpack_from(">57I",data)
    check(h[56]==0x80003100 and h[18]==h[56],"DOL entry")
    main = nodes(modules)
    switches = set(table(0x80413f10,31)) | set(table(0x8040ff0c,5))
    extra = translate("entry",{h[56],0x80028190}|(switches-main))
    delta = nodes(extra)-main
    (tmp/"additional").write_text("".join(f"{pc:08x}\n" for pc in sorted(delta)))
    physical = translate("physical",[0xa430],"--mem1-physical")
    check(len(nodes(physical))==53,"physical module")
    return data[h[0]:h[0]+h[36]],len(delta)


def verify(tmp, lines, original, reference):
    frames = [row for row in lines if row[0]=="FRAME"]
    check(len(frames)==38,"presentation count")
    check((tmp/"text.bin").read_bytes()==original,"text after execution")
    raw = (tmp/"results.bin").read_bytes()
    check(len(raw)==len(frames)*(BOARD+PIXELS),"results length")
    moves, visible, sequence = [], [], []
    previous = None
    for i,row in enumerate(frames):
        start = i*(BOARD+PIXELS)
        board = raw[start:start+BOARD]
        pix = raw[start+BOARD:start+BOARD+PIXELS]
        current = verify_board(board)
        check(int(row[1])==i==current["frame"],("frame index",i))
        check(len(set(pix))>16,"blank display")
        visible.append(digest(pix))
        sequence.append([hex(int(row[2],16)),digest(board),visible[-1]])
        changed = {k:v for k,v in current.items() if k!="frame"}
        if previous!=changed:
            moves.append(current)
        previous=changed
    check(moves==reference["changes"],("Dolphin gameplay changes",moves))
    check(len(set(visible))>2,"static display")
    check(moves[-1]["filled"]>0 and moves[-1]["errors"]>0,"no input effects")
    transfers = [(int(row[1],16),int(row[2],16),int(row[3]))
                 for row in lines if row[0]=="T"]
    check(transfers[:3]==[(0x8000a42c,0xa430,0),(0xa500,0x8000a808,0),
                          (0x800281e0,0x8000b76c,1)],"boot dispatches")
    play = [(pc,dst) for pc,dst,link in transfers if pc==0x8000d4f4 and link==0]
    order = digest(b"".join(struct.pack(">II",*x) for x in play))
    check(order==reference["branch_order_sha256"],("Dolphin switch order",len(play)))
    return dict(changes=moves,presentations=len(frames),unique_xfb_images=len(set(visible)),
                branch_order_verified=len(play),branch_order_sha256=order,
                sequence_sha256=digest(json.dumps(sequence,separators=(",",":")).encode()))


def guard_list(review):
    guards = {int(row["guards"][0],0):int(row["site"],0)
              for row in review["sites"] if row["kind"]=="conditional"}
    guards[0x8007d17c] = 0x8007d190
    return "".join(f"case {pc:#x}: break;\n" for pc in sorted(guards))


def compare_guards(lines,review,destinations):
    counts = Counter((int(r[1],16),int(r[2],16)) for r in lines if r[0]=="G")
    observed = []
    for row in review["sites"]:
        if row["kind"]=="constructor-end":
            guard,expected = 0x8007d17c,[row["next_pc"]]
        elif row["kind"]=="conditional":
            guard = int(row["guards"][0],16)
            expected = destinations["destinations"][hex(guard)]
        else:
            continue
        matches = {hex(dst):n for (site,dst),n in counts.items() if guard==site}
        if matches:
            observed.append(dict(site=row["site"],guard=hex(guard),outcomes=matches,
                                 matches_controlled=set(matches)<=set(expected)))
    return observed


def main():
    parser=ArgumentParser(description=__doc__)
    for name in ("translator","dol","module","report"):
        parser.add_argument(name,type=Path)
    a = parser.parse_args()
    image,mod = a.dol.resolve(),a.module.resolve()
    check(digest(image.read_bytes())==IMAGE["gamecube"],"wrong GameCube DOL")
    cc = os.environ.get("CC","cc")
    reference = json.loads((HERE.parents[1]/"finish/ppc/gamecube-play.json").read_bytes())
    review = json.loads((HERE/"checks.json").read_bytes())
    branches = json.loads((HERE/"branches.json").read_bytes())
    check(reference["original_sha256"]==review["sha256"]==branches["sha256"]==
          IMAGE["gamecube"],"reference image")
    with tempfile.TemporaryDirectory() as folder:
        tmp=Path(folder)
        text,missing = generate(a.translator.resolve(),image,tmp,mod,cc)
        check(digest(text)==reference["unmodified_text_sha256"],"DOL text")
        (tmp/"inputs.txt").write_text(controller())
        (tmp/"guards.h").write_text(guard_list(review))
        subprocess.run([cc,"-std=c11","-Wall","-O3","-I",tmp,"-I",mod,HERE/"cold.c",
                        mod/"guest.so","-lm","-ldl","-o",tmp/"cold"],check=True)
        start = time.perf_counter()
        run = subprocess.run([tmp/"cold",image,tmp/"physical.so"],cwd=tmp,
                             stdout=subprocess.PIPE,text=True,check=True,timeout=1800)
        elapsed = time.perf_counter()-start
        lines = [r.split() for r in run.stdout.splitlines()]
        verified = verify(tmp,lines,text,reference)
        guards = compare_guards(lines,review,branches)
        _,frames,clears,retraces,steps,polls = lines[-2]
        _,cpu,gameplay = lines[-1]
        proof = summarize(tmp,HERE,lines,reference,0x80003100,53,int(steps))
        report = dict(platform="gamecube",original_sha256=IMAGE["gamecube"],
                      module_sha256=digest((mod/"guest.so").read_bytes()),
                      unmodified_text_sha256=digest(text),input_sha256=digest(controller().encode()),
                      entry_pc=hex(BASE+0x3100),supplemental_nodes=missing,
                      guest_steps=int(steps),**proof,
                      clears=int(clears),retraces=int(retraces),help_polls=int(polls),
                      cpu_seconds=float(cpu),gameplay_cpu_seconds=float(gameplay),
                      wall_seconds=round(elapsed,6),guard_observations=guards,**verified)
    check(digest(image.read_bytes())==IMAGE["gamecube"],"DOL changed")
    a.report.write_text(json.dumps(report,indent=2)+"\n")
    print(frames,"presentations,",steps,"instructions,",len(guards),"guards,",cpu,"CPU seconds")


if __name__=="__main__":
    main()
