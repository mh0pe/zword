"""Build Linux EGL Play! runners from the official ELF-compatible libretro core.
Use an empty scratch directory containing play_libretro.so, libretro.h and a
recursive clone of jpd002/Play- at src. The core and game are not distributed.
Run with Python 3.10+ and a path to the verified dungeon_game.elf.
"""
from pathlib import Path
import hashlib, os, subprocess as sp, sys, json, struct

def checked(path, digest):
    if hashlib.sha256(Path(path).read_bytes()).hexdigest()!=digest:
        raise ValueError(f"unexpected digest for {path}")

def build(game, mode):
    delayed=mode!='baseline'
    elf=Path(game).resolve()
    checked(elf,"25faee2f98483f7f86d0dd7043e7b506c998728989347c8a38ae8af49c0a1af4")
    checked("play_libretro.so","6007922142bfd538ae761d7307aad41d73333912a67bf964967919025ccf61f7")
    if sp.check_output(["git","-C","src","rev-parse","HEAD"],text=True).strip()!="fcca0c4ad8dc6cbc4f182194a067247a9c564f7c":
        raise ValueError("the emulator source must match the binary ABI")
    graph=Path("src/Source/BasicBlock.cpp").read_text()
    body=graph[graph.index("void CBasicBlock::CompileRange"):graph.index("void CBasicBlock::CompileProlog")]
    marker="m_context.m_pArch->CompileInstruction("
    assert body.count(marker)==1
    folder=Path(mode)
    folder.mkdir()
    here=Path(__file__).resolve().parent
    prefix=(here/"ee_logger.inc").read_text()
    if not delayed:
        prefix=prefix.replace("blocks==500000000","blocks==55000000")
    if mode in ("idle","input","title","global","attack"):
        # Use Play!'s per-block EE floating point rounding selection.
        for label,rounding in (("First","ROUND_NEAREST"),("Last","ROUND_TRUNCATE")):
            key=f"jitter->Mark{label}BlockLabel();"
            if body.count(key)!=1:
                raise ValueError("Play! basic block layout changed")
            call="if (m_category == BLOCK_CATEGORY_PS2_EE && m_begin == 0x12c468) jitter->FP_SetRoundingMode(Jitter::CJitter::"+rounding+");"
            if mode=="global":
                call=call.replace(" && m_begin == 0x12c468","")
            body=body.replace(key,key+"\n"+call if label=="First" else call+"\n"+key)
    elif mode=="hblank":
        prefix=prefix.replace("blocks==500000000","blocks==85000000")
    (folder/"trace.cpp").write_text(prefix+body.replace(marker,(here/"ee_instrument.inc").read_text()+marker))
    extra=[]
    if delayed:
        # Field timing experiment, no synthetic FINISH is generated.
        # Queue only GS_REG_FINISH events already submitted by the game.
        gs=Path("src/Source/gs/GSHandler.cpp").read_text()
        process=gs[gs.index("void CGSHandler::ProcessWriteBuffer("):gs.index("void CGSHandler::SubmitWriteBuffer(")]
        hblank=gs[gs.index("void CGSHandler::SetHBlank()"):gs.index("void CGSHandler::SetVBlank()")]
        immediate="m_nCSR |= CSR_FINISH_EVENT;\n\t\t\tNotifyEvent(CSR_FINISH_EVENT);"
        assert process.count(immediate)==1
        defer=process.replace(immediate,"pending=2;")
        delivery=hblank.replace("m_nCSR |= CSR_HSYNC_INT;", """if(pending && !--pending){
    m_nCSR |= CSR_FINISH_EVENT;
    NotifyEvent(CSR_FINISH_EVENT);
    if(++delivered<=6 || !(delivered%60))fprintf(stderr,"delivered FINISH %u\\n",delivered);
 }
 m_nCSR |= CSR_HSYNC_INT;""")
        extra=[folder/"timing.cpp"]
        extra[0].write_text('#include "gs/GSHandler.h"\n#include <cstdio>\nstatic unsigned pending=0, delivered=0;\n'+defer+delivery)
    sp.run(["gcc","-O2","-I.","-c",here/"ee_runner.c","-o",folder/"driver.o"],check=True)
    sp.run(["g++","-std=c++17","-O2","-DNDEBUG","-Isrc/Source","-Isrc/deps/Framework/include","-Isrc/deps/CodeGen/include",*extra,folder/"trace.cpp",folder/"driver.o","./play_libretro.so","-l:libGL.so.1","-l:libEGL.so.1","-o",folder/"play"],check=True)
    env=dict(os.environ, HOME=str(folder.resolve()), EGL_PLATFORM="surfaceless", LIBGL_ALWAYS_SOFTWARE="1", LP_NUM_THREADS="2",LD_LIBRARY_PATH="..")
    with (folder/"events.log").open("w") as log:
        sp.run(["./play",elf,"780",mode],cwd=folder,env=env,stdout=log,stderr=sp.STDOUT,timeout=180,check=True)
    events=(folder/"events.log").read_text().splitlines()
    summary=[row for row in events if row.startswith("stop ")]
    if len(summary)!=1:
        raise RuntimeError("incomplete trace")
    stats={k:int(v) for k,v in (pair.split("=") for pair in summary[0].split()[1:])}
    if stats["rejected"] or stats.get("pending",0):
        raise RuntimeError("unexpected indirect transfer")
    if mode in ("idle","input","global","title","attack") and not any(row.startswith("completed 780 frames") for row in events):
        raise RuntimeError("did not reach gameplay")
    raw=elf.read_bytes()
    samples=[dict(field.split("=") for field in row.split()[1:]) for row in events if row.startswith("player ")]
    total=0
    edges=[]
    for line in events:
        if not line.startswith("edge "):
            continue
        _,site,dst,count=line.split()
        pc=int(site,16)
        if pc%4 or int(dst,16)%4 or not 0x100000<=pc<0x135de0 or not 0x100000<=int(dst,16)<0x135de0:
            raise ValueError("outside pinned .text")
        op=struct.unpack_from("<I",raw,pc-0x100000+0x1000)[0]
        total+=int(count)
        if (op&0xfc1f07fe)!=8 or ((op>>21)&31)==31:
            raise ValueError("bad indirect transfer")
        edges.append(dict(site=pc,target=int(dst,16),kind="call" if op&1 else "jump"))
    manifest=dict(version=1,platform="ps2",sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),edges=edges)
    (folder/"ps2.json").write_text(json.dumps(manifest,indent=2)+"\n")
    if total!=stats["branches"] or len(edges)!=stats["unique"]:
        raise RuntimeError("counts differ")
    stats["sites"]=len({edge["site"] for edge in edges})
    images={}
    for frame in (600,660,720,750):
        path=folder/f"f{frame:04d}.640x448.rgba"
        if path.is_file():
            pixels=path.read_bytes()
            if len(pixels)!=640*448*4:
                raise RuntimeError("bad framebuffer")
            center={pixels[i:i+3] for row in range(80,368) for i in range(4*(640*row+96),4*(640*row+544),4)}
            images[str(frame)]=dict(sha256=hashlib.sha256(pixels).hexdigest(),center_rgb_colors=len(center))
    if mode in ("idle","input","global","attack"):
        if len(images)!=4 or min(item["center_rgb_colors"] for item in images.values())<100:
            raise RuntimeError("scene is blank")
        positions={int(row["update"]):[float(row[k]) for k in "xyz"] for row in samples}
        start,up,left=(positions[t] for t in (600,660,720))
        if mode=="idle" and not (start==up==left):
            raise RuntimeError("idle player moved")
        if mode in ("input","global","attack") and not (up[2]<start[2] and left[0]<up[0]):
            raise RuntimeError("player did not respond to directional input")
    if mode=="attack" and not (any(r.get("animation")=="2" for r in samples) and any(r.get("attacking")=="1" for r in samples)):
        raise RuntimeError("attack not detected")
    if mode=="title" and (any(row.startswith("hit 001242e8") for row in events) or any(row.startswith("edge 00122e38 ") for row in events)):
        raise RuntimeError("entered level without input")
    evidence=dict(trace=stats,player=[r for r in samples if int(r["update"]) in (600,660,720,730,740,750) or r.get("attacking")=="1"],frames=images)
    (folder/"evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    print(mode,stats,flush=True)

if __name__=="__main__":
    for mode in sys.argv[2:] or ["input","idle"]:
        if mode not in ("input","idle","baseline","hblank","title","global","attack"):
            raise ValueError(mode)
        build(sys.argv[1],mode)
