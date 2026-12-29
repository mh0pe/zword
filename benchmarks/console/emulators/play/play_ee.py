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

def build(game, delayed):
    elf=Path(game).resolve()
    checked(elf,"25faee2f98483f7f86d0dd7043e7b506c998728989347c8a38ae8af49c0a1af4")
    checked("play_libretro.so","6007922142bfd538ae761d7307aad41d73333912a67bf964967919025ccf61f7")
    if sp.check_output(["git","-C","src","rev-parse","HEAD"],text=True).strip()!="fcca0c4ad8dc6cbc4f182194a067247a9c564f7c":
        raise ValueError("the emulator source must match the binary ABI")
    graph=Path("src/Source/BasicBlock.cpp").read_text()
    body=graph[graph.index("void CBasicBlock::CompileRange"):graph.index("void CBasicBlock::CompileProlog")]
    marker="m_context.m_pArch->CompileInstruction("
    assert body.count(marker)==1
    folder=Path("hblank" if delayed else "baseline")
    folder.mkdir()
    here=Path(__file__).resolve().parent
    prefix=(here/"ee_logger.inc").read_text()
    if not delayed:
        prefix=prefix.replace("blocks==500000000","blocks==55000000")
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
        sp.run(["./play",elf,"480"],cwd=folder,env=env,stdout=log,stderr=sp.STDOUT,timeout=180,check=True)
    events=(folder/"events.log").read_text().splitlines()
    if not any(row.startswith("stop ") and "rejected=0" in row for row in events):
        raise RuntimeError("incomplete trace")
    ram=(folder/"ram0.bin").read_bytes()
    edges=[]
    for line in events:
        if not line.startswith("edge "):
            continue
        _,site,dst,count=line.split()
        pc=int(site,16)
        op=struct.unpack_from("<I",ram,pc)[0]
        if not (op&0xfc1f07fe)==8:
            raise ValueError("bad indirect transfer")
        edges.append(dict(site=pc,target=int(dst,16),kind="call" if op&1 else "jump"))
    manifest=dict(version=1,platform="ps2",sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),edges=edges)
    (folder/"ps2.json").write_text(json.dumps(manifest,indent=2)+"\n")
    print(folder,len(edges),"pairs")

if __name__=="__main__":
    build(sys.argv[1],False)
    build(sys.argv[1],True)
