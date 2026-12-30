"""Replay the release using Play! device emulation and generated C game logic."""
from pathlib import Path
import argparse, hashlib, os, subprocess as sp, time

HERE = Path(__file__).resolve().parent
EE = HERE.parents[1] / "gameplay/play"
DISPATCH = r"""
    if (m_category==BLOCK_CATEGORY_PS2_EE && application(m_begin) && std::getenv("USE_ZWORD")) {
        jitter->PushCtx();
        jitter->PushCst(m_end);
        jitter->Call(reinterpret_cast<void*>(&runEE),2,Jitter::CJitter::RETURN_VALUE_NONE);
        jitter->MarkLastBlockLabel();
        CompileEpilog(jitter,loopsOnItself);
        return;
    }
"""
REPORT = r"""
  std::fprintf(stderr,"text_checks=%u\n",text_checks);
  std::fprintf(stderr,"zstats steps=%llu calls=%llu unique=%zu\n",(unsigned long long)zsteps,(unsigned long long)zcalls,zedges.size());
  for (const auto& [key,count]: counts_c) std::fprintf(stderr,"cpc %08x %llu\n",key,(unsigned long long)count);
  for (const auto& [key,count]: zedges)
     std::fprintf(stderr,"zedge %08x %08x %llu\n",(uint32)(key>>32),(uint32)key,(unsigned long long)count);
"""


def checked(path, digest):
    if hashlib.sha256(Path(path).read_bytes()).hexdigest()!=digest:
        raise ValueError(f"unexpected digest for {path}")


ELF_SHA = "25faee2f98483f7f86d0dd7043e7b506c998728989347c8a38ae8af49c0a1af4"


def verify_inputs(elf):
    checked(elf, ELF_SHA)
    checked("play_libretro.so","6007922142bfd538ae761d7307aad41d73333912a67bf964967919025ccf61f7")
    checked("libretro.h","c514c89581056191046860cba32d5a2ec61d694c7d054f08041cf0720a3c55f9")
    if sp.check_output(["git","-C","src","rev-parse","HEAD"],text=True).strip()!="fcca0c4ad8dc6cbc4f182194a067247a9c564f7c":
        raise ValueError("unexpected emulator version")


def build(module, ee):
    graph=Path("src/Source/BasicBlock.cpp").read_text()
    body=graph[graph.index("void CBasicBlock::CompileRange"):graph.index("void CBasicBlock::CompileProlog")]
    marker="m_context.m_pArch->CompileInstruction("
    if body.count(marker)!=1:
        raise ValueError("basic block shape")
    prefix=(HERE/"bridge.inc").read_text()+(ee/"ee_logger.inc").read_text()
    prefix=prefix.replace('void counts(){','void counts(){'+REPORT)
    prefix='extern "C" unsigned pad_tick;\n'+prefix
    prefix=prefix.replace(" ++blocks;", " ++blocks; if(pc==0x122b50)++pad_tick; if(pc==0x125140||pc==0x122b50)check_code(pc,cpu);")
    # Byte-identical blocks at different PCs cannot share a compiled body:
    # the logging hooks and application dispatch both embed the guest PC.
    at=graph.index("void CBasicBlock::CopyFunctionFrom(")
    copy=graph[at:graph.index("\n}",at)+2]
    prefix+=copy.replace("{","{\n    if(m_category==BLOCK_CATEGORY_PS2_EE){Compile();return;}",1)+"\n"
    for label,rounding in (("Last","ROUND_TRUNCATE"),("First","ROUND_NEAREST")):
        key=f"jitter->Mark{label}BlockLabel();"
        if body.count(key)!=1:
            raise ValueError("Play! basic block layout changed")
        call="if (m_category == BLOCK_CATEGORY_PS2_EE && m_begin == 0x12c468) jitter->FP_SetRoundingMode(Jitter::CJitter::"+rounding+");"
        body=body.replace(key,key+"\n"+DISPATCH+call if label=="First" else call+"\n"+key)
    Path("trace.cpp").write_text(prefix+body.replace(marker,(ee/"ee_instrument.inc").read_text()+marker))
    # Keep the previous GS FINISH scheduling used in the reference trace.
    gs=Path("src/Source/gs/GSHandler.cpp").read_text()
    process=gs[gs.index("void CGSHandler::ProcessWriteBuffer("):gs.index("void CGSHandler::SubmitWriteBuffer(")]
    hblank=gs[gs.index("void CGSHandler::SetHBlank()"):gs.index("void CGSHandler::SetVBlank()")]
    immediate="m_nCSR |= CSR_FINISH_EVENT;\n\t\t\tNotifyEvent(CSR_FINISH_EVENT);"
    if process.count(immediate)!=1:
        raise ValueError("GS event shape")
    defer=process.replace(immediate,"pending=2;")
    delivery=hblank.replace("m_nCSR |= CSR_HSYNC_INT;", """if(pending && !--pending){
    m_nCSR |= CSR_FINISH_EVENT;
    NotifyEvent(CSR_FINISH_EVENT);
 }
 m_nCSR |= CSR_HSYNC_INT;""")
    Path("timing.cpp").write_text('#include "gs/GSHandler.h"\nstatic unsigned pending=0;\n'+defer+delivery)
    # The VM and frontend run on separate threads. Poll the same libretro
    # input callback at the emulated pad delivery boundary to avoid a race.
    pad=Path("src/Source/ui_libretro/PH_Libretro_Input.cpp").read_text()
    poll="void CPH_Libretro_Input::UpdateInputState()\n{"
    update="void CPH_Libretro_Input::Update(uint8* ram)\n{"
    if pad.count(poll)!=1 or pad.count(update)!=1:
        raise ValueError("emulated input hook")
    pad=pad.replace(poll,poll+"\n    if(!delivering)return;")
    pad=pad.replace(update,update+"""
    delivering=true;
    UpdateInputState();
    delivering=false;
    static unsigned polls=0;
    ++polls;
    if(polls==1||!(polls%100))std::fprintf(stderr,"pad_tick=%u\\n",pad_tick);
""")
    Path("pad.cpp").write_text('#include <cstdio>\nextern "C" { unsigned pad_tick=0; }\n'
                               'static thread_local bool delivering;\n'+pad)
    runner=(ee/"ee_runner.c").read_text()
    a,b=runner.index("static int16_t input("),runner.index("static size_t audio(")
    Path("runner.c").write_text(runner[:a]+"extern unsigned pad_tick;\n"+
                               runner[a:b].replace("frame","pad_tick")+runner[b:])
    sp.run(["gcc","-O2","-I.","-c","runner.c","-o","driver.o"],check=True)
    sp.run(["g++","-std=c++17","-O2","-DNDEBUG","-DZ_CONSOLE_SERVICES","-I",module,
            "-Isrc/Source","-Isrc/deps/Framework/include","-Isrc/deps/CodeGen/include",
            "-Isrc/Source/ui_libretro","pad.cpp","timing.cpp","trace.cpp","driver.o","./play_libretro.so",module/"guest.so",
            "-l:libGL.so.1","-l:libEGL.so.1","-o","play"],check=True)


def run(elf, mode, use, n=780, *, timeout=420):
    folder=Path(("c-" if use else "play-")+mode)
    folder.mkdir()
    env=dict(os.environ,HOME=str(folder.resolve()),EGL_PLATFORM="surfaceless",LIBGL_ALWAYS_SOFTWARE="1",LP_NUM_THREADS="2",LD_LIBRARY_PATH="..")
    env["ORIGINAL_ELF"]=str(elf)
    env.pop("USE_ZWORD",None)
    if use:env["USE_ZWORD"]="1"
    start=time.monotonic()
    with (folder/"events.log").open("w") as log:
        sp.run(["../play",elf,str(n),mode],cwd=folder,env=env,stdout=log,stderr=sp.STDOUT,timeout=timeout,check=True)
        print(f"elapsed={time.monotonic()-start:.4f}",file=log)
    checked(elf,ELF_SHA)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("elf",type=Path)
    p.add_argument("module",type=Path)
    p.add_argument("--ee",type=Path,default=EE)
    p.add_argument("--run",nargs="*",choices=["c-attack","play-attack","c-idle","play-idle"],default=["play-attack","c-attack","play-idle","c-idle"])
    p.add_argument("--skip-build",action="store_true")
    opts=p.parse_args()
    elf=opts.elf.resolve()
    verify_inputs(elf)
    if not opts.skip_build:
        build(opts.module.resolve(),opts.ee.resolve())
    for name in opts.run:
        run(elf,name.split("-")[1],name.startswith('c-'))
