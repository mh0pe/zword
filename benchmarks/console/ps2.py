#!/usr/bin/env python3
"""Differential test against five Dungeon Game routines on the PS2 ELF.

Run with python3 benchmarks/console/ps2.py PATH_TO_ZWORD_CONSOLE PATH_TO_PS2_HOMEBREW
Supply the root of glampert/ps2-homebrew at REV below, or its source directory.
Inputs stay outside this repository. No target code is executed directly.
Requires a host C11 and C++17 compiler and the source files matching SHA256.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

REV = "602441a6877a3136709d6320664340d52e3027a1"
REPO = "https://github.com/glampert/ps2-homebrew"
ELF = "demos/bin/dungeon_game.elf"
SHA256 = {
    ELF: "25faee2f98483f7f86d0dd7043e7b506c998728989347c8a38ae8af49c0a1af4",
    "framework/texture.cpp": "86e9a368ccfbb86ffdb40b91674321ce812bd1366fb6814a7391d9d57b9d4c6e",
    "framework/game_pad.cpp": "20403a5c82a452d668d4424b98480c226b30e3d6d66fb4fa2c23d66743f36cca",
    "framework/ps2_math/math_funcs.cpp": "64ad11fb6c7e8057a622fb43178155137fdcf7285df2635f0f7252ae935c745d",
    "demos/dungeon_game/game_entity.cpp": "10da1f0202d3457dfcfd4949a30819d2f4daef92f11ae90f3fa20089b4085979",
    "demos/dungeon_game/render_entity.cpp": "0551c2c443062142464e185edbb861ce24984cd4036374704d1a3101c4423719",
    "demos/dungeon_game/game_entity.hpp": "d9e735893a62ccc08224e1c5e51259b46ae4a0274e699a0da17a01d99547c7af",
}

# The reference compiles original method bodies extracted from checked C++.
# Only the fields used in those bodies exist in these host-side adapters.
# The vector distance helper uses ordinary scalar math. The fifth routine
# is inline R5900 assembly, so its independent oracle is C fmodf instead.
ADAPTERS = r"""
#include <cassert>
#define ps2assert(c) assert(c)
using uint=unsigned int;
struct Vec3i { int x,y,z; };

struct TextureAtlas {
    struct Nodes {
        Vec3i v[16];
        bool isEmpty() const { return false; }
        Vec3i &operator[](int i) { assert(i>=0 && i<16); return v[i]; }
    } nodes;
    int width,height;
    int fit(int,int,int);
};
struct GamePad {
    unsigned char actuatorSpeed[6];
    bool isActuatorOn(uint) const;
};
struct Position { float x,y,z; };
struct Light { Position position; };
struct RenderEntity {
    Light *lightOrShadow;
    void translateLightShadow(float,float);
};
struct PlayerEntity {
    int health;
    Position worldPosition;
    const Position& getWorldPosition() const {return worldPosition;}
    REPLACE_IS_DEAD
};
struct EnemyEntity {
    Position worldPosition;
    bool playerInRange(const PlayerEntity&) const;
};
static float distanceSqr(Position a, Position b) {
    const float x=a.x-b.x,y=a.y-b.y,z=a.z-b.z;
    return (x*x+y*y)+z*z;
}
"""
REF = r"""
extern "C" int ref_fit(const int *p,int width,int height,int index,int w,int h) {
    TextureAtlas a{};
    for(int i=0;i<16;i++) a.nodes[i]={p[3*i],p[3*i+1],p[3*i+2]};
    a.width=width; a.height=height; return a.fit(index,w,h);
}
extern "C" int ref_pad(unsigned index, unsigned char speed){
    GamePad g{};
    g.actuatorSpeed[index]=speed;
    return g.isActuatorOn(index);
}
extern "C" void ref_position(float *v,float x,float z){
    Light light{{v[0],v[1],v[2]}};
    RenderEntity e{&light};
    e.translateLightShadow(x,z);
    v[0]=light.position.x;v[1]=light.position.y;v[2]=light.position.z;
}
extern "C" int ref_range(const float *v,int h) {
    EnemyEntity e{{v[0],v[1],v[2]}};
    PlayerEntity p{h,{v[3],v[4],v[5]}};
    return e.playerInRange(p);
}
"""

def body(text, head):
    start = text.index("\n" + head) + 1
    return text[start:text.index("\n}", start) + 2]


def reference(text):
    entity = text["demos/dungeon_game/game_entity.cpp"]
    header = text["demos/dungeon_game/game_entity.hpp"]
    dead = re.search(r"bool isDead\(\) const[^\n]+", header).group()
    distance = re.search(r"const float ENEMRY_ATTACK_PLAYER_SQR_DIST[^;]+;", entity).group()
    return "\n".join([
        ADAPTERS.replace("REPLACE_IS_DEAD", dead),
        distance,
        body(entity, "bool EnemyEntity::playerInRange("),
        body(text["framework/game_pad.cpp"], "bool GamePad::isActuatorOn("),
        body(text["framework/texture.cpp"], "int TextureAtlas::fit("),
        body(text["demos/dungeon_game/render_entity.cpp"], "void RenderEntity::translateLightShadow("),
        REF,
    ])


HARNESS = r"""
#include <stdio.h>
extern int ref_fit(const int *,int,int,int,int,int);
extern int ref_pad(unsigned,unsigned char);
extern void ref_position(float *,float,float);
extern int ref_range(const float *,int);
static u32 seed=0x921d8fb3u;
static u32 rnd(u32 n){
    seed=seed*1664525u+1013904223u;
    return (seed>>8)%n;
}
static float coordinate(void){return ((int)rnd(41)-20)*0.25f;}
int main(void) {
    unsigned count=0,positive=0,failed=0,faults=0;
    for (unsigned i=0;i<4096;i++){
        u8 mem[1024]={0};
        CPU state={0};
        CPU *s=&state;
        s->mem=mem; s->base=0x1000; s->size=sizeof mem;
        /* The exact guest offsets belong to this one publisher ELF. */
        u32 obj=0x1000,other=0x1100;
        int same=0;
        REPLACE_CASE
        count++;
        if(s->fault)faults++;
        if(!same || s->fault)failed++;
    }
    printf("{\"cases\":%u,\"mismatches\":%u,\"faults\":%u,\"positive\":%u}\n",
           count,failed,faults,positive);
    return 0;
}
"""
CASES = [
    ("TextureAtlas::fit", 0x102430, r"""
        int p[48],width=8+rnd(24),height=8+rnd(24),index=rnd(4),w=rnd(13),h=rnd(12);
        for(int j=0;j<16;j++){
            p[3*j]=j*2; p[3*j+1]=rnd(17);p[3*j+2]=1+rnd(5);
        }
        for(int j=0;j<48;j++)wr32(s,other+j*4,p[j]);
        wr32(s,obj+56,other);wr32(s,obj+76,width);wr32(s,obj+80,height);
        ee_args(s,(u64[]){obj,index,w,h},4,NULL,0);
        int expected=ref_fit(p,width,height,index,w,h);
        positive+=expected>=0;
        same=!zrun(s,1024) && ee_ret(s)==(u64)(i64)expected;
    """),
    ("GamePad::isActuatorOn", 0x118f20, r"""
        u32 j=rnd(6);
        u8 v=i&1 ? rnd(256):0;
        wr8(s,obj+36+j,v);
        ee_args(s,(u64[]){obj,j},2,NULL,0);
        int expected=ref_pad(j,v);
        positive+=expected;
        same=!zrun(s,1024) && ee_ret(s)==(u64)expected;
    """),
    ("RenderEntity::translateLightShadow", 0x11f1b8, r"""
        float v[3]={coordinate(),coordinate(),coordinate()};
        float x=coordinate(),z=coordinate();
        wr32(s,obj+72,other);
        for(int j=0;j<3;j++)wr32(s,other+4*j,ee_asu(v[j]));
        ref_position(v,x,z);
        ee_args(s,(u64[]){obj},1,(float[]){x,z},2);
        positive+=v[0]>=0;
        same=!zrun(s,1024);
        for(int j=0;j<3;j++)same&=rd32(s,other+4*j)==ee_asu(v[j]);
    """),
    ("EnemyEntity::playerInRange", 0x1215c8, r"""
        float v[6];
        int health=((int)rnd(9))-2;
        for(int j=0;j<6;j++)v[j]=coordinate();
        if(i<3){ /* distance squared exactly 30, just above, and dead */
            v[0]=v[1]=v[2]=0; v[3]=1;v[4]=2;v[5]=i==1?5.25f:5.0f;
            health=i==2?0:10;
        }
        for(int j=0;j<3;j++){
            wr32(s,obj+16+j*4,ee_asu(v[j]));
            wr32(s,other+16+j*4,ee_asu(v[j+3]));
        }
        wr32(s,other+32,(u32)health);
        ee_args(s,(u64[]){obj,other},2,NULL,0);
        int expected=ref_range(v,health);
        positive+=expected;
        same=!zrun(s,1024) && ee_ret(s)==(u64)expected;
    """),
    ("ps2math::mod", 0x100228, r"""
        /* Finite dyadic inputs with nonzero divisors. Compare signed zeros numerically. */
        float x=((int)rnd(4097)-2048)*0.125f;
        float y=(1+rnd(129))*0.25f*(i&1?1:-1);
        ee_args(s,NULL,0,(float[]){x,y},2);
        float expected=fmodf(x,y);
        positive+=expected>0;
        same=!zrun(s,1024) && ee_fret(s)==expected;
    """),
]


def run(argv, cwd):
    t0 = time.perf_counter()
    r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=90)
    if r.returncode:
        raise RuntimeError(f"{argv!r} failed\n{r.stderr[-4096:]}")
    return r, round((time.perf_counter() - t0) * 1000, 3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("translator", type=Path)
    parser.add_argument("homebrew", type=Path)
    parser.add_argument("--linked", action="store_true",help="also build the complete routines together and test via zrun_at")
    args = parser.parse_args()
    root = args.homebrew.resolve()
    if (root / "source").is_dir():
        root = root / "source"
    text = {}
    for name, expected in SHA256.items():
        raw = (root / name).read_bytes()
        if name != ELF:
            raw = raw.replace(b"\r\n", b"\n")
            text[name] = raw.decode()
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError(f"Unexpected fixture {name}, use {REPO} commit {REV}")
    cc, cxx = os.environ.get("CC", "cc"), os.environ.get("CXX", "c++")
    report = {"platform": "ps2", "game": "Dungeon Game", "source": f"{REPO}/tree/{REV}/source",
              "elf_sha256": SHA256[ELF], "functions": []}
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        (tmp/"ref.cpp").write_text(reference(text))
        run([cxx,"-std=c++17","-O2","-ffp-contract=off","-c","ref.cpp"], tmp)
        if args.linked:
            from linked import Linked
            group = Linked(tmp,args.translator.resolve(),"ps2",root/ELF,[a for _,a,_ in CASES])
        for name, address, case in CASES:
            r, elapsed = run([args.translator.resolve(),"ps2",root/ELF,hex(address),"--strict"],tmp)
            item = {"name":name, "entry":hex(address), "generation_ms":elapsed,
                    "oracle":"C fmodf" if name == "ps2math::mod" else "original C++ body with host adapters",
                    "report":json.loads(r.stderr), "c_bytes":len(r.stdout.encode())}
            item["linked"] = args.linked
            code = group.harness(address) if args.linked else r.stdout
            (tmp/"test.c").write_text(code + HARNESS.replace("REPLACE_CASE",case))
            _, item["compile_ms"] = run([cc,"-std=c11","-O2","-ffp-contract=off","-c","test.c"],tmp)
            run([cxx,"test.o","ref.o",*([group.lib] if args.linked else []),"-lm","-o","test"],tmp)
            checked, item["comparison_ms"] = run([tmp/"test"],tmp)
            item.update(json.loads(checked.stdout))
            report["functions"].append(item)
    print(json.dumps(report,indent=2))
    if any(r["mismatches"] or r["faults"] or not 0<r["positive"]<r["cases"] for r in report["functions"]):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
