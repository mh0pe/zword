"""Exercise shared C modules and conservative branch guards on synthetic programs."""
from pathlib import Path
import argparse
import json
import subprocess
import tempfile
import os


def test(binary):
    with tempfile.TemporaryDirectory() as tmp:
        wd = Path(tmp)
        pcs = wd/"pcs"
        raw = wd/"input"
        # Place the callee well into the second C file. REP must share the
        # same budget across both function and shard boundaries.
        raw.write_bytes(bytes.fromhex("ffd0 c3") + b"\x90"*800 + bytes.fromhex("f3a4 c3"))
        pcs.write_text("0x1000\n0x1003\n")
        call = [binary,"xbox",raw,"--raw-base","0x1000","--entries",pcs]
        rejected = subprocess.run([*call,"--strict","--module-dir",wd/"closed"],capture_output=True)
        assert rejected.returncode and not (wd/"closed").exists()
        folder = wd/"test"
        data = json.loads(subprocess.check_output([*call,"--module-dir",folder]))
        assert data["entries"] == {"4096":2,"4099":0} and not data["gaps"]
        assert len(list(folder.glob("zpart*.c"))) == 2
        (wd/"test.c").write_text("""
#include "test/replay.h"
#include <assert.h>
int main(void) {
  for (unsigned budget=1;budget<=7;budget++){
    u8 mem[256]={0x55}; CPU s={0}; s.size=256; s.mem=mem;
    s.r[4]=192;s.r[0]=0x1003+800;s.r[1]=4;s.r[7]=1;
    assert(zrun_at(&s,4096,budget)==(budget<7?2:0));
    if (budget==7)assert(mem[4]==0x55&&s.r[1]==0&&s.r[4]==196);
  }
  CPU bad={0};
  assert(zrun_at(&bad,0x1001,1)==3);
  return 0;
}
""")
        subprocess.run([os.environ.get("CC","cc"),"-std=c11","-fsanitize=undefined",
                        "-fno-sanitize-recover=all",wd/"test.c",*sorted(folder.glob("*.c")),
                        "-lm","-o",wd/"run"],check=True)
        subprocess.run([wd/"run"],check=True)
        print("pass cross-shard calls, return, holes and shared REP budget")
        for kind,order,words in [
            ("gamecube","big",[0x3d200000,0x39290000,0x2c090000,0x41820008,
                               0x48001001,0x4e800020]),
            ("ps2","little",[0x3c020000,0x24420000,0x10400003,0,0x0c000000,0,0x03e00008,0])
        ]:
            raw.write_bytes(b"".join(w.to_bytes(4,order) for w in words))
            cmd = [binary,kind,raw,"--raw-base","0x1000","--strict","--inspect"]
            single = json.loads(subprocess.check_output(cmd))
            assert not single["gaps"] and single["constant_branches"]
            other = subprocess.run([*cmd,"--target","0x1008"],capture_output=True)
            assert other.returncode and json.loads(other.stdout)["gaps"]
            print("pass weak call and alternate entry",kind)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary",type=Path)
    test(parser.parse_args().binary.resolve())
