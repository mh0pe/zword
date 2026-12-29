"""Image identity, new target discovery and dynamic fallback for --bindings."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def test(binary):
    with tempfile.TemporaryDirectory() as td:
        wd = Path(td)
        image, manifest, pcs, out = [wd/x for x in ("test.bin", "binding.json", "pcs", "mod")]
        # call eax, ret, mov ebx,1; ret, mov ebx,2; ret, ret
        raw = bytes.fromhex("ffd0 c3 bb01000000 c3 bb02000000 c3 c3")
        image.write_bytes(raw)
        pcs.write_text("4096\n4111\n")
        first = dict(kind="call", site=4096, target=4099)
        second = dict(first, target=4105)
        packet = dict(version=1, platform="xbox", sha256=hashlib.sha256(raw).hexdigest(),
                      edges=[second, first, first])
        call = [binary, "xbox", image, "--raw-base", "4096", "--entries", pcs,
                "--bindings", manifest, "--module-dir", out]
        for bad in [dict(platform="ps2"), dict(version=2), dict(sha256="0"*64),
                    dict(other=0), *(dict(edges=[dict(first, **change)]) for change in
                    [dict(site=4098), dict(target=0), dict(target=0x3000), dict(kind="jump")])]:
            manifest.write_text(json.dumps(dict(packet, **bad)))
            result = subprocess.run(call, capture_output=True)
            assert result.returncode and not out.exists()
        manifest.write_text(json.dumps(packet))
        rejected = subprocess.run([*call, "--strict"], capture_output=True)
        assert rejected.returncode and not out.exists()
        # Guest 4111 returns immediately. The trace can independently reach
        # a dispatcher at 4096, which is never a candidate in this census.
        pcs.write_text("4111\n")
        inspect = call[:-2]
        assert not json.loads(subprocess.check_output(inspect))["runtime_bindings"]
        traced = json.loads(subprocess.check_output([*inspect, "--trace-sites"]))
        assert traced["entries"] == {"4111": 0} and traced["trace_roots"] == [4096]
        assert traced["runtime_bindings"] == {"4096": [4099, 4105]}
        assert subprocess.run([*call, "--trace-sites", "--strict"], capture_output=True).returncode
        assert not out.exists()
        pcs.write_text("4096\n4111\n")
        reached = json.loads(subprocess.check_output([*inspect, "--trace-sites"]))
        assert reached["trace_roots"] == []
        graph = json.loads(subprocess.check_output(call))
        assert graph["runtime_bindings"] == {"4096": [4099,4105]}
        assert graph["indirect_sites"] == [4096] and graph["entries"]["4096"] & 2
        (wd/"driver.c").write_text("""
#include "mod/replay.h"
#include <assert.h>
static void edge(const CPU *s, u32 pc, u32 dst, unsigned call, unsigned depth) {
  assert(pc==4096 && dst==s->r[0] && call && depth==1);
  ++*(int *)s->trace->user;
}
int main(void) {
  const unsigned targets[]={4099,4105,4111,4112}, results[]={1,2,0,0};
  int count=0;
  ZTrace trace={NULL,edge,&count};
  for(unsigned i=0;i<4;++i){
    u8 ram[128]={0};
    CPU s={.mem=ram,.size=128,.trace=&trace};
    s.r[4]=96; s.r[0]=targets[i];
    assert(zrun_at(&s,4096,16)==(i==3?3:0));
    assert(s.r[3]==results[i] && count==(int)i+1);
  }
}
""")
        subprocess.run([os.environ.get("CC","cc"), "-std=c11", "-fsanitize=undefined",
                        "-fno-sanitize-recover=all", wd/"driver.c", *sorted(out.glob("*.c")),
                        "-lm", "-o", wd/"run"], check=True)
        subprocess.run([wd/"run"], check=True)
        print("pass image binding, live indirect call, new target and missing destination")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    test(parser.parse_args().binary.resolve())
