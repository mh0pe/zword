"""Compare generated-application and Play! EE traces from replay.py."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
from struct import unpack_from

from replay import checked, ELF_SHA, EE

FRAMES = (600, 660, 720, 750)
CONTROLS = {0x11fce8: 30, 0x11fd28: 30, 0x120370: 46, 0x1203b0: 46}


def require(cond, message):
    if not cond:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def transfer(raw, pc, dest):
    for addr in (pc, dest):
        require(0x100000 <= addr < 0x135de0 and not addr % 4, "outside .text")
    op, = unpack_from("<I", raw, pc-0x100000+0x1000)
    require((op & 0xfc1f07fe) == 8 and ((op >> 21) & 31) != 31, "not a non-return transfer")


def fields(line):
    return dict(item.split("=") for item in line.split()[1:])


class Run:
    def __init__(self, directory, raw, use):
        self.directory = directory
        log = (directory / "events.log").read_text().splitlines()

        def rows(start):
            return [line for line in log if line.startswith(start)]

        def one(start):
            line, = rows(start)
            return line

        def info(start):
            return {k: int(v) for k,v in fields(one(start)).items()}

        def edges(tag):
            result = {}
            for line in rows(tag):
                _, source, target, count = line.split()
                key = int(source,16), int(target,16)
                transfer(raw, *key)
                require(key not in result and int(count)>0, "duplicate/empty transfer")
                result[key] = int(count)
            return result

        require(one("completed ") == "completed 780 frames, 781 video callbacks", "truncated run")
        require(rows("pad_tick=") and int(rows("pad_tick=")[-1].split("=")[1])>600,
                "pad delivery not observed")
        require(set(rows("read error=")) == {"read error=0"}, "GL error")
        self.samples = rows("player ")
        self.player = {int(fields(line)["update"]): fields(line) for line in self.samples}
        require(len(self.samples)==104 and set(self.player) == set(range(0,778,10)) | set(range(721,749)),
                "missing player samples")
        self.z = info("zstats ")
        stats = info("stop ")
        self.text_checks = int(one("text_checks=").split("=")[1])
        require(self.text_checks >= 778, "guest text checks")
        require(stats["rejected"] == stats["pending"] == 0, "unverified transfers")
        self.cpc = {int(pc,16): int(count) for _,pc,count in map(str.split, rows("cpc "))}
        self.generated = edges("zedge ")
        rest = edges("edge ")
        require(len(rest)==stats["unique"] and sum(rest.values())==stats["branches"], "JIT count")
        require(len(self.generated)==self.z["unique"], "generated count")
        require(not set(self.generated) & set(rest), "mixed execution at same call site")
        self.all = {**rest, **self.generated}
        if use:
            require(self.z["steps"]>0 and self.z["calls"]>0, "no translated execution")
            for pc in (0x125140,0x1242e8,0x122b50,0x123000,0x11f778,0x11fa98,0x120ca0):
                require(self.cpc.get(pc,0)>0, f"missing generated application PC {pc:x}")
            require(self.cpc[0x125140]==self.cpc[0x1242e8]==1, "level initialization")
            require(self.cpc[0x122b50]==self.text_checks-1 and
                    0 <= self.cpc[0x122b50]-self.cpc[0x123000] <= 1,
                    "update or draw outside generated code")
        else:
            require(not any(self.z.values()) and not self.cpc, "reference used translated code")
        self.seconds = float(one("elapsed=").split("=")[1])

    def pixels(self, frame):
        data = (self.directory / f"f{frame:04d}.640x448.rgba").read_bytes()
        require(len(data) == 640*448*4, "bad frame length")
        return data


def pixels(data):
    colors = {data[i:i+3] for y in range(80,368)
              for i in range(4*(640*y+96), 4*(640*y+544), 4)}
    require(len(colors)>=100, "blank center")
    return dict(sha256=sha(data), center_rgb_colors=len(colors))


def compare(root, raw, mode, expected, *, extra_ranges=()):
    control = Run(root / ("play-"+mode), raw, False)
    test = Run(root / ("c-"+mode), raw, True)
    different = [n for n in test.player if test.player[n]!=control.player[n]]
    max_delta = {k:max(abs(float(test.player[n][k])-float(control.player[n][k]))
                       for n in test.player) for k in "xyz"}
    require(not different, "player samples differ from Play!")
    require(set(control.all)==set(test.all), "pairs differ from Play!")
    # The original run shared compiled blocks between guest addresses.
    # Verify changes against the previous trace separately from the live comparison.
    missing = expected - control.all.keys()
    added = control.all.keys() - expected
    require(missing=={(0x100190,0x135d98)}, "historical-only pair changed")
    require(added=={(0x1001a8,0x135d98), (0x125be8,0x135bd8),
                    (0x1260ac,0x135bd8), (0x1260bc,0x135bd8)}, "PC-specific pairs changed")
    expected = set(control.all)
    for run in (control,test):
        for pc in (0x100190, 0x1001a8):
            # LUI t0,hi / ADDIU t0,t0,lo / BEQZ t0 / NOP / JALR t0 / NOP.
            hi,lo,*tail = unpack_from("<6I", raw, pc-16-0x100000+0x1000)
            require(hi >> 16 == 0x3c08 and lo >> 16 == 0x2508, "startup materialization")
            require(tail == [0x11000003,0,0x0100f809,0], "startup call shape")
            target = ((hi & 0xffff)<<16) + ((lo & 0xffff) ^ 0x8000) - 0x8000
            actual = {b:n for (a,b),n in run.all.items() if a==pc}
            require(actual == {target:1}, "misattributed startup call")
    ranges = ((0x118318, 0x125288), (0x134ba8, 0x134c30)) + tuple(extra_ranges)
    require(test.generated.keys() == {pair for pair in expected if any(lo<=pair[0]<hi for lo, hi in ranges)},
            "generated coverage differs")
    require(all(control.all[k]==n for k,n in test.generated.items()), "generated counts differ")
    pos = {n: [float(r[k]) for k in "xyz"] for n,r in test.player.items()}
    start, up, left = [pos[n] for n in (600,660,720)]
    attacks = [n for n,r in test.player.items() if r["attacking"]=="1"]
    for run in (test,control):
        sample = run.player
        require(sample[600]["x"]=="30.000000" and sample[600]["z"]=="10.000000", "initial position")
        if mode=="attack":
            require(float(sample[660]["z"])<float(sample[600]["z"]) and
                    float(sample[720]["x"])<float(sample[660]["x"]), "reference movement")
            require(sample[730]["animation"]=="2" and any(s["attacking"]=="1" for s in sample.values()), "attack state")
        else:
            require(all(sample[i][k]==sample[600][k] for i in (660,720) for k in "xyz"), "idle position")
            require(all(s["attacking"]=="0" for s in sample.values()), "idle attack")
    if mode=="attack":
        require(up[2]<start[2] and left[0]<up[0], "wrong movement")
        require(test.cpc.get(0x11fb24)==1 and attacks and test.player[730]["animation"]=="2",
                "attack input failed")
        for edge in (control.all, test.generated):
            require({a:n for (a,b),n in edge.items() if a in CONTROLS}==CONTROLS, "camera counts")
    else:
        require(start==up==left and not attacks and 0x11fb24 not in test.cpc, "unexpected input")
    frames = {}
    for n in FRAMES:
        a,b = control.pixels(n), test.pixels(n)
        frames[n] = dict(play=pixels(a), generated=pixels(b), identical=a==b)
    require(all(f["identical"] for f in frames.values()), "graphics differ from Play!")
    return dict(frames=frames, player_samples=len(test.player),
                historical_only=[[f"{a:08x}", f"{b:08x}"] for a,b in sorted(missing)],
                pc_specific_only=[[f"{a:08x}", f"{b:08x}"] for a,b in sorted(added)],
                player_differing_updates=different, max_absolute_delta=max_delta,
                play_sha256=sha("\n".join(control.samples).encode()),
                generated_sha256=sha("\n".join(test.samples).encode()),
                selected_player=[test.player[n] for n in (600,660,720,730,734,735,750)],
                attacking_updates=attacks, text_checks=dict(play=control.text_checks,
                generated=test.text_checks), generated=test.z,
                c_pc={f"{pc:08x}":n for pc,n in test.cpc.items()},
                generated_pairs=[[f"{pc:08x}",f"{dest:08x}",n,control.all[pc,dest]]
                                 for (pc,dest),n in test.generated.items()],
                pair_set_sha256=sha(json.dumps(sorted(expected)).encode()),
                pairs=len(test.all), sites=len({pc for pc,_ in test.all}),
                transfers=dict(play=sum(control.all.values()), mixed=sum(test.all.values()),
                               generated=sum(test.generated.values())),
                differing_counts=[[f"{pc:08x}",f"{dest:08x}",n,control.all[pc,dest]]
                                  for (pc,dest),n in test.all.items() if n!=control.all[pc,dest]],
                elapsed_seconds=dict(play=control.seconds, mixed=test.seconds))


def verify(elf, module, ee, root, *, extra_ranges=()):
    checked(elf, ELF_SHA)
    raw = elf.read_bytes()
    report = dict(elf_sha256=ELF_SHA, guest_so_sha256=sha((module/"guest.so").read_bytes()))
    graph = json.loads((module.parent/"ps2.graph").read_text())
    for pc, target in ((0x100190,0x126ec0),(0x1001a8,0x135d98)):
        require(graph["runtime_bindings"][str(pc)] == [target], "startup pair in module")
    with (ee/"observations.tsv").open() as f:
        pairs = list(csv.DictReader(f, delimiter="\t"))
    observed = set()
    for mode in ("idle","attack"):
        expected = {(int(row["site"],16),int(row["target"],16)) for row in pairs if int(row[mode])}
        report[mode] = compare(root, raw, mode, expected, extra_ranges=extra_ranges)
        excluded = {(int(a,16),int(b,16)) for a,b in report[mode]["historical_only"]}
        observed.update(pc for pc,_ in expected - excluded)
        observed.update(int(a,16) for a,_ in report[mode]["pc_specific_only"])
    with (ee.parents[1]/"gaps/ps2/sites.csv").open() as f:
        remaining = {int(row["site"],16) for row in csv.DictReader(f)}
    require(len(remaining)==48, "changed gap list")
    report["gap_sites"] = dict(checked=len(remaining), hit=sorted(remaining & observed))
    return report


if __name__=="__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("elf", type=Path)
    p.add_argument("module", type=Path)
    p.add_argument("--ee", type=Path, default=EE)
    p.add_argument("--root", type=Path, default=Path.cwd())
    opts = p.parse_args()
    report = verify(opts.elf, opts.module, opts.ee, opts.root)
    print(json.dumps(report, indent=2))
