"""Read private runner traces. Export only summary data and evidence hashes."""
import hashlib
import math
from pathlib import Path

PIN = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
PLAY = "211390"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


def read_log(log):
    lines = log.read_text(errors="replace").splitlines()

    def rows(key):
        return [r.split()[1:] for r in lines if r.startswith(key+" ")]

    stop, = rows("stop")
    require(stop[5:7]==["rc","1"] and stop[9:]==["fault","0"] and rows("DMA")[-1][-1]=="600800", stop)
    require(not rows("REJECT") and not rows("Unicorn") and len(rows("main"))==1, "guest error")
    frames, samples, scans = rows("frame"), rows("sample"), rows("scanout")
    require(0 < len(frames)==len(scans)==len(samples) < 65, "incomplete presentation")
    keys = [(int(i),int(k),int(d)) for i,k,d in rows("key")]
    require([[str(i),"1"] for i,k,d in keys] == rows("queued"), "event delivery")
    session, active = [], []
    for i,(f,s,screen) in enumerate(zip(frames,samples,scans),1):
        require(int(f[0])==int(s[0])==int(screen[0])==i and f[2]==s[1] and
                f[6]==s[4] and int(f[4])==i-1 and s[3]=="1", ("presentation",i))
        if not session or session[-1][0]!=s[1]:
            session.append((s[1],i))
        if s[1]!=PLAY:
            continue
        coords = list(map(float,s[5:]))
        require(len(coords)==6 and all(math.isfinite(x) for x in coords), "missing physics sample")
        require(0x800000<=int(s[4],16)<0x1000000, "server object outside VM")
        require(0<int(screen[2])<=640*480 and 0<int(screen[3])<640*480, "blank frame")
        active.append((i,float(s[2]),coords,screen[4]))
    require(session[0][0]=="211474" and session[-1][0]==PLAY and len(active)>=5, "no gameplay")
    start = active[0][0]
    require(active[-1][0]==len(frames) and all(b[0]==a[0]+1 and b[1]>a[1]
            for a,b in zip(active,active[1:])), "discontinuous game time")
    require({(k,d) for i,k,d in keys if i>=start} >= {(80,1),(80,0),(82,1),(82,0)}, "directions")
    require(any(k==40 and d==1 and i<start for i,k,d in keys), "no menu input")
    require(len({r[3] for r in active})>=3, "frozen play")
    require(len({(r[2][0],r[2][2]) for r in active})>=3, "no lateral motion")
    channels = ("frame","sample","scanout","key","queued","path","call")
    data = {key:rows(key) for key in channels}
    return dict(steps=int(stop[2]), services=int(stop[4]), states=session, active=active, channels=data)


def differences(a,b):
    report = {}
    for key, expected in a["channels"].items():
        got = b["channels"][key]
        if expected == got:
            continue
        record = dict(reference_count=len(expected), generated_count=len(got),
                      reference_sha256=digest(repr(expected).encode()))
        if key == "call":
            first = next((j for j,(x,y) in enumerate(zip(expected,got)) if x!=y), min(len(expected),len(got)))
            record["first_difference"] = first+1
            record["reference_call"] = expected[first] if first<len(expected) else None
            record["generated_call"] = got[first] if first<len(got) else None
            record["single_reference_insertion"] = (len(expected)==len(got)+1 and
                                                       expected[first+1:]==got[first:])
        elif key in ("scanout","sample"):
            record["frames"] = [int(x[0]) for x,y in zip(expected,got) if x!=y]
            if key=="sample":
                deltas = [[abs(float(v)-float(w)) for v,w in zip(x[2],y[2])]
                          for x,y in zip(a["active"],b["active"])]
                record["max_abs_xyz_velocity"] = list(map(max,zip(*deltas)))
        report[key] = record
    return report


def compare(root, ref, gen, payload_hash, map_hash, diagnostics=False):
    a, b = [read_log(root/(k+".log")) for k in (ref,gen)]
    edges, translated = [(root/(k+".edges")).read_bytes() for k in (ref,gen)]
    require(edges and edges==translated, "indirect transfers differ")
    events = [tuple(int(x,16) for x in line.split()) for line in edges.splitlines()]
    require(all(0x11000<=pc<0x1de000 and 0x11000<=dst<0x1de000 for pc,dst in events),
            "transfer outside text")
    diff = differences(a,b)
    # Preserve strict replay as the default. A diagnostic receipt can record
    # numerical, display or service differences, never a control mismatch.
    require(not diff or diagnostics, ("trace mismatch",sorted(diff)))
    require(set(diff)<={"scanout","sample","call"}, "control channels differ")
    require([s[:5] for s in a["channels"]["sample"]]==
            [s[:5] for s in b["channels"]["sample"]], "sample time or state differs")
    ch = b["channels"]
    active = b["active"]
    paths = [" ".join(v[3:]) for v in ch["path"]]
    require(any(p.endswith(r"map-easy\easy.sol") for p in paths), "missing level request")
    return dict(sha256=PIN, entry="0x1dd010", payload_sha256=payload_hash, map_sha256=map_hash,
                generated_steps=b["steps"], reference_steps=a["steps"], services=b["services"],
                reference_services=a["services"], exact_channels=not diff, differences=diff,
                indirect_transfers=len(events), pairs=len(set(events)), sites=len({p for p,t in events}),
                ordered_edges_sha256=digest(edges), frames=len(ch["frame"]),
                states=[dict(state="0x"+s,first_frame=i) for s,i in b["states"]],
                accepted_events=len(ch["queued"]), file_requests=len(paths),
                channels={k:digest(repr(v).encode()) for k,v in ch.items()},
                play_frames=len(active), distinct_images=len({r[3] for r in active}),
                distinct_xz=len({(r[2][0],r[2][2]) for r in active}),
                start_seconds=active[0][1], end_seconds=active[-1][1],
                start_xyz=active[0][2][:3], end_xyz=active[-1][2][:3])


def coverage(trace, graph_file, proof_dir):
    """Compare the ordered replay against the frozen graph and earlier boot pairs."""
    from collections import Counter
    import json

    graph = json.loads(graph_file.read_bytes())
    pending = (set(graph["indirect_sites"]) - set(map(int, graph["runtime_bindings"]))
               - set(map(int, graph["guarded_imports"])))
    require(len(pending)==129 and graph["instruction_nodes"]==410151, "wrong graph")
    known = {(int(a),b) for k in ("runtime_bindings","guarded_targets")
             for a,values in graph[k].items() for b in values}
    known.update((int(a),b) for a,b in graph["fixed_targets"].items())
    for name in ("receipt","vulkan","media"):
        prior = json.loads((proof_dir/(name+".json")).read_bytes())
        require(prior["sha256"]==PIN, "prior image")
        known.update((int(a,0),int(b,0)) for a,b in prior["cold_pairs"]+prior["selector_pairs"])
    events = Counter(tuple(int(x,16) for x in line.split()) for line in trace.read_bytes().splitlines())
    unexpected = {hex(pc) for pc,target in events if pc in pending}
    require(not unexpected, ("new pending site",sorted(unexpected)))
    extra = [dict(pc=hex(pc), destination=hex(target), visits=events[pc,target])
             for pc,target in sorted(events.keys()-known)]
    return dict(unbound_sites_checked=len(pending), unbound_sites_hit=0,
                additional_pairs=extra, physics_calls=events[0x4ca81,0x4e930])
