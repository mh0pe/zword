"""Prove absence of enabled paths after applying the linked-provider invariants."""
import argparse
from collections import defaultdict
from pathlib import Path
import json

from release_sdl import Program, HERE, require, ints


def parents(program):
    prev = defaultdict(set)
    for src, dst in program.edges.items():
        for pc in dst:
            prev[pc].add(src)
    for dst, src in program.direct.items():
        prev[dst].update(src)
    for pc in program.nodes:
        _, size, op, _ = next(program.image.decoder.disasm_lite(
            bytes(program.ram[pc:pc+15]), pc))
        if op not in ("jmp","ret","retf","hlt","iretd","ud2","int3"):
            prev[pc+size].add(pc)
    for entry in program.entries:
        prev[entry].add(-1)
    return prev


def backwalk(prev, site, cut):
    seen, todo = set(), [site]
    crossed = set()
    while todo:
        node = todo.pop()
        if node in seen:
            continue
        seen.add(node)
        if len(seen)>180 or not prev.get(node):
            raise ValueError(("alternate path",hex(site),hex(node),ints(seen)[:8]))
        for src in prev[node]:
            if (src,node) in cut:
                crossed.add(src)
            else:
                todo.append(src)
    require(crossed, ("no cut", hex(site)))
    return dict(blocked=ints(crossed),reverse_nodes=len(seen))


def cut_for(program, live):
    video = json.loads((live.parents[1]/"bindings/sdl/video.json").read_bytes())["sites"]
    mouse = json.loads((live.parents[1]/"bindings/optional/empty.json").read_bytes())
    blocked = {}
    for pc,r in program.fields.items():
        addr = int(pc,0)
        if r["via"]=="SDL mouse":
            t = mouse[pc]
            target = int(t["next_pc"],0)
            args = []
            for op in program.image.decoder.disasm(bytes(program.ram[int(t["start"],0):addr]),int(t["start"],0)):
                if op.mnemonic in ("je","jne") and op.operands[0].imm==target:
                    args.append(op.address)
            blocked[addr] = args
        if r["via"]=="SDL video" and pc not in ("0xf9c3d","0xfd177"):
            blocked[addr] = [int(video[pc]["guard"],0)]
    blocked.update({0xfd177:[0xfd156],0xfbb31:[0xfbb28],0x117ab4:[0x117aa9],
                    0x159676:[0x159668],0x1dd211:[0x1dd20f],0xd2012:[0xd2007],
                    0x17e382:[0x17e37d],0x17ece4:[0x17ecdf]})
    for i in range(4):
        blocked[0x1dd524+i*0x80] = [0x1dd4fe+i*0x80]
    for pc in (0x17f0aa,0x17f0c1,0x17f0d4,0x17f0e7,0x17f0fa,0x17f10d):
        blocked[pc]=[pc-3]
    blocked[0x1013f1] = [0x1013e2]
    blocked[0x101b0f] = [0x101afa]
    del blocked[0x101e76]
    return blocked


def sources(program, prev, guard):
    """Trace both paths if they provide the same tested register."""
    require(len(prev[guard])==1, ("flag input",hex(guard)))
    check = program.ins(next(iter(prev[guard])))
    require(check.address+check.size==guard, "separated test")
    if check.mnemonic=="cmp" and check.operands[1].imm==0:
        return {check.address}
    require(check.mnemonic=="test" and check.operands[0].reg==check.operands[1].reg, "nonzero test")
    reg = check.operands[0].reg
    seen, queue, found = set(), list(prev[check.address]), set()
    while queue:
        pc = queue.pop()
        if pc in seen:
            continue
        seen.add(pc)
        require(len(seen)<100, ("dependency chain",hex(guard)))
        require(pc!=-1, "independent register entry")
        op = program.ins(pc)
        if reg in op.regs_access()[1] or op.mnemonic=="call":
            found.add(pc)
        else:
            require(prev[pc], ("no test input",hex(pc)))
            queue.extend(prev[pc])
    require(found, ("missing test data",hex(guard)))
    return found


def relative_mode():
    """Reachable (relative, emulated) pairs at serialized SDL API boundaries."""
    todo = [(0,0)]
    seen = set()
    transitions = set()
    while todo:
        old, fallback = todo.pop()
        if (old,fallback) in seen:
            continue
        seen.add((old,fallback))
        for desired in (0,1):
            if old==desired:
                nxt = old,fallback
            elif not desired:
                require(fallback, "unguarded disable")
                nxt = 0,0
            else:
                # Enabling encounters the null native method and commits emulation.
                nxt = 1,1
            transitions.add(((old,fallback),desired,nxt))
            todo.append(nxt)
    return sorted(transitions)


def aux_stores(program, address):
    """Find absolute displacement stores including those crossing a field boundary."""
    from capstone import CS_AC_WRITE
    stores = set()
    require(program.word(address)==0, "nonzero auxiliary initializer")
    for delta in range(-15,4):
        token = (address+delta).to_bytes(4, "little")
        pos = program.ram.find(token)
        while pos>=0:
            for pc in range(pos-11,pos):
                if pc not in program.nodes:
                    continue
                op = program.ins(pc)
                for v in op.operands:
                    if v.type==3 and v.mem.disp == address+delta and delta+v.size>0:
                        if v.access & CS_AC_WRITE:
                            stores.add(pc)
            pos = program.ram.find(token, pos+1)
    return stores


def plain(program, live, prev, video_uses):
    sites = {}
    for site, guards in cut_for(program, live).items():
        row = program.fields[hex(site)]
        require(program.ins(site).mnemonic in ("call","jmp"), "changed site")
        loads, cut = set(), set()
        for g in guards:
            op = program.ins(g)
            require(op.mnemonic=="je", ("inverted guard",hex(g)))
            cut.add((g,g+op.size))
            loads.update(sources(program,prev,g))
        for addr in loads:
            op = program.ins(addr)
            require(op.mnemonic in ("mov","cmp"), ("test value",hex(addr)))
            field = op.operands[int(op.mnemonic=="mov")]
            require(field.type==3 and field.size==4, ("field",hex(addr)))
            if row["via"]=="SDL video":
                require(field.mem.disp==int(row["offset"],0) and
                        (addr,field.mem.disp) in video_uses, ("driver test",hex(addr)))
            elif site==0x159676:
                program.at(0x159645,"lea","ecx, [esi - 2]")
                program.at(0x159648,"mov","eax, 0x2255")
                program.at(0x15964d,"shr","eax, cl")
                program.at(0x15964f,"cmp","ecx, 0xd")
                program.at(0x159652,"ja","0x15967f")
                program.at(0x159654,"test","al, 1")
                program.at(0x159656,"je","0x15967f")
                accepted = [i+2 for i in range(14) if (0x2255>>i)&1]
                require({program.word(0x1f9dd0+4*i) for i in accepted}==
                        set(range(0x276260,0x276278,4)), "non-slot signal")
                program.at(0x159658,"mov","eax, dword ptr [esi*4 + 0x1f9dd0]")
                program.at(addr,"mov","eax, dword ptr [eax]")
                require(prev[addr]=={0x159658}, "signal source")
            elif site==0x1dd211:
                program.at(addr,"mov","eax, dword ptr [esi]")
            else:
                require(field.mem.disp==int(row["address"],0), ("absolute source",hex(addr)))
        sites[hex(site)] = dict(invariant="zero", reads=ints(loads), **backwalk(prev,site,cut))
    require(len(sites)==79, "direct guard count")
    return sites


def current_window(program, prev):
    eax = program.ins(0xf5dd0).operands[0].reg
    seeds = [(pc+program.ins(pc).size,program.ins(pc).operands[0].reg,0)
             for pc in program.loads[0x273d1c] if program.ins(pc).mnemonic=="mov"]
    seeds.extend((a+5,eax,0) for a in program.direct[0xf5dd0])
    seeds.append((0xf530e,eax,0))
    writes,dynamic,uses,states = program.pointer_uses(seeds,0x3e4)
    require(not dynamic and {pc for pc,k,size in writes if k<0x2bc and k+size>0x2b8} ==
            {0xf9c4f}, "current window")
    program.at(0xf76d0,"test","byte ptr [esi + 0x30], 2")
    program.at(0xf76d6,"mov","eax, dword ptr [0x273d1c]")
    program.at(0xf76db,"cmp","dword ptr [eax + 0x2b8], esi")
    program.at(0xf76e1,"jne","0xf76ee")
    program.at(0xf76e6,"call","0xf9bb0")
    program.at(0xf9c3d,"call","dword ptr [eax + 0xb8]")
    program.at(0xf9c4f,"mov","dword ptr [eax + 0x2b8], esi")
    require(prev[0xf9bb0]=={0xf76e6} and 0xfa06e not in program.nodes,"GL caller")
    # The second physical rel32 reference (0xfa06e) belongs to an unlinked
    # function. Its entry is absent both as a literal and as a call target.
    program.at(0xfa06e,"call","0xf9bb0")
    program.no_extra_callers(0xfa040,[])
    chain = backwalk(prev,0xf9c4f,{(0xf9c3d,0xf9c43)})
    return uses, dict(invariant="no current GL window",states=states,
                      reads=["0xf76db"],writer=chain,**backwalk(prev,0xf9c3d,{(0xf76e1,0xf76e3)}))


def timer(program,prev):
    from capstone import CS_AC_WRITE
    stores = {pc for pc in range(0x1479e0,0x147c10) if pc in program.nodes
              for v in program.ins(pc).operands if v.type==3 and
              v.mem.disp in (0x98,0xa4) and v.access & CS_AC_WRITE}
    require(stores=={0x147a4e,0x147ac0,0x147b3e,0x147bb9},"timer field writes")
    require(aux_stores(program,0x275c00)==set(), "pending timer")
    require(aux_stores(program,0x275c0c)=={0x147c7c}, "active timer")
    program.at(0x147dff,"mov","dword ptr [0x275c00], esi")
    require(0x147dff not in program.nodes,"linked enqueue")
    program.no_extra_callers(0x147cf0,[])
    program.at(0x14798d,"push","0x275b68")
    program.at(0x147999,"push","0x1479e0")
    program.at(0x1479e7,"mov","edi, dword ptr [esp + 0x24]")
    program.at(0x147a48,"mov","ebp, dword ptr [edi + 0x98]")
    program.at(0x147a4e,"mov","dword ptr [edi + 0x98], 0")
    program.at(0x147a79,"jne","0x147acf")
    program.at(0x147ac0,"mov","dword ptr [edi + 0xa4], ebp")
    program.at(0x147b3e,"mov","dword ptr [edi + 0xa4], eax")
    program.at(0x147bb9,"mov","dword ptr [edi + 0xa4], ebp")
    program.at(0x147c77,"je","0x147ca2")
    require(sources(program,prev,0x147c77)=={0x147c70}, "shutdown timer test")
    cut = {(0x147aa1,0x147aa7),(0x147b27,0x147b2d)}
    for g,src in [(0x147aa1,0x147a97),(0x147b27,0x147b1f)]:
        program.at(src,"mov","ebp, dword ptr [edi + 0xa4]")
        require(sources(program,prev,g)=={src} and program.ins(g).mnemonic=="je", "timer test")
    return dict(invariant="empty timer lists",reads=["0x147a97","0x147b1f"],
                writers={"0x147ac0":backwalk(prev,0x147ac0,{(0x147a79,0x147acf)}),
                         "0x147b3e":backwalk(prev,0x147b3e,cut),
                         "0x147bb9":backwalk(prev,0x147bb9,{(0x147b76,0x147b79)}),
                         "0x147c7c":backwalk(prev,0x147c7c,{(0x147c77,0x147c79)})},
                **backwalk(prev,0x147b76,cut))


def mouse_mode(program,prev):
    require(aux_stores(program,0x27502c)=={0x101e9f} and
            aux_stores(program,0x275030)=={0x101e99}, "mouse state writers")
    program.at(0x101d45,"mov","ebp, dword ptr [esp + 0x18]")
    program.at(0x101d4e,"cmp","ebp, dword ptr [0x27502c]")
    program.at(0x101d54,"je","0x101f62")
    program.at(0x101d5c,"test","ebp, ebp")
    program.at(0x101d5e,"setne","al")
    program.at(0x101d61,"test","esi, esi")
    program.at(0x101d63,"setne","cl")
    program.at(0x101d66,"and","cl, al")
    program.at(0x101d68,"cmp","cl, 1")
    program.at(0x101d6b,"jne","0x101e15")
    program.at(0x101e15,"test","ebp, ebp")
    program.at(0x101e17,"jne","0x101e24")
    program.at(0x101e19,"xor","esi, esi")
    program.at(0x101e1b,"cmp","dword ptr [0x275030], 0")
    program.at(0x101e22,"jne","0x101e99")
    program.at(0x101e24,"test","ebp, ebp")
    program.at(0x101e26,"jne","0x101e54")
    program.at(0x101e28,"jmp","0x101e75")
    program.at(0x101e54,"mov","esi, 1")
    program.at(0x101e59,"cmp","dword ptr [0x274ff0], 0")
    program.at(0x101e60,"je","0x101e99")
    program.at(0x101e99,"mov","dword ptr [0x275030], esi")
    program.at(0x101e9f,"mov","dword ptr [0x27502c], ebp")
    require(prev[0x101e24]=={0x101e17,0x101e22}, "alternate disable")
    # Disabled path commits zero, enabled path commits one. Other commits
    # are downstream of a native call or a non-null native method.
    blocked = {(0x101e60,0x101e62),(0x101e26,0x101e28)}
    commits = backwalk(prev,0x101e9f,blocked|{(0x101e22,0x101e99),(0x101e60,0x101e99)})
    return dict(invariant="relative mode equals emulation",reads=["0x101d4e","0x101e1b","0x101e59"],
                transitions=relative_mode(), commits=commits, **backwalk(prev,0x101e76,blocked))


def paths(program, live, prev):
    program.at(0x117a75,"xor","edi, edi")
    program.at(0x117a80,"add","edi, 0x1f")
    program.at(0x117a83,"cmp","edi, 0x3f")
    program.at(0x117a86,"lea","edi, [edi + 1]")
    program.at(0x117a89,"jae","0x117ab8")
    program.at(0x1dd209,"jae","0x1dd215")
    for i in range(4):
        pc = 0x1dd4f6 + i*0x80
        program.at(pc-6,"inc","edi")
        program.at(pc-5,"cmp","edi, 0x40")
        require(program.ins(pc-2).mnemonic=="je","cleanup bound")
    uses, gl = current_window(program,prev)
    sites = plain(program,live,prev,uses)
    sites["0xf9c3d"] = gl
    sites["0x147b76"] = timer(program,prev)
    sites["0x101e76"] = mouse_mode(program,prev)
    require(set(sites)==set(program.fields),"changed proof coverage")
    return dict(sha256=program.digest,scope="linked registration and entry model",
                sites=sites)


def check(xbe,build,startup,live):
    from hashlib import sha256
    program = Program(xbe,build,startup,live)
    program.census()
    program.narrow(live)
    result = paths(program,live,parents(program))
    require(sha256(xbe.read_bytes()).hexdigest()==program.digest, "image changed")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("xbe","build","startup"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--live",type=Path,default=HERE)
    print(json.dumps(check(**vars(parser.parse_args())),indent=2))

