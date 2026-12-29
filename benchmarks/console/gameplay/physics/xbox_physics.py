"""Execute the checked Neverball XBE's game_server_step with release level data.

This is a headless test at the game API boundary. Import the Xbox CPU profile
from benchmarks/console. Nothing here substitutes collision or motion code.
"""
from collections import Counter
from pathlib import Path
import argparse
import hashlib
import json
import math
import struct
import sys
import tempfile

IMAGE = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
LEVEL = "cb218b3d6c69053795f06595feac65b1f4643f902231de3049beabd3bb865390"
CONFIG_INIT, SERVER_INIT, SET_X, SERVER_STEP = 0x2fc60, 0x4dcf0, 0x4e3c0, 0x4e2d0
CACHE, BALL_PTR, TILT_X = 0x24c7f0, 0x24c8ec, 0x24c900
TEXT_START, TEXT_END = 0x11000, 0x1de000
STEPS = 30


def check(test, message):
    if not test:
        raise ValueError(message)


def cache_level(m, raw):
    """Convert just this version 9 SOL file to the in-memory s_base layout.

    game_base_load checks whether its existing path matches first. Model that
    warm cache to avoid host file I/O inside the guest. The game constructs the
    mutable s_vary and the player itself. This supplies no function pointers.
    """
    p = path = 0x400000
    name = b"map-easy/easy.sol\0"
    m.ram[path:path + len(name)] = name
    m.put(CACHE + 172, path)
    p += 128
    check(struct.unpack_from("<2I", raw) == (0x4c4f53af, 9), "SOL header")
    cursor = 92
    fields = "admvestoglnpbhzjxruwi"  # SOL stream field order
    layout = "amvestoglnpbhzjxruwdi"  # s_base field order
    widths = (1, 8, 136, 12, 8, 16, 8, 12, 16, 36, 20, 60, 28, 28, 24, 36, 44, 96, 16, 24, 4)
    for key, count, width in zip(fields, struct.unpack_from("<21I", raw, 8), widths):
        off = 4 * layout.index(key)
        m.put(CACHE + off, count)
        m.put(CACHE + 84 + off, p if count else 0)
        if key == "m":
            for _ in range(count):
                check(not struct.unpack_from("<I", raw, cursor + 68)[0] & 512, "alpha test")
                m.ram[p:p + 68] = raw[cursor:cursor + 68]
                m.ram[p + 72:p + 140] = raw[cursor + 68:cursor + 136]
                cursor += 136
                p += 148
        else:
            if key in "pxrj":
                check(count == 0, "unexpected variable-sized table")
            n = count * width
            m.ram[p:p + n] = raw[cursor:cursor + n]
            cursor += n
            p += n
    check(cursor == len(raw), "level byte count")
    return path


def call(m, pc, *args):
    m.put(U.SP, 0)
    for i, arg in enumerate(args):
        if isinstance(arg, float):
            arg, = struct.unpack("<I", struct.pack("<f", arg))
        m.put(U.SP + 4 + i * 4, arg)
    result = m.execute(pc, 1500000, U.SP)
    check(result["reason"] == "return" and m.u.reg_read(U.x.UC_X86_REG_ESP) == U.SP + 4,
          f"guest call {pc:#x} failed {result}")
    return result["count"]


def sample(m, tick):
    ball = m.word(BALL_PTR)
    check(0x800000 <= ball < 0x1000000, "game did not allocate a ball")
    vals = struct.unpack_from("<6f", m.ram, ball + 36)
    tilt, = struct.unpack_from("<f", m.ram, TILT_X)
    check(all(map(math.isfinite, vals + (tilt,))), "nonfinite physics result")
    return dict(tick=tick, xyz=vals[:3], velocity=vals[3:], tilt_degrees=tilt)


def edge_rows(events):
    return [dict(site=pc, target=destination, kind=kind, count=n)
            for (pc, kind, destination), n in sorted(Counter(events).items())]


def snapshot(m, folder, prefix):
    """Private replay fixture without executable text. Load the original XBE separately."""
    folder.mkdir(parents=True, exist_ok=True)
    m.put(U.SP, 0)
    m.put(U.SP + 4, m.word(0x210e6c))
    m.u.reg_write(U.x.UC_X86_REG_ESP, U.SP)
    ball = m.word(BALL_PTR)
    info = dict(entry=SERVER_STEP, data_base=TEXT_END, sp=U.SP, fs=U.FS,
                regs=[m.u.reg_read(i) for i in U.REG],
                fpcw=m.u.reg_read(U.x.UC_X86_REG_FPCW),
                flags=m.u.reg_read(U.x.UC_X86_REG_EFLAGS),
                position=ball + 36, velocity=ball + 48)
    (folder / (prefix + ".data")).write_bytes(m.ram[TEXT_END:])
    (folder / (prefix + ".json")).write_text(json.dumps(info, indent=2))


def first_result(m, folder, prefix):
    row = sample(m, 1)
    ball = m.word(BALL_PTR)
    radius, = struct.unpack_from("<f", m.ram, ball + 120)
    tilt_z, = struct.unpack_from("<f", m.ram, TILT_X + 16)
    state = [hex(ball), row["xyz"] + row["velocity"], radius, row["tilt_degrees"], tilt_z]
    info = dict(state=state, regs=[m.u.reg_read(i) for i in U.REG],
                flags=m.u.reg_read(U.x.UC_X86_REG_EFLAGS), calls=dict(m.calls))
    name = "after1.json" if prefix == "tilt" else prefix + "-after1.json"
    (folder / name).write_text(json.dumps(info))


def test(image, adapter, raw, axis, private=None):
    m = U.Guest(image, adapter)
    try:
        m.init()
        call(m, CONFIG_INIT)
        call(m, 0x30660, m.word(0x23b3d8))  # config_get_d(CONFIG_JOYSTICK_RESPONSE)
        check(m.u.reg_read(U.x.UC_X86_REG_EAX) == 250, "guest joystick defaults")
        path = cache_level(m, raw)
        call(m, SERVER_INIT, path, 6000, 0)
        check(m.u.reg_read(U.x.UC_X86_REG_EAX) == 1, "server init")
        call(m, SET_X, axis)
        dt, = struct.unpack_from("<f", m.ram, 0x210e6c)
        check(abs(dt - 1 / 90) < 1e-8, "unexpected server rate")
        init = list(m.edges)
        m.edges.clear()
        begin_calls = m.calls.copy()
        samples = [sample(m, 0)]
        if private is not None:
            prefix = {0.0: "idle", 0.75: "tilt", -0.75: "negative"}[axis]
            snapshot(m, private, prefix)
        instructions = 0
        for tick in range(1, STEPS + 1):
            instructions += call(m, SERVER_STEP, dt)
            if private is not None and tick == 1:
                first_result(m, private, prefix)
            samples.append(sample(m, tick))
        for pc, kind, dest in init + m.edges:
            check(TEXT_START <= pc < TEXT_END and TEXT_START <= dest < TEXT_END, "not guest text")
            inst = image.transfer(pc)
            check(inst.mnemonic == ("call" if kind == "call" else "jmp"), "transfer opcode")
        check(len(m.edges) >= STEPS, "missing simulation callbacks")
        text = image.read(TEXT_START, TEXT_END - TEXT_START)
        check(m.ram[TEXT_START:TEXT_START + len(text)] == text,
              "guest executable changed")
        return dict(axis_x=axis, ticks=STEPS, dt=dt, steps_guest_instructions=instructions,
                    samples=samples, setup_transfers=edge_rows(init), step_transfers=edge_rows(m.edges),
                    setup_services=dict(begin_calls), step_services=dict(m.calls - begin_calls))
    finally:
        m.close()


def main():
    global U
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("image", type=Path)
    cli.add_argument("level", type=Path)
    cli.add_argument("out", type=Path)
    cli.add_argument("--bench", type=Path, default=Path("benchmarks/console"))
    cli.add_argument("--snapshot", type=Path, help="private directory for the initial state in all three runs")
    args = cli.parse_args()
    bench = args.bench.resolve()
    sys.path.insert(0, str(bench))
    import uc_xbox as U
    raw = args.level.read_bytes()
    check(hashlib.sha256(args.image.read_bytes()).hexdigest() == IMAGE, "wrong XBE")
    check(hashlib.sha256(raw).hexdigest() == LEVEL, "wrong easy.sol")
    image = U.Xbe(args.image)
    runs = []
    with tempfile.TemporaryDirectory() as temp:
        adapter = U.kernel(Path(temp), bench.parents[1] / "src/console")
        for value in (0.0, 0.75, -0.75):
            row = test(image, adapter, raw, value, args.snapshot)
            print(value, row["samples"][-1], row["step_transfers"], flush=True)
            runs.append(row)
    check(all(r["samples"][0] == runs[0]["samples"][0] for r in runs), "different starting states")
    idle, plus, minus = [r["samples"][-1]["xyz"][2] for r in runs]
    check(plus > idle + 0.001 and minus < idle - 0.001, "tilt did not move the ball both ways")
    unique = {(e["site"], e["kind"], e["target"]) for r in runs
              for e in r["setup_transfers"] + r["step_transfers"]}
    edges = [dict(site=a, target=b, kind=k) for a, k, b in sorted(unique)]
    output = dict(version=1, platform="xbox", sha256=IMAGE, edges=edges)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "xbox.json").write_text(json.dumps(output, indent=2) + "\n")
    results = dict(xbe_sha256=IMAGE, level_sha256=LEVEL, runs=runs)
    (args.out / "physics.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
