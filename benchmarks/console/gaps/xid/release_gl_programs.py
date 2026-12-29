#!/usr/bin/env python3
"""Release uncached NV2A OpenGL resources in Cxbx-Reloaded CI-585c49a.

Run on a disposable source checkout before building. This optional transform is
independent of enable_xid.py and makes no changes to an Xbox executable. The
pinned renderer allocates a new shader program on each bind. Mark each stage for
deferred deletion after attachment, then dispose of the superseded program and
its malloc-allocated binding once the replacement is active. Release the last
binding before destroying its context. Any cache retains ownership of its own
bindings. The pinned revision explicitly disables that cache.
"""
import argparse
from hashlib import sha256
from pathlib import Path

REVISION = "585c49a50af1255ab155099e06f24505f9c5a800"
PINS = {
    "EmuNV2A_PGRAPH.cpp": "6c9ad884698ec81437f1dba1c870de4649b8a501e0fa023e3be09778f4e76311",
    "nv2a_shaders.cpp": "c7ff0e9b8aaed9ab20402c917fec902976c48658b18162b5e0533352c42f77d8",
    "nv2a_int.h": "c95e275a517c604d0533eb2590773681233c8badd2ea32c2bae8db8ac9d0d065",
}


def replace_once(text, anchor, replacement):
    if text.count(anchor) != 1:
        raise ValueError(f"unexpected renderer source at {anchor!r}")
    return text.replace(anchor, replacement)


def shaders(text):
    # The attachment keeps the stage alive until the program lets go of it.
    for stage, indent in (("geometry", 8), ("vertex", 4), ("fragment", 4)):
        name = stage + "_shader"
        attach = f"glAttachShader(program, {name});"
        text = replace_once(text, attach, attach + "\n" + " " * indent +
                            f"glDeleteShader({name});")
    return text


def pgraph(text):
    destroy = "void pgraph_destroy(PGRAPHState *pg)\n{"
    text = replace_once(text, destroy, """#ifndef USE_SHADER_CACHE
static void release_uncached_binding(ShaderBinding* binding)
{
    if (!binding) return;
    glDeleteProgram(binding->gl_program);
    g_free(binding);
}
#endif

""" + destroy)
    # Teardown runs with pg->gl_context current. Never free a cache-owned value.
    text = replace_once(text, "// TODO: clear out shader cached", """// Cached bindings belong to the cache.
#ifndef USE_SHADER_CACHE
        glUseProgram(0);
        release_uncached_binding(pg->shader_binding);
        pg->shader_binding = nullptr;
#endif""")
    use = "glUseProgram(pg->shader_binding->gl_program);"
    return replace_once(text, use, use + """
#ifndef USE_SHADER_CACHE
    if (binding_changed) {
        release_uncached_binding(old_binding);
    }
#endif""")


def apply(root, *, check=False):
    directory = root / "src/devices/video"
    pending = {}
    for name, expected in PINS.items():
        path = directory / name
        raw = path.read_bytes()
        normalized = raw.replace(b"\r\n", b"\n")
        if sha256(normalized).hexdigest() != expected:
            raise ValueError(f"expected pristine {name} at {REVISION}")
        if name == "nv2a_int.h":
            continue
        transform = shaders if name == "nv2a_shaders.cpp" else pgraph
        out = transform(normalized.decode("latin1")).encode("latin1")
        pending[path] = out.replace(b"\n", b"\r\n") if b"\r\n" in raw else out
    # Validate all files and replacements before writing either translation unit.
    if not check:
        for path, data in pending.items():
            path.write_bytes(data)
    return {path.name: sha256(data).hexdigest() for path, data in pending.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--check", action="store_true", help="validate without writing")
    args = parser.parse_args()
    for name, digest in apply(args.checkout, check=args.check).items():
        print(digest, name)
