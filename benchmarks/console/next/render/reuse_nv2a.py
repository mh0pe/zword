"""Bound PGRAPH shader creation and avoid forced CPU surface uploads on Neverball.

Apply after gaps/xid/release_gl_programs.py on CI-585c49a. Disabled unless
CXBXR_NV2A_REUSE=1. The surface policy requires a GPU-only linear 640x480
framebuffer, as used by the checked XBE. Never use it for CPU-rendered titles.
"""
import argparse
import hashlib
from pathlib import Path

CACHE = """
// One emulator GPU, one GL context. Do not share names across contexts.
struct ZwordProgram {
    PGRAPHState *owner;
    ShaderState key;
    ShaderBinding *binding;
};
static ZwordProgram zwordPrograms[128];
static unsigned zwordVictim;

static bool zwordReuse()
{
    static const bool enabled = []() {
        char value[2] = {};
        return GetEnvironmentVariableA("CXBXR_NV2A_REUSE", value, 2) == 1 &&
               value[0] == '1';
    }();
    return enabled;
}

static ShaderBinding *zwordProgram(PGRAPHState *pg, const ShaderState& key)
{
    if (!zwordReuse()) return generate_shaders(key);
    for (auto& slot : zwordPrograms) {
        if (slot.owner == pg && !memcmp(&slot.key, &key, sizeof(key))) {
            return slot.binding;
        }
    }
    // generate_shaders binds the new program before returning. Keep the
    // previous binding alive until the caller has compared the two names.
    auto *fresh = generate_shaders(key);
    for (unsigned i = 0; i < 128; ++i) {
        auto& slot = zwordPrograms[zwordVictim++ & 127u];
        if (slot.owner && (slot.owner != pg || slot.binding == pg->shader_binding))
            continue;
        release_uncached_binding(slot.binding);
        slot.owner = pg;
        memcpy(&slot.key, &key, sizeof(key));
        slot.binding = fresh;
        return fresh;
    }
    // A second context would be outside this profile. Fail closed.
    abort();
}

static void zwordDestroyPrograms(PGRAPHState *pg)
{
    if (!zwordReuse()) {
        release_uncached_binding(pg->shader_binding);
        return;
    }
    for (auto& slot : zwordPrograms) {
        if (slot.owner != pg) continue;
        release_uncached_binding(slot.binding);
        slot.binding = nullptr;
        slot.owner = nullptr;
    }
}
"""


def transform(source):
    def replace(before, after):
        nonlocal source
        if source.count(before) != 1:
            raise ValueError(before)
        source = source.replace(before, after)

    anchor = "void pgraph_destroy(PGRAPHState *pg)"
    replace("release_uncached_binding(pg->shader_binding);", "zwordDestroyPrograms(pg);")
    replace("if (binding_changed) {\n        release_uncached_binding(old_binding);",
            "if (binding_changed && !zwordReuse()) {\n        release_uncached_binding(old_binding);")
    replace(anchor, CACHE + "\n" + anchor)
    replace("ShaderState state;", "ShaderState state = {};")
    replace("pg->shader_binding = generate_shaders(state);",
            "pg->shader_binding = zwordProgram(pg, state);")
    replace("dirty |= 1;", """if (!zwordReuse() || swizzle || !*gl_buffer ||
            width != 640 || height != 480 || bytes_per_pixel != 4) {
            dirty = true;
        }""")
    return source


def apply(root):
    path = root / "src/devices/video/EmuNV2A_PGRAPH.cpp"
    data = path.read_bytes()
    raw = data.replace(b"\r\n", b"\n")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != "3559b4e3ee6273cd6e8b33b8485bffc700af726bf450e9ddfb3aa02017a1fc4e":
        raise ValueError("Expected pinned renderer after release_gl_programs.py")
    result = transform(raw.decode("latin1")).encode("latin1")
    if b"\r\n" in data:
        result = result.replace(b"\n", b"\r\n")
    path.write_bytes(result)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout", type=Path)
    apply(p.parse_args().checkout)
