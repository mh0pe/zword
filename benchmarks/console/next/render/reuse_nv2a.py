"""Bound PGRAPH shader creation and avoid forced CPU surface uploads on Neverball.

Apply after gaps/xid/release_gl_programs.py on CI-585c49a. Renderer changes disabled unless
CXBXR_NV2A_REUSE=1. The surface policy requires a GPU-only linear 640x480
framebuffer, as used by the checked XBE. Never use it for CPU-rendered titles.
Set CXBXR_XBOX_CLOCK=1 separately for nominal EBL_CR_POWERON and FSB reporting.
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




def install_clock(root):
    """Expose nominal Xbox calibration to NXDK without changing the TSC clock."""
    msr = """\t\t\tcase I_RDMSR: {
                // EBL_CR_POWERON ratio encoding 000100 selects 5.5x.
                char opt[2] = {};
                if (e->ContextRecord->Ecx == 0x2au &&
                    GetEnvironmentVariableA("CXBXR_XBOX_CLOCK", opt, 2) == 1 && opt[0] == '1') {
                    e->ContextRecord->Eax = 4u << 22;
                    e->ContextRecord->Edx = 0;
                }
                // Other RDMSR accesses retain the old unhandled-opcode skip.
                break;
            }
"""
    pci = """
    // NV2A host bridge bus 0, device 0, function 3. The stock FSB
    // multiplier/divider is 8:1 relative to the 16 2/3 MHz crystal.
    char opt[2] = {};
    if (!WritePCISpace && BusNumber == 0 && SlotNumber == 0x60 &&
        RegisterNumber == 0x6c && Buffer && Length == sizeof(uint32_t) &&
        GetEnvironmentVariableA("CXBXR_XBOX_CLOCK", opt, 2) == 1 && opt[0] == '1') {
        const uint32_t fsb = 0x0801u;
        memcpy(Buffer, &fsb, sizeof(fsb));
        return;
    }
"""
    for file, expected, anchor, insert in (
            ("devices/x86/EmuX86.cpp",
             "01bcab0ac7d619f7caed9ac4420950e7e910a05a98ce56ba1902055f2059c115",
             "\t\t\tcase I_WRMSR:", msr),
            ("core/kernel/exports/EmuKrnlHal.cpp",
             "2c540d4df5a1fca33e91ee8031c3eef201e380174c142c0327d25d17e446f446",
             "\tPCI_SLOT_NUMBER PCISlotNumber;", pci)):
        p = root / "src" / file
        orig = p.read_bytes()
        raw = orig.replace(b"\r\n", b"\n")
        if hashlib.sha256(raw).hexdigest() != expected or raw.count(anchor.encode()) != 1:
            raise ValueError(f"Expected pinned source at {p}")
        updated = raw.replace(anchor.encode(), (insert + anchor).encode())
        if b"\r\n" in orig:
            updated = updated.replace(b"\n", b"\r\n")
        p.write_bytes(updated)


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
    install_clock(root)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout", type=Path)
    apply(p.parse_args().checkout)
