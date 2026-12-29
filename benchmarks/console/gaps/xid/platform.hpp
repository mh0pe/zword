// Host-only dependencies for the Cxbx device packet test.
struct PCIDevice {
    void RegisterBAR(int, int, int) {}
    int m_DeviceId, m_VendorId;
};
struct PCIBarRegister {
    struct { int type; } Raw{};
    struct { int address; } Memory{};
    uint32_t value = 0;
};
constexpr int PCI_BAR_TYPE_MEMORY = 0, USB0_BASE = 0, USB_SIZE = 0,
              PCI_VENDOR_ID_NVIDIA = 0x10de;
namespace xbox { using addr_xt = uint32_t; constexpr addr_xt zero = 0; }
struct Irq { bool high{}; void Assert(bool b) { high = b; } } HalSystemInterrupts[2];
static uint64_t now_ns;
static uint64_t get_now() { return now_ns; }
// Bounded synthetic DMA RAM for host test descriptors. No user or guest addresses.
static uint8_t ram[8192]{};
static uint8_t* guest_ram;
static uint32_t guest_len;
static bool Memory_RW(void* ptr, void* buf, size_t len, bool write) {
    if (!len) return false;
    auto addr = reinterpret_cast<uintptr_t>(ptr);
    if (guest_ram) {
        if (addr < 0x1000000 || addr >= guest_len || addr >= 0x1400000 ||
            len > 0x1400000 - addr) return true;
        if (write) std::memcpy(guest_ram + addr, buf, len);
        else std::memcpy(buf, guest_ram + addr, len);
        return false;
    }
    if (addr == 0 || addr >= sizeof(ram) || len > sizeof(ram) - addr) return true;
    if (write) std::memcpy(ram + addr, buf, len);
    else std::memcpy(buf, ram + addr, len);
    return false;
}
static bool Memory_R(void* ptr, void* buf, size_t len) {
    return Memory_RW(ptr, buf, len, false);
}
static bool Memory_W(void* ptr, void* buf, size_t len) {
    return Memory_RW(ptr, buf, len, true);
}
#define CxbxrAbort(...) std::abort()
#define EmuLog(...) ((void)0)

// Adapt byte samples from a host input source at InputManager's poll boundary.
enum class XBOX_INPUT_DEVICE { MS_CONTROLLER_DUKE };
constexpr int DIRECTION_IN = 0;
struct HostSample {
    XidGamepadInput next{};
    bool fresh = false;
    int polls = 0;
    bool UpdateXboxPortInput(int port, void* buffer, int direction, int type) {
        if (port != 0 || direction != DIRECTION_IN ||
            type != static_cast<int>(XBOX_INPUT_DEVICE::MS_CONTROLLER_DUKE))
            std::abort();
        ++polls;
        if (!fresh) return false;
        fresh = false;
        std::memcpy(buffer, &next, sizeof(next));
        return true;
    }
} g_InputDeviceManager;
