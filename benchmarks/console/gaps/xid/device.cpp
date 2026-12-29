// Single-controller test driver. All device responses come from Cxbx.
#include <algorithm>
#include <bit>
#include <cstddef>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>
#include <vector>
#include "device.inc"

static_assert(std::endian::native == std::endian::little);
static_assert(sizeof(XidDesc) == 16);
static USBDevice bus;
USBDevice* g_USB0 = &bus;
static XidGamepad duke;
static USBPort* port;
static bool ready;
static std::mutex gate;
#define EXPORT extern "C" __attribute__((visibility("default"))) int

// Minimal host driver. Submit one OHCI TD per frame, run the upstream
// end-of-frame worker, then read the completion code and actual DMA bytes.
static uint32_t reg(uint32_t off) { return bus.MMIORead(0, off, 4); }
static void wr(uint32_t off, uint32_t val) { bus.MMIOWrite(0, off, val, 4); }
static int token(int pid, int ep, uint8_t* data, int size) {
    constexpr uint32_t HCCA = 0x100, CONTROL = 0x200, INTERRUPT = 0x210;
    constexpr uint32_t TD = 0x300, TAIL = 0x310, BUFFER = 0xff8;
    uint32_t addr = ep ? INTERRUPT : CONTROL;
    uint32_t direction = pid == USB_TOKEN_IN ? OHCI_TD_DIR_IN :
                         pid == USB_TOKEN_OUT ? OHCI_TD_DIR_OUT : OHCI_TD_DIR_SETUP;
    OHCI_HCCA hcca{};
    if (ep) hcca.HccaInterrruptTable[reg(0x3c) & 31] = addr;
    OHCI_ED ed{port->Dev->Addr | (uint32_t(ep) << OHCI_ED_EN_SHIFT) |
               ((ep ? 32u : 64u) << OHCI_ED_MPS_SHIFT), TAIL, TD, 0};
    OHCI_TD td{0xf0000000u | OHCI_TD_R | (direction << OHCI_TD_DP_SHIFT),
               size ? BUFFER : 0, TAIL, size ? BUFFER + size - 1 : 0};
    std::memcpy(ram + HCCA, &hcca, sizeof(hcca));
    std::memcpy(ram + addr, &ed, sizeof(ed));
    std::memcpy(ram + TD, &td, sizeof(td));
    std::memset(ram + BUFFER, 0xcc, 64);
    if (pid != USB_TOKEN_IN && size) std::memcpy(ram + BUFFER, data, size);
    wr(0x0c, OHCI_INTR_WD);
    wr(0x20, ep ? 0 : addr);
    if (!ep) wr(8, OHCI_STATUS_CLF);
    now_ns += 1000000;
    bus.m_HostController->OHCI_FrameBoundaryWorker();
    std::memcpy(&hcca, ram + HCCA, sizeof(hcca));
    std::memcpy(&ed, ram + addr, sizeof(ed));
    std::memcpy(&td, ram + TD, sizeof(td));
    if (reg(0x0c) & OHCI_INTR_UE) return USB_RET_IOERROR;
    if ((ed.HeadP & OHCI_DPTR_MASK) == TD) return USB_RET_NAK;
    if ((ed.HeadP & OHCI_DPTR_MASK) != TAIL || (hcca.HccaDoneHead & OHCI_DPTR_MASK) != TD ||
        !(reg(0x0c) & OHCI_INTR_WD) || hcca.HccaFrameNumber != reg(0x3c))
        return USB_RET_IOERROR;
    auto cc = OHCI_BM(td.Flags, TD_CC);
    if (cc == OHCI_CC_STALL) return USB_RET_STALL;
    if (cc != OHCI_CC_NOERROR) return USB_RET_IOERROR;
    auto n = td.CurrentBufferPointer ? td.CurrentBufferPointer - BUFFER : uint32_t(size);
    if (n > uint32_t(size)) return USB_RET_IOERROR;
    if (pid == USB_TOKEN_IN && n) std::memcpy(data, ram + BUFFER, n);
    return int(n);
}

static int control(uint8_t type, uint8_t req, uint16_t value, uint8_t* data, uint8_t size) {
    uint8_t setup[] = {type, req, uint8_t(value), uint8_t(value >> 8), 0, 0, size, 0};
    int n = token(USB_TOKEN_SETUP, 0, setup, 8);
    if (n != 8) return n < 0 ? n : USB_RET_IOERROR;
    bool read = type & USB_DIR_IN;
    n = size ? token(read ? USB_TOKEN_IN : USB_TOKEN_OUT, 0, data, size) : 0;
    if (n < 0) return n;
    int ack = token(read ? USB_TOKEN_OUT : USB_TOKEN_IN, 0, nullptr, 0);
    return ack < 0 ? ack : n;
}

EXPORT xid_init() {
    std::lock_guard lock(gate);
    if (guest_ram) return -1;
    if (ready) return 0;
    bus.Init();
    if (bus.m_FreePorts.size() != 4) return -10;
    port = bus.m_FreePorts.front();
    if (port->Path != "1" || duke.Init(1) != 0) return -11;
    g_XidControllerObjArray[0] = &duke;
    wr(0x18, 0x100);
    wr(4, Operational | OHCI_CTL_PLE | OHCI_CTL_CLE);
    wr(0x54, OHCI_PORT_PRS);
    if ((reg(0x54) & 3) != 3 || bus.USB_FindDevice(port, 0) != port->Dev)
        return -12;
    uint8_t reply[64]{};
    if (control(0x80, 6, 0x0100, reply, 18) != 18 || reply[1] != 1) return -13;
    if (control(0, 5, 1, nullptr, 0) || bus.USB_FindDevice(port, 1) != port->Dev)
        return -14;
    if (control(0x80, 6, 0x0200, reply, 32) != 32 || reply[1] != 2) return -15;
    if (control(0, 9, 1, nullptr, 0) || port->Dev->Configuration != 1) return -16;
    auto* ep = bus.USB_GetEP(port->Dev, USB_TOKEN_IN, 2);
    if (!ep || ep->Type != USB_ENDPOINT_XFER_INT || ep->MaxPacketSize != 32)
        return -17;
    ready = true;
    return 0;
}

EXPORT xid_descriptor(uint8_t* out16) {
    std::lock_guard lock(gate);
    if (!ready || !out16) return USB_RET_NODEV;
    return control(0xc1, 6, 0x4200, out16, 16);
}

EXPORT xid_roundtrip(const uint8_t* sample20, uint8_t* out20) {
    std::lock_guard lock(gate);
    if (!ready || !sample20 || !out20) return USB_RET_NODEV;
    std::memcpy(&g_InputDeviceManager.next, sample20, 20);
    g_InputDeviceManager.fresh = true;
    return token(USB_TOKEN_IN, 2, out20, 20);
}

EXPORT xid_poll(uint8_t* buf, int ep, int size) {
    std::lock_guard lock(gate);
    if (!ready || !buf || ep < 1 || ep > 2 || size < 0 || size > 32)
        return USB_RET_IOERROR;
    return token(USB_TOKEN_IN, ep, buf, size);
}

EXPORT xid_read(uint8_t* buf, int mode, int size) {
    std::lock_guard lock(gate);
    if (!ready || !buf || size < 1 || size > 64) return USB_RET_IOERROR;
    switch (mode) {
        case 1: return control(0x80, 6, 0x0100, buf, size);
        case 2: return control(0x80, 6, 0x0200, buf, size);
        case 3: return control(0xa1, 1, 0x0100, buf, size);
        case 4: return control(0xc1, 1, 0x0100, buf, size);
        default: return USB_RET_IOERROR;
    }
}

EXPORT xid_host_polls() {
    std::lock_guard lock(gate);
    return g_InputDeviceManager.polls;
}

EXPORT xid_frames() { std::lock_guard lock(gate); return ready ? reg(0x3c) : -1; }

// Bind OHCI DMA to the guest contiguous allocation aperture.
EXPORT xid_bind(uint8_t* mem, uint32_t len) {
    std::lock_guard lock(gate);
    if (ready || !mem || len != 0x2000000 || guest_ram) return -1;
    bus.Init();
    if (bus.m_FreePorts.size() != 4) return -2;
    port = bus.m_FreePorts.front();
    guest_ram = mem;
    guest_len = len;
    return 0;
}
EXPORT xid_write(uint32_t offset, uint32_t value) {
    std::lock_guard lock(gate);
    if (!guest_ram || offset > 0xffc || (offset & 3u)) return -1;
    wr(offset, value);
    return 0;
}
extern "C" __attribute__((visibility("default"))) uint32_t xid_read_mmio(uint32_t offset) {
    std::lock_guard lock(gate);
    if (!guest_ram || offset > 0xffc || (offset & 3u)) return 0;
    return reg(offset);
}
// Connect the pre-enumerated device after the driver cycles port power.
// The guest's pre-enumerated pipe uses the default USB address.
EXPORT xid_connect() {
    std::lock_guard lock(gate);
    if (!guest_ram || port->Dev) return -1;
    if (duke.Init(1) != 0) return -3;
    g_XidControllerObjArray[0] = &duke;
    wr(0x54, OHCI_PORT_PRS);
    return (reg(0x54) & 3) == 3 ? port->Dev->Addr : -2;
}
EXPORT xid_frame(const uint8_t* sample) {
    std::lock_guard lock(gate);
    auto hcca = reg(0x18);
    if (!guest_ram || hcca < 0x1000000 || hcca >= 0x1400000) return -1;
    if (sample) {
        std::memcpy(&g_InputDeviceManager.next, sample, 20);
        g_InputDeviceManager.fresh = true;
    }
    const auto before = g_InputDeviceManager.polls;
    now_ns += 1000000;
    bus.m_HostController->OHCI_FrameBoundaryWorker();
    if (reg(0xc) & OHCI_INTR_UE) return -2;
    return g_InputDeviceManager.polls - before;
}
EXPORT xid_address() { return port && port->Dev ? port->Dev->Addr : -1; }
EXPORT xid_irq() { return HalSystemInterrupts[1].high; }
