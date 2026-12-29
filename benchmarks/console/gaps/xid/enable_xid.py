"""Enable a single low-level Duke controller in Cxbx-Reloaded CI-585c49a.

Run against a separate source checkout. No code or data from a game is used.
The executable opts in with CXBXR_XID_PORT1=1 and a port 1 Duke profile.
"""
import argparse
from pathlib import Path

REVISION = "585c49a50af1255ab155099e06f24505f9c5a800"


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"unexpected source at {old!r}")
    return text.replace(old, new)


def kernel(source):
    source = once(source, '#include "devices\\Xbox.h"',
                  '#include "devices\\usb\\XidGamepad.h"\n#include "devices\\Xbox.h"')
    source = once(source, '//bLLE_USB = (CxbxLLE_Flags & LLE_USB) > 0; // Reenable this when LLE USB actually works',
                  '''char xidEnable[2] = {};
        bLLE_USB = GetEnvironmentVariableA("CXBXR_XID_PORT1", xidEnable, 2) == 1 && xidEnable[0] == '1';''')
    return once(source, 'g_InputDeviceManager.Initialize(false, g_hEmuWindow);',
                '''g_InputDeviceManager.Initialize(false, g_hEmuWindow);
    if (bLLE_USB) {
        static XidGamepad duke;
        if (duke.Init(1) != 0) {
            CxbxrAbort("XID port 1 attach failed");
        }
        g_XidControllerObjArray[0] = &duke;
        EmuLogInit(LOG_LEVEL::INFO, "USB XID Duke attached on root port 1");
    }''')


def xid(source):
    # No hub is constructed on this revision. Attach directly to root port 1.
    source = once(source, '(std::to_string(port) + ".2")', 'std::to_string(port)')
    source = once(source, 'Port requested %d.2 not found', 'Port requested %d not found')
    offset = source.index('int XidGamepad::Init(int port)')
    source = source[:offset] + '''static void PollDuke(int port, XIDGamepadReport& report)
{
    // Keep the last sample on polls for which the host reports no change.
    static_assert(sizeof(XidGamepadInput) == 20 && sizeof(report) == 20);
    XidGamepadInput sample{};
    std::memcpy(&sample, &report, sizeof(sample));
    if (g_InputDeviceManager.UpdateXboxPortInput(port - 1, &sample, DIRECTION_IN,
            static_cast<int>(XBOX_INPUT_DEVICE::MS_CONTROLLER_DUKE))) {
        sample.bReportId = 0;
        sample.bLength = sizeof(sample);
        std::memcpy(&report, &sample, sizeof(report));
    }
}

''' + source[offset:]
    marker = '#if 0 // Reenable this when LLE USB actually works'
    start = source.index(marker)
    end = source.index('\n#endif', start) + len('\n#endif')
    source = source[:start] + '                    PollDuke(m_Port, m_XidState->in_state);' + source[end:]
    source = once(source, 'std::memcpy(data, &m_XidState->in_state, m_XidState->in_state.bLength);',
                  'std::memcpy(data, &m_XidState->in_state, length);')
    start = source.index('case USB_TOKEN_IN: {', source.index('void XidGamepad::UsbXid_HandleData'))
    end = source.index('case USB_TOKEN_OUT: {', start)
    source = source[:start] + '''case USB_TOKEN_IN: {
        if (p->Endpoint->Num != 2 || p->ActualLength != 0 || !p->IoVec.Size) {
            p->Status = USB_RET_STALL;
            break;
        }
        auto& report = m_XidState->in_state;
        PollDuke(m_Port, report);
        const size_t n = p->IoVec.Size < sizeof(report) ? p->IoVec.Size : sizeof(report);
        m_UsbDev->USB_PacketCopy(p, &report, n);
        static bool first = true;
        if (first) {
            first = false;
            EmuLog(LOG_LEVEL::INFO, "USB XID endpoint 2 IN delivered %u bytes", (unsigned)n);
        }
        break;
    }

    ''' + source[end:]
    if marker in source:
        raise ValueError("unhandled disabled input path")
    return source


def ohci(source):
    # Resetting root port power clears the connection bit, even with a
    # controller still plugged in. Report the connection on the next power-up.
    return once(source, 'm_Registers.RhPort[i].HcRhPortStatus |= OHCI_PORT_PPS;',
                '''m_Registers.RhPort[i].HcRhPortStatus |= OHCI_PORT_PPS;
        auto& port = m_Registers.RhPort[i];
        if (port.UsbPort.Dev && port.UsbPort.Dev->Attached &&
            !(port.HcRhPortStatus & OHCI_PORT_CCS)) {
            OHCI_Attach(&port.UsbPort);
        }''')


def apply(root):
    paths = [(root/"src/devices/usb/OHCI.cpp", ohci),
             (root/"src/devices/usb/XidGamepad.cpp", xid),
             (root/"src/core/kernel/init/CxbxKrnl.cpp", kernel)]
    updates = {}
    for path, transform in paths:
        raw = path.read_bytes()
        s = raw.decode("latin1").replace("\r\n", "\n")
        out = transform(s)
        if b"\r\n" in raw:
            out = out.replace("\n", "\r\n")
        updates[path] = out.encode("latin1")
    for path, data in updates.items():
        path.write_bytes(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    apply(parser.parse_args().checkout)
