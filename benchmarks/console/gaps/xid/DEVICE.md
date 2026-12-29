# Cxbx Duke device and guest DMA tests

These Linux tests compile the USB device, Duke endpoint and OHCI host controller from [Cxbx-Reloaded revision 585c49a](https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/tree/585c49a50af1255ab155099e06f24505f9c5a800). They cover the USB path separately from the Windows frontend.

## Build

Set `testdir` to the directory containing these files and `source` to a clean local checkout of the pinned revision. Set `patch` to the supplied `enable_xid.py`. Use Linux on little-endian x86-64 with Python 3.10 or newer and a C++20 compiler.

```sh
python3 "$testdir/build_device.py" "$source" --patch "$patch" -o libcxbx_guest.so
python3 "$testdir/check_device.py" ./libcxbx_guest.so
```

The builder verifies source digests after normalizing newlines. It applies the patch in a temporary tree. It compiles all method bodies from `USBDevice.cpp`, `OHCI.cpp` and `XidGamepad.cpp`, the original queue and descriptor types, and the relevant vectored I/O and word-copy routines from `CxbxUtil.cpp`. It replaces the upstream Windows include graph with a single translation unit. The kernel file is patched alongside the device files but is outside this Linux build. The original checkout remains unchanged. No upstream source, executable or game data is bundled.

The host adapter supplies PCI registration, a nanosecond counter, an interrupt-line sink, bounded memory access and a sample source for `UpdateXboxPortInput`. These tests do not exercise Cxbx’s Windows host controller profiles, keyboard bindings, video, audio or kernel.

## Device test

The test driver enumerates a Duke on root port 1, selects address 1 and configuration 1 and reads both USB descriptors, the XID descriptor and input capabilities. It submits control and periodic transactions through the MMIO registers and the Cxbx frame worker. The DMA test buffer straddles a 4 KiB page boundary. The driver checks the retired TD, done head, interrupt status and frame number. Test RAM is 8 KiB. A separate root power test uses the guest adapter with an empty RAM allocation.

`device.json` records the 55 test frames and 18 host polls. It covers neutral, positive and negative motion, Start plus A, release, unchanged reports, clipped reads, oversized control reads, wrong endpoint and zero-length interrupt requests. Error code -3 denotes a STALL. After host reset, powering the root hub off and on restored the connected bit. Port reset enabled the device.

## Guest test

From the Zword repository root, provide a local copy of the pinned Neverball XBE and its original Easy 1 level. The controller runner also needs Unicorn 2.1.4, Capstone 5.0.9, a C compiler and Linux SDL2 with virtual joystick support.

```sh
python3 "$testdir/run_guest.py" ./libcxbx_guest.so \
  benchmarks/console/closure/controller "$xbe" "$level" results \
  --physics benchmarks/console/gameplay/physics --bench benchmarks/console
```

The optional `--snapshot` argument passes through to the controller runner. Keep any snapshots private.

The controller runner creates the existing pre-enumerated nxdk device and starts at the guest gameplay state. A fresh instance of the shared library handles the USB MMIO aperture for each axis condition. After guest driver startup, the adapter connects the emulated Duke on root port 1, resets the port and acknowledges the initial connection and reset changes. The pre-enumerated endpoint uses USB address 0. This test therefore does not establish cold-boot guest enumeration.

Linux SDL2 provides scripted virtual pad samples. The guest programs the HCCA and builds the endpoint and transfer descriptors. The actual Cxbx scheduler advances one USB frame at a time. It reads those structures, polls the Duke and transfers the report into the allocation selected by the guest. The DMA adapter limits access to the guest contiguous allocation range from `0x01000000` up to `0x01400000`. The Python observer checks transfer status and payload, then invokes the guest’s registered interrupt and deferred routines through the existing Xbox service adapter. It checks that the guest consumes the done queue entry. It never completes a TD or chooses ball coordinates.

The output includes `dma.json` with report, interrupt and transfer counts, `controller.json` with guest state and observed transfers, and `xbox.json` with unique guest edges. This is a headless guest simulation using Unicorn for CPU execution and Cxbx for USB. A complete Windows session with graphics and interactive controller input is a separate test.

`build.json` identifies the original build tools and artifact. A different compiler can change the binary hash. `history.json` describes the public release and source search, including its gaps.
