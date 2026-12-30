#!/bin/bash
# Run from the directory with this file on Ubuntu 24.04 x86-64.
set -euo pipefail
pin=f828f7b8e4d0a02dccb636791710b0d418c1b913
mkdir -p deps srcx
if [[ ! -e deps/usr/lib/x86_64-linux-gnu/libvulkan_lvp.so || ! -e deps/usr/bin/glslangValidator ]]; then
    d=$(mktemp -d "$PWD/packages.XXXXXXXX")
    (cd "$d" && apt-get download libvulkan-dev libvulkan-volk-dev mesa-vulkan-drivers glslang-tools)
    for p in "$d"/*.deb; do dpkg-deb -x "$p" deps; rm "$p"; done
    rmdir "$d"
    find deps/usr/lib/x86_64-linux-gnu -maxdepth 1 -type f -name 'libvulkan_*.so' ! -name libvulkan_lvp.so -delete
fi
if [[ ! -e srcx/src/gpu/nv2a_vk_renderer.cpp ]]; then
    curl --retry 2 -fsSL --max-time 60 "https://codeload.github.com/PatrickvL/Xermu/tar.gz/$pin" |
        tar -C srcx -xz --strip-components=1 Xermu-$pin/src/gpu Xermu-$pin/src/core \
          Xermu-$pin/src/cpu/{host_thread.hpp,log.hpp,log.cpp} \
          Xermu-$pin/src/systems/microsoft/xbox/{nv2a.hpp,nv2a_s0_stats.hpp,xbox_constants.hpp,device_clock.hpp} \
          Xermu-$pin/src/tools/capture.cpp Xermu-$pin/CMakeLists.txt Xermu-$pin/LICENSE
fi
