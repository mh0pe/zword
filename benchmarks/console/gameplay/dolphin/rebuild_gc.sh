#!/usr/bin/env bash
# Build the tested EXI fix on Linux with Debian 12 Dolphin build dependencies
# preinstalled and an empty build directory.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=$(realpath "$1")
debian=$(realpath "$2")
echo "482e5612bf7510323ed13257a537ea6748bfbe1c190696208a219cd7b5c7e7ff  $src" | sha256sum --check
echo "611bed3f3d91184f1cbdae604f5bdb27e34e117e3f154fb218f725500e46043f  $debian" | sha256sum --check
mkdir src
tar -xf "$src" --strip-components=1 -C src
tar -xf "$debian"
while read -r p; do patch -d src -p1 -f <"debian/patches/$p"; done <debian/patches/series
# Avoid colliding with the IP_PROTOCOL macro in recent glibc.
sed -i 's/\bIP_PROTOCOL\b/EXI_IP_PROTOCOL/g' src/Source/Core/Core/HW/EXI/BBA/BuiltIn.{h,cpp}
patch -d src -p1 -f <"$here/exi-clock.patch"
cmake -S src -B b -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_CXX_FLAGS_RELEASE='-O0 -g0 -DNDEBUG' \
    -DCMAKE_C_FLAGS_RELEASE='-O1 -g0 -DNDEBUG' -Ddatadir="$PWD/src/Data/Sys" \
    -DZLIB_LIBRARY=/usr/lib/x86_64-linux-gnu/libz.so -DZLIB_INCLUDE_DIR=/usr/include \
    -DENABLE_TESTS=OFF -DENABLE_QT=OFF -DENABLE_CLI_TOOL=OFF -DENABLE_VULKAN=OFF \
    -DENABLE_LTO=OFF -DENABLE_LLVM=OFF -DENABLE_ALSA=OFF -DENABLE_PULSEAUDIO=OFF \
    -DENCODE_FRAMEDUMPS=OFF -DUSE_SHARED_ENET=ON -DUSE_UPNP=OFF -DUSE_MGBA=OFF \
    -DUSE_DISCORD_PRESENCE=OFF -DENABLE_ANALYTICS=OFF -DENABLE_EVDEV=OFF \
    -DENABLE_AUTOUPDATE=OFF -DLINUX_LOCAL_DEV=ON -DENABLE_NOGUI=ON \
    -DENABLE_X11=ON -DENABLE_EGL=ON
cmake --build b -j "${JOBS:-4}" --target dolphin-emu-nogui
