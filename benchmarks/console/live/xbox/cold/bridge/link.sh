#!/bin/bash
set -eu
sed -n '234,508p' srcx/src/tools/capture.cpp >build/cap.inc
# Synchronous pusher and display helpers, omitting Xermu's guest CPU event queue.
sed -n '12d;1,416p;2056,2168p;$p' srcx/src/gpu/nv2a_vk_frame.hpp >build/frame.inc
g++ -std=c++20 -fPIC -fwrapv -Isrcx/src -Isrcx/src/cpu -Ideps/usr/include -Ibuild/shaders -Ibuild -Wl,-z,defs -shared zxvk.cpp build/libxgpu.a -ldl -lpthread -o build/libzxvk.so.new
mv -f build/libzxvk.so.new build/libzxvk.so
