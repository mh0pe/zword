#!/bin/bash
set -euo pipefail
mkdir -p build
sed -n '214,397p' srcx/CMakeLists.txt|sed -e 's|\${CMAKE_CURRENT_SOURCE_DIR}/src/gpu|\${CMAKE_CURRENT_SOURCE_DIR}/srcx/src/gpu|g' -e 's|\$<TARGET_FILE:glslang-standalone>|\${CMAKE_CURRENT_SOURCE_DIR}/deps/usr/bin/glslangValidator|g' -e 's|glslang-standalone||g' > build/sh.cmake
cat > CMakeLists.txt <<'EOF'
cmake_minimum_required(VERSION 3.21)
project(bridge C CXX)
set(CMAKE_CXX_STANDARD 20)
include(build/sh.cmake)
include_directories(srcx/src srcx/src/cpu deps/usr/include build/shaders build)
file(GLOB GPUSRC srcx/src/gpu/*.cpp)
add_library(xgpu STATIC ${GPUSRC} srcx/src/cpu/log.cpp deps/usr/include/volk.c)
add_dependencies(xgpu shader_spirv)
target_compile_options(xgpu PRIVATE -fwrapv -fPIC -O1)
EOF
cmake -S . -B build
cmake --build build -j2
bash link.sh
