#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
console="$here/../../.."
video="$console/closure/video"
dest=display-driver
mkdir -p "$dest"
patch --silent --batch --fuzz=0 -o "$dest/adapter.c" "$video/nv2a_display.c" "$console/next/render/display.patch"
python3 "$video/egl_forward.py" "${EGL_HEADER:-/usr/include/EGL/egl.h}" >"$dest/exports.c"
sed -e '/^__eglMustCastToProperFunctionPointerType eglGetProcAddress/i #include "headless.c"' \
    -e '/^__eglMustCastToProperFunctionPointerType eglGetProcAddress/a\
  if (!strcmp(sym, "eglGetPlatformDisplay")) return (void *)headless_platform;\
  if (!strcmp(sym, "eglGetConfigAttrib")) return (void *)headless_config;\
  if (!strcmp(sym, "eglCreateWindowSurface")) return (void *)headless_window;' \
    -e '/^    if (enabled) {$/a\
      if (!clears) fprintf(stderr, "HARDWARE %s | %s | %s\\n", GLFN(glGetString)(GL_VENDOR), GLFN(glGetString)(GL_RENDERER), GLFN(glGetString)(GL_VERSION));' \
    "$dest/adapter.c" >"$dest/driver.c"
cat "$dest/exports.c" >>"$dest/driver.c"
cc -O3 -Wall -I"$here" -fPIC -shared "$dest/driver.c" -pthread -ldl -lX11 -o "$dest/libEGL.so.1"
printf '%s\n' '{"file_format_version":"1.0.0","ICD":{"library_path":"libEGL_nvidia.so.0"}}' >"$dest/nvidia.json"
