// Cxbx CI-585c49a with the checked Neverball NXDK XBE on Wine WoW64.
// Host-only EGL adapter. Reads the guest packet stream and texture bytes.
// No writes to guest memory. Requires OpenGL 4.5 and an X11 TrueColor visual.
#define _GNU_SOURCE
#define GL_GLEXT_PROTOTYPES
#include <EGL/egl.h>
#include <GL/gl.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static void *egl;
static PFNEGLGETPROCADDRESSPROC get_api;
static __thread unsigned clears, draws;
__attribute__((constructor)) static void load_egl(void) {
  const char *real = getenv("NATIVE_EGL");
  egl = dlopen(real ? real : "/usr/lib/x86_64-linux-gnu/libEGL.so.1",
               RTLD_NOW | RTLD_LOCAL);
  if (!egl || !(get_api = dlsym(egl, "eglGetProcAddress"))) {
    fprintf(stderr, "Could not load EGL\n");
    abort();
  }
}
#include <fcntl.h>
#include <stdint.h>
#define GLFN(n) ((__typeof__(&n))get_api(#n))
static __thread int guest = -1;
static __thread unsigned cursor = 0, texaddr[4], texfmt[4];
static __thread int enabled = 0;
// Morton interleave for rectangular NV2A swizzled textures.
static unsigned spread(unsigned v, unsigned mask) {
  unsigned result = 0;
  for (unsigned bit = 1; mask; bit <<= 1) {
    unsigned low = mask & -mask;
    if (v & bit)
      result |= low;
    mask -= low;
  }
  return result;
}
// The observed offsets in NV097_SET_TEXTURE_OFFSET already include
// the 0x80000000 Xbox RAM alias. Reuse that address for each active unit.
// Preserve Cxbx's own shader, sampler state, indices and vertex data.
static int copy_texture(int unit, int addr, unsigned tf) {
  GLint id = 0, w = 0, h = 0, active;
  GLenum format = GL_RGBA, type = GL_UNSIGNED_BYTE;
  GLFN(glGetIntegerv)(GL_ACTIVE_TEXTURE, &active);
  GLFN(glActiveTexture)(GL_TEXTURE0 + unit);
  GLFN(glGetIntegerv)(GL_TEXTURE_BINDING_2D, &id);
  GLFN(glActiveTexture)(active);
  if (!id)
    return 0;
  GLFN(glGetTextureLevelParameteriv)(id, 0, GL_TEXTURE_WIDTH, &w);
  GLFN(glGetTextureLevelParameteriv)(id, 0, GL_TEXTURE_HEIGHT, &h);
  unsigned b = 0;
  switch ((tf >> 8) & 255) {
  case 0:
    b = 1;
    format = GL_RED;
    break;
  case 6:
    b = 4;
    format = GL_BGRA;
    break;
  case 0x1a:
    b = 2;
    format = GL_RG;
    break;
  default:
    return 0;
  }
  if (w != (1 << ((tf >> 20) & 15)) || h != (1 << ((tf >> 24) & 15)) ||
      w > 1024 || h > 1024)
    return 0;
  unsigned size = w * h * b;
  if ((unsigned)addr < 0x80000000u || (unsigned)addr + size > 0x84000000u)
    return 0;
  unsigned char *buf = malloc(size * 2);
  if (!buf)
    return 0;
  if (pread(guest, buf, size, (unsigned)addr) != size) {
    free(buf);
    return 0;
  }
  unsigned mx = 0, my = 0, bit = 1;
  for (int k = 1; k < w || k < h; k *= 2) {
    if (k < w) {
      mx |= bit;
      bit <<= 1;
    }
    if (k < h) {
      my |= bit;
      bit <<= 1;
    }
  }
  unsigned xx[1024];
  for (int x = 0; x < w; x++)
    xx[x] = spread(x, mx);
  for (int y = 0; y < h; y++) {
    unsigned yy = spread(y, my);
    for (int x = 0; x < w; x++) {
      unsigned src = (yy | xx[x]) * b, dst = size + (y * w + x) * b;
      for (unsigned z = 0; z < b; z++)
        buf[dst + z] = buf[src + z];
    }
  }
  GLint align = 0;
  GLFN(glGetIntegerv)(GL_UNPACK_ALIGNMENT, &align);
  GLFN(glPixelStorei)(GL_UNPACK_ALIGNMENT, 1);
  GLFN(glTextureSubImage2D)(id, 0, 0, 0, w, h, format, type, buf + size);
  GLFN(glPixelStorei)(GL_UNPACK_ALIGNMENT, align);
  free(buf);
  return 1;
}
// This release uses one linear pbkit ring segment per frame. Reset the
// command cursor at the color clear. Consume packets through each matching
// NV097_SET_BEGIN_END. This is not a general FIFO interpreter.
static void draw_begin(void) {
  if (!enabled)
    return;
  unsigned ring = 0;
  if (pread(guest, &ring, 4, 0x2750e4) != 4 || ring < 0x80000000u ||
      ring > 0x83fc0000u)
    return;
  unsigned buf[65536];
  if (pread(guest, buf, sizeof(buf), ring) != sizeof(buf))
    return;
  int found = 0;
  if (!cursor) {
    for (unsigned j = 0; j < 65534; j++) {
      if (buf[j] == 0x41d94) {
        cursor = j;
        break;
      }
    }
  }
  while (cursor < 65534) {
    unsigned x = buf[cursor], method = x & 0x1fff, n = (x >> 18) & 2047;
    if (!n || n + cursor >= 65536 || (x & 3))
      break;
    unsigned y = buf[cursor + 1];
    if (method >= 0x1b00 && method < 0x1c00) {
      unsigned u = (method >> 6) & 3;
      if ((method & 63) == 0)
        texaddr[u] = y;
      if ((method & 63) == 4)
        texfmt[u] = y;
    }
    cursor += 1 + n;
    if (method == 0x17fc && y) {
      found = 1;
      break;
    }
  }
  if (found) {
    int bits = 0;
    for (int i = 0; i < 4; i++)
      if (texaddr[i])
        bits |= copy_texture(i, texaddr[i], texfmt[i]) << i;
    (void)bits;
  }
}

static __thread int saved_slot;
static __thread GLint restore_swizzle[4];
// Fixture-specific combiner approximation. Unit zero still holds a glyph
// texture when only unit three supplies coordinates. A stale transparent
// texel then masks every fragment. Neutralize that unused modulation only
// for default UV0 and streamed UV3, restoring GL state after the draw.
static void choose_pass(void) {
  if (!enabled)
    return;
  GLint c0 = 0, c3 = 0, prev = 0;
  GLfloat base[4] = {0};
  GLFN(glGetVertexAttribiv)(9, GL_VERTEX_ATTRIB_ARRAY_ENABLED, &c0);
  GLFN(glGetVertexAttribiv)(12, GL_VERTEX_ATTRIB_ARRAY_ENABLED, &c3);
  GLFN(glGetVertexAttribfv)(9, GL_CURRENT_VERTEX_ATTRIB, base);
  if (c0 || !c3 || base[0] != 0 || base[1] != 0 || base[2] != 0 || base[3] != 1)
    return;
  GLFN(glGetIntegerv)(GL_ACTIVE_TEXTURE, &prev);
  GLFN(glActiveTexture)(GL_TEXTURE0);
  GLFN(glGetIntegerv)(GL_TEXTURE_BINDING_2D, &saved_slot);
  GLFN(glActiveTexture)(prev);
  if (saved_slot) {
    const GLint pass[4] = {GL_ONE, GL_ONE, GL_ONE, GL_ONE};
    GLFN(glGetTextureParameteriv)
    (saved_slot, GL_TEXTURE_SWIZZLE_RGBA, restore_swizzle);
    GLFN(glTextureParameteriv)(saved_slot, GL_TEXTURE_SWIZZLE_RGBA, pass);
  }
}
static void restore_pass(void) {
  if (saved_slot) {
    GLFN(glTextureParameteriv)
    (saved_slot, GL_TEXTURE_SWIZZLE_RGBA, restore_swizzle);
    saved_slot = 0;
  }
}

// Preserve the real color attachment across the renderer's repeated
// 640x480 texture allocations. A real guest clear starts a new surface.
static unsigned char colors[640 * 480 * 4];
static __thread int has_color = 0;
static void save_color(void) {
  if (!enabled)
    return;
  GLint pack = 0;
  GLFN(glGetIntegerv)(GL_PIXEL_PACK_BUFFER_BINDING, &pack);
  if (pack)
    return;
  GLFN(glReadPixels)(0, 0, 640, 480, GL_RGBA, GL_UNSIGNED_BYTE, colors);
  has_color = 1;
}
static void on_image(GLenum target, GLint level, GLint internal, GLsizei w,
                     GLsizei h, GLint border, GLenum fmt, GLenum type,
                     const void *pixels) {
  if (enabled && has_color && target == GL_TEXTURE_2D && internal == GL_RGBA8 &&
      w == 640 && h == 480 && level == 0) {
    GLFN(glTexImage2D)
    (target, level, internal, w, h, border, GL_RGBA, GL_UNSIGNED_BYTE, colors);
  } else {
    GLFN(glTexImage2D)
    (target, level, internal, w, h, border, fmt, type, pixels);
  }
}

#include <X11/Xlib.h>
#include <X11/Xutil.h>
static __thread Display *out;
static __thread Window win;
static __thread XImage *image;
// Copy actual completed pixels to a separate X11 window. Convert OpenGL's
// bottom-left RGBA layout into X11's top-left packed RGB layout.
static void present(void) {
  if (!has_color || !draws)
    return;
  if (!out) {
    out = XOpenDisplay(NULL);
    if (!out)
      return;
    int s = DefaultScreen(out);
    win = XCreateSimpleWindow(out, RootWindow(out, s), 192, 144, 640, 480, 0, 0,
                              0);
    XStoreName(out, win, "NV2A guest display");
    XMapRaised(out, win);
    image =
        XCreateImage(out, DefaultVisual(out, s), DefaultDepth(out, s), ZPixmap,
                     0, calloc(640 * 480, 4), 640, 480, 32, 640 * 4);
  }
  if (!image || !image->data || image->bits_per_pixel != 32)
    return;
  unsigned nonblack = 0;
  for (unsigned y = 0; y < 480; y++) {
    unsigned *dst = (unsigned *)(image->data + y * 640 * 4);
    const unsigned char *p = colors + 640 * 4 * (479 - y);
    for (unsigned x = 0; x < 640; x++, p += 4) {
      unsigned rgb = (p[0] << 16) | (p[1] << 8) | p[2];
      dst[x] = rgb;
      nonblack += rgb != 0;
    }
  }
  XPutImage(out, win, DefaultGC(out, DefaultScreen(out)), image, 0, 0, 0, 0,
            640, 480);
  XFlush(out);
  fprintf(stderr, "SCANOUT %d %d %u\n", clears, draws, nonblack);
}

static void on_clear(GLbitfield mask) {
  if (mask & GL_COLOR_BUFFER_BIT) {
    if (guest < 0)
      guest = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    unsigned tag = 0;
    enabled =
        guest >= 0 && pread(guest, &tag, 4, 0x320d0) == 4 && tag == 0xa1e58955;
    if (enabled) {
      present();
      has_color = 0;
      clears++;
      draws = 0;
      cursor = 0;
    }
  }
  GLFN(glClear)(mask);
}
static void after_draw(void) {
  restore_pass();
  save_color();
  if (enabled) {
    draws++;
  }
}
static void on_arrays(GLenum mode, GLint first, GLsizei count) {
  draw_begin();
  choose_pass();
  GLFN(glDrawArrays)(mode, first, count);
  after_draw();
}
static void on_multi(GLenum mode, const GLint *first, const GLsizei *count,
                     GLsizei n) {
  draw_begin();
  choose_pass();
  GLFN(glMultiDrawArrays)(mode, first, count, n);
  after_draw();
}
static void on_range(GLenum mode, GLuint start, GLuint end, GLsizei count,
                     GLenum type, const void *ptr) {
  draw_begin();
  choose_pass();
  GLFN(glDrawRangeElements)(mode, start, end, count, type, ptr);
  after_draw();
}
__eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *sym) {
  if (!strcmp(sym, "glClear"))
    return (void *)on_clear;
  if (!strcmp(sym, "glDrawArrays"))
    return (void *)on_arrays;
  if (!strcmp(sym, "glMultiDrawArrays"))
    return (void *)on_multi;
  if (!strcmp(sym, "glDrawRangeElements"))
    return (void *)on_range;
  if (!strcmp(sym, "glTexImage2D"))
    return (void *)on_image;
  return get_api(sym);
}
