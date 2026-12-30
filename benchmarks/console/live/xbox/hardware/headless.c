// Included before eglGetProcAddress in the pinned NV2A display adapter.
// Xvfb handles input and presentation. EGL_EXT_platform_device owns the GL
// context. A pbuffer backs each Wine window. This fixture presents the
// completed 640x480 offscreen NV2A attachment, never the pbuffer itself.
#include <EGL/eglext.h>
#include <pthread.h>

static pthread_once_t device_once = PTHREAD_ONCE_INIT;
static EGLDisplay gpu_display;
static EGLint visual_id;

static void select_device(void)
{
    PFNEGLQUERYDEVICESEXTPROC enumerate = (void *)get_api("eglQueryDevicesEXT");
    PFNEGLQUERYDEVICESTRINGEXTPROC query = (void *)get_api("eglQueryDeviceStringEXT");
    PFNEGLGETPLATFORMDISPLAYEXTPROC platform = (void *)get_api("eglGetPlatformDisplayEXT");
    EGLDeviceEXT devices[32];
    EGLint count = 0;

    if (!enumerate || !query || !platform || !enumerate(32, devices, &count))
        return;
    for (int i = 0; i < count; ++i) {
        const char *extensions = query(devices[i], EGL_EXTENSIONS);
        if (!extensions || !strstr(extensions, "EGL_NV_device_cuda"))
            continue;
        gpu_display = platform(EGL_PLATFORM_DEVICE_EXT, devices[i], NULL);
        if (gpu_display != EGL_NO_DISPLAY) {
            fprintf(stderr, "NV2A EGL device %d selected\n", i);
            break;
        }
    }
}

static EGLDisplay headless_platform(EGLenum type, void *native, const EGLAttrib *attrs)
{
    if (type != EGL_PLATFORM_X11_KHR)
        return GLFN(eglGetPlatformDisplay)(type, native, attrs);
    if (!native || (attrs && *attrs != EGL_NONE))
        return EGL_NO_DISPLAY;
    pthread_once(&device_once, select_device);
    Display *x11 = (Display *)native;
    visual_id = XVisualIDFromVisual(DefaultVisual(x11, DefaultScreen(x11)));
    return gpu_display;
}

static EGLBoolean headless_config(EGLDisplay d, EGLConfig c, EGLint key, EGLint *val)
{
    EGLBoolean ok = GLFN(eglGetConfigAttrib)(d, c, key, val);
    if (ok && d == gpu_display && d != EGL_NO_DISPLAY) {
        if (key == EGL_NATIVE_VISUAL_ID)
            *val = visual_id;
        if (key == EGL_SURFACE_TYPE && (*val & EGL_PBUFFER_BIT))
            *val |= EGL_WINDOW_BIT;
    }
    return ok;
}

static EGLSurface headless_window(EGLDisplay d, EGLConfig c, EGLNativeWindowType win,
                                  const EGLint *attrs)
{
    if (!d || d != gpu_display)
        return GLFN(eglCreateWindowSurface)(d, c, win, attrs);
    EGLint dimensions[] = {EGL_WIDTH, 640, EGL_HEIGHT, 480, EGL_NONE};
    EGLSurface surface = GLFN(eglCreatePbufferSurface)(d, c, dimensions);
    if (!surface)
        fprintf(stderr, "NV2A pbuffer creation failed\n");
    return surface;
}
