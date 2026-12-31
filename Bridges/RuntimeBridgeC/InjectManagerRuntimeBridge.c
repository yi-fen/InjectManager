#include "InjectManagerRuntimeBridge.h"
#include <string.h>

#if defined(__APPLE__)
#include <dlfcn.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <mach-o/dyld.h>
#include <pthread.h>

enum { IM_CAP_LIBROOT_PREFIX = 1u << 0, IM_CAP_ROOT_HIDE_JBROOT = 1u << 1 };
static void *im_handles[16];
static size_t im_handle_count = 0;
static pthread_once_t im_load_once = PTHREAD_ONCE_INIT;

static int im_copy_absolute(const char *value, char *buffer, size_t capacity) {
    if (!value || !buffer || capacity == 0 || value[0] != '/') return 0;
    size_t length = strnlen(value, capacity);
    if (length >= capacity) return 0;
    memcpy(buffer, value, length); buffer[length] = '\0'; return 1;
}
static void im_try_dlopen(const char *path) {
    if (!path || path[0] != '/' || im_handle_count >= 16) return;
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (handle) im_handles[im_handle_count++] = handle;
}
static void im_load_from_adjacent_jbroot(void) {
    char executable[PATH_MAX]; uint32_t size = (uint32_t)sizeof(executable);
    if (_NSGetExecutablePath(executable, &size) != 0) return;
    char resolved[PATH_MAX]; if (!realpath(executable, resolved)) return;
    char *slash = strrchr(resolved, '/'); if (!slash) return; *slash = '\0';
    for (unsigned int depth = 0; depth < 10; depth++) {
        char link_path[PATH_MAX], target[PATH_MAX], candidate[PATH_MAX];
        if (snprintf(link_path, sizeof(link_path), "%s/.jbroot", resolved) > 0 && realpath(link_path, target)) {
            if (snprintf(candidate, sizeof(candidate), "%s/usr/lib/libroot.dylib", target) > 0) im_try_dlopen(candidate);
            if (snprintf(candidate, sizeof(candidate), "%s/usr/lib/libroothide.dylib", target) > 0) im_try_dlopen(candidate);
        }
        slash = strrchr(resolved, '/'); if (!slash || slash == resolved) break; *slash = '\0';
    }
}
static void im_load_once_fn(void) {
    im_load_from_adjacent_jbroot();
    im_try_dlopen("/var/jb/usr/lib/libroot.dylib");
    im_try_dlopen("/var/jb/usr/lib/libroothide.dylib");
    im_try_dlopen("/usr/lib/libroot.dylib");
    im_try_dlopen("/usr/lib/libroothide.dylib");
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *image = _dyld_get_image_name(i);
        if (image && (strstr(image, "/libroot.dylib") || strstr(image, "/libroothide.dylib"))) im_try_dlopen(image);
    }
}
static void *im_symbol(const char *name) {
    pthread_once(&im_load_once, im_load_once_fn);
    void *symbol = dlsym(RTLD_DEFAULT, name); if (symbol) return symbol;
    for (size_t i = 0; i < im_handle_count; i++) { symbol = dlsym(im_handles[i], name); if (symbol) return symbol; }
    return NULL;
}
int im_runtime_copy_libroot_jbroot_prefix(char *buffer, size_t capacity) {
    typedef const char *(*fn_t)(void); fn_t fn = (fn_t)im_symbol("libroot_get_jbroot_prefix");
    return fn ? im_copy_absolute(fn(), buffer, capacity) : 0;
}
int im_runtime_copy_roothide_jbroot_root(char *buffer, size_t capacity) {
    typedef const char *(*fn_t)(const char *); fn_t fn = (fn_t)im_symbol("jbroot");
    if (!fn) return 0; const char *value = fn("/");
    return value && strcmp(value, "/") != 0 ? im_copy_absolute(value, buffer, capacity) : 0;
}
int im_runtime_copy_roothide_jbroot_path(const char *path, char *buffer, size_t capacity) {
    typedef const char *(*fn_t)(const char *); fn_t fn = (fn_t)im_symbol("jbroot");
    return path && fn ? im_copy_absolute(fn(path), buffer, capacity) : 0;
}
uint32_t im_runtime_capabilities(void) {
    uint32_t flags = 0;
    if (im_symbol("libroot_get_jbroot_prefix")) flags |= IM_CAP_LIBROOT_PREFIX;
    if (im_symbol("jbroot")) flags |= IM_CAP_ROOT_HIDE_JBROOT;
    return flags;
}
#else
int im_runtime_copy_libroot_jbroot_prefix(char *buffer, size_t capacity) { (void)buffer; (void)capacity; return 0; }
int im_runtime_copy_roothide_jbroot_root(char *buffer, size_t capacity) { (void)buffer; (void)capacity; return 0; }
int im_runtime_copy_roothide_jbroot_path(const char *path, char *buffer, size_t capacity) { (void)path; (void)buffer; (void)capacity; return 0; }
uint32_t im_runtime_capabilities(void) { return 0; }
#endif
