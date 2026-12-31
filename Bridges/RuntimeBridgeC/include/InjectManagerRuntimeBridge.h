#ifndef INJECT_MANAGER_RUNTIME_BRIDGE_H
#define INJECT_MANAGER_RUNTIME_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
int im_runtime_copy_libroot_jbroot_prefix(char *buffer, size_t capacity);
int im_runtime_copy_roothide_jbroot_root(char *buffer, size_t capacity);
int im_runtime_copy_roothide_jbroot_path(const char *path, char *buffer, size_t capacity);
uint32_t im_runtime_capabilities(void);
#ifdef __cplusplus
}
#endif
#endif
