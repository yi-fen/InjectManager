#ifndef INJECT_MANAGER_ARCHIVE_BRIDGE_H
#define INJECT_MANAGER_ARCHIVE_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
void im_decompress_free(void *buffer);
int im_deb_decompress(const uint8_t *input, size_t input_size, int format, size_t output_limit, uint8_t **output, size_t *output_size);
int im_inflate_raw(const uint8_t *input, size_t input_size, size_t output_limit, uint8_t **output, size_t *output_size);
uint32_t im_crc32(const uint8_t *input, size_t input_size);
int im_read_regular_file_nofollow(const char *path, size_t maximum_size, uint8_t **output, size_t *output_size);
int im_safe_write_entry(const char *root, const char *relative_path, const uint8_t *data, size_t size, unsigned int mode, int is_directory);
int im_copy_regular_file_nofollow(const char *source, const char *destination, size_t maximum_size);
int im_copy_regular_file_beneath(const char *source_root, const char *relative_path, const char *destination, size_t maximum_size);
int im_open_directory_nofollow(const char *path);
void im_close_descriptor(int descriptor);
int im_copy_regular_file_at(int root_descriptor, const char *relative_path, const char *destination, size_t maximum_size);
/* Bounded zlib/gzip decompression used by Mach-O chained-fixup symbol pools. */
int fk_decompress(const uint8_t *input, size_t input_size, int format,
                  size_t output_limit, uint8_t **output, size_t *output_size);
void fk_decompress_free(void *buffer);
/* Verify an OpenPGP signed file with gpgv and a repository-scoped keyring.
 * signed_path is NULL for an inline clear-signed document. Returns 0 only on valid signature. */
int im_verify_openpgp_signature(const char *gpgv_path, const char *keyring_path,
                                const char *homedir_path, const char *signature_path,
                                const char *signed_path);
int im_verify_openpgp_signature_fingerprint(const char *gpgv_path, const char *keyring_path,
                                const char *homedir_path, const char *signature_path,
                                const char *signed_path, char *fingerprint, size_t fingerprint_capacity);
#endif
