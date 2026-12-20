#ifndef HOLO_ZIP_H
#define HOLO_ZIP_H

/*
 * holo-zip: minimal ZIP writer/reader, store mode only.
 *
 * Packed units use store mode because a `.holo` is a container, not a
 * compression format; deterministic bytes matter more than size. Reading
 * rejects deflated entries with an explicit message instead of guessing.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct HoloZipEntry {
    const char *name; /* forward slashes, relative */
    const void *data;
    size_t size;
} HoloZipEntry;

/* Writes a store-mode ZIP containing `count` entries. Returns 0 on success. */
int holo_zip_write(const char *path, const HoloZipEntry *entries, size_t count,
                   char *error, size_t error_len);

/*
 * Same as holo_zip_write, but `force_zip64` emits ZIP64 records even for small
 * archives. Production callers pass 0; tests use 1 to exercise the ZIP64 path.
 */
int holo_zip_write_ex(const char *path, const HoloZipEntry *entries,
                      size_t count, int force_zip64, char *error,
                      size_t error_len);

/*
 * Extracts a store-mode ZIP into dest_dir, creating subdirectories.
 * Entry names are rejected if absolute or containing "..".
 * Handles both ZIP32 and ZIP64 end records.
 */
int holo_zip_extract(const char *path, const char *dest_dir, char *error,
                     size_t error_len);

/*
 * Same as holo_zip_extract, but also returns the extracted entry names (in
 * archive order). The caller frees the list with holo_zip_free_names.
 */
int holo_zip_extract_list(const char *path, const char *dest_dir,
                          char ***out_names, size_t *out_count, char *error,
                          size_t error_len);

void holo_zip_free_names(char **names, size_t count);

/* List entry names without extracting anything. */
int holo_zip_list_names(const char *path, char ***out_names, size_t *out_count,
                        char *error, size_t error_len);

uint32_t holo_crc32(const void *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_ZIP_H */
