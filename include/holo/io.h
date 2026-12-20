#ifndef HOLO_IO_H
#define HOLO_IO_H

/*
 * UTF-8 aware stdio opening.
 *
 * Windows' fopen interprets the path in the ANSI code page, so any non-ASCII
 * name (e.g. "古菜谱.csv") fails even though the file exists. Every component
 * must open paths through holo_fopen so UTF-8 names work everywhere.
 *
 * POSIX: straight fopen.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opens `path` (UTF-8) with `mode`; NULL on failure, like fopen. */
FILE *holo_fopen(const char *path, const char *mode);

/* Removes `path` (UTF-8); 0 on success, -1 on failure (unlike fopen). */
int holo_remove(const char *path);

/*
 * Atomically replaces `to` with `from` (UTF-8). On Windows this is
 * MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH); on POSIX it
 * is rename(). The destination name is never absent: a concurrent reader sees
 * either the old file or the new one, never "no file".
 *
 * Same semantics as holotheca-platform's holo_file_replace_atomic. The primitive
 * lives here because this is the lowest layer and can be built standalone;
 * pushing it down avoids making the base library depend on the platform
 * library (plan task P0-3).
 */
int holo_file_replace_atomic(const char *from, const char *to, char *error,
                      size_t error_len);

/* Removes `path` and anything below it (UTF-8); 0 when it is gone afterwards. */
int holo_remove_tree_all(const char *path);

/* 1 when `path` is a directory with no entries, 0 when it has entries, -1 when
 * it does not exist or cannot be read. */
int holo_dir_is_empty(const char *path);

/*
 * Existence without opening the file: 1 when `path` exists, 0 when it is
 * definitely absent, -1 when that cannot be decided (sharing or access
 * conflict, invalid path). GC protection decisions use this instead of
 * holo_fopen: an open failure must never read as "absent".
 */
int holo_path_state(const char *path);
#ifdef __cplusplus
}
#endif

#endif /* HOLO_IO_H */
