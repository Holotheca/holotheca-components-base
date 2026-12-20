/* SPDX-License-Identifier: Apache-2.0 */
/* Private helpers shared by the holo-index codec, builder/merger and reader.
 * Not part of the public header; the binary contract lives in index.h and
 * repos/holotheca-spec/docs/index-v1.md. */
#ifndef HOLO_INDEX_INTERNAL_H
#define HOLO_INDEX_INTERNAL_H

#include "holo/index.h"

#include <stdint.h>
#include <stdio.h>

#define HOLO_IDX_MAGIC "HOLOIDX1"
#define HOLO_IDX_HEADER_BYTES 128u
#define HOLO_IDX_DICT_PAGE_ENTRIES 32u
#define HOLO_IDX_MAX_DICT_PAGES 65536u
#define HOLO_IDX_FINGERPRINT_BLOCK 8192u
#define HOLO_IDX_FINGERPRINT_CAP 65536u
#define HOLO_IDX_FINGERPRINT_SAMPLES 12u
#define HOLO_IDX_SMALL_SOURCE (2u * HOLO_IDX_FINGERPRINT_CAP)
#define HIDX_SLICE_MAX (512ULL * 1024ULL * 1024ULL)
#define HIDX_DIR_MAX (16ULL * 1024ULL * 1024ULL)
#define HIDX_PAGE_MAX (4ULL * 1024ULL * 1024ULL)
#define HIDX_MANIFEST_MAX (8ULL * 1024ULL * 1024ULL)

/* Shared stream decoder (index_reader.c): decodes `groups` (delta, freq) pairs
 * consuming exactly `len` bytes; checks document coverage and occurrence sum. */
int hidx_decode_groups(const uint8_t *buf, size_t len, uint32_t groups,
                       uint32_t doc_first, uint32_t doc_count, uint32_t *docs,
                       uint32_t *freqs, uint32_t *occ_out, char *reason,
                       size_t rlen);

/* Little-endian scalar helpers. */
static inline void hidx_put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
}
static inline uint16_t hidx_get_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static inline void hidx_put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}
static inline uint32_t hidx_get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}
static inline void hidx_put_u64(uint8_t *p, uint64_t v) {
    hidx_put_u32(p, (uint32_t)v);
    hidx_put_u32(p + 4, (uint32_t)(v >> 32));
}
static inline uint64_t hidx_get_u64(const uint8_t *p) {
    return (uint64_t)hidx_get_u32(p) | ((uint64_t)hidx_get_u32(p + 4) << 32);
}

/* LEB128 varint (7 bits per byte, low group first, minimal encoding on
 * write). put returns bytes written. get returns 1 on success; 0 on
 * truncation/overflow; advances *pos only on success. */
size_t hidx_put_varint(uint8_t *out, uint64_t value);
int hidx_get_varint(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out);
size_t hidx_varint_size(uint64_t value);

/* Bytewise key order used by dictionaries: memcmp up to the shorter length,
 * then shorter first (equivalent to comparing NUL-terminated byte strings). */
int hidx_key_cmp(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen);

/* ---- platform file helpers (UTF-8 paths) -------------------------------- */
int hidx_is_dir(const char *path);
int hidx_is_file(const char *path);
int hidx_make_dir(const char *path); /* 0 when created or already a directory */
int hidx_make_dir_tree(const char *path);
int hidx_rename_dir(const char *from, const char *to); /* fails if `to` exists */
int hidx_remove_file(const char *path);
int hidx_remove_tree(const char *path);
int hidx_file_stat(const char *path, uint64_t *size, uint64_t *mtime_ns);
int hidx_abs_path(const char *path, char *out, size_t out_len);
int hidx_path_join(char *out, size_t out_len, const char *a, const char *b);
int hidx_file_size(FILE *file, uint64_t *out);
int hidx_file_seek(FILE *file, uint64_t offset);
int hidx_read_at(FILE *file, uint64_t offset, void *buf, size_t len);
int hidx_write_file(const char *path, const void *data, size_t len);
int hidx_read_file(const char *path, uint8_t **out, size_t *out_len,
                   size_t max_len);
int hidx_sha256_file(const char *path, char out[65]);
int hidx_sha256_range(FILE *file, uint64_t offset, size_t len, uint8_t out[32]);
/* The fast source fingerprint (head/tail + interior samples); see spec. */
int hidx_source_fingerprint(const char *path, uint64_t size, char out[65]);

int hidx_now_utc(char out[32]);
double hidx_monotonic_seconds(void);

/* Recursive directory size, used for temp-peak accounting. */
int hidx_tree_bytes(const char *path, uint64_t *out);

/* ---- cross-unit internals ------------------------------------------------ */
/* index_merge.c: resolve a registry entry (name NULL -> active). Returns
 * OK and fills binding + relative instance dir ("g-0001"); NO_INDEX when the
 * registry or entry is absent; UNSUPPORTED/CORRUPT for a broken registry. */
int hidx_registry_lookup(const char *store_dir, const char *mount,
                         HoloIndexBinding *binding, char *dir, size_t dir_len,
                         HoloIndexStatus *status, char *reason,
                         size_t reason_len);

/* index_reader.c: validate a self-contained instance directory against a
 * store's source. `deep` decodes every posting; `full_source` always hashes
 * nodes.jsonl (otherwise the freshness fast path is used). On OK fills
 * `binding` (name empty) and `info` (segments allocated: release with
 * hidx_info_reset). */
int hidx_validate_instance(const char *store_dir, const char *instance_dir,
                           int deep, int full_source, HoloIndexBinding *binding,
                           HoloIndexInfo *info, HoloIndexStatus *status,
                           char *reason, size_t reason_len);
void hidx_info_reset(HoloIndexInfo *info);

/* Plain dictionary entry of one segment, used by the merger (index_merge.c)
 * and deep verification. */
typedef struct HidxDictEntry {
    uint8_t key_len;
    char key[HOLO_INDEX_KEY_MAX + 1];
    uint32_t groups;
    uint32_t occ;
    uint32_t group_bytes;
    uint32_t offset_bytes;
    uint32_t pos_bytes;
    uint64_t slice_offset;
    uint64_t head_hash64;
    uint64_t slice_hash64;
} HidxDictEntry;

typedef struct HidxRawSeg {
    FILE *file;
    uint64_t file_bytes;
    uint64_t postings_offset;
    uint64_t postings_bytes;
    HidxDictEntry *entries;
    size_t count;
} HidxRawSeg;

/* Standalone validation/reader for a volume file (no manifest needed). */
int hidx_rawseg_open(const char *path, HidxRawSeg *seg, char *reason,
                     size_t reason_len);
void hidx_rawseg_close(HidxRawSeg *seg);
/* Reads one token slice and verifies both its head and full checksums. */
int hidx_rawseg_read_slice(HidxRawSeg *seg, const HidxDictEntry *entry,
                           uint8_t **buf, size_t *len, char *reason,
                           size_t reason_len);

#endif /* HOLO_INDEX_INTERNAL_H */
