#ifndef HOLO_SET_H
#define HOLO_SET_H

/*
 * holo-set: chunk/block container for `.holoset` repositories and volume
 * sets (ADR-0015, ADR-0017, docs/volume-set-v1.md).
 *
 * A chunk is NOT a ZIP. Layout:
 *
 *   magic "HOLOCHN1"         8 bytes
 *   header_len                u32 little-endian
 *   header                    UTF-8 JSON, header_len bytes
 *   payload                   entries concatenated; see below
 *
 * Block versions / codecs
 * -----------------------
 *   v1 (legacy, read-only): no `codec`, no `plain_bytes`; implicit codec 0
 *       (stored). Entry `offset` and `length` are both logical and physical.
 *   v2, codec 0 (stored): entry `offset` (logical) == physical offset,
 *       `plain_bytes` == `length`.
 *   v2, codec 1 (zstd): each entry is an independent zstd frame. Entry
 *       `offset` is the logical (decompressed) offset, `plain_bytes` is the
 *       decompressed length, `length` is the on-disk compressed length. The
 *       physical offset is the prefix sum of `length` over earlier entries;
 *       it is internal and never exposed. The whole block uses one codec.
 *
 * `sha256` is always the digest of the DIGESTED (plaintext) bytes. The hash
 * of the physical chunk file is stored outside, in the manifest `chunks[]`
 * entry, so a corruption of the stored bytes is distinguishable from a
 * content mismatch.
 *
 * `offset` is always a LOGICAL (decompressed) offset. With v2 the entries are
 * contiguous: entry[i].offset is the sum of plain_bytes of entries before it;
 * the physical payload is exactly the sum of `length` bytes. Unknown versions
 * and unknown codecs are rejected, never guessed. Every length is checked
 * against the on-disk payload size and against the hard plain/encoded limits
 * BEFORE any decompression or allocation.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLO_CHUNK_MAGIC_BYTES 8
#define HOLO_CHUNK_MAX_HEADER (16u * 1024u * 1024u)
#define HOLO_CHUNK_VERSION_V1 1
#define HOLO_CHUNK_VERSION_V2 2
#define HOLO_CHUNK_CODEC_NONE 0
#define HOLO_CHUNK_CODEC_ZSTD 1
#define HOLO_CHUNK_CODEC_UNKNOWN (-1)

/* Hard bounds checked before decompression. They are deliberately far above
 * any block the writers produce (default block limit is 1 MiB). */
#define HOLO_CHUNK_MAX_ENTRIES 65536u
#define HOLO_CHUNK_MAX_ENTRY_PLAIN (64ULL * 1024ULL * 1024ULL)
#define HOLO_CHUNK_MAX_ENTRY_ENCODED (64ULL * 1024ULL * 1024ULL)
#define HOLO_CHUNK_MAX_PLAIN (128ULL * 1024ULL * 1024ULL)
#define HOLO_CHUNK_MAX_ENCODED (128ULL * 1024ULL * 1024ULL)
#define HOLO_CHUNK_MAX_ENTRIES_WALK 1000000u

typedef struct HoloChunkEntry {
    const char *path; /* relative, '/'-separated, no '..' */
    const uint8_t *data;
    size_t len;
} HoloChunkEntry;

/* Metadata of one parsed chunk header. */
typedef struct HoloChunkMeta {
    int version;                  /* 1 or 2 */
    int codec;                    /* 0 or 1 (v1 is always 0) */
    size_t entry_count;
    uint64_t payload_bytes;       /* physical bytes after the header */
    uint64_t logical_bytes;       /* sum of plain_bytes */
    uint64_t encoded_bytes;       /* sum of stored entry lengths */
} HoloChunkMeta;

/*
 * Writes one v2 chunk containing every entry in order, codec 0 (stored).
 * Rejects unsafe paths, duplicate paths, oversized headers and payloads, and
 * short writes. This is the legacy entry point: it always writes codec 0 so
 * existing readers (`holoset-cat`, `holoset-verify`) can read the result.
 */
int holo_chunk_write(const char *chunk_path, const HoloChunkEntry *entries,
                     size_t count, char *error, size_t error_len);

/*
 * Writes one v2 chunk with an explicit block codec: 0 = stored, 1 = zstd
 * (each entry an independent zstd frame, level 3). Anything else is rejected.
 * A failed write removes the partial file. `holo_chunk_write` is codec 0.
 */
int holo_chunk_write_ex(const char *chunk_path, const HoloChunkEntry *entries,
                        size_t count, int codec, char *error, size_t error_len);

/* Number of entries in a chunk (v1 or v2, any supported codec). */
int holo_chunk_count(const char *chunk_path, size_t *count, char *error,
                     size_t error_len);

/* Parses and validates the header without decompressing the payload. */
int holo_chunk_meta(const char *chunk_path, HoloChunkMeta *meta, char *error,
                    size_t error_len);

/*
 * Reads one entry into a malloc'd buffer. The stored block is first checked
 * (version, codec, bounds), then decompressed, then the plaintext SHA-256 is
 * compared with the header. Missing entries and bounds violations are errors
 * (never partial reads).
 */
int holo_chunk_read_entry(const char *chunk_path, const char *name,
                          uint8_t **data, size_t *len, char *error,
                          size_t error_len);

/*
 * Reads a byte range of the LOGICAL payload by offset (the path used by
 * holoset manifests, volume sets and the host read_at service). For codec 1
 * only the entries overlapping the range are decompressed and verified. Bounds
 * are checked against the logical payload size; short ranges are errors, never
 * clamped. An empty range (len == 0) at offset == logical_bytes is legal and
 * returns a 1-byte allocated buffer with *out_len == 0.
 */
int holo_chunk_read_at(const char *chunk_path, size_t offset, size_t len,
                       uint8_t **data, size_t *out_len, char *error,
                       size_t error_len);

/*
 * Recomputes every entry hash over the DIGESTED plaintext and compares with
 * the header. For codec 1 every entry is decompressed with the bounded length
 * first. The physical file digest is a separate check done by the manifest
 * consumer (chunks[].sha256).
 */
int holo_chunk_verify(const char *chunk_path, char *error, size_t error_len);

/*
 * One-shot zstd wrappers (ADR-0017 / next-12 section 5). Capacity checked:
 * compression fails if the result does not fit in `dst_cap`; decompression
 * fails if the decoded size does not fit in `dst_cap`, after checking bounds.
 */
int holo_zstd_compress(const uint8_t *src, size_t src_len, uint8_t *dst,
                       size_t dst_cap, size_t *out_len, char *error,
                       size_t error_len);
int holo_zstd_decompress(const uint8_t *src, size_t src_len, uint8_t *dst,
                         size_t dst_cap, size_t *out_len, char *error,
                         size_t error_len);
size_t holo_zstd_compress_bound(size_t src_len);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_SET_H */
