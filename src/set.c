/* SPDX-License-Identifier: Apache-2.0 */
/* holo-set: chunk container (HOLOCHN1 + JSON header + payload).
 *
 * Block v2 supports codec 0 (stored) and codec 1 (zstd, one independent frame
 * per entry). See include/holo/set.h and docs/volume-set-v1.md for the exact
 * layout, bounds and the reader compatibility matrix. */
#include "holo/set.h"
#include "holo/io.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "holo/json.h"
#include "holo/sha256.h"
#include <zstd.h>

static const char CHUNK_MAGIC[HOLO_CHUNK_MAGIC_BYTES] = {
    'H', 'O', 'L', 'O', 'C', 'H', 'N', '1',
};

static void set_error(char *error, size_t error_len, const char *fmt, ...) {
    if (error == NULL || error_len == 0) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    vsnprintf(error, error_len, fmt, args);
    va_end(args);
}

static int safe_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return 0;
    }
    if (name[0] == '/' || strstr(name, "..") != NULL ||
        strchr(name, '\\') != NULL || strchr(name, ':') != NULL) {
        return 0;
    }
    return 1;
}

static void put_u32le(unsigned char *out, uint32_t value) {
    out[0] = (unsigned char)(value & 0xFF);
    out[1] = (unsigned char)((value >> 8) & 0xFF);
    out[2] = (unsigned char)((value >> 16) & 0xFF);
    out[3] = (unsigned char)((value >> 24) & 0xFF);
}

static uint32_t get_u32le(const unsigned char *in) {
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) | ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

/* Minimal JSON string escaping for paths: quotes, backslash, control chars. */
static int append_escaped(char *out, size_t capacity, size_t *used,
                          const char *text) {
    for (const char *p = text; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        const char *escape = NULL;
        char buffer[8];
        if (c == '"' || c == '\\') {
            buffer[0] = '\\';
            buffer[1] = (char)c;
            buffer[2] = '\0';
            escape = buffer;
        } else if (c < 0x20) {
            snprintf(buffer, sizeof(buffer), "\\u%04x", c);
            escape = buffer;
        }
        if (escape != NULL) {
            size_t n = strlen(escape);
            if (*used + n >= capacity) {
                return -1;
            }
            memcpy(out + *used, escape, n);
            *used += n;
        } else {
            if (*used + 1 >= capacity) {
                return -1;
            }
            out[(*used)++] = (char)c;
        }
    }
    return 0;
}

/* snprintf helper that fails on truncation instead of mis-reporting length. */
static int header_add(char *buffer, size_t capacity, size_t *used,
                      const char *fmt, ...) {
    if (*used >= capacity) {
        return -1;
    }
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(buffer + *used, capacity - *used, fmt, args);
    va_end(args);
    if (n < 0 || (size_t)n >= capacity - *used) {
        return -1;
    }
    *used += (size_t)n;
    return 0;
}

/* ---- one-shot zstd wrappers (ADR-0017 / next-12 section 5) -------------- */

size_t holo_zstd_compress_bound(size_t src_len) {
    return ZSTD_compressBound(src_len);
}

int holo_zstd_compress(const uint8_t *src, size_t src_len, uint8_t *dst,
                       size_t dst_cap, size_t *out_len, char *error,
                       size_t error_len) {
    if (out_len == NULL || (src == NULL && src_len > 0) ||
        (dst == NULL && dst_cap > 0)) {
        set_error(error, error_len, "invalid zstd compress arguments");
        return -1;
    }
    if (src_len > HOLO_CHUNK_MAX_ENTRY_PLAIN) {
        set_error(error, error_len, "zstd source is too large (%lu bytes)",
                  (unsigned long)src_len);
        return -1;
    }
    size_t bound = ZSTD_compressBound(src_len);
    if (dst_cap < bound) {
        set_error(error, error_len,
                  "zstd destination is too small (%lu < bound %lu)",
                  (unsigned long)dst_cap, (unsigned long)bound);
        return -1;
    }
    size_t written = ZSTD_compress(dst, dst_cap, src == NULL ? "" : (const void *)src,
                                   src_len, 3);
    if (ZSTD_isError(written)) {
        set_error(error, error_len, "zstd compress failed: %s",
                  ZSTD_getErrorName(written));
        return -1;
    }
    *out_len = written;
    return 0;
}

int holo_zstd_decompress(const uint8_t *src, size_t src_len, uint8_t *dst,
                         size_t dst_cap, size_t *out_len, char *error,
                         size_t error_len) {
    if (out_len == NULL || (src == NULL && src_len > 0) ||
        (dst == NULL && dst_cap > 0)) {
        set_error(error, error_len, "invalid zstd decompress arguments");
        return -1;
    }
    if (src_len > HOLO_CHUNK_MAX_ENTRY_ENCODED || dst_cap > HOLO_CHUNK_MAX_ENTRY_PLAIN) {
        set_error(error, error_len, "zstd input or capacity is out of bounds");
        return -1;
    }
    size_t got = ZSTD_decompress(dst, dst_cap, src == NULL ? "" : (const void *)src,
                                 src_len);
    if (ZSTD_isError(got)) {
        set_error(error, error_len, "zstd decompress failed: %s",
                  ZSTD_getErrorName(got));
        return -1;
    }
    *out_len = got;
    return 0;
}

/* ---- writing ------------------------------------------------------------ */

static int compress_entries(const HoloChunkEntry *entries, size_t count,
                            int codec, uint8_t ***encoded_out,
                            size_t **encoded_len_out, char *error,
                            size_t error_len) {
    uint8_t **encoded = (uint8_t **)calloc(count == 0 ? 1 : count, sizeof(uint8_t *));
    size_t *encoded_len = (size_t *)calloc(count == 0 ? 1 : count, sizeof(size_t));
    if (encoded == NULL || encoded_len == NULL) {
        free(encoded);
        free(encoded_len);
        set_error(error, error_len, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        if (entries[i].len == 0) {
            encoded_len[i] = 0;
            continue;
        }
        if ((uint64_t)entries[i].len > HOLO_CHUNK_MAX_ENTRY_PLAIN) {
            set_error(error, error_len, "entry %s is too large", entries[i].path);
            goto fail;
        }
        if (codec == HOLO_CHUNK_CODEC_NONE) {
            uint8_t *copy = (uint8_t *)malloc(entries[i].len);
            if (copy == NULL) {
                set_error(error, error_len, "out of memory");
                goto fail;
            }
            memcpy(copy, entries[i].data, entries[i].len);
            encoded[i] = copy;
            encoded_len[i] = entries[i].len;
        } else {
            size_t bound = ZSTD_compressBound(entries[i].len);
            uint8_t *packed = (uint8_t *)malloc(bound == 0 ? 1 : bound);
            if (packed == NULL) {
                set_error(error, error_len, "out of memory");
                goto fail;
            }
            size_t written = 0;
            char zerror[256];
            if (holo_zstd_compress(entries[i].data, entries[i].len, packed, bound,
                                   &written, zerror, sizeof(zerror)) != 0) {
                free(packed);
                set_error(error, error_len, "entry %s: %s", entries[i].path, zerror);
                goto fail;
            }
            if (written > HOLO_CHUNK_MAX_ENTRY_ENCODED) {
                free(packed);
                set_error(error, error_len, "entry %s compresses beyond the bound",
                          entries[i].path);
                goto fail;
            }
            encoded[i] = packed;
            encoded_len[i] = written;
        }
    }
    *encoded_out = encoded;
    *encoded_len_out = encoded_len;
    return 0;
fail:
    for (size_t i = 0; i < count; i++) {
        free(encoded[i]);
    }
    free(encoded);
    free(encoded_len);
    return -1;
}

static void free_compressed(uint8_t **encoded, size_t count) {
    if (encoded == NULL) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        free(encoded[i]);
    }
    free(encoded);
}

int holo_chunk_write_ex(const char *chunk_path, const HoloChunkEntry *entries,
                        size_t count, int codec, char *error, size_t error_len) {
    if (chunk_path == NULL || (entries == NULL && count != 0)) {
        set_error(error, error_len, "invalid chunk arguments");
        return -1;
    }
    if (codec != HOLO_CHUNK_CODEC_NONE && codec != HOLO_CHUNK_CODEC_ZSTD) {
        set_error(error, error_len, "block codec %d is not supported", codec);
        return -1;
    }
    if (count > HOLO_CHUNK_MAX_ENTRIES) {
        set_error(error, error_len, "too many chunk entries (%lu)",
                  (unsigned long)count);
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        if (!safe_name(entries[i].path)) {
            set_error(error, error_len, "unsafe entry path: %s",
                      entries[i].path == NULL ? "(null)" : entries[i].path);
            return -1;
        }
        if (entries[i].len > 0 && entries[i].data == NULL) {
            set_error(error, error_len, "entry %s has no data", entries[i].path);
            return -1;
        }
        if ((uint64_t)entries[i].len > HOLO_CHUNK_MAX_ENTRY_PLAIN) {
            set_error(error, error_len, "entry %s is too large", entries[i].path);
            return -1;
        }
        for (size_t j = 0; j < i; j++) {
            if (strcmp(entries[i].path, entries[j].path) == 0) {
                set_error(error, error_len, "duplicate entry path: %s",
                          entries[i].path);
                return -1;
            }
        }
    }

    uint8_t **encoded = NULL;
    size_t *encoded_len = NULL;
    if (compress_entries(entries, count, codec, &encoded, &encoded_len, error,
                         error_len) != 0) {
        return -1;
    }

    char *header = (char *)malloc(HOLO_CHUNK_MAX_HEADER);
    if (header == NULL) {
        free_compressed(encoded, count);
        free(encoded_len);
        set_error(error, error_len, "out of memory");
        return -1;
    }
    size_t used = 0;
    uint64_t plain_offset = 0;
    uint64_t encoded_total = 0;
    int ok_header = header_add(header, HOLO_CHUNK_MAX_HEADER, &used,
                               "{\"version\":%d,\"codec\":%d,\"entries\":[",
                               HOLO_CHUNK_VERSION_V2, codec) == 0;
    for (size_t i = 0; ok_header && i < count; i++) {
        char digest[65];
        holo_sha256_hex(entries[i].data, entries[i].len, digest);
        if (i > 0 && header_add(header, HOLO_CHUNK_MAX_HEADER, &used, ",") != 0) {
            ok_header = 0;
            break;
        }
        if (header_add(header, HOLO_CHUNK_MAX_HEADER, &used, "{\"path\":\"") != 0 ||
            append_escaped(header, HOLO_CHUNK_MAX_HEADER, &used,
                           entries[i].path) != 0 ||
            header_add(header, HOLO_CHUNK_MAX_HEADER, &used,
                       "\",\"offset\":%llu,\"length\":%llu,\"plain_bytes\":%llu,"
                       "\"sha256\":\"%s\"}",
                       (unsigned long long)plain_offset,
                       (unsigned long long)encoded_len[i],
                       (unsigned long long)entries[i].len, digest) != 0) {
            ok_header = 0;
            break;
        }
        plain_offset += (uint64_t)entries[i].len;
        encoded_total += (uint64_t)encoded_len[i];
    }
    if (ok_header && header_add(header, HOLO_CHUNK_MAX_HEADER, &used, "]}") != 0) {
        ok_header = 0;
    }
    if (!ok_header || encoded_total > 0xFFFFFFFFULL || plain_offset > 0xFFFFFFFFULL ||
        used > 0xFFFFFFFFULL) {
        free(header);
        free_compressed(encoded, count);
        free(encoded_len);
        set_error(error, error_len, "chunk is too large");
        return -1;
    }

    FILE *file = holo_fopen(chunk_path, "wb");
    if (file == NULL) {
        free(header);
        free_compressed(encoded, count);
        free(encoded_len);
        set_error(error, error_len, "cannot open %s", chunk_path);
        return -1;
    }
    unsigned char length_bytes[4];
    put_u32le(length_bytes, (uint32_t)used);
    int ok = fwrite(CHUNK_MAGIC, 1, HOLO_CHUNK_MAGIC_BYTES, file) ==
                 HOLO_CHUNK_MAGIC_BYTES &&
             fwrite(length_bytes, 1, 4, file) == 4 &&
             fwrite(header, 1, used, file) == used;
    for (size_t i = 0; ok && i < count; i++) {
        if (encoded_len[i] > 0 &&
            fwrite(encoded[i], 1, encoded_len[i], file) != encoded_len[i]) {
            ok = 0;
        }
    }
    if (fclose(file) != 0) {
        ok = 0;
    }
    free(header);
    free_compressed(encoded, count);
    free(encoded_len);
    if (!ok) {
        holo_remove(chunk_path);
        set_error(error, error_len, "cannot write %s", chunk_path);
        return -1;
    }
    return 0;
}

int holo_chunk_write(const char *chunk_path, const HoloChunkEntry *entries,
                     size_t count, char *error, size_t error_len) {
    return holo_chunk_write_ex(chunk_path, entries, count, HOLO_CHUNK_CODEC_NONE,
                               error, error_len);
}

/* ---- header parsing ------------------------------------------------------ */

typedef struct ChunkEntryInfo {
    char *path;
    char sha256[65];
    uint64_t offset;      /* logical offset */
    uint64_t length;      /* encoded length */
    uint64_t plain_bytes; /* decoded length */
    uint64_t encoded_offset; /* internal physical offset (v2: prefix of lengths) */
} ChunkEntryInfo;

typedef struct ChunkInfo {
    int version;
    int codec;
    size_t count;
    ChunkEntryInfo *entries;
    uint64_t payload_start;
    uint64_t physical_bytes;
    uint64_t logical_bytes;
    int contiguous; /* v1 legacy chunks may have gaps */
} ChunkInfo;

static void chunk_info_free(ChunkInfo *info) {
    if (info == NULL) {
        return;
    }
    for (size_t i = 0; i < info->count; i++) {
        free(info->entries[i].path);
    }
    free(info->entries);
    memset(info, 0, sizeof(*info));
}

static int is_hex64(const char *text) {
    if (text == NULL || strlen(text) != 64) {
        return 0;
    }
    for (size_t i = 0; i < 64; i++) {
        char c = text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

/* Reads magic + header into a malloc'd buffer; returns payload start offset. */
static int load_header(const char *chunk_path, char **header, size_t *header_len,
                       long *payload_start, long *file_size, char *error,
                       size_t error_len) {
    FILE *file = holo_fopen(chunk_path, "rb");
    if (file == NULL) {
        set_error(error, error_len, "cannot open %s", chunk_path);
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        set_error(error, error_len, "cannot seek %s", chunk_path);
        return -1;
    }
    long size = ftell(file);
    if (size < (long)(HOLO_CHUNK_MAGIC_BYTES + 4)) {
        fclose(file);
        set_error(error, error_len, "%s is too short to be a chunk", chunk_path);
        return -1;
    }
    rewind(file);
    unsigned char magic[HOLO_CHUNK_MAGIC_BYTES];
    unsigned char length_bytes[4];
    if (fread(magic, 1, HOLO_CHUNK_MAGIC_BYTES, file) != HOLO_CHUNK_MAGIC_BYTES ||
        fread(length_bytes, 1, 4, file) != 4) {
        fclose(file);
        set_error(error, error_len, "cannot read %s", chunk_path);
        return -1;
    }
    if (memcmp(magic, CHUNK_MAGIC, HOLO_CHUNK_MAGIC_BYTES) != 0) {
        fclose(file);
        set_error(error, error_len, "%s is not a chunk", chunk_path);
        return -1;
    }
    size_t len = get_u32le(length_bytes);
    if (len == 0 || len > HOLO_CHUNK_MAX_HEADER ||
        (long)(HOLO_CHUNK_MAGIC_BYTES + 4 + len) > size) {
        fclose(file);
        set_error(error, error_len, "%s has a bad header length", chunk_path);
        return -1;
    }
    char *text = (char *)malloc(len + 1);
    if (text == NULL) {
        fclose(file);
        set_error(error, error_len, "out of memory");
        return -1;
    }
    if (fread(text, 1, len, file) != len) {
        free(text);
        fclose(file);
        set_error(error, error_len, "cannot read %s", chunk_path);
        return -1;
    }
    text[len] = '\0';
    fclose(file);
    *header = text;
    *header_len = len;
    *payload_start = (long)(HOLO_CHUNK_MAGIC_BYTES + 4 + len);
    *file_size = size;
    return 0;
}

/*
 * Parses and fully validates a chunk header. All version/codec/bounds checks
 * happen here, before any payload is read or decompressed.
 */
static int chunk_info_load(const char *chunk_path, ChunkInfo *info, char *error,
                           size_t error_len) {
    memset(info, 0, sizeof(*info));
    char *header = NULL;
    size_t header_len = 0;
    long payload_start = 0;
    long file_size = 0;
    if (load_header(chunk_path, &header, &header_len, &payload_start, &file_size,
                    error, error_len) != 0) {
        return -1;
    }
    char json_error[256];
    HoloJson *document = holo_json_parse(header, header_len, json_error,
                                         sizeof(json_error));
    free(header);
    if (document == NULL) {
        set_error(error, error_len, "chunk header is not valid JSON: %s",
                  json_error);
        return -1;
    }
    int result = -1;
    const HoloJsonValue *root = holo_json_root(document);
    long long version = 0;
    if (holo_json_type(root) != HOLO_JSON_OBJECT ||
        !holo_json_get_integer(holo_json_get(root, "version"), &version) ||
        (version != HOLO_CHUNK_VERSION_V1 && version != HOLO_CHUNK_VERSION_V2)) {
        set_error(error, error_len, "chunk header has an unsupported version");
        goto done;
    }
    info->version = (int)version;
    info->codec = HOLO_CHUNK_CODEC_NONE;
    if (version == HOLO_CHUNK_VERSION_V2) {
        long long codec = -1;
        if (!holo_json_get_integer(holo_json_get(root, "codec"), &codec)) {
            set_error(error, error_len, "chunk header has no codec");
            goto done;
        }
        if (codec != HOLO_CHUNK_CODEC_NONE && codec != HOLO_CHUNK_CODEC_ZSTD) {
            set_error(error, error_len, "chunk codec %lld is not supported", codec);
            goto done;
        }
        info->codec = (int)codec;
    }
    const HoloJsonValue *entries = holo_json_get(root, "entries");
    if (entries == NULL || holo_json_type(entries) != HOLO_JSON_ARRAY) {
        set_error(error, error_len, "chunk header has no entries array");
        goto done;
    }
    size_t count = holo_json_size(entries);
    if (count > HOLO_CHUNK_MAX_ENTRIES) {
        set_error(error, error_len, "chunk has too many entries (%lu)",
                  (unsigned long)count);
        goto done;
    }
    uint64_t physical_bytes = (uint64_t)(file_size - payload_start);
    if (physical_bytes > HOLO_CHUNK_MAX_ENCODED) {
        set_error(error, error_len, "chunk encoded payload is too large");
        goto done;
    }
    info->entries = (ChunkEntryInfo *)calloc(count == 0 ? 1 : count,
                                             sizeof(ChunkEntryInfo));
    if (info->entries == NULL) {
        set_error(error, error_len, "out of memory");
        goto done;
    }
    info->count = count;
    info->payload_start = (uint64_t)payload_start;
    info->physical_bytes = physical_bytes;
    uint64_t plain_cursor = 0;
    uint64_t encoded_cursor = 0;
    int contiguous = 1;
    for (size_t i = 0; i < count; i++) {
        const HoloJsonValue *entry = holo_json_at(entries, i);
        ChunkEntryInfo *item = &info->entries[i];
        const char *path = holo_json_get_string(holo_json_get(entry, "path"), NULL);
        const char *digest =
            holo_json_get_string(holo_json_get(entry, "sha256"), NULL);
        long long offset = 0, length = 0, plain_bytes = 0;
        if (path == NULL || digest == NULL ||
            !holo_json_get_integer(holo_json_get(entry, "offset"), &offset) ||
            !holo_json_get_integer(holo_json_get(entry, "length"), &length)) {
            set_error(error, error_len, "chunk entry %lu is incomplete",
                      (unsigned long)i);
            goto done;
        }
        if (version == HOLO_CHUNK_VERSION_V2) {
            if (!holo_json_get_integer(holo_json_get(entry, "plain_bytes"),
                                       &plain_bytes)) {
                set_error(error, error_len,
                          "chunk entry %lu has no plain_bytes", (unsigned long)i);
                goto done;
            }
        } else {
            plain_bytes = length;
        }
        if (!safe_name(path) || !is_hex64(digest) || offset < 0 || length < 0 ||
            plain_bytes < 0) {
            set_error(error, error_len, "chunk entry %lu is out of bounds",
                      (unsigned long)i);
            goto done;
        }
        if ((uint64_t)length > HOLO_CHUNK_MAX_ENTRY_ENCODED ||
            (uint64_t)plain_bytes > HOLO_CHUNK_MAX_ENTRY_PLAIN ||
            plain_cursor + (uint64_t)plain_bytes > HOLO_CHUNK_MAX_PLAIN ||
            encoded_cursor + (uint64_t)length > HOLO_CHUNK_MAX_ENCODED) {
            set_error(error, error_len, "chunk entry %lu exceeds the length bound",
                      (unsigned long)i);
            goto done;
        }
        item->path = (char *)malloc(strlen(path) + 1);
        if (item->path == NULL) {
            set_error(error, error_len, "out of memory");
            goto done;
        }
        memcpy(item->path, path, strlen(path) + 1);
        memcpy(item->sha256, digest, 65);
        item->offset = (uint64_t)offset;
        item->length = (uint64_t)length;
        item->plain_bytes = (uint64_t)plain_bytes;
        if (version == HOLO_CHUNK_VERSION_V2) {
            if (info->codec == HOLO_CHUNK_CODEC_NONE && item->length != item->plain_bytes) {
                set_error(error, error_len,
                          "chunk entry %lu has length != plain_bytes for codec 0",
                          (unsigned long)i);
                goto done;
            }
            if (info->codec == HOLO_CHUNK_CODEC_ZSTD &&
                ((item->plain_bytes == 0) != (item->length == 0))) {
                set_error(error, error_len,
                          "chunk entry %lu has inconsistent zstd lengths",
                          (unsigned long)i);
                goto done;
            }
            if (item->offset != plain_cursor) {
                contiguous = 0;
            }
            item->encoded_offset = encoded_cursor;
            plain_cursor += item->plain_bytes;
            encoded_cursor += item->length;
        } else {
            if (item->offset > physical_bytes ||
                item->length > physical_bytes - item->offset) {
                set_error(error, error_len,
                          "chunk entry %lu is out of bounds", (unsigned long)i);
                goto done;
            }
            item->encoded_offset = item->offset;
            plain_cursor += item->plain_bytes;
        }
    }
    if (version == HOLO_CHUNK_VERSION_V2) {
        if (!contiguous) {
            set_error(error, error_len,
                      "chunk entries are not contiguous in logical order");
            goto done;
        }
        if (encoded_cursor != physical_bytes) {
            set_error(error, error_len,
                      "chunk payload size does not match the entry lengths");
            goto done;
        }
    }
    info->contiguous = contiguous;
    info->logical_bytes = plain_cursor;
    result = 0;
done:
    if (result != 0) {
        chunk_info_free(info);
    }
    holo_json_free(document);
    return result;
}

/*
 * Reads and verifies one entry's plaintext. The codec/bounds were validated
 * when the header was parsed; here the encoded bytes are length-checked again
 * against the physical payload, decompressed into a bounded buffer, and the
 * plaintext hash compared with the header.
 */
static int read_entry_plain(const char *chunk_path, const ChunkInfo *info,
                            size_t index, uint8_t **data, size_t *len,
                            char *error, size_t error_len) {
    if (index >= info->count) {
        set_error(error, error_len, "chunk entry index out of range");
        return -1;
    }
    const ChunkEntryInfo *item = &info->entries[index];
    if (item->encoded_offset > info->physical_bytes ||
        item->length > info->physical_bytes - item->encoded_offset) {
        set_error(error, error_len, "chunk entry %lu is out of bounds",
                  (unsigned long)index);
        return -1;
    }
    FILE *file = holo_fopen(chunk_path, "rb");
    if (file == NULL) {
        set_error(error, error_len, "cannot open %s", chunk_path);
        return -1;
    }
    if (fseek(file, (long)(info->payload_start + item->encoded_offset), SEEK_SET) != 0) {
        fclose(file);
        set_error(error, error_len, "cannot seek %s", chunk_path);
        return -1;
    }
    uint8_t *plain = (uint8_t *)malloc(item->plain_bytes == 0 ? 1 : (size_t)item->plain_bytes);
    if (plain == NULL) {
        fclose(file);
        set_error(error, error_len, "out of memory");
        return -1;
    }
    int ok = 1;
    if (info->codec == HOLO_CHUNK_CODEC_NONE) {
        if (item->length > 0 && fread(plain, 1, (size_t)item->length, file) != (size_t)item->length) {
            ok = 0;
        }
    } else {
        uint8_t *encoded = (uint8_t *)malloc(item->length == 0 ? 1 : (size_t)item->length);
        if (encoded == NULL) {
            free(plain);
            fclose(file);
            set_error(error, error_len, "out of memory");
            return -1;
        }
        size_t got = 0;
        if (item->length > 0 &&
            fread(encoded, 1, (size_t)item->length, file) != (size_t)item->length) {
            ok = 0;
        }
        if (ok) {
            char zerror[256];
            if (holo_zstd_decompress(encoded, (size_t)item->length, plain,
                                     (size_t)item->plain_bytes, &got, zerror,
                                     sizeof(zerror)) != 0 ||
                got != (size_t)item->plain_bytes) {
                set_error(error, error_len, "entry %s: %s", item->path,
                          ok ? zerror : "short read");
                ok = 0;
            }
        }
        free(encoded);
    }
    fclose(file);
    if (!ok) {
        free(plain);
        set_error(error, error_len, "cannot read entry %s", item->path);
        return -1;
    }
    char digest[65];
    holo_sha256_hex(plain, (size_t)item->plain_bytes, digest);
    if (strcmp(digest, item->sha256) != 0) {
        free(plain);
        set_error(error, error_len, "entry %s: plaintext hash does not match",
                  item->path);
        return -1;
    }
    *data = plain;
    *len = (size_t)item->plain_bytes;
    return 0;
}

int holo_chunk_meta(const char *chunk_path, HoloChunkMeta *meta, char *error,
                    size_t error_len) {
    if (chunk_path == NULL || meta == NULL) {
        set_error(error, error_len, "invalid chunk meta arguments");
        return -1;
    }
    ChunkInfo info;
    if (chunk_info_load(chunk_path, &info, error, error_len) != 0) {
        return -1;
    }
    meta->version = info.version;
    meta->codec = info.codec;
    meta->entry_count = info.count;
    meta->payload_bytes = info.physical_bytes;
    meta->logical_bytes = info.logical_bytes;
    meta->encoded_bytes = info.physical_bytes;
    chunk_info_free(&info);
    return 0;
}

int holo_chunk_count(const char *chunk_path, size_t *count, char *error,
                     size_t error_len) {
    if (count == NULL) {
        set_error(error, error_len, "invalid count out-param");
        return -1;
    }
    ChunkInfo info;
    if (chunk_info_load(chunk_path, &info, error, error_len) != 0) {
        return -1;
    }
    *count = info.count;
    chunk_info_free(&info);
    return 0;
}

int holo_chunk_read_entry(const char *chunk_path, const char *name,
                          uint8_t **data, size_t *len, char *error,
                          size_t error_len) {
    if (chunk_path == NULL || !safe_name(name) || data == NULL || len == NULL) {
        set_error(error, error_len, "invalid read arguments");
        return -1;
    }
    ChunkInfo info;
    if (chunk_info_load(chunk_path, &info, error, error_len) != 0) {
        return -1;
    }
    int found = -1;
    for (size_t i = 0; i < info.count; i++) {
        if (strcmp(info.entries[i].path, name) == 0) {
            found = (int)i;
            break;
        }
    }
    if (found < 0) {
        set_error(error, error_len, "chunk has no entry %s", name);
        chunk_info_free(&info);
        return -1;
    }
    int rc = read_entry_plain(chunk_path, &info, (size_t)found, data, len, error,
                              error_len);
    chunk_info_free(&info);
    return rc;
}

int holo_chunk_read_at(const char *chunk_path, size_t offset, size_t len,
                       uint8_t **data, size_t *out_len, char *error,
                       size_t error_len) {
    if (chunk_path == NULL || data == NULL || out_len == NULL) {
        set_error(error, error_len, "invalid read_at arguments");
        return -1;
    }
    ChunkInfo info;
    if (chunk_info_load(chunk_path, &info, error, error_len) != 0) {
        return -1;
    }
    uint64_t logical = info.logical_bytes;
    if ((uint64_t)offset > logical || (uint64_t)len > logical - (uint64_t)offset) {
        set_error(error, error_len, "range [%lu,+%lu) is outside the payload",
                  (unsigned long)offset, (unsigned long)len);
        chunk_info_free(&info);
        return -1;
    }
    uint8_t *out = (uint8_t *)malloc(len == 0 ? 1 : len);
    if (out == NULL) {
        chunk_info_free(&info);
        set_error(error, error_len, "out of memory");
        return -1;
    }
    uint64_t want_start = (uint64_t)offset;
    uint64_t want_end = want_start + (uint64_t)len;
    size_t copied = 0;
    for (size_t i = 0; i < info.count && copied < len; i++) {
        const ChunkEntryInfo *item = &info.entries[i];
        uint64_t entry_start = item->offset;
        uint64_t entry_end = entry_start + item->plain_bytes;
        if (entry_end <= want_start || entry_start >= want_end) {
            continue;
        }
        uint8_t *plain = NULL;
        size_t plain_len = 0;
        if (read_entry_plain(chunk_path, &info, i, &plain, &plain_len, error,
                             error_len) != 0) {
            free(out);
            chunk_info_free(&info);
            return -1;
        }
        uint64_t copy_start = entry_start > want_start ? entry_start : want_start;
        uint64_t copy_end = entry_end < want_end ? entry_end : want_end;
        size_t n = (size_t)(copy_end - copy_start);
        memcpy(out + (size_t)(copy_start - want_start),
               plain + (size_t)(copy_start - entry_start), n);
        copied += n;
        free(plain);
    }
    chunk_info_free(&info);
    if (copied != len) {
        free(out);
        set_error(error, error_len, "payload is incomplete");
        return -1;
    }
    *data = out;
    *out_len = len;
    return 0;
}

int holo_chunk_verify(const char *chunk_path, char *error, size_t error_len) {
    if (chunk_path == NULL) {
        set_error(error, error_len, "invalid chunk path");
        return -1;
    }
    ChunkInfo info;
    if (chunk_info_load(chunk_path, &info, error, error_len) != 0) {
        return -1;
    }
    for (size_t i = 0; i < info.count; i++) {
        uint8_t *plain = NULL;
        size_t plain_len = 0;
        if (read_entry_plain(chunk_path, &info, i, &plain, &plain_len, error,
                             error_len) != 0) {
            chunk_info_free(&info);
            return -1;
        }
        free(plain);
    }
    chunk_info_free(&info);
    return 0;
}
