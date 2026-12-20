/* SPDX-License-Identifier: Apache-2.0 */
/* holo-index codec/shared layer: tokenizer, varints, identity, platform
 * helpers. See include/holo/index.h and spec docs/index-v1.md. */
#include "index_internal.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "holo/io.h"
#include "holo/sha256.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <psapi.h>
#include <direct.h>
#else
#include <dirent.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

/* ---- status names -------------------------------------------------------- */
const char *holo_index_status_name(HoloIndexStatus status) {
    switch (status) {
    case HOLO_INDEX_OK: return "ok";
    case HOLO_INDEX_NO_INDEX: return "no_index";
    case HOLO_INDEX_MISSING_SEGMENT: return "missing_segment";
    case HOLO_INDEX_CORRUPT: return "corrupt";
    case HOLO_INDEX_STALE: return "stale";
    case HOLO_INDEX_SOURCE_MISSING: return "source_missing";
    case HOLO_INDEX_MISMATCH: return "mismatch";
    case HOLO_INDEX_UNSUPPORTED: return "unsupported";
    case HOLO_INDEX_IO: return "io_error";
    case HOLO_INDEX_OOM: return "out_of_memory";
    case HOLO_INDEX_OVERFLOW: return "overflow";
    case HOLO_INDEX_BADARG: return "bad_argument";
    case HOLO_INDEX_EXISTS: return "exists";
    case HOLO_INDEX_SPACE: return "space";
    case HOLO_INDEX_CANCELLED: return "cancelled";
    case HOLO_INDEX_LOCKED: return "locked";
    default: return "unknown";
    }
}

/* ---- shared tokenizer ---------------------------------------------------- */
/* Character-level tokenizer, identical to the original store.c tokenizer.
 * This is the single implementation: the store's legacy path delegates here,
 * the new builder and the new query engine call it, and the codec test pins
 * the exact output including 15-byte truncation of long ASCII words. */
static size_t hidx_utf8_length(unsigned char first) {
    if (first < 0x80) {
        return 1;
    }
    if ((first & 0xE0) == 0xC0) {
        return 2;
    }
    if ((first & 0xF0) == 0xE0) {
        return 3;
    }
    if ((first & 0xF8) == 0xF0) {
        return 4;
    }
    return 1;
}

size_t holo_index_tokenize(const char *text, char tokens[][HOLO_INDEX_TOKEN_MAX],
                           size_t *offsets, size_t cap) {
    size_t count = 0;
    size_t i = 0;
    if (text == NULL) {
        return 0;
    }
    while (text[i] != '\0' && count < cap) {
        unsigned char first = (unsigned char)text[i];
        size_t length = hidx_utf8_length(first);
        if (first < 0x80) {
            if (isalnum(first)) {
                size_t used = 0;
                size_t start = i;
                while (text[i] != '\0' && (unsigned char)text[i] < 0x80 &&
                       isalnum((unsigned char)text[i])) {
                    if (used + 1 < HOLO_INDEX_TOKEN_MAX) {
                        tokens[count][used++] =
                            (char)tolower((unsigned char)text[i]);
                    }
                    i++;
                }
                tokens[count][used] = '\0';
                if (offsets != NULL) {
                    offsets[count] = start;
                }
                count++;
                continue;
            }
            i++;
            continue;
        }
        if (length > HOLO_INDEX_TOKEN_MAX - 1) {
            length = HOLO_INDEX_TOKEN_MAX - 1;
        }
        memcpy(tokens[count], text + i, length);
        tokens[count][length] = '\0';
        if (offsets != NULL) {
            offsets[count] = i;
        }
        count++;
        i += hidx_utf8_length(first);
    }
    return count;
}

void holo_index_token_list_free(HoloIndexTokenList *list) {
    if (list == NULL) {
        return;
    }
    free(list->tokens);
    free(list->offsets);
    list->tokens = NULL;
    list->offsets = NULL;
    list->count = 0;
    list->capacity = 0;
}

int holo_index_tokenize_all(const char *text, HoloIndexTokenList *list) {
    size_t i = 0;
    char token[HOLO_INDEX_TOKEN_MAX];
    if (text == NULL || list == NULL) {
        return -1;
    }
    while (text[i] != '\0') {
        unsigned char first = (unsigned char)text[i];
        size_t length = hidx_utf8_length(first);
        size_t offset = i;
        if (first < 0x80) {
            if (isalnum(first)) {
                size_t used = 0;
                size_t start = i;
                while (text[i] != '\0' && (unsigned char)text[i] < 0x80 &&
                       isalnum((unsigned char)text[i])) {
                    if (used + 1 < HOLO_INDEX_TOKEN_MAX) {
                        token[used++] = (char)tolower((unsigned char)text[i]);
                    }
                    i++;
                }
                token[used] = '\0';
                offset = start;
            } else {
                i++;
                continue;
            }
        } else {
            if (length > HOLO_INDEX_TOKEN_MAX - 1) {
                length = HOLO_INDEX_TOKEN_MAX - 1;
            }
            memcpy(token, text + i, length);
            token[length] = '\0';
            i += hidx_utf8_length(first);
        }
        if (list->count == list->capacity) {
            size_t next = list->capacity == 0 ? 256 : list->capacity * 2;
            char(*grown)[HOLO_INDEX_TOKEN_MAX] = (char(*)[HOLO_INDEX_TOKEN_MAX])
                realloc(list->tokens, next * HOLO_INDEX_TOKEN_MAX);
            if (grown == NULL) {
                return -1;
            }
            list->tokens = grown;
            size_t *new_offsets =
                (size_t *)realloc(list->offsets, next * sizeof(size_t));
            if (new_offsets == NULL) {
                /* tokens stays grown and valid; capacity is unchanged so the
                 * list is still consistent and can be freed by the caller. */
                return -1;
            }
            list->offsets = new_offsets;
            list->capacity = next;
        }
        memcpy(list->tokens[list->count], token, HOLO_INDEX_TOKEN_MAX);
        list->offsets[list->count] = offset;
        list->count++;
    }
    return 0;
}

/* ---- hash / varint / keys ------------------------------------------------ */
uint64_t holo_index_hash64(const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

size_t hidx_varint_size(uint64_t value) {
    size_t n = 1;
    while (value >= 128) {
        value >>= 7;
        n++;
    }
    return n;
}

size_t hidx_put_varint(uint8_t *out, uint64_t value) {
    size_t n = 0;
    do {
        uint8_t byte = (uint8_t)(value & 0x7F);
        value >>= 7;
        if (value != 0) {
            byte |= 0x80;
        }
        out[n++] = byte;
    } while (value != 0);
    return n;
}

int hidx_get_varint(const uint8_t *buf, size_t len, size_t *pos,
                    uint64_t *out) {
    uint64_t result = 0;
    size_t at = *pos;
    for (unsigned shift = 0; shift < 64; shift += 7) {
        uint8_t byte;
        if (at >= len) {
            return 0;
        }
        byte = buf[at++];
        if (shift == 63 && (byte & 0x7E) != 0) {
            return 0; /* overflow: only bit 0 of the 10th byte is valid */
        }
        result |= (uint64_t)(byte & 0x7F) << shift;
        if ((byte & 0x80) == 0) {
            *pos = at;
            *out = result;
            return 1;
        }
    }
    return 0;
}

int hidx_key_cmp(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    size_t n = alen < blen ? alen : blen;
    int cmp = n == 0 ? 0 : memcmp(a, b, n);
    if (cmp != 0) {
        return cmp;
    }
    if (alen < blen) {
        return -1;
    }
    return alen > blen ? 1 : 0;
}

/* ---- definition / identity ----------------------------------------------- */
void holo_index_definition_id(const char *field, int tokenizer,
                              const char *algorithm, char out[65]) {
    HoloSha256 ctx;
    char tok[24];
    holo_sha256_init(&ctx);
    const char *key = field == NULL ? "" : field;
    const char *alg = algorithm == NULL ? "" : algorithm;
    holo_sha256_update(&ctx, (const uint8_t *)key, strlen(key));
    holo_sha256_update(&ctx, (const uint8_t *)"\0", 1);
    snprintf(tok, sizeof(tok), "%d", tokenizer);
    holo_sha256_update(&ctx, (const uint8_t *)tok, strlen(tok));
    holo_sha256_update(&ctx, (const uint8_t *)"\0", 1);
    holo_sha256_update(&ctx, (const uint8_t *)alg, strlen(alg));
    uint8_t raw[32];
    holo_sha256_final(&ctx, raw);
    holo_sha256_hex_digest(raw, out);
}

typedef struct IdentityBuf {
    uint8_t *data;
    size_t len;
    size_t cap;
    int failed;
} IdentityBuf;

static void id_reserve(IdentityBuf *buf, size_t extra) {
    if (buf->failed) {
        return;
    }
    if (buf->len + extra <= buf->cap) {
        return;
    }
    size_t next = buf->cap == 0 ? 256 : buf->cap;
    while (next < buf->len + extra) {
        next *= 2;
    }
    uint8_t *grown = (uint8_t *)realloc(buf->data, next);
    if (grown == NULL) {
        buf->failed = 1;
        return;
    }
    buf->data = grown;
    buf->cap = next;
}

static void id_put(IdentityBuf *buf, const void *data, size_t len) {
    id_reserve(buf, len);
    if (buf->failed) {
        return;
    }
    if (len > 0) {
        memcpy(buf->data + buf->len, data, len);
    }
    buf->len += len;
}

static void id_put_field(IdentityBuf *buf, const char *text) {
    size_t len = text == NULL ? 0 : strlen(text);
    uint8_t prefix[4];
    hidx_put_u32(prefix, (uint32_t)len);
    id_put(buf, prefix, 4);
    id_put(buf, text == NULL ? "" : text, len);
}

static void id_put_u64(IdentityBuf *buf, unsigned long long value) {
    char text[32];
    snprintf(text, sizeof(text), "%llu", value);
    id_put_field(buf, text);
}

void holo_index_identity(const HoloIndexIdentityInput *in, char out[65]) {
    IdentityBuf buf;
    memset(&buf, 0, sizeof(buf));
    id_put(&buf, "HOLOIDX1", 8);
    id_put_field(&buf, in->format);
    id_put_u64(&buf, (unsigned long long)in->version);
    id_put_field(&buf, in->model);
    id_put_u64(&buf, (unsigned long long)in->model_version);
    id_put_field(&buf, in->mapping);
    id_put_field(&buf, in->field);
    id_put_u64(&buf, (unsigned long long)in->tokenizer);
    id_put_field(&buf, in->algorithm);
    id_put_field(&buf, in->definition_id);
    id_put_field(&buf, in->content_sha256);
    id_put_u64(&buf, in->doc_count);
    id_put_u64(&buf, in->postings);
    id_put_u64(&buf, in->tokens);
    for (size_t i = 0; i < in->segment_count; i++) {
        id_put_field(&buf, "seg");
        id_put_field(&buf, in->segment_sha256 + i * 65);
        id_put_u64(&buf, in->segment_bytes[i]);
        id_put_u64(&buf, (unsigned long long)in->segment_doc_first[i]);
        id_put_u64(&buf, (unsigned long long)in->segment_doc_count[i]);
        id_put_u64(&buf, in->segment_postings[i]);
        id_put_u64(&buf, (unsigned long long)in->segment_tokens[i]);
    }
    if (buf.failed) {
        out[0] = '\0';
        free(buf.data);
        return;
    }
    uint8_t raw[32];
    holo_sha256(buf.data, buf.len, raw);
    holo_sha256_hex_digest(raw, out);
    free(buf.data);
}

/* ---- platform helpers ---------------------------------------------------- */
#ifdef _WIN32
static int hidx_to_wide(const char *path, wchar_t *out, size_t out_cap) {
    int n = MultiByteToWideChar(CP_UTF8, 0, path, -1, out, (int)out_cap);
    return n > 0 ? 0 : -1;
}
#endif

int hidx_is_dir(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return 0;
    }
#ifdef _WIN32
    wchar_t wide[4096];
    if (hidx_to_wide(path, wide, 4096) != 0) {
        return 0;
    }
    DWORD attrs = GetFileAttributesW(wide);
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
#endif
}

int hidx_is_file(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return 0;
    }
#ifdef _WIN32
    wchar_t wide[4096];
    if (hidx_to_wide(path, wide, 4096) != 0) {
        return 0;
    }
    DWORD attrs = GetFileAttributesW(wide);
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
#else
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
#endif
}

int hidx_make_dir(const char *path) {
    if (hidx_is_dir(path)) {
        return 0;
    }
#ifdef _WIN32
    wchar_t wide[4096];
    if (hidx_to_wide(path, wide, 4096) != 0) {
        return -1;
    }
    if (CreateDirectoryW(wide, NULL)) {
        return 0;
    }
    DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS && hidx_is_dir(path)) {
        return 0;
    }
    return -1;
#else
    if (mkdir(path, 0700) == 0 || errno == EEXIST) {
        return hidx_is_dir(path) ? 0 : -1;
    }
    return -1;
#endif
}

int hidx_make_dir_tree(const char *path) {
    char temp[2048];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(temp)) {
        return -1;
    }
    memcpy(temp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (temp[i] == '/' || temp[i] == '\\') {
            char saved = temp[i];
            temp[i] = '\0';
            /* Keep a drive prefix or a UNC prefix intact. */
            if (temp[i - 1] != ':' && temp[i - 1] != '\\' && temp[i - 1] != '/') {
                if (hidx_make_dir(temp) != 0) {
                    return -1;
                }
            }
            temp[i] = saved;
        }
    }
    return hidx_make_dir(path);
}

int hidx_rename_dir(const char *from, const char *to) {
#ifdef _WIN32
    wchar_t wf[4096], wt[4096];
    if (hidx_to_wide(from, wf, 4096) != 0 || hidx_to_wide(to, wt, 4096) != 0) {
        return -1;
    }
    if (hidx_is_dir(to) || hidx_is_file(to)) {
        return -1;
    }
    return MoveFileExW(wf, wt, MOVEFILE_WRITE_THROUGH) ? 0 : -1;
#else
    if (hidx_is_dir(to) || hidx_is_file(to)) {
        return -1;
    }
    return rename(from, to);
#endif
}

int hidx_remove_file(const char *path) {
#ifdef _WIN32
    wchar_t wide[4096];
    if (hidx_to_wide(path, wide, 4096) != 0) {
        return -1;
    }
    return DeleteFileW(wide) ? 0 : -1;
#else
    return remove(path);
#endif
}

int hidx_remove_tree(const char *path) {
    if (!hidx_is_dir(path) && !hidx_is_file(path)) {
        return 0;
    }
    return holo_remove_tree_all(path);
}

int hidx_file_stat(const char *path, uint64_t *size, uint64_t *mtime_ns) {
#ifdef _WIN32
    wchar_t wide[4096];
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (hidx_to_wide(path, wide, 4096) != 0) {
        return -1;
    }
    if (!GetFileAttributesExW(wide, GetFileExInfoStandard, &data)) {
        return -1;
    }
    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        return -1;
    }
    if (size != NULL) {
        *size = ((uint64_t)data.nFileSizeHigh << 32) | data.nFileSizeLow;
    }
    if (mtime_ns != NULL) {
        ULARGE_INTEGER ft;
        ft.LowPart = data.ftLastWriteTime.dwLowDateTime;
        ft.HighPart = data.ftLastWriteTime.dwHighDateTime;
        const uint64_t epoch_diff = 116444736000000000ULL; /* 1601 -> 1970 */
        uint64_t ticks = ft.QuadPart > epoch_diff ? ft.QuadPart - epoch_diff : 0;
        *mtime_ns = ticks * 100ULL;
    }
    return 0;
#else
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return -1;
    }
    if (size != NULL) {
        *size = (uint64_t)st.st_size;
    }
    if (mtime_ns != NULL) {
        *mtime_ns = (uint64_t)st.st_mtim.tv_sec * 1000000000ULL +
                    (uint64_t)st.st_mtim.tv_nsec;
    }
    return 0;
#endif
}

int hidx_abs_path(const char *path, char *out, size_t out_len) {
    if (path == NULL || out == NULL || out_len == 0) {
        return -1;
    }
#ifdef _WIN32
    wchar_t wide_in[4096], wide_out[4096];
    if (hidx_to_wide(path, wide_in, 4096) != 0) {
        return -1;
    }
    DWORD n = GetFullPathNameW(wide_in, 4096, wide_out, NULL);
    if (n == 0 || n >= 4096) {
        return -1;
    }
    int m = WideCharToMultiByte(CP_UTF8, 0, wide_out, -1, out, (int)out_len,
                                NULL, NULL);
    return m > 0 ? 0 : -1;
#else
    char resolved[4096];
    if (realpath(path, resolved) == NULL) {
        return -1;
    }
    if (strlen(resolved) >= out_len) {
        return -1;
    }
    strcpy(out, resolved);
    return 0;
#endif
}

int hidx_path_join(char *out, size_t out_len, const char *a, const char *b) {
    int n;
    if (a == NULL || b == NULL || out_len == 0) {
        return -1;
    }
    n = snprintf(out, out_len, "%s/%s", a, b);
    return n > 0 && (size_t)n < out_len ? 0 : -1;
}

int hidx_file_size(FILE *file, uint64_t *out) {
#ifdef _WIN32
    long long at = _ftelli64(file);
    if (at < 0 || _fseeki64(file, 0, SEEK_END) != 0) {
        return -1;
    }
    long long end = _ftelli64(file);
    if (end < 0 || _fseeki64(file, 0, SEEK_SET) != 0) {
        return -1;
    }
#else
    off_t at = ftello(file);
    if (at < 0 || fseeko(file, 0, SEEK_END) != 0) {
        return -1;
    }
    off_t end = ftello(file);
    if (end < 0 || fseeko(file, 0, SEEK_SET) != 0) {
        return -1;
    }
#endif
    *out = (uint64_t)end;
    return 0;
}

int hidx_file_seek(FILE *file, uint64_t offset) {
    if (offset > (uint64_t)0x7FFFFFFFFFFFFFFFULL) {
        return -1;
    }
#ifdef _WIN32
    return _fseeki64(file, (long long)offset, SEEK_SET) == 0 ? 0 : -1;
#else
    return fseeko(file, (off_t)offset, SEEK_SET) == 0 ? 0 : -1;
#endif
}

int hidx_read_at(FILE *file, uint64_t offset, void *buf, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (hidx_file_seek(file, offset) != 0) {
        return -1;
    }
    return fread(buf, 1, len, file) == len ? 0 : -1;
}

int hidx_write_file(const char *path, const void *data, size_t len) {
    FILE *file = holo_fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    int ok = len == 0 || fwrite(data, 1, len, file) == len;
    if (fclose(file) != 0) {
        ok = 0;
    }
    if (!ok) {
        hidx_remove_file(path);
        return -1;
    }
    return 0;
}

int hidx_read_file(const char *path, uint8_t **out, size_t *out_len,
                   size_t max_len) {
    FILE *file;
    uint64_t size = 0;
    *out = NULL;
    *out_len = 0;
    if (hidx_file_stat(path, &size, NULL) != 0 || size > max_len) {
        return -1;
    }
    file = holo_fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    uint8_t *buffer = (uint8_t *)malloc((size_t)size + 1);
    if (buffer == NULL) {
        fclose(file);
        return -1;
    }
    size_t got = size == 0 ? 0 : fread(buffer, 1, (size_t)size, file);
    fclose(file);
    if (got != (size_t)size) {
        free(buffer);
        return -1;
    }
    buffer[size] = 0; /* callers parsing JSON text may rely on a NUL */
    *out = buffer;
    *out_len = (size_t)size;
    return 0;
}

int hidx_sha256_file(const char *path, char out[65]) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    HoloSha256 ctx;
    holo_sha256_init(&ctx);
    uint8_t buffer[65536];
    size_t got;
    while ((got = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        holo_sha256_update(&ctx, buffer, got);
    }
    int failed = ferror(file) != 0;
    fclose(file);
    if (failed) {
        return -1;
    }
    uint8_t digest[32];
    holo_sha256_final(&ctx, digest);
    holo_sha256_hex_digest(digest, out);
    return 0;
}

int hidx_sha256_range(FILE *file, uint64_t offset, size_t len, uint8_t out[32]) {
    HoloSha256 ctx;
    uint8_t buffer[65536];
    holo_sha256_init(&ctx);
    if (hidx_file_seek(file, offset) != 0) {
        return -1;
    }
    while (len > 0) {
        size_t take = len > sizeof(buffer) ? sizeof(buffer) : len;
        if (fread(buffer, 1, take, file) != take) {
            return -1;
        }
        holo_sha256_update(&ctx, buffer, take);
        len -= take;
    }
    holo_sha256_final(&ctx, out);
    return 0;
}

int hidx_source_fingerprint(const char *path, uint64_t size, char out[65]) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    HoloSha256 ctx;
    uint8_t buffer[HOLO_IDX_FINGERPRINT_CAP];
    holo_sha256_init(&ctx);
    int ok = 1;
    if (size <= HOLO_IDX_SMALL_SOURCE) {
        if (hidx_file_seek(file, 0) != 0) {
            ok = 0;
        }
        uint64_t remaining = size;
        while (ok && remaining > 0) {
            size_t take = remaining > sizeof(buffer) ? sizeof(buffer)
                                                     : (size_t)remaining;
            if (fread(buffer, 1, take, file) != take) {
                ok = 0;
                break;
            }
            holo_sha256_update(&ctx, buffer, take);
            remaining -= take;
        }
    } else {
        if (hidx_file_seek(file, 0) != 0 ||
            fread(buffer, 1, HOLO_IDX_FINGERPRINT_CAP, file) !=
                HOLO_IDX_FINGERPRINT_CAP) {
            ok = 0;
        }
        if (ok) {
            holo_sha256_update(&ctx, buffer, HOLO_IDX_FINGERPRINT_CAP);
        }
        for (unsigned i = 1; ok && i <= HOLO_IDX_FINGERPRINT_SAMPLES; i++) {
            uint64_t off = (size * i) / 13ULL;
            if (off + HOLO_IDX_FINGERPRINT_BLOCK > size) {
                continue;
            }
            if (hidx_read_at(file, off, buffer, HOLO_IDX_FINGERPRINT_BLOCK) != 0) {
                ok = 0;
                break;
            }
            holo_sha256_update(&ctx, buffer, HOLO_IDX_FINGERPRINT_BLOCK);
        }
        if (ok) {
            if (hidx_read_at(file, size - HOLO_IDX_FINGERPRINT_CAP, buffer,
                             HOLO_IDX_FINGERPRINT_CAP) != 0) {
                ok = 0;
            } else {
                holo_sha256_update(&ctx, buffer, HOLO_IDX_FINGERPRINT_CAP);
            }
        }
    }
    fclose(file);
    if (!ok) {
        return -1;
    }
    uint8_t digest[32];
    holo_sha256_final(&ctx, digest);
    holo_sha256_hex_digest(digest, out);
    return 0;
}

double holo_index_monotonic_seconds(void) {
    return hidx_monotonic_seconds();
}

unsigned long long holo_index_process_peak_rss_bytes(void) {
#ifdef _WIN32
    /* K32GetProcessMemoryInfo lives in kernel32 on Windows 7+; resolve it
     * dynamically so the base component needs no psapi import library. */
    typedef BOOL(WINAPI * PeakFn)(HANDLE, PROCESS_MEMORY_COUNTERS *, DWORD);
    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    PeakFn fn = kernel == NULL
                    ? NULL
                    : (PeakFn)(void *)GetProcAddress(kernel, "K32GetProcessMemoryInfo");
    if (fn == NULL) {
        HMODULE psapi = LoadLibraryW(L"psapi.dll");
        if (psapi != NULL) {
            fn = (PeakFn)(void *)GetProcAddress(psapi, "GetProcessMemoryInfo");
        }
    }
    if (fn != NULL) {
        PROCESS_MEMORY_COUNTERS counters;
        memset(&counters, 0, sizeof(counters));
        counters.cb = (DWORD)sizeof(counters);
        if (fn(GetCurrentProcess(), &counters, (DWORD)sizeof(counters))) {
            return (unsigned long long)counters.PeakWorkingSetSize;
        }
    }
    return 0;
#else
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        return 0;
    }
#ifdef __APPLE__
    return (unsigned long long)usage.ru_maxrss;
#else
    return (unsigned long long)usage.ru_maxrss * 1024ULL;
#endif
#endif
}

int hidx_now_utc(char out[32]) {
    time_t now = time(NULL);
    struct tm tm_value;
#ifdef _WIN32
    if (gmtime_s(&tm_value, &now) != 0) {
        return -1;
    }
#else
    if (gmtime_r(&now, &tm_value) == NULL) {
        return -1;
    }
#endif
    if (strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tm_value) == 0) {
        return -1;
    }
    return 0;
}

double hidx_monotonic_seconds(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, counter;
    if (!QueryPerformanceFrequency(&freq) || !QueryPerformanceCounter(&counter)) {
        return (double)GetTickCount64() / 1000.0;
    }
    return (double)counter.QuadPart / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
#endif
}

int hidx_tree_bytes(const char *path, uint64_t *out) {
    uint64_t total = 0;
#ifdef _WIN32
    wchar_t pattern[4096];
    char pattern_utf8[2048];
    if (hidx_path_join(pattern_utf8, sizeof(pattern_utf8), path, "*") != 0 ||
        hidx_to_wide(pattern_utf8, pattern, 4096) != 0) {
        return -1;
    }
    WIN32_FIND_DATAW item;
    HANDLE handle = FindFirstFileW(pattern, &item);
    if (handle == INVALID_HANDLE_VALUE) {
        return -1;
    }
    do {
        char name[1024];
        int n;
        if (wcscmp(item.cFileName, L".") == 0 ||
            wcscmp(item.cFileName, L"..") == 0) {
            continue;
        }
        n = WideCharToMultiByte(CP_UTF8, 0, item.cFileName, -1, name,
                                (int)sizeof(name), NULL, NULL);
        if (n <= 0) {
            continue;
        }
        char child[2048];
        if (hidx_path_join(child, sizeof(child), path, name) != 0) {
            continue;
        }
        if (item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            uint64_t sub = 0;
            if (hidx_tree_bytes(child, &sub) == 0) {
                total += sub;
            }
        } else {
            total += ((uint64_t)item.nFileSizeHigh << 32) | item.nFileSizeLow;
        }
    } while (FindNextFileW(handle, &item));
    FindClose(handle);
#else
    DIR *dir = opendir(path);
    if (dir == NULL) {
        return -1;
    }
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char child[2048];
        struct stat st;
        if (hidx_path_join(child, sizeof(child), path, entry->d_name) != 0 ||
            stat(child, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            uint64_t sub = 0;
            if (hidx_tree_bytes(child, &sub) == 0) {
                total += sub;
            }
        } else {
            total += (uint64_t)st.st_size;
        }
    }
    closedir(dir);
#endif
    *out = total;
    return 0;
}
