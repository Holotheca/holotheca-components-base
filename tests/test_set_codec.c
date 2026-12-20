/* SPDX-License-Identifier: Apache-2.0 */
/*
 * B02: block codec 0/1, logical read_at, v1/v2 equivalence and the fixed
 * rejection samples from tests/fixtures/codec-matrix.json.
 *
 * Usage: test_set_codec.exe <path/to/codec-matrix.json>
 * The JSON is the replayable matrix: every `reject_sample` is applied to a
 * freshly written chunk and the documented error substring must show up.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define get_pid() _getpid()
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_pid() getpid()
#endif

#include <zstd.h>
#include "holo/json.h"
#include "holo/set.h"
#include "holo/sha256.h"

static int failures = 0;
static int checks = 0;

static void check(const char *name, int condition) {
    checks++;
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static unsigned char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) {
        fclose(f);
        return NULL;
    }
    unsigned char *buf = (unsigned char *)malloc((size_t)n + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *len = (size_t)n;
    return buf;
}

static int write_file(const char *path, const unsigned char *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return -1;
    }
    int ok = (len == 0 || fwrite(data, 1, len, f) == len);
    fclose(f);
    return ok ? 0 : -1;
}

static void put_u32(unsigned char *out, unsigned int v) {
    out[0] = (unsigned char)(v & 0xFF);
    out[1] = (unsigned char)((v >> 8) & 0xFF);
    out[2] = (unsigned char)((v >> 16) & 0xFF);
    out[3] = (unsigned char)((v >> 24) & 0xFF);
}

static unsigned int get_u32(const unsigned char *in) {
    return (unsigned int)in[0] | ((unsigned int)in[1] << 8) |
           ((unsigned int)in[2] << 16) | ((unsigned int)in[3] << 24);
}

static const unsigned char ENTRY_A[] = "alpha";
static const unsigned char ENTRY_B[] = "beta!";

static void make_v1_chunk(const char *path) {
    char da[65], db[65];
    holo_sha256_hex(ENTRY_A, 5, da);
    holo_sha256_hex(ENTRY_B, 5, db);
    char header[1024];
    int n = snprintf(header, sizeof(header),
                     "{\"version\":1,\"entries\":["
                     "{\"path\":\"a.txt\",\"offset\":0,\"length\":5,\"sha256\":\"%s\"},"
                     "{\"path\":\"b.txt\",\"offset\":5,\"length\":5,\"sha256\":\"%s\"}]}",
                     da, db);
    unsigned char length[4];
    put_u32(length, (unsigned int)n);
    unsigned char *file = (unsigned char *)malloc(12 + (size_t)n + 10);
    memcpy(file, "HOLOCHN1", 8);
    memcpy(file + 8, length, 4);
    memcpy(file + 12, header, (size_t)n);
    memcpy(file + 12 + n, "alphabeta!", 10);
    write_file(path, file, 12 + (size_t)n + 10);
    free(file);
}

static int base_chunk(const char *path, int codec) {
    HoloChunkEntry entries[2] = {
        {"a.txt", ENTRY_A, 5},
        {"b.txt", ENTRY_B, 5},
    };
    char error[512] = {0};
    return holo_chunk_write_ex(path, entries, 2, codec, error, sizeof(error));
}

/* Rewrites the first occurrence of `old` inside the header; updates the
 * header length. Returns 0 when the patch was applied. */
static int rewrite_header_last(const char *path, const char *old,
                               const char *new_text, int last) {
    size_t size = 0;
    unsigned char *bytes = read_file(path, &size);
    if (bytes == NULL || size < 12) {
        free(bytes);
        return -1;
    }
    unsigned int header_len = get_u32(bytes + 8);
    if ((size_t)header_len + 12 > size) {
        free(bytes);
        return -1;
    }
    char *header = (char *)malloc(header_len + 1);
    if (header == NULL) {
        free(bytes);
        return -1;
    }
    memcpy(header, bytes + 12, header_len);
    header[header_len] = '\0';
    char *at = strstr(header, old);
    if (at != NULL && last) {
        char *next = at;
        while ((next = strstr(next + 1, old)) != NULL) {
            at = next;
        }
    }
    if (at == NULL) {
        free(header);
        free(bytes);
        return -1;
    }
    size_t old_len = strlen(old);
    size_t new_len = strlen(new_text);
    size_t rest = (size_t)header_len - (size_t)(at - header) - old_len;
    size_t new_header_len = (size_t)header_len - old_len + new_len;
    unsigned char *out = (unsigned char *)malloc(12 + new_header_len + (size - 12 - header_len));
    if (out == NULL) {
        free(header);
        free(bytes);
        return -1;
    }
    size_t head_at = (size_t)(at - header);
    memcpy(out, "HOLOCHN1", 8);
    put_u32(out + 8, (unsigned int)new_header_len);
    memcpy(out + 12, header, head_at);
    memcpy(out + 12 + head_at, new_text, new_len);
    memcpy(out + 12 + head_at + new_len, at + old_len, rest);
    memcpy(out + 12 + new_header_len, bytes + 12 + header_len, size - 12 - header_len);
    int rc = write_file(path, out, 12 + new_header_len + (size - 12 - header_len));
    free(out);
    free(header);
    free(bytes);
    return rc;
}

static int rewrite_header(const char *path, const char *old, const char *new_text) {
    return rewrite_header_last(path, old, new_text, 0);
}

static int apply_mutation(const char *path, const char *mutation, long long value,
                          const char *old, const char *new_text) {
    if (strcmp(mutation, "rewrite") == 0) {
        return rewrite_header_last(path, old, new_text, 0);
    }
    if (strcmp(mutation, "rewrite_last") == 0) {
        return rewrite_header_last(path, old, new_text, 1);
    }
    size_t size = 0;
    unsigned char *bytes = read_file(path, &size);
    if (bytes == NULL || size < 13) {
        free(bytes);
        return -1;
    }
    int rc = 0;
    if (strcmp(mutation, "truncate") == 0) {
        rc = write_file(path, bytes, size - (size_t)value);
    } else if (strcmp(mutation, "flip_payload") == 0) {
        bytes[size - 1] ^= 0x5A;
        rc = write_file(path, bytes, size);
    } else if (strcmp(mutation, "header_len") == 0) {
        put_u32(bytes + 8, (unsigned int)value);
        rc = write_file(path, bytes, size);
    } else if (strcmp(mutation, "magic") == 0) {
        bytes[0] = 'X';
        rc = write_file(path, bytes, size);
    } else {
        rc = -1;
    }
    free(bytes);
    return rc;
}

static int json_int(const HoloJsonValue *object, const char *key, long long *out) {
    return holo_json_get_integer(holo_json_get(object, key), out);
}

static int json_eq(const HoloJsonValue *object, const char *key, const char *text) {
    const char *value = holo_json_get_string(holo_json_get(object, key), NULL);
    return value != NULL && strcmp(value, text) == 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *matrix_path = argc > 1 ? argv[1] : "tests/fixtures/codec-matrix.json";
    size_t matrix_len = 0;
    unsigned char *matrix_bytes = read_file(matrix_path, &matrix_len);
    check("matrix fixture is readable", matrix_bytes != NULL);
    if (matrix_bytes == NULL) {
        printf("set codec tests: FAILED (no matrix)\n");
        return 1;
    }
    char jerror[256] = {0};
    HoloJson *matrix = holo_json_parse((const char *)matrix_bytes, matrix_len, jerror,
                                       sizeof(jerror));
    free(matrix_bytes);
    check("matrix parses as JSON", matrix != NULL);
    if (matrix == NULL) {
        printf("set codec tests: FAILED (%s)\n", jerror);
        return 1;
    }
    const HoloJsonValue *root = holo_json_root(matrix);
    check("matrix kind is holo.codec-matrix", json_eq(root, "kind", "holo.codec-matrix"));
    long long matrix_version = 0;
    check("matrix version is 1", json_int(root, "version", &matrix_version) && matrix_version == 1);

    /* B01 dependency pin: the fixture, the vendored library and the compiled
     * binary must name the same zstd. */
    const HoloJsonValue *zstd = holo_json_get(root, "zstd");
    const char *zstd_pin = holo_json_get_string(holo_json_get(zstd, "version"), NULL);
    check("vendored zstd version equals the fixture pin 1.5.6",
          zstd_pin != NULL && strcmp(zstd_pin, "1.5.6") == 0);
    check("linked zstd runtime version equals the fixture pin",
          zstd_pin != NULL && strcmp(ZSTD_versionString(), zstd_pin) == 0);
    printf("INFO zstd runtime=%s fixture_pin=%s\n", ZSTD_versionString(),
           zstd_pin == NULL ? "(null)" : zstd_pin);

    /* Write only under %TEMP%/holo-b02-<pid> (the harness sets TEMP to G:).
     * Earlier versions used relative names and littered the repo cwd when the
     * test was run from the repo root; keep the working tree clean. */
    char scratch[400];
    {
        const char *tmp = getenv("TEMP");
        if (tmp == NULL || tmp[0] == '\0') {
            tmp = getenv("TMP");
        }
        if (tmp == NULL || tmp[0] == '\0') {
            tmp = ".";
        }
        snprintf(scratch, sizeof(scratch), "%s/holo-b02-%d", tmp, (int)get_pid());
#ifdef _WIN32
        _mkdir(scratch);
#else
        mkdir(scratch, 0777);
#endif
    }
    char path0[512], path1[512], pathv1[512], pathm[512];
    snprintf(path0, sizeof(path0), "%s/holo-codec-c0-%d.chunk", scratch, (int)get_pid());
    snprintf(path1, sizeof(path1), "%s/holo-codec-c1-%d.chunk", scratch, (int)get_pid());
    snprintf(pathv1, sizeof(pathv1), "%s/holo-codec-v1-%d.chunk", scratch, (int)get_pid());
    snprintf(pathm, sizeof(pathm), "%s/holo-codec-mut-%d.chunk", scratch, (int)get_pid());

    check("write v2 codec 0 chunk", base_chunk(path0, 0) == 0);
    check("write v2 codec 1 chunk", base_chunk(path1, 1) == 0);
    make_v1_chunk(pathv1);

    /* ---- matrix acceptance rows that name reader "wp02" ---------------- */
    const HoloJsonValue *acceptance = holo_json_get(root, "acceptance");
    size_t acceptance_count = acceptance == NULL ? 0 : holo_json_size(acceptance);
    check("matrix has acceptance rows", acceptance_count >= 6);
    int wp02_rows = 0;
    for (size_t i = 0; i < acceptance_count; i++) {
        const HoloJsonValue *row = holo_json_at(acceptance, i);
        if (!json_eq(row, "reader", "wp02")) {
            continue;
        }
        wp02_rows++;
        const char *id = holo_json_get_string(holo_json_get(row, "id"), NULL);
        long long block_version = 0, codec = 0;
        int accept_expected = 0;
        json_int(row, "block_version", &block_version);
        json_int(row, "codec", &codec);
        holo_json_get_bool(holo_json_get(row, "accept"), &accept_expected);
        const char *error_contains =
            holo_json_get_string(holo_json_get(row, "error_contains"), NULL);
        const char *base = "codec0";
        if (block_version == 1) {
            base = "v1";
        } else if (codec == 1) {
            base = "codec1";
        }
        const char *source = strcmp(base, "v1") == 0 ? pathv1
                             : (strcmp(base, "codec1") == 0 ? path1 : path0);
        /* Start from a fresh copy of the base chunk. */
        size_t base_size = 0;
        unsigned char *base_bytes = read_file(source, &base_size);
        write_file(pathm, base_bytes, base_size);
        free(base_bytes);
        if (block_version == 3) {
            rewrite_header(pathm, "\"version\":2", "\"version\":3");
        }
        if (block_version == 2 && codec >= 2) {
            rewrite_header(pathm, "\"codec\":0", "\"codec\":7");
        }
        char error[1024] = {0};
        uint8_t *data = NULL;
        size_t len = 0;
        int rc = holo_chunk_read_entry(pathm, "a.txt", &data, &len, error,
                                       sizeof(error));
        int ok = (rc == 0);
        char label[256];
        snprintf(label, sizeof(label), "matrix %s: accepted=%d", id == NULL ? "?" : id, ok);
        if (accept_expected) {
            check(label, ok && len == 5 && memcmp(data, ENTRY_A, 5) == 0);
        } else {
            check(label, !ok && error_contains != NULL && strstr(error, error_contains) != NULL);
            if (ok == 0 && error_contains != NULL && strstr(error, error_contains) == NULL) {
                printf("INFO %s error was: %s\n", id == NULL ? "?" : id, error);
            }
        }
        free(data);
        if (ok && accept_expected) {
            char verror[1024] = {0};
            check("matrix row verify agrees", holo_chunk_verify(pathm, verror, sizeof(verror)) == 0);
        }
    }
    check("matrix executed at least 5 wp02 acceptance rows", wp02_rows >= 5);

    /* ---- reject samples: every documented mutation must be rejected ----- */
    const HoloJsonValue *samples = holo_json_get(root, "reject_samples");
    size_t sample_count = samples == NULL ? 0 : holo_json_size(samples);
    check("matrix has reject samples", sample_count >= 10);
    for (size_t i = 0; i < sample_count; i++) {
        const HoloJsonValue *sample = holo_json_at(samples, i);
        const char *id = holo_json_get_string(holo_json_get(sample, "id"), NULL);
        const char *base = holo_json_get_string(holo_json_get(sample, "base"), NULL);
        const char *mutation = holo_json_get_string(holo_json_get(sample, "mutation"), NULL);
        const char *old = holo_json_get_string(holo_json_get(sample, "old"), NULL);
        const char *new_text = holo_json_get_string(holo_json_get(sample, "new"), NULL);
        const char *error_contains =
            holo_json_get_string(holo_json_get(sample, "error_contains"), NULL);
        long long value = 0;
        json_int(sample, "value", &value);
        const char *source = (base != NULL && strcmp(base, "codec1") == 0) ? path1 : path0;
        size_t base_size = 0;
        unsigned char *base_bytes = read_file(source, &base_size);
        int prepared = base_bytes != NULL && write_file(pathm, base_bytes, base_size) == 0;
        free(base_bytes);
        if (prepared) {
            prepared = apply_mutation(pathm, mutation == NULL ? "" : mutation, value,
                                      old, new_text) == 0;
        }
        char error[1024] = {0};
        int rejected = prepared && holo_chunk_verify(pathm, error, sizeof(error)) != 0;
        char label[256];
        snprintf(label, sizeof(label), "reject %s", id == NULL ? "?" : id);
        check(label, rejected && error_contains != NULL &&
                         strstr(error, error_contains) != NULL);
        if (prepared && error_contains != NULL && strstr(error, error_contains) == NULL) {
            printf("INFO %s error was: %s\n", id == NULL ? "?" : id, error);
        }
    }
    remove(pathm);

    /* ---- v1 / v2 equivalence (entry, read_at, empty, tail) ------------- */
    {
        const char *paths[3] = {pathv1, path0, path1};
        const char *names[3] = {"v1", "v2 codec 0", "v2 codec 1"};
        for (int k = 0; k < 3; k++) {
            char label[128], error[512] = {0};
            uint8_t *data = NULL;
            size_t len = 0;
            snprintf(label, sizeof(label), "%s: read entry a.txt", names[k]);
            check(label, holo_chunk_read_entry(paths[k], "a.txt", &data, &len, error,
                                               sizeof(error)) == 0 &&
                             len == 5 && memcmp(data, ENTRY_A, 5) == 0);
            free(data);
            data = NULL;
            snprintf(label, sizeof(label), "%s: cross-entry read_at [3,7)", names[k]);
            check(label, holo_chunk_read_at(paths[k], 3, 4, &data, &len, error,
                                            sizeof(error)) == 0 &&
                             len == 4 && memcmp(data, "habe", 4) == 0);
            free(data);
            data = NULL;
            snprintf(label, sizeof(label), "%s: tail read_at [8,10)", names[k]);
            check(label, holo_chunk_read_at(paths[k], 8, 2, &data, &len, error,
                                            sizeof(error)) == 0 &&
                             len == 2 && memcmp(data, "a!", 2) == 0);
            free(data);
            data = NULL;
            snprintf(label, sizeof(label), "%s: empty read at the end", names[k]);
            check(label, holo_chunk_read_at(paths[k], 10, 0, &data, &len, error,
                                            sizeof(error)) == 0 && len == 0);
            free(data);
            data = NULL;
            snprintf(label, sizeof(label), "%s: out-of-range read is rejected", names[k]);
            check(label, holo_chunk_read_at(paths[k], 8, 4, &data, &len, error,
                                            sizeof(error)) != 0);
            snprintf(label, sizeof(label), "%s: one byte past the end is rejected", names[k]);
            check(label, holo_chunk_read_at(paths[k], 11, 0, &data, &len, error,
                                            sizeof(error)) != 0);
        }
    }

    /* ---- metadata and codec defaults ----------------------------------- */
    {
        HoloChunkMeta meta;
        char error[512] = {0};
        check("meta of codec 0 chunk", holo_chunk_meta(path0, &meta, error, sizeof(error)) == 0);
        check("codec 0 meta: version 2, codec 0, 2 entries, 10 bytes",
              meta.version == 2 && meta.codec == 0 && meta.entry_count == 2 &&
                  meta.logical_bytes == 10 && meta.payload_bytes == 10);
        check("meta of codec 1 chunk", holo_chunk_meta(path1, &meta, error, sizeof(error)) == 0);
        long long saved = (long long)meta.payload_bytes;
        check("codec 1 meta: version 2, codec 1, logical 10 bytes",
              meta.version == 2 && meta.codec == 1 && meta.entry_count == 2 &&
                  meta.logical_bytes == 10);
        check("codec 1 chunk actually shrinks or stays within the bound",
              meta.payload_bytes <= 128 && meta.payload_bytes > 0);
        printf("INFO codec1 encoded_payload_bytes=%lld logical_bytes=%llu\n", saved,
               (unsigned long long)meta.logical_bytes);
        check("meta of v1 chunk is version 1 codec 0",
              holo_chunk_meta(pathv1, &meta, error, sizeof(error)) == 0 &&
                  meta.version == 1 && meta.codec == 0 && meta.entry_count == 2);
    }
    {
        HoloChunkEntry entry = {"x.txt", (const uint8_t *)"xyz", 3};
        char error[512] = {0};
        check("writer default is v2 codec 0",
              holo_chunk_write(pathm, &entry, 1, error, sizeof(error)) == 0);
        HoloChunkMeta meta;
        check("writer default header says version 2 codec 0",
              holo_chunk_meta(pathm, &meta, error, sizeof(error)) == 0 &&
                  meta.version == 2 && meta.codec == 0);
        check("writer rejects unknown codec 7",
              holo_chunk_write_ex(pathm, &entry, 1, 7, error, sizeof(error)) != 0 &&
                  strstr(error, "codec 7") != NULL);
        check("writer rejects unsafe path",
              holo_chunk_write_ex(pathm, &(HoloChunkEntry){"../x", (const uint8_t *)"x", 1}, 1,
                                  0, error, sizeof(error)) != 0);
        /* duplicate path is rejected */
        HoloChunkEntry dup[2] = {{"x.txt", (const uint8_t *)"a", 1},
                                 {"x.txt", (const uint8_t *)"b", 1}};
        check("writer rejects duplicate entry paths",
              holo_chunk_write_ex(pathm, dup, 2, 0, error, sizeof(error)) != 0);
    }

    /* ---- zstd wrappers: capacity checks and round trip ------------------ */
    {
        char text[512];
        for (size_t i = 0; i < sizeof(text); i++) {
            text[i] = (char)('a' + (int)(i % 5));
        }
        size_t text_len = sizeof(text);
        size_t bound = holo_zstd_compress_bound(text_len);
        unsigned char *packed = (unsigned char *)malloc(bound + 1);
        unsigned char back[1024];
        size_t packed_len = 0, back_len = 0;
        char error[256] = {0};
        check("zstd wrapper compresses",
              holo_zstd_compress((const uint8_t *)text, text_len, packed, bound,
                                 &packed_len, error, sizeof(error)) == 0 &&
                  packed_len > 0 && packed_len < text_len);
        check("zstd wrapper decompresses",
              holo_zstd_decompress(packed, packed_len, back, sizeof(back), &back_len,
                                   error, sizeof(error)) == 0 &&
                  back_len == text_len && memcmp(back, text, text_len) == 0);
        check("zstd wrapper rejects too small destination",
              holo_zstd_compress((const uint8_t *)text, text_len, packed, 4, &packed_len,
                                 error, sizeof(error)) != 0);
        check("zstd wrapper rejects too small decompression buffer",
              holo_zstd_decompress(packed, packed_len, back, 4, &back_len, error,
                                   sizeof(error)) != 0);
        /* a truncated frame is rejected */
        check("zstd wrapper rejects a truncated frame",
              holo_zstd_decompress(packed, packed_len / 2, back, sizeof(back), &back_len,
                                   error, sizeof(error)) != 0);
        free(packed);
    }

    remove(path0);
    remove(path1);
    remove(pathv1);
#ifdef _WIN32
    _rmdir(scratch);
#else
    rmdir(scratch);
#endif
    printf("set codec tests: %s (%d checks, %d failures)\n",
           failures == 0 ? "ok" : "FAILED", checks, failures);
    holo_json_free(matrix);
    return failures == 0 ? 0 : 1;
}
