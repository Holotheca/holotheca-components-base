/* SPDX-License-Identifier: Apache-2.0 */
/* holo-set 自测：块往返、按名取对象、缺条目、坏 magic、篡改、越界。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#define get_pid() _getpid()
#else
#include <unistd.h>
#define get_pid() getpid()
#endif

#include "holo/set.h"

static int failures = 0;

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static int write_raw(const char *path, const unsigned char *data, size_t len) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    int ok = fwrite(data, 1, len, file) == len;
    fclose(file);
    return ok ? 0 : -1;
}

int main(void) {
    char chunk[512];
    snprintf(chunk, sizeof(chunk), "holo-chunk-%d.chunk", (int)get_pid());

    const unsigned char text[] = "{\"id\":\"a\"}";
    const unsigned char blob[6] = {0x00, 0x01, 0xFE, 0xFF, 0x00, 0x7F};
    HoloChunkEntry entries[2] = {
        {"nodes/a.json", text, sizeof(text) - 1},
        {"blobs/b.bin", blob, sizeof(blob)},
    };

    char error[1024] = {0};
    check("write a two-entry chunk",
          holo_chunk_write(chunk, entries, 2, error, sizeof(error)) == 0);

    size_t count = 0;
    check("count reads two entries",
          holo_chunk_count(chunk, &count, error, sizeof(error)) == 0 && count == 2);

    {
        uint8_t *data = NULL;
        size_t len = 0;
        check("read the text entry",
              holo_chunk_read_entry(chunk, "nodes/a.json", &data, &len, error,
                                    sizeof(error)) == 0);
        check("text entry round-trips",
              len == sizeof(text) - 1 && memcmp(data, text, len) == 0);
        free(data);
    }
    {
        uint8_t *data = NULL;
        size_t len = 0;
        check("read the binary entry",
              holo_chunk_read_entry(chunk, "blobs/b.bin", &data, &len, error,
                                    sizeof(error)) == 0);
        check("binary entry round-trips",
              len == sizeof(blob) && memcmp(data, blob, len) == 0);
        free(data);
    }

    check("verify accepts the chunk",
          holo_chunk_verify(chunk, error, sizeof(error)) == 0);
    /* Range reads by payload offset (used by holoset manifests). */
    {
        uint8_t *data = NULL;
        size_t len = 0;
        check("read_at reads a prefix",
              holo_chunk_read_at(chunk, 0, 5, &data, &len, error, sizeof(error)) == 0);
        check("read_at prefix matches",
              len == 5 && memcmp(data, text, 5) == 0);
        free(data);
        data = NULL;
        len = 0;
        check("read_at reads across the second entry",
              holo_chunk_read_at(chunk, sizeof(text) - 1, 3, &data, &len, error,
                                 sizeof(error)) == 0);
        check("read_at across entries matches",
              len == 3 && memcmp(data, blob, 3) == 0);
        free(data);
        data = NULL;
        len = 0;
        check("read_at rejects an out-of-range span",
              holo_chunk_read_at(chunk, 0, 1000000, &data, &len, error,
                                 sizeof(error)) != 0);
    }

    {
        uint8_t *data = NULL;
        size_t len = 0;
        check("missing entry is rejected",
              holo_chunk_read_entry(chunk, "nodes/zzz.json", &data, &len, error,
                                    sizeof(error)) != 0);
        check("traversal name is rejected",
              holo_chunk_read_entry(chunk, "../x", &data, &len, error,
                                    sizeof(error)) != 0);
    }

    /* Tamper one payload byte, then verify fails. */
    {
        FILE *file = fopen(chunk, "rb+");
        unsigned char byte = 0;
        int ok = file != NULL && fseek(file, -1, SEEK_END) == 0 &&
                 fread(&byte, 1, 1, file) == 1;
        if (file != NULL) {
            fseek(file, -1, SEEK_END);
            byte ^= 0x01;
            ok = ok && fwrite(&byte, 1, 1, file) == 1;
            fclose(file);
        }
        check("tampered chunk is rejected",
              ok && holo_chunk_verify(chunk, error, sizeof(error)) != 0);
    }

    /* Bad magic. */
    {
        char bad[512];
        snprintf(bad, sizeof(bad), "holo-chunk-bad-%d.chunk", (int)get_pid());
        check("write a file with a bad magic",
              write_raw(bad, (const unsigned char *)"NOTACHN1\x00\x00\x00\x00\x00", 16) == 0);
        size_t ignored = 0;
        check("bad magic is rejected",
              holo_chunk_count(bad, &ignored, error, sizeof(error)) != 0);
        remove(bad);
    }

    /* Unsafe and duplicate paths are rejected at write time. */
    {
        HoloChunkEntry bad_entries[2] = {
            {"../escape", text, 1},
            {"nodes/a.json", text, 1},
        };
        check("unsafe path is rejected at write",
              holo_chunk_write(chunk, bad_entries, 2, error, sizeof(error)) != 0);
        HoloChunkEntry dup[2] = {
            {"nodes/a.json", text, 1},
            {"nodes/a.json", blob, 1},
        };
        check("duplicate path is rejected at write",
              holo_chunk_write(chunk, dup, 2, error, sizeof(error)) != 0);
    }

    remove(chunk);
    /* ADR-0017 clause 2: a v2 chunk naming an unknown codec is rejected, not
     * guessed. Patch the header text of a freshly written chunk and re-read.
     * Codec 1 is no longer unknown after WP02/B02, so the unknown-codec sample
     * uses codec 7 (the full matrix lives in tests/fixtures/codec-matrix.json
     * and tests/test_set_codec.c). */
    {
        char patch_path[512];
        snprintf(patch_path, sizeof(patch_path), "holo-set-codec-%d.chunk",
                 (int)get_pid());
        HoloChunkEntry entry = {"a.txt", (const uint8_t *)"alpha", 5};
        char error[512] = {0};
        check("write a v2 chunk",
              holo_chunk_write(patch_path, &entry, 1, error, sizeof(error)) == 0);
        FILE *file = fopen(patch_path, "rb");
        long size = 0;
        char *bytes = NULL;
        if (file != NULL) {
            fseek(file, 0, SEEK_END);
            size = ftell(file);
            fseek(file, 0, SEEK_SET);
            bytes = (char *)malloc((size_t)size);
            if (bytes != NULL) {
                size = (long)fread(bytes, 1, (size_t)size, file);
            }
            fclose(file);
        }
        check("read the chunk back", bytes != NULL);
        if (bytes != NULL) {
            // The 4-byte header length before the JSON contains NUL bytes, so
            // start the search after magic + header_len.
            char *codec = strstr(bytes + 12, "\"codec\":0");
            check("the chunk header declares codec 0", codec != NULL);
            if (codec != NULL) {
                codec[8] = '7';
                file = fopen(patch_path, "wb");
                if (file != NULL) {
                    fwrite(bytes, 1, (size_t)size, file);
                    fclose(file);
                }
                uint8_t *data = NULL;
                size_t len = 0;
                check("an unknown codec is rejected",
                      holo_chunk_read_entry(patch_path, "a.txt", &data, &len,
                                            error, sizeof(error)) != 0);
                check("the rejection names the codec",
                      strstr(error, "codec 7") != NULL);
            }
            free(bytes);
        }
        remove(patch_path);
    }
    printf("set tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
