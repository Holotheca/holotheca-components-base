/* SPDX-License-Identifier: Apache-2.0 */
/* Shared helpers for the WP05 index tests (not a test target itself). */
#ifndef HOLO_INDEX_TEST_UTIL_H
#define HOLO_INDEX_TEST_UTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define IDX_MKDIR(p) _mkdir(p)
#define IDX_PID() ((int)_getpid())
#else
#include <sys/stat.h>
#include <unistd.h>
#define IDX_MKDIR(p) mkdir(p, 0700)
#define IDX_PID() ((int)getpid())
#endif

#include "holo/io.h"
#include "holo/index.h"
#include "holo/store.h"

static int idx_failures = 0;

static void idx_check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        idx_failures++;
    }
}

static int idx_write(const char *path, const char *text) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    size_t len = strlen(text);
    int ok = len == 0 || fwrite(text, 1, len, file) == len;
    if (fclose(file) != 0) {
        ok = 0;
    }
    return ok ? 0 : -1;
}

static int idx_write_bytes(const char *path, const unsigned char *data,
                           size_t len) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    int ok = len == 0 || fwrite(data, 1, len, file) == len;
    if (fclose(file) != 0) {
        ok = 0;
    }
    return ok ? 0 : -1;
}

static unsigned char *idx_read_bytes(const char *path, size_t *out_len) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return NULL;
    }
    long size = ftell(file);
    if (size < 0 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }
    unsigned char *data = (unsigned char *)malloc((size_t)size + 1);
    if (data == NULL) {
        fclose(file);
        return NULL;
    }
    size_t got = size == 0 ? 0 : fread(data, 1, (size_t)size, file);
    fclose(file);
    if (got != (size_t)size) {
        free(data);
        return NULL;
    }
    data[size] = 0;
    if (out_len != NULL) {
        *out_len = (size_t)size;
    }
    return data;
}

static int idx_mkdir_path(const char *path) {
    if (IDX_MKDIR(path) == 0) {
        return 0;
    }
    return 0; /* already exists */
}

/* Fresh directory <cwd>/holo-wp05-<label>-<pid>. */
static void idx_temp_root(char *out, size_t out_cap, const char *label) {
    snprintf(out, out_cap, "holo-wp05-%s-%d", label, IDX_PID());
    holo_remove_tree_all(out);
    IDX_MKDIR(out);
}

static void idx_cleanup(const char *dir) {
    holo_remove_tree_all(dir);
}

static int idx_make_subdir(const char *root, char *out, size_t out_cap,
                           const char *sub) {
    snprintf(out, out_cap, "%s/%s", root, sub);
    holo_remove_tree_all(out);
    return IDX_MKDIR(out);
}

static int idx_write_nodes(const char *dir, const char *jsonl) {
    char path[1200];
    snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
    return idx_write(path, jsonl);
}

/* Equal-length replacement of the first `needle` in a file (tamper tests). */
static int idx_replace_equal(const char *path, const char *needle,
                             const char *replacement) {
    size_t len = 0;
    size_t nlen = strlen(needle);
    size_t rlen = strlen(replacement);
    unsigned char *data = idx_read_bytes(path, &len);
    if (data == NULL || nlen != rlen) {
        free(data);
        return -1;
    }
    for (size_t i = 0; i + nlen <= len; i++) {
        if (memcmp(data + i, needle, nlen) == 0) {
            memcpy(data + i, replacement, rlen);
            int ok = idx_write_bytes(path, data, len);
            free(data);
            return ok;
        }
    }
    free(data);
    return -1;
}

/* Replaces the first occurrence of `needle` with `replacement` (any length). */
static int idx_replace_text(const char *path, const char *needle,
                            const char *replacement) {
    size_t len = 0;
    size_t nlen = strlen(needle);
    size_t rlen = strlen(replacement);
    unsigned char *data = idx_read_bytes(path, &len);
    if (data == NULL || nlen == 0) {
        free(data);
        return -1;
    }
    for (size_t i = 0; i + nlen <= len; i++) {
        if (memcmp(data + i, needle, nlen) == 0) {
            size_t next_len = len - nlen + rlen;
            unsigned char *next = (unsigned char *)malloc(next_len + 1);
            if (next == NULL) {
                free(data);
                return -1;
            }
            memcpy(next, data, i);
            memcpy(next + i, replacement, rlen);
            memcpy(next + i + rlen, data + i + nlen, len - i - nlen);
            int ok = idx_write_bytes(path, next, next_len);
            free(next);
            free(data);
            return ok;
        }
    }
    free(data);
    return -1;
}

/* Copies the index's source nodes.jsonl so a second store has the same data. */
static int idx_copy_file(const char *from, const char *to) {
    size_t len = 0;
    unsigned char *data = idx_read_bytes(from, &len);
    if (data == NULL) {
        return -1;
    }
    int ok = idx_write_bytes(to, data, len);
    free(data);
    return ok;
}

#endif /* HOLO_INDEX_TEST_UTIL_H */
