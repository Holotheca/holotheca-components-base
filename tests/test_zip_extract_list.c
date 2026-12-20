/* SPDX-License-Identifier: Apache-2.0 */
/*
 * holo_zip_extract_list public-API regression.
 *
 * The default build checks results and output initialization.  Building with
 * -DHOLO_TRACK_ALLOCS and GNU ld's --wrap for malloc/calloc/realloc/free also
 * checks that every call returns to its baseline allocation count, including
 * malformed archives and partial extraction failures.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <process.h>
#define get_process_id() _getpid()
#define make_dir(path) _mkdir(path)
#define remove_dir(path) _rmdir(path)
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_process_id() getpid()
#define make_dir(path) mkdir((path), 0700)
#define remove_dir(path) rmdir(path)
#endif

#include "holo/zip.h"

#ifdef HOLO_TRACK_ALLOCS
static long g_live = 0;
void *__real_malloc(size_t n);
void *__real_calloc(size_t n, size_t size);
void *__real_realloc(void *p, size_t n);
void __real_free(void *p);
void *__wrap_malloc(size_t n) {
    void *p = __real_malloc(n);
    if (p != NULL) g_live++;
    return p;
}
void *__wrap_calloc(size_t n, size_t size) {
    void *p = __real_calloc(n, size);
    if (p != NULL) g_live++;
    return p;
}
void *__wrap_realloc(void *old, size_t n) {
    void *p = __real_realloc(old, n);
    if (old == NULL && p != NULL) g_live++;
    if (old != NULL && n == 0 && p == NULL) g_live--;
    return p;
}
void __wrap_free(void *p) {
    if (p != NULL) g_live--;
    __real_free(p);
}
static long live_allocs(void) { return g_live; }
#else
static long live_allocs(void) { return 0; }
#endif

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

static void put16(unsigned char *out, unsigned value) {
    out[0] = (unsigned char)(value & 0xFF);
    out[1] = (unsigned char)((value >> 8) & 0xFF);
}

static void put32(unsigned char *out, uint32_t value) {
    out[0] = (unsigned char)(value & 0xFF);
    out[1] = (unsigned char)((value >> 8) & 0xFF);
    out[2] = (unsigned char)((value >> 16) & 0xFF);
    out[3] = (unsigned char)((value >> 24) & 0xFF);
}

static uint32_t get32(const unsigned char *in) {
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

static int write_text(const char *path, const void *data, size_t len) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) return -1;
    int ok = len == 0 || fwrite(data, 1, len, file) == len;
    return fclose(file) == 0 && ok ? 0 : -1;
}

/* Writes a one-entry store archive with an arbitrary (possibly unsafe) name. */
static int write_archive_with_name(const char *path, const char *name) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) return -1;
    unsigned name_len = (unsigned)strlen(name);
    unsigned char local[30];
    memset(local, 0, sizeof(local));
    put32(local, 0x04034b50u);
    put16(local + 4, 20);
    put16(local + 8, 0);
    put16(local + 26, name_len);
    int ok = fwrite(local, 1, sizeof(local), file) == sizeof(local) &&
             (name_len == 0 || fwrite(name, 1, name_len, file) == name_len);
    uint32_t cd_offset = 30 + name_len;
    unsigned char central[46];
    memset(central, 0, sizeof(central));
    put32(central, 0x02014b50u);
    put16(central + 4, 20);
    put16(central + 6, 20);
    put16(central + 28, name_len);
    put32(central + 42, 0);
    ok = ok && fwrite(central, 1, sizeof(central), file) == sizeof(central) &&
         (name_len == 0 || fwrite(name, 1, name_len, file) == name_len);
    unsigned char eocd[22];
    memset(eocd, 0, sizeof(eocd));
    put32(eocd, 0x06054b50u);
    put16(eocd + 8, 1);
    put16(eocd + 10, 1);
    put32(eocd + 12, 46 + name_len);
    put32(eocd + 16, cd_offset);
    ok = ok && fwrite(eocd, 1, sizeof(eocd), file) == sizeof(eocd);
    int closed = fclose(file) == 0;
    return ok && closed ? 0 : -1;
}

static unsigned char *read_all(const char *path, size_t *out_len) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) return NULL;
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    if (size < 0) {
        fclose(file);
        return NULL;
    }
    rewind(file);
    unsigned char *bytes = (unsigned char *)malloc((size_t)size + 1);
    if (bytes == NULL) {
        fclose(file);
        return NULL;
    }
    if (size > 0 && fread(bytes, 1, (size_t)size, file) != (size_t)size) {
        free(bytes);
        fclose(file);
        return NULL;
    }
    fclose(file);
    bytes[size] = 0;
    *out_len = (size_t)size;
    return bytes;
}

static long read_small(const char *path, char *out, size_t cap) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) return -1;
    size_t n = fread(out, 1, cap - 1, file);
    fclose(file);
    out[n] = '\0';
    return (long)n;
}

/* Extract and free result, returning the net tracked allocation delta. */
static long extract_checked(const char *archive, const char *dest,
                            char ***names, size_t *count, int *rc,
                            char *error, size_t error_len, int free_names) {
    long before = live_allocs();
    memset(error, 0, error_len);
    *rc = holo_zip_extract_list(archive, dest, names, count, error, error_len);
    if (free_names) holo_zip_free_names(*names, *count);
    return live_allocs() - before;
}

int main(void) {
    char temp[512];
    const char *env_temp = getenv("TEMP");
    if (env_temp == NULL || env_temp[0] == '\0') env_temp = ".";
    snprintf(temp, sizeof(temp), "%s/holo-zipxl-%d", env_temp, (int)get_process_id());
    make_dir(temp);
    char archive[700];
    char zip64[700];
    char empty_zip[700];
    snprintf(archive, sizeof(archive), "%s/normal.holo", temp);
    snprintf(zip64, sizeof(zip64), "%s/zip64.holo", temp);
    snprintf(empty_zip, sizeof(empty_zip), "%s/empty.holo", temp);
    char error[512];
    char **names = NULL;
    size_t count = 77;
    int rc = 0;

    HoloZipEntry entries[3];
    entries[0].name = "manifest.json";
    entries[0].data = "{\"a\":1}";
    entries[0].size = 7;
    entries[1].name = "payload/pages.tsv";
    entries[1].data = "1\thello\n";
    entries[1].size = 8;
    entries[2].name = "empty.txt";
    entries[2].data = NULL;
    entries[2].size = 0;
    check("normal archive written",
          holo_zip_write(archive, entries, 3, error, sizeof(error)) == 0);
    check("forced ZIP64 archive written",
          holo_zip_write_ex(zip64, entries, 3, 1, error, sizeof(error)) == 0);
    check("zero-entry archive written",
          holo_zip_write(empty_zip, NULL, 0, error, sizeof(error)) == 0);

    {
        char dest[700];
        char path[900];
        char body[64];
        snprintf(dest, sizeof(dest), "%s/out-normal", temp);
        long before = live_allocs();
        error[0] = '\0';
        rc = holo_zip_extract_list(archive, dest, &names, &count, error,
                                   sizeof(error));
        check("normal extract_list succeeds", rc == 0 && error[0] == '\0');
        check("normal extract_list returns count 3", count == 3 && names != NULL);
        check("normal extract_list preserves archive order and exact names",
              count == 3 && names != NULL &&
                  strcmp(names[0], "manifest.json") == 0 &&
                  strcmp(names[1], "payload/pages.tsv") == 0 &&
                  strcmp(names[2], "empty.txt") == 0);
        snprintf(path, sizeof(path), "%s/manifest.json", dest);
        check("first returned entry is extracted",
              read_small(path, body, sizeof(body)) == 7 &&
                  strcmp(body, "{\"a\":1}") == 0);
        snprintf(path, sizeof(path), "%s/payload/pages.tsv", dest);
        check("nested returned entry is extracted",
              read_small(path, body, sizeof(body)) == 8 &&
                  strcmp(body, "1\thello\n") == 0);
        snprintf(path, sizeof(path), "%s/empty.txt", dest);
        check("empty returned entry exists with size 0",
              read_small(path, body, sizeof(body)) == 0);
        holo_zip_free_names(names, count);
        names = NULL;
        count = 77;
        check("normal extract_list returns to allocation baseline",
              live_allocs() == before);
    }
    {
        char **listed = NULL;
        size_t listed_count = 0;
        error[0] = '\0';
        check("list_names still agrees after extraction",
              holo_zip_list_names(archive, &listed, &listed_count, error,
                                  sizeof(error)) == 0 &&
                  listed_count == 3 &&
                  strcmp(listed[0], "manifest.json") == 0 &&
                  strcmp(listed[1], "payload/pages.tsv") == 0 &&
                  strcmp(listed[2], "empty.txt") == 0);
        holo_zip_free_names(listed, listed_count);
    }
    {
        char dest[700];
        snprintf(dest, sizeof(dest), "%s/out-zip64", temp);
        long delta = extract_checked(zip64, dest, &names, &count, &rc,
                                     error, sizeof(error), 1);
        check("ZIP64 extract_list succeeds with 3 names",
              rc == 0 && count == 3 && names != NULL && delta == 0);
        names = NULL;
        count = 77;
    }
    {
        char dest[700];
        snprintf(dest, sizeof(dest), "%s/out-empty", temp);
        long delta = extract_checked(empty_zip, dest, &names, &count, &rc,
                                     error, sizeof(error), 1);
        check("zero-entry extract_list succeeds with an empty list",
              rc == 0 && count == 0 && delta == 0);
        names = NULL;
        count = 77;
    }

    /* Errors initialize outputs and release partial work. */
    {
        char missing[700];
        snprintf(missing, sizeof(missing), "%s/no-such-archive.holo", temp);
        names = (char **)(uintptr_t)1;
        count = 99;
        snprintf(error, sizeof(error), "stale");
        long before = live_allocs();
        rc = holo_zip_extract_list(missing, temp, &names, &count, error,
                                   sizeof(error));
        check("missing archive is rejected with cleared outputs",
              rc != 0 && names == NULL && count == 0 &&
                  strstr(error, "cannot open") != NULL &&
                  live_allocs() == before);
    }
    {
        char dummy[700];
        names = (char **)(uintptr_t)1;
        count = 99;
        snprintf(error, sizeof(error), "stale");
        rc = holo_zip_extract_list(archive, temp, NULL, &count, error,
                                   sizeof(error));
        check("null names output is rejected",
              rc != 0 && count == 0 &&
                  strstr(error, "invalid output pointers") != NULL);
        names = (char **)(uintptr_t)1;
        count = 99;
        snprintf(dummy, sizeof(dummy), "%s/must-not-extract", temp);
        rc = holo_zip_extract_list(archive, dummy, &names, NULL, error,
                                   sizeof(error));
        check("null count output is rejected without extraction",
              rc != 0 && names == NULL &&
                  strstr(error, "invalid output pointers") != NULL);
    }

    /* Build malformed variants from the normal archive bytes. */
    size_t normal_len = 0;
    unsigned char *normal = read_all(archive, &normal_len);
    check("normal archive bytes readable", normal != NULL && normal_len > 100);
    char bad[700];
    snprintf(bad, sizeof(bad), "%s/bad.holo", temp);
    {
        const char *not_zip = "this is not a zip archive and is long enough";
        check("non-ZIP written",
              write_text(bad, not_zip, strlen(not_zip)) == 0);
        long delta = extract_checked(bad, temp, &names, &count, &rc, error,
                                     sizeof(error), 0);
        check("non-ZIP is rejected with cleared outputs",
              rc != 0 && names == NULL && count == 0 &&
                  strstr(error, "no ZIP end record") != NULL && delta == 0);
    }
    {
        check("truncated archive written",
              write_text(bad, normal, normal_len - 10) == 0);
        long delta = extract_checked(bad, temp, &names, &count, &rc, error,
                                     sizeof(error), 0);
        check("truncated EOCD is rejected with cleared outputs",
              rc != 0 && names == NULL && count == 0 &&
                  strstr(error, "no ZIP end record") != NULL && delta == 0);
    }
    {
        /* Corrupt the second entry's payload (CRC failure after entry 1 was
         * already extracted): no name list may escape. */
        unsigned char *copy = (unsigned char *)malloc(normal_len);
        check("corrupt-CRC copy allocated", copy != NULL);
        if (copy != NULL) {
            memcpy(copy, normal, normal_len);
            unsigned char *payload = NULL;
            for (size_t i = 0; i + 8 <= normal_len; i++) {
                if (memcmp(copy + i, "1\thello\n", 8) == 0) {
                    payload = copy + i;
                    break;
                }
            }
            if (payload != NULL) payload[0] = 'X';
            check("corrupt-CRC archive written", payload != NULL &&
                  write_text(bad, copy, normal_len) == 0);
            free(copy);
            char dest[700];
            snprintf(dest, sizeof(dest), "%s/out-crc", temp);
            long delta = extract_checked(bad, dest, &names, &count, &rc, error,
                                         sizeof(error), 0);
            check("CRC failure is rejected with cleared outputs",
                  rc != 0 && names == NULL && count == 0 &&
                      strstr(error, "CRC") != NULL && delta == 0);
        }
    }
    {
        /* Change central-directory method of the first entry to deflate. */
        unsigned char *copy = (unsigned char *)malloc(normal_len);
        check("copied archive allocated for method patch", copy != NULL);
        if (copy != NULL) {
            memcpy(copy, normal, normal_len);
            unsigned char *central = NULL;
            for (size_t i = 0; i + 46 <= normal_len; i++) {
                if (get32(copy + i) == 0x02014b50u) {
                    central = copy + i;
                    break;
                }
            }
            if (central != NULL) put16(central + 10, 8);
            check("compressed-method archive written", central != NULL &&
                  write_text(bad, copy, normal_len) == 0);
            free(copy);
            long delta = extract_checked(bad, temp, &names, &count, &rc, error,
                                         sizeof(error), 0);
            check("compressed entry is rejected with cleared outputs",
                  rc != 0 && names == NULL && count == 0 &&
                      strstr(error, "only store") != NULL && delta == 0);
        }
    }
    {
        unsigned char *copy = (unsigned char *)malloc(normal_len);
        check("copied archive allocated for directory corruption", copy != NULL);
        if (copy != NULL) {
            memcpy(copy, normal, normal_len);
            unsigned char *central = NULL;
            for (size_t i = 0; i + 46 <= normal_len; i++) {
                if (get32(copy + i) == 0x02014b50u) {
                    central = copy + i;
                    break;
                }
            }
            if (central != NULL) central[0] = 0;
            check("corrupt-directory archive written", central != NULL &&
                  write_text(bad, copy, normal_len) == 0);
            free(copy);
            long delta = extract_checked(bad, temp, &names, &count, &rc, error,
                                         sizeof(error), 0);
            check("bad central-directory entry is rejected cleanly",
                  rc != 0 && names == NULL && count == 0 &&
                      strstr(error, "bad directory entry") != NULL &&
                      delta == 0);
        }
    }
    {
        check("traversal-name archive written",
              write_archive_with_name(bad, "../holo-xl-escaped.txt") == 0);
        names = (char **)(uintptr_t)1;
        count = 99;
        long before = live_allocs();
        rc = holo_zip_extract_list(bad, temp, &names, &count, error,
                                   sizeof(error));
        check("traversal name is rejected with cleared outputs",
              rc != 0 && names == NULL && count == 0 &&
                  strstr(error, "escapes") != NULL &&
                  live_allocs() == before && fopen("holo-xl-escaped.txt", "rb") == NULL);
    }
    {
        check("absolute-name archive written",
              write_archive_with_name(bad, "/holo-xl-absolute.txt") == 0);
        names = (char **)(uintptr_t)1;
        count = 99;
        long before = live_allocs();
        rc = holo_zip_extract_list(bad, temp, &names, &count, error,
                                   sizeof(error));
        check("absolute name is rejected with cleared outputs",
              rc != 0 && names == NULL && count == 0 &&
                  strstr(error, "escapes") != NULL &&
                  live_allocs() == before);
    }
    {
        check("empty-name archive can be constructed",
              write_archive_with_name(bad, "") == 0);
        names = (char **)(uintptr_t)1;
        count = 99;
        long before = live_allocs();
        rc = holo_zip_extract_list(bad, temp, &names, &count, error,
                                   sizeof(error));
        check("empty entry name is rejected with cleared outputs",
              rc != 0 && names == NULL && count == 0 &&
                  strstr(error, "escapes") != NULL &&
                  live_allocs() == before);
    }
    free(normal);

    /* Best-effort cleanup of the tree created above. */
    {
        const char *suffixes[] = {
            "/manifest.json", "/payload/pages.tsv", "/payload", "/empty.txt",
            "/out-normal/manifest.json", "/out-normal/payload/pages.tsv",
            "/out-normal/payload", "/out-normal/empty.txt",
            "/out-zip64/manifest.json", "/out-zip64/payload/pages.tsv",
            "/out-zip64/payload", "/out-zip64/empty.txt",
            "/out-crc/manifest.json", "/out-crc/payload/pages.tsv",
            "/out-crc/payload", "/out-crc/empty.txt",
            "/normal.holo", "/zip64.holo", "/empty.holo", "/bad.holo",
            "/out-normal", "/out-zip64", "/out-empty", "/out-crc", ""
        };
        char path[900];
        for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
            snprintf(path, sizeof(path), "%s%s", temp, suffixes[i]);
            if (suffixes[i][0] == '\0' || strstr(suffixes[i], "/payload") != NULL ||
                (strncmp(suffixes[i], "/out-", 5) == 0 &&
                 strchr(suffixes[i] + 5, '/') == NULL))
                remove_dir(path);
            else
                remove(path);
        }
    }

    if (failures != 0) {
        printf("zip extract_list tests: %d/%d failed\n", failures, checks);
        return 1;
    }
    printf("zip extract_list tests: %d checks ok\n", checks);
    return 0;
}
