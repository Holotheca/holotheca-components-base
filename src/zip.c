/* SPDX-License-Identifier: Apache-2.0 */
#include "holo/zip.h"
#include "holo/io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#define holo_mkdir(path) _mkdir(path)
#else
#include <sys/stat.h>
#include <sys/types.h>
#define holo_mkdir(path) mkdir((path), 0777)
#endif

uint32_t holo_crc32(const void *data, size_t len) {
    static uint32_t table[256];
    static int ready = 0;
    if (!ready) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t value = i;
            for (int bit = 0; bit < 8; bit++) {
                value = (value & 1u) ? (0xEDB88320u ^ (value >> 1)) : (value >> 1);
            }
            table[i] = value;
        }
        ready = 1;
    }
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc = table[(crc ^ bytes[i]) & 0xFFu] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
}

static void put_u16(uint8_t *out, uint16_t value) {
    out[0] = (uint8_t)(value & 0xFF);
    out[1] = (uint8_t)(value >> 8);
}

static void put_u32(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)(value & 0xFF);
    out[1] = (uint8_t)((value >> 8) & 0xFF);
    out[2] = (uint8_t)((value >> 16) & 0xFF);
    out[3] = (uint8_t)((value >> 24) & 0xFF);
}

static void put_u64(uint8_t *out, uint64_t value) {
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)((value >> (8 * i)) & 0xFF);
    }
}

static uint16_t get_u16(const uint8_t *in) {
    return (uint16_t)(in[0] | (in[1] << 8));
}

static uint32_t get_u32(const uint8_t *in) {
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) | ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

static uint64_t get_u64(const uint8_t *in) {
    uint64_t value = 0;
    for (int i = 7; i >= 0; i--) {
        value = (value << 8) | in[i];
    }
    return value;
}

int holo_zip_write(const char *path, const HoloZipEntry *entries, size_t count,
                   char *error, size_t error_len) {
    return holo_zip_write_ex(path, entries, count, 0, error, error_len);
}

int holo_zip_write_ex(const char *path, const HoloZipEntry *entries,
                      size_t count, int force_zip64, char *error,
                      size_t error_len) {
    FILE *file = holo_fopen(path, "wb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot open %s for writing", path);
        return -1;
    }

    size_t slots = count == 0 ? 1 : count;
    uint32_t *crcs = (uint32_t *)calloc(slots, sizeof(uint32_t));
    uint64_t *offsets = (uint64_t *)calloc(slots, sizeof(uint64_t));
    int *zip64 = (int *)calloc(slots, sizeof(int));
    if (crcs == NULL || offsets == NULL || zip64 == NULL) {
        free(crcs);
        free(offsets);
        free(zip64);
        fclose(file);
        snprintf(error, error_len, "out of memory");
        return -1;
    }

    uint64_t offset = 0;
    uint8_t header[46];
    uint8_t extra[28];
    int any_zip64 = force_zip64 ? 1 : 0;
    long failed = -1;

    for (size_t i = 0; i < count; i++) {
        size_t name_len = strlen(entries[i].name);
        if (name_len > 0xFFFF) {
            snprintf(error, error_len, "entry name is too long: %s",
                     entries[i].name);
            goto cleanup;
        }
        offsets[i] = offset;
        crcs[i] = holo_crc32(entries[i].data, entries[i].size);
        zip64[i] = (entries[i].size >= 0xFFFFFFFFull ||
                    offset >= 0xFFFFFFFFull)
                       ? 1
                       : 0;
        if (zip64[i]) {
            any_zip64 = 1;
        }

        size_t extra_len = 0;
        if (zip64[i]) {
            extra_len = 20; /* tag + size + uncompressed + compressed */
            put_u16(extra, 0x0001);
            put_u16(extra + 2, 16);
            put_u64(extra + 4, entries[i].size);
            put_u64(extra + 12, entries[i].size);
        }

        memset(header, 0, sizeof(header));
        put_u32(header, 0x04034b50u); /* local file header */
        put_u16(header + 4, zip64[i] ? 45 : 20);
        put_u16(header + 6, 0);  /* flags */
        put_u16(header + 8, 0);  /* store */
        put_u16(header + 10, 0); /* time */
        put_u16(header + 12, 0); /* date */
        put_u32(header + 14, crcs[i]);
        put_u32(header + 18, zip64[i] ? 0xFFFFFFFFu : (uint32_t)entries[i].size);
        put_u32(header + 22, zip64[i] ? 0xFFFFFFFFu : (uint32_t)entries[i].size);
        put_u16(header + 26, (uint16_t)name_len);
        put_u16(header + 28, (uint16_t)extra_len);

        if (fwrite(header, 1, 30, file) != 30 ||
            fwrite(entries[i].name, 1, name_len, file) != name_len ||
            (extra_len > 0 && fwrite(extra, 1, extra_len, file) != extra_len) ||
            (entries[i].size > 0 &&
             fwrite(entries[i].data, 1, entries[i].size, file) != entries[i].size)) {
            snprintf(error, error_len, "cannot write entry %s", entries[i].name);
            goto cleanup;
        }
        offset += 30 + name_len + extra_len + entries[i].size;
    }

    uint64_t directory_start = offset;
    for (size_t i = 0; i < count; i++) {
        size_t name_len = strlen(entries[i].name);
        size_t extra_len = 0;
        if (zip64[i]) {
            extra_len = 28; /* tag + size + uncompressed + compressed + offset */
            put_u16(extra, 0x0001);
            put_u16(extra + 2, 24);
            put_u64(extra + 4, entries[i].size);
            put_u64(extra + 12, entries[i].size);
            put_u64(extra + 20, offsets[i]);
        }

        memset(header, 0, sizeof(header));
        put_u32(header, 0x02014b50u); /* central directory */
        put_u16(header + 4, 45);      /* version made by (ZIP64 capable) */
        put_u16(header + 6, zip64[i] ? 45 : 20);
        put_u16(header + 8, 0);
        put_u16(header + 10, 0);
        put_u16(header + 12, 0);
        put_u16(header + 14, 0);
        put_u32(header + 16, crcs[i]);
        put_u32(header + 20, zip64[i] ? 0xFFFFFFFFu : (uint32_t)entries[i].size);
        put_u32(header + 24, zip64[i] ? 0xFFFFFFFFu : (uint32_t)entries[i].size);
        put_u16(header + 28, (uint16_t)name_len);
        put_u16(header + 30, (uint16_t)extra_len);
        put_u16(header + 32, 0);
        put_u16(header + 34, 0);
        put_u16(header + 36, 0);
        put_u32(header + 38, 0);
        put_u32(header + 42, zip64[i] ? 0xFFFFFFFFu : (uint32_t)offsets[i]);

        if (fwrite(header, 1, 46, file) != 46 ||
            fwrite(entries[i].name, 1, name_len, file) != name_len ||
            (extra_len > 0 && fwrite(extra, 1, extra_len, file) != extra_len)) {
            snprintf(error, error_len, "cannot write directory entry %s",
                     entries[i].name);
            goto cleanup;
        }
        offset += 46 + name_len + extra_len;
    }

    if (count > 0xFFFF) {
        any_zip64 = 1;
    }

    if (any_zip64) {
        uint8_t zip64_end[56];
        memset(zip64_end, 0, sizeof(zip64_end));
        put_u32(zip64_end, 0x06064b50u);
        put_u64(zip64_end + 4, 44); /* size of the remaining record */
        put_u16(zip64_end + 12, 45);
        put_u16(zip64_end + 14, 45);
        put_u64(zip64_end + 24, count);
        put_u64(zip64_end + 32, count);
        put_u64(zip64_end + 40, offset - directory_start);
        put_u64(zip64_end + 48, directory_start);

        uint8_t locator[20];
        memset(locator, 0, sizeof(locator));
        put_u32(locator, 0x07064b50u);
        put_u64(locator + 8, offset);

        if (fwrite(zip64_end, 1, sizeof(zip64_end), file) != sizeof(zip64_end) ||
            fwrite(locator, 1, sizeof(locator), file) != sizeof(locator)) {
            snprintf(error, error_len, "cannot write ZIP64 end record");
            goto cleanup;
        }
        offset += sizeof(zip64_end) + sizeof(locator);
    }

    uint8_t end[22];
    memset(end, 0, sizeof(end));
    put_u32(end, 0x06054b50u);
    put_u16(end + 4, 0);
    put_u16(end + 6, 0);
    put_u16(end + 8, any_zip64 ? 0xFFFF : (uint16_t)count);
    put_u16(end + 10, any_zip64 ? 0xFFFF : (uint16_t)count);
    put_u32(end + 12, any_zip64 ? 0xFFFFFFFFu : (uint32_t)(offset - directory_start));
    put_u32(end + 16, any_zip64 ? 0xFFFFFFFFu : (uint32_t)directory_start);
    put_u16(end + 20, 0);

    if (fwrite(end, 1, sizeof(end), file) != sizeof(end)) {
        snprintf(error, error_len, "cannot write archive end");
        goto cleanup;
    }

    failed = 0;
cleanup:
    free(crcs);
    free(offsets);
    free(zip64);
    if (fclose(file) != 0 && failed == 0) {
        snprintf(error, error_len, "cannot close %s", path);
        return -1;
    }
    return failed;
}

/* Creates dest_dir/a/b for a relative path; returns 0 on success. */
static int make_parent_dirs(const char *dest_dir, const char *name,
                            char *error, size_t error_len) {
    char path[2048];
    int n = snprintf(path, sizeof(path), "%s/%s", dest_dir, name);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        snprintf(error, error_len, "path is too long: %s", name);
        return -1;
    }
    for (char *p = path + strlen(dest_dir) + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            holo_mkdir(path);
            *p = '/';
        }
    }
    return 0;
}

static int is_safe_entry_name(const char *name) {
    if (name == NULL || name[0] == '\0' || name[0] == '/') {
        return 0;
    }
    if (strstr(name, "..") != NULL) {
        return 0;
    }
    if (strchr(name, '\\') != NULL || strchr(name, ':') != NULL) {
        return 0;
    }
    return 1;
}

/* Copies up to max values out of the ZIP64 extended-information extra field. */
static size_t read_zip64_extra(const uint8_t *extra, size_t extra_len,
                               uint64_t *values, size_t max) {
    size_t position = 0;
    while (position + 4 <= extra_len) {
        uint16_t tag = get_u16(extra + position);
        uint16_t length = get_u16(extra + position + 2);
        if (position + 4 + length > extra_len) {
            return 0;
        }
        if (tag == 0x0001) {
            size_t available = length / 8;
            size_t count = available < max ? available : max;
            for (size_t i = 0; i < count; i++) {
                values[i] = get_u64(extra + position + 4 + i * 8);
            }
            return count;
        }
        position += 4 + length;
    }
    return 0;
}

int holo_zip_extract(const char *path, const char *dest_dir, char *error,
                     size_t error_len) {
    holo_mkdir(dest_dir); /* best effort; a missing path fails below */
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot open %s", path);
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        snprintf(error, error_len, "cannot seek %s", path);
        return -1;
    }
    long size = ftell(file);
    if (size < 22) {
        fclose(file);
        snprintf(error, error_len, "%s is not a ZIP archive", path);
        return -1;
    }
    rewind(file);
    uint8_t *bytes = (uint8_t *)malloc((size_t)size);
    if (bytes == NULL) {
        fclose(file);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    if (fread(bytes, 1, (size_t)size, file) != (size_t)size) {
        free(bytes);
        fclose(file);
        snprintf(error, error_len, "cannot read %s", path);
        return -1;
    }
    fclose(file);

    /* Locate the end-of-central-directory record (comment may follow). */
    long eocd = -1;
    long lowest = size > 65557 ? size - 65557 : 0;
    for (long i = size - 22; i >= lowest; i--) {
        if (get_u32(bytes + i) == 0x06054b50u) {
            eocd = i;
            break;
        }
    }
    if (eocd < 0) {
        free(bytes);
        snprintf(error, error_len, "%s has no ZIP end record", path);
        return -1;
    }

    uint64_t count = get_u16(bytes + eocd + 10);
    uint64_t directory_start = get_u32(bytes + eocd + 16);

    if (count == 0xFFFF || directory_start == 0xFFFFFFFFu) {
        if (eocd < 20 || get_u32(bytes + eocd - 20) != 0x07064b50u) {
            free(bytes);
            snprintf(error, error_len, "%s is missing the ZIP64 locator", path);
            return -1;
        }
        uint64_t zip64_eocd = get_u64(bytes + eocd - 20 + 8);
        if (zip64_eocd + 56 > (uint64_t)size ||
            get_u32(bytes + zip64_eocd) != 0x06064b50u) {
            free(bytes);
            snprintf(error, error_len, "%s has a bad ZIP64 end record", path);
            return -1;
        }
        count = get_u64(bytes + zip64_eocd + 32);
        directory_start = get_u64(bytes + zip64_eocd + 48);
    }

    if (count > 1000000 || directory_start + 46 * count > (uint64_t)size) {
        free(bytes);
        snprintf(error, error_len, "%s has a truncated directory", path);
        return -1;
    }

    uint64_t position = directory_start;
    for (uint64_t i = 0; i < count; i++) {
        if (position + 46 > (uint64_t)size) {
            free(bytes);
            snprintf(error, error_len, "%s has a truncated directory entry", path);
            return -1;
        }
        if (get_u32(bytes + position) != 0x02014b50u) {
            free(bytes);
            snprintf(error, error_len, "%s has a bad directory entry", path);
            return -1;
        }
        uint16_t method = get_u16(bytes + position + 10);
        uint32_t crc = get_u32(bytes + position + 16);
        uint64_t compressed = get_u32(bytes + position + 20);
        uint64_t uncompressed = get_u32(bytes + position + 24);
        uint16_t name_len = get_u16(bytes + position + 28);
        uint16_t extra_len = get_u16(bytes + position + 30);
        uint16_t comment_len = get_u16(bytes + position + 32);
        uint64_t local_offset = get_u32(bytes + position + 42);

        char name[1024];
        if (name_len >= sizeof(name)) {
            free(bytes);
            snprintf(error, error_len, "entry name is too long");
            return -1;
        }
        if (position + 46 + name_len > (uint64_t)size) {
            free(bytes);
            snprintf(error, error_len, "%s has a truncated entry name", path);
            return -1;
        }
        memcpy(name, bytes + position + 46, name_len);
        name[name_len] = '\0';

        if (position + 46 + name_len + extra_len > (uint64_t)size) {
            free(bytes);
            snprintf(error, error_len, "%s has truncated extra data", path);
            return -1;
        }
        if (uncompressed == 0xFFFFFFFFu || compressed == 0xFFFFFFFFu ||
            local_offset == 0xFFFFFFFFu) {
            uint64_t values[3];
            size_t available = read_zip64_extra(
                bytes + position + 46 + name_len, extra_len, values, 3);
            size_t used = 0;
            if (uncompressed == 0xFFFFFFFFu) {
                if (used >= available) {
                    free(bytes);
                    snprintf(error, error_len, "%s has an incomplete ZIP64 entry",
                             path);
                    return -1;
                }
                uncompressed = values[used++];
            }
            if (compressed == 0xFFFFFFFFu) {
                if (used >= available) {
                    free(bytes);
                    snprintf(error, error_len, "%s has an incomplete ZIP64 entry",
                             path);
                    return -1;
                }
                compressed = values[used++];
            }
            if (local_offset == 0xFFFFFFFFu) {
                if (used >= available) {
                    free(bytes);
                    snprintf(error, error_len, "%s has an incomplete ZIP64 entry",
                             path);
                    return -1;
                }
                local_offset = values[used++];
            }
        }

        if (method != 0) {
            free(bytes);
            snprintf(error, error_len,
                     "entry %s uses compression (method %u); only store is supported",
                     name, (unsigned)method);
            return -1;
        }
        if (!is_safe_entry_name(name)) {
            free(bytes);
            snprintf(error, error_len, "entry name escapes the target: %s", name);
            return -1;
        }
        if (local_offset + 30 > (uint64_t)size) {
            free(bytes);
            snprintf(error, error_len, "entry %s points past the file", name);
            return -1;
        }
        uint16_t local_name_len = get_u16(bytes + local_offset + 26);
        uint16_t local_extra_len = get_u16(bytes + local_offset + 28);
        uint64_t data_start =
            local_offset + 30 + local_name_len + local_extra_len;
        if (data_start + compressed > (uint64_t)size) {
            free(bytes);
            snprintf(error, error_len, "entry %s is truncated", name);
            return -1;
        }
        if (holo_crc32(bytes + data_start, (size_t)compressed) != crc) {
            free(bytes);
            snprintf(error, error_len, "entry %s fails its CRC check", name);
            return -1;
        }
        if (uncompressed != compressed) {
            free(bytes);
            snprintf(error, error_len, "entry %s has inconsistent sizes", name);
            return -1;
        }

        if (make_parent_dirs(dest_dir, name, error, error_len) != 0) {
            free(bytes);
            return -1;
        }
        char out_path[2048];
        int n = snprintf(out_path, sizeof(out_path), "%s/%s", dest_dir, name);
        if (n <= 0 || (size_t)n >= sizeof(out_path)) {
            free(bytes);
            snprintf(error, error_len, "path is too long: %s", name);
            return -1;
        }
        FILE *out = holo_fopen(out_path, "wb");
        if (out == NULL) {
            free(bytes);
            snprintf(error, error_len, "cannot write %s", out_path);
            return -1;
        }
        if (compressed > 0 &&
            fwrite(bytes + data_start, 1, (size_t)compressed, out) !=
                (size_t)compressed) {
            fclose(out);
            free(bytes);
            snprintf(error, error_len, "cannot write %s", out_path);
            return -1;
        }
        fclose(out);

        position += 46 + name_len + extra_len + comment_len;
    }
    free(bytes);
    return 0;
}

int holo_zip_extract_list(const char *path, const char *dest_dir,
                          char ***out_names, size_t *out_count, char *error,
                          size_t error_len) {
    if (out_names != NULL) {
        *out_names = NULL;
    }
    if (out_count != NULL) {
        *out_count = 0;
    }
    if (out_names == NULL || out_count == NULL) {
        snprintf(error, error_len, "invalid output pointers");
        return -1;
    }
    if (holo_zip_extract(path, dest_dir, error, error_len) != 0) {
        return -1;
    }
    /* The names are read back from the same validated central directory
     * representation used by the extraction, in archive order.  Listing
     * initializes its outputs to NULL/0 on every failure path. */
    return holo_zip_list_names(path, out_names, out_count, error, error_len);
}

void holo_zip_free_names(char **names, size_t count) {
    if (names == NULL) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        free(names[i]);
    }
    free(names);
}

/* Lists entry names by walking the central directory (no data extraction). */
int holo_zip_list_names(const char *path, char ***out_names, size_t *out_count,
                        char *error, size_t error_len) {
    if (out_names == NULL || out_count == NULL) {
        snprintf(error, error_len, "invalid output pointers");
        return -1;
    }
    *out_names = NULL;
    *out_count = 0;

    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot open %s", path);
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        snprintf(error, error_len, "cannot seek %s", path);
        return -1;
    }
    long size = ftell(file);
    if (size < 22) {
        fclose(file);
        snprintf(error, error_len, "%s is not a ZIP archive", path);
        return -1;
    }
    rewind(file);
    uint8_t *bytes = (uint8_t *)malloc((size_t)size);
    if (bytes == NULL) {
        fclose(file);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    if (fread(bytes, 1, (size_t)size, file) != (size_t)size) {
        free(bytes);
        fclose(file);
        snprintf(error, error_len, "cannot read %s", path);
        return -1;
    }
    fclose(file);

    long eocd = -1;
    long lowest = size > 65557 ? size - 65557 : 0;
    for (long i = size - 22; i >= lowest; i--) {
        if (get_u32(bytes + i) == 0x06054b50u) {
            eocd = i;
            break;
        }
    }
    if (eocd < 0) {
        free(bytes);
        snprintf(error, error_len, "%s has no ZIP end record", path);
        return -1;
    }

    uint64_t count = get_u16(bytes + eocd + 10);
    uint64_t directory_start = get_u32(bytes + eocd + 16);
    if (count == 0xFFFF || directory_start == 0xFFFFFFFFu) {
        if (eocd < 20 || get_u32(bytes + eocd - 20) != 0x07064b50u) {
            free(bytes);
            snprintf(error, error_len, "%s is missing the ZIP64 locator", path);
            return -1;
        }
        uint64_t zip64_eocd = get_u64(bytes + eocd - 20 + 8);
        if (zip64_eocd + 56 > (uint64_t)size ||
            get_u32(bytes + zip64_eocd) != 0x06064b50u) {
            free(bytes);
            snprintf(error, error_len, "%s has a bad ZIP64 end record", path);
            return -1;
        }
        count = get_u64(bytes + zip64_eocd + 32);
        directory_start = get_u64(bytes + zip64_eocd + 48);
    }
    if (count > 1000000) {
        free(bytes);
        snprintf(error, error_len, "%s has too many entries", path);
        return -1;
    }

    char **names = (char **)calloc(count == 0 ? 1 : (size_t)count, sizeof(char *));
    if (names == NULL) {
        free(bytes);
        snprintf(error, error_len, "out of memory");
        return -1;
    }

    uint64_t position = directory_start;
    for (uint64_t i = 0; i < count; i++) {
        if (position + 46 > (uint64_t)size) {
            holo_zip_free_names(names, (size_t)i);
            free(bytes);
            snprintf(error, error_len, "%s has a truncated directory entry", path);
            return -1;
        }
        if (get_u32(bytes + position) != 0x02014b50u) {
            holo_zip_free_names(names, (size_t)i);
            free(bytes);
            snprintf(error, error_len, "%s has a bad directory entry", path);
            return -1;
        }
        uint16_t name_len = get_u16(bytes + position + 28);
        uint16_t extra_len = get_u16(bytes + position + 30);
        uint16_t comment_len = get_u16(bytes + position + 32);
        if (position + 46 + name_len > (uint64_t)size) {
            holo_zip_free_names(names, (size_t)i);
            free(bytes);
            snprintf(error, error_len, "%s has a truncated entry name", path);
            return -1;
        }
        names[i] = (char *)malloc(name_len + 1);
        if (names[i] == NULL) {
            holo_zip_free_names(names, (size_t)i);
            free(bytes);
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        memcpy(names[i], bytes + position + 46, name_len);
        names[i][name_len] = '\0';
        position += 46 + name_len + extra_len + comment_len;
    }

    free(bytes);
    *out_names = names;
    *out_count = (size_t)count;
    return 0;
}
