/* SPDX-License-Identifier: Apache-2.0 */
/* holo-zip 自测：CRC32 标准向量 + store 往返 + 错误路径。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#define get_process_id() _getpid()
#else
#include <unistd.h>
#define get_process_id() getpid()
#endif

#include "holo/zip.h"

static int failures = 0;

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

/* Writes a one-entry store archive with an arbitrary entry name. The normal
 * writer refuses unsafe names, so this is how hostile archives get built. */
static int write_archive_with_name(const char *path, const char *name) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    unsigned name_len = (unsigned)strlen(name);
    unsigned char local[30];
    memset(local, 0, sizeof(local));
    put32(local, 0x04034b50u);
    put16(local + 4, 20);
    put16(local + 8, 0);
    put16(local + 26, name_len);
    put16(local + 28, 0);
    int ok = fwrite(local, 1, sizeof(local), file) == sizeof(local) &&
             fwrite(name, 1, name_len, file) == name_len;
    uint32_t cd_offset = 30 + name_len;
    unsigned char central[46];
    memset(central, 0, sizeof(central));
    put32(central, 0x02014b50u);
    put16(central + 4, 20);
    put16(central + 6, 20);
    put16(central + 28, name_len);
    put16(central + 30, 0);
    put16(central + 32, 0);
    put32(central + 42, 0);
    ok = ok && fwrite(central, 1, sizeof(central), file) == sizeof(central) &&
         fwrite(name, 1, name_len, file) == name_len;
    uint32_t cd_size = 46 + name_len;
    unsigned char eocd[22];
    memset(eocd, 0, sizeof(eocd));
    put32(eocd, 0x06054b50u);
    put16(eocd + 8, 1);
    put16(eocd + 10, 1);
    put32(eocd + 12, cd_size);
    put32(eocd + 16, cd_offset);
    ok = ok && fwrite(eocd, 1, sizeof(eocd), file) == sizeof(eocd);
    fclose(file);
    return ok ? 0 : -1;
}

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static int read_file(const char *path, char *buffer, size_t capacity) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    size_t read_bytes = fread(buffer, 1, capacity - 1, file);
    fclose(file);
    buffer[read_bytes] = '\0';
    return (int)read_bytes;
}

/* True when the archive contains the given 32-bit signature. */
static int contains_signature(const char *path, uint32_t signature) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    unsigned char buffer[4];
    int found = 0;
    while (fread(buffer, 1, 4, file) == 4) {
        uint32_t value = (uint32_t)buffer[0] | ((uint32_t)buffer[1] << 8) |
                         ((uint32_t)buffer[2] << 16) |
                         ((uint32_t)buffer[3] << 24);
        if (value == signature) {
            found = 1;
            break;
        }
        fseek(file, -3, SEEK_CUR);
    }
    fclose(file);
    return found;
}

int main(void) {
    char error[512];
    char zip_path[512];
    char out_dir[512];
    char first[512];
    char second[512];
    const char *temp = getenv("TEMP");
    if (temp == NULL) {
        temp = ".";
    }

    check("crc32 matches the standard vector",
          holo_crc32("123456789", 9) == 0xCBF43926u);

    snprintf(zip_path, sizeof(zip_path), "%s/holo-zip-test.holo", temp);
    snprintf(out_dir, sizeof(out_dir), "%s/holo-zip-out", temp);

    HoloZipEntry entries[2];
    entries[0].name = "manifest.json";
    entries[0].data = "{\"a\":1}";
    entries[0].size = 7;
    entries[1].name = "payload/pages.tsv";
    entries[1].data = "1\thello\n";
    entries[1].size = 8;

    memset(error, 0, sizeof(error));
    check("write succeeds",
          holo_zip_write(zip_path, entries, 2, error, sizeof(error)) == 0);

    memset(error, 0, sizeof(error));
    check("extract succeeds",
          holo_zip_extract(zip_path, out_dir, error, sizeof(error)) == 0);

    snprintf(first, sizeof(first), "%s/manifest.json", out_dir);
    char buffer[64];
    check("first entry round-trips",
          read_file(first, buffer, sizeof(buffer)) == 7 &&
              strcmp(buffer, "{\"a\":1}") == 0);

    snprintf(second, sizeof(second), "%s/payload/pages.tsv", out_dir);
    check("nested entry is created",
          read_file(second, buffer, sizeof(buffer)) == 8 &&
              strcmp(buffer, "1\thello\n") == 0);

    memset(error, 0, sizeof(error));
    check("missing archive is rejected",
          holo_zip_extract("holo-no-such.holo", out_dir, error, sizeof(error)) !=
              0);
    {
        char hostile[512];
        char hostile_out[512];
        snprintf(hostile, sizeof(hostile), "holo-hostile-%d.holo", (int)get_process_id());
        snprintf(hostile_out, sizeof(hostile_out), "holo-hostile-out-%d",
                 (int)get_process_id());
        memset(error, 0, sizeof(error));
        check("write an archive with a traversal name",
              write_archive_with_name(hostile, "../holo-escaped.txt") == 0);
        memset(error, 0, sizeof(error));
        check("extraction rejects a traversal name",
              holo_zip_extract(hostile, hostile_out, error, sizeof(error)) != 0);
        check("traversal error names the entry", strstr(error, "escapes") != NULL);
        check("traversal did not create the outside file",
              fopen("holo-escaped.txt", "rb") == NULL);
        remove(hostile);

        memset(error, 0, sizeof(error));
        check("write an archive with an absolute name",
              write_archive_with_name(hostile, "/holo-absolute.txt") == 0);
        memset(error, 0, sizeof(error));
        check("extraction rejects an absolute name",
              holo_zip_extract(hostile, hostile_out, error, sizeof(error)) != 0);
        remove(hostile);
    }

    {
        char **names = NULL;
        size_t count = 0;
        memset(error, 0, sizeof(error));
        check("listing names succeeds",
              holo_zip_list_names(zip_path, &names, &count, error,
                                  sizeof(error)) == 0);
        check("listing reports both entries", count == 2);
        check("listing preserves archive order",
              count == 2 && strcmp(names[0], "manifest.json") == 0 &&
                  strcmp(names[1], "payload/pages.tsv") == 0);
        holo_zip_free_names(names, count);
    }

    /* Forced ZIP64: same entries, ZIP64 end records, must still extract. */
    {
        char zip64_path[512];
        char zip64_out[512];
        snprintf(zip64_path, sizeof(zip64_path), "%s/holo-zip64-test.holo", temp);
        snprintf(zip64_out, sizeof(zip64_out), "%s/holo-zip64-out", temp);

        memset(error, 0, sizeof(error));
        check("zip64 write succeeds",
              holo_zip_write_ex(zip64_path, entries, 2, 1, error,
                                sizeof(error)) == 0);
        check("zip64 archive carries the ZIP64 end record",
              contains_signature(zip64_path, 0x06064b50u) == 1);
        check("zip64 archive carries the ZIP64 locator",
              contains_signature(zip64_path, 0x07064b50u) == 1);

        memset(error, 0, sizeof(error));
        check("zip64 extract succeeds",
              holo_zip_extract(zip64_path, zip64_out, error, sizeof(error)) == 0);

        char zip64_first[512];
        snprintf(zip64_first, sizeof(zip64_first), "%s/manifest.json", zip64_out);
        check("zip64 entry round-trips",
              read_file(zip64_first, buffer, sizeof(buffer)) == 7 &&
                  strcmp(buffer, "{\"a\":1}") == 0);

        remove(zip64_first);
        {
            char payload_dir[512];
            char payload_file[512];
            snprintf(payload_dir, sizeof(payload_dir), "%s/payload", zip64_out);
            snprintf(payload_file, sizeof(payload_file), "%s/payload/pages.tsv",
                     zip64_out);
            remove(payload_file);
            remove(payload_dir);
        }
        remove(zip64_out);
        remove(zip64_path);
    }

    remove(second);
    remove(first);
    {
        char payload_dir[512];
        snprintf(payload_dir, sizeof(payload_dir), "%s/payload", out_dir);
        remove(payload_dir);
    }
    remove(out_dir);
    remove(zip_path);

    if (failures != 0) {
        printf("zip tests: %d failure(s)\n", failures);
        return 1;
    }
    printf("zip tests: ok\n");
    return 0;
}
