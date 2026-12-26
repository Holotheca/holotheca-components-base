/* SPDX-License-Identifier: Apache-2.0 */
/* holo-bundle native single-file package: random-access reader, deep
 * verifier and the thin `holotheca bundle ...` command surface. */
#include "holo/bundle.h"
#include "holo/json.h"
#include "holo/sha256.h"
#include "holo/zip.h"
#include "holo/index.h"
#include "holo/io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <math.h>
#include <ctype.h>
#ifdef _WIN32
#include <io.h>
#define bundle_fseek _fseeki64
#define bundle_ftell _ftelli64
#else
#include <unistd.h>
#define bundle_fseek fseeko
#define bundle_ftell ftello
#endif
#include <zstd.h>

#define BUNDLE_CACHE_SLOTS 64
#define BUNDLE_HDR_HASH_LEN 32

static const unsigned char BUNDLE_MAGIC[8] = {'H','O','L','O','B','N','1',0};
static const unsigned char BUNDLE_BLOCK_MAGIC[8] = {'H','B','L','K','1',0,0,0};
static const unsigned char BUNDLE_END_MAGIC[8] = {'H','O','L','O','E','N','D','1'};

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}
static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static uint64_t rd64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}
typedef struct CacheSlot {
    uint64_t block;
    unsigned char *data;
    size_t len;
    int valid;
} CacheSlot;

struct HoloBundleTable {
    const char *name;
    const char *origin;
    uint64_t data_offset;
    uint64_t data_length;
    uint64_t dir_offset;
    uint64_t row_count;
    size_t col_count;
    HoloBundleColumn *columns;
};

typedef struct HoloBundleNativeIndex {
    const char *table;
    const char *column;
    const char *kind;
    const char *encoding;
    const char *key_type;
    const char *sha256;
    uint64_t logical_offset;
    uint64_t length;
    uint64_t entries_start;
    uint64_t entry_count;
    uint64_t doc_count;
    uint64_t term_count;
    uint64_t token_count;
} HoloBundleNativeIndex;

struct HoloBundle {
    FILE *file;
    HoloJson *catalog;
    const char *package_id;
    uint64_t file_size;
    uint64_t header_size;
    uint64_t block_size;
    uint64_t block_count;
    uint64_t block_table_offset;
    uint64_t catalog_offset;
    uint64_t catalog_len;
    unsigned char catalog_sha[32];
    uint64_t *block_offsets;
    CacheSlot cache[BUNDLE_CACHE_SLOTS];
    int cache_next;
    HoloBundleTable *tables;
    size_t table_count;
    HoloBundleAttachment *attachments;
    size_t attachment_count;
    HoloBundleNativeIndex *indexes;
    size_t index_count;
};

static uint64_t g_bundle_io_blocks_loaded = 0;
static uint64_t g_bundle_io_cache_hits = 0;
static uint64_t g_bundle_io_block_header_bytes = 0;
static uint64_t g_bundle_io_stored_payload_bytes = 0;
static uint64_t g_bundle_io_raw_block_bytes = 0;
static uint64_t g_bundle_io_raw_blocks = 0;
static uint64_t g_bundle_io_compressed_blocks = 0;
static int g_bundle_io_report_enabled = 0;

void holo_bundle_read_stats_reset(void) {
    g_bundle_io_blocks_loaded = 0;
    g_bundle_io_cache_hits = 0;
    g_bundle_io_block_header_bytes = 0;
    g_bundle_io_stored_payload_bytes = 0;
    g_bundle_io_raw_block_bytes = 0;
    g_bundle_io_raw_blocks = 0;
    g_bundle_io_compressed_blocks = 0;
}

void holo_bundle_read_stats(HoloBundleReadStats *out) {
    if (out == NULL) return;
    memset(out, 0, sizeof(*out));
    out->blocks_loaded = g_bundle_io_blocks_loaded;
    out->cache_hits = g_bundle_io_cache_hits;
    out->block_header_bytes = g_bundle_io_block_header_bytes;
    out->stored_payload_bytes = g_bundle_io_stored_payload_bytes;
    out->raw_block_bytes = g_bundle_io_raw_block_bytes;
    out->raw_blocks = g_bundle_io_raw_blocks;
    out->compressed_blocks = g_bundle_io_compressed_blocks;
}

int holo_bundle_io_stats_begin(void) {
    const char *setting = getenv("HOLO_SQL_IO_STATS");
    g_bundle_io_report_enabled =
        setting != NULL && setting[0] != '\0';
    if (g_bundle_io_report_enabled) holo_bundle_read_stats_reset();
    return g_bundle_io_report_enabled;
}

void holo_bundle_io_stats_end(void) {
    if (!g_bundle_io_report_enabled) return;
    g_bundle_io_report_enabled = 0;
    fprintf(stderr,
            "{\"io_stats\":{\"blocks_loaded\":%llu,\"cache_hits\":%llu,"
            "\"block_header_bytes\":%llu,\"stored_payload_bytes\":%llu,"
            "\"raw_block_bytes\":%llu,\"raw_blocks\":%llu,"
            "\"compressed_blocks\":%llu}}\n",
            (unsigned long long)g_bundle_io_blocks_loaded,
            (unsigned long long)g_bundle_io_cache_hits,
            (unsigned long long)g_bundle_io_block_header_bytes,
            (unsigned long long)g_bundle_io_stored_payload_bytes,
            (unsigned long long)g_bundle_io_raw_block_bytes,
            (unsigned long long)g_bundle_io_raw_blocks,
            (unsigned long long)g_bundle_io_compressed_blocks);
    fflush(stderr);
}

static int fail(char *error, size_t error_len, const char *message) {
    if (error != NULL && error_len > 0) snprintf(error, error_len, "%s", message);
    return -1;
}

int holo_bundle_row_decode(const unsigned char *record, size_t record_len,
                           HoloBundleValue *values, size_t capacity,
                           size_t *value_count, char *error, size_t error_len) {
    if (record == NULL || value_count == NULL) return fail(error, error_len, "invalid row decode arguments");
    *value_count = 0;
    if (record_len < 4) return fail(error, error_len, "row record is shorter than its count");
    uint32_t count = rd32(record);
    if (count > capacity) return fail(error, error_len, "row value buffer is too small");
    size_t pos = 4;
    for (uint32_t i = 0; i < count; i++) {
        if (pos >= record_len) return fail(error, error_len, "row ends before its value tag");
        unsigned tag = record[pos++];
        HoloBundleValue v;
        memset(&v, 0, sizeof(v));
        if (tag == HOLO_BUNDLE_NULL) {
            v.type = HOLO_BUNDLE_NULL;
        } else if (tag == HOLO_BUNDLE_INTEGER) {
            if (record_len - pos < 8) return fail(error, error_len, "truncated integer value");
            uint64_t raw = rd64(record + pos);
            int64_t s = (int64_t)raw;
            v.type = HOLO_BUNDLE_INTEGER;
            v.integer = (long long)s;
            pos += 8;
        } else if (tag == HOLO_BUNDLE_REAL) {
            if (record_len - pos < 8) return fail(error, error_len, "truncated real value");
            uint64_t raw = rd64(record + pos);
            double d;
            memcpy(&d, &raw, sizeof(d));
            v.type = HOLO_BUNDLE_REAL;
            v.real = d;
            pos += 8;
        } else if (tag == HOLO_BUNDLE_TEXT || tag == HOLO_BUNDLE_BLOB) {
            if (record_len - pos < 4) return fail(error, error_len, "truncated value length");
            uint32_t len = rd32(record + pos);
            pos += 4;
            if (len > record_len - pos) return fail(error, error_len, "value extends past row record");
            v.type = tag == HOLO_BUNDLE_TEXT ? HOLO_BUNDLE_TEXT : HOLO_BUNDLE_BLOB;
            v.bytes = record + pos;
            v.len = len;
            pos += len;
        } else {
            return fail(error, error_len, "unknown row value tag");
        }
        values[i] = v;
    }
    if (pos != record_len) return fail(error, error_len, "trailing bytes in row record");
    *value_count = count;
    return 0;
}

static int get_block(const HoloBundle *bundle, uint64_t index,
                     const unsigned char **data, size_t *len,
                     char *error, size_t error_len) {
    HoloBundle *b = (HoloBundle *)bundle;
    if (index >= b->block_count) return fail(error, error_len, "logical block index out of range");
    for (int i = 0; i < BUNDLE_CACHE_SLOTS; i++) {
        if (b->cache[i].valid && b->cache[i].block == index) {
            g_bundle_io_cache_hits++;
            *data = b->cache[i].data;
            *len = b->cache[i].len;
            return 0;
        }
    }
    uint64_t off = b->block_offsets[index];
    if (bundle_fseek(b->file, (long long)off, SEEK_SET) != 0)
        return fail(error, error_len, "cannot seek to block header");
    unsigned char hdr[24];
    if (fread(hdr, 1, sizeof(hdr), b->file) != sizeof(hdr))
        return fail(error, error_len, "truncated block header");
    if (memcmp(hdr, BUNDLE_BLOCK_MAGIC, 8) != 0) return fail(error, error_len, "bad block magic");
    unsigned codec = hdr[8];
    uint32_t raw_len = rd32(hdr + 12);
    uint32_t stored_len = rd32(hdr + 16);
    uint32_t crc = rd32(hdr + 20);
    if (raw_len == 0 || raw_len > b->block_size) return fail(error, error_len, "invalid block raw length");
    if ((uint64_t)off + 24 + stored_len > b->block_table_offset)
        return fail(error, error_len, "block payload crosses block area");
    if (codec == 0) {
        if (stored_len != raw_len) return fail(error, error_len, "raw block length mismatch");
    } else if (codec == 1) {
        if (stored_len > b->block_size) return fail(error, error_len, "compressed block is oversized");
    } else {
        return fail(error, error_len, "unsupported block codec");
    }
    unsigned char *payload = (unsigned char *)malloc(stored_len == 0 ? 1 : stored_len);
    if (payload == NULL) return fail(error, error_len, "out of memory reading block");
    if (fread(payload, 1, stored_len, b->file) != stored_len) {
        free(payload);
        return fail(error, error_len, "truncated block payload");
    }
    int slot = b->cache_next;
    b->cache_next = (b->cache_next + 1) % BUNDLE_CACHE_SLOTS;
    unsigned char *dst = b->cache[slot].data;
    if (codec == 0) {
        memcpy(dst, payload, raw_len);
    } else {
        size_t got = ZSTD_decompress(dst, (size_t)b->block_size, payload, stored_len);
        if (ZSTD_isError(got) || got != raw_len) {
            free(payload);
            return fail(error, error_len, "zstd block decompression failed");
        }
    }
    free(payload);
    if (holo_crc32(dst, raw_len) != crc) return fail(error, error_len, "block CRC mismatch");
    g_bundle_io_blocks_loaded++;
    g_bundle_io_block_header_bytes += sizeof(hdr);
    g_bundle_io_stored_payload_bytes += stored_len;
    g_bundle_io_raw_block_bytes += raw_len;
    if (codec == 0) g_bundle_io_raw_blocks++;
    else g_bundle_io_compressed_blocks++;
    b->cache[slot].block = index;
    b->cache[slot].len = raw_len;
    b->cache[slot].valid = 1;
    *data = dst;
    *len = raw_len;
    return 0;
}

static int read_logical(const HoloBundle *bundle, uint64_t offset,
                        unsigned char *out, size_t len, char *error,
                        size_t error_len) {
    size_t done = 0;
    while (done < len) {
        uint64_t at = offset + done;
        uint64_t block = at / bundle->block_size;
        size_t within = (size_t)(at % bundle->block_size);
        const unsigned char *data = NULL;
        size_t blen = 0;
        if (get_block(bundle, block, &data, &blen, error, error_len) != 0) return -1;
        if (within >= blen) return fail(error, error_len, "logical offset beyond block data");
        size_t take = blen - within;
        if (take > len - done) take = len - done;
        memcpy(out + done, data + within, take);
        done += take;
    }
    return 0;
}

static int verify_header(const unsigned char *header, uint64_t actual_size,
                         uint64_t *block_count, uint64_t *block_table,
                         uint64_t *cat_off, uint64_t *cat_len,
                         unsigned char cat_sha[32], uint64_t *block_size,
                         char *error, size_t error_len) {
    if (memcmp(header, BUNDLE_MAGIC, 8) != 0) return fail(error, error_len, "not a Holotheca bundle (magic)");
    unsigned char digest[32];
    holo_sha256(header, 104, digest);
    if (memcmp(digest, header + 104, 32) != 0) return fail(error, error_len, "header checksum mismatch");
    uint32_t version = rd32(header + 8), hsize = rd32(header + 12);
    uint32_t flags = rd32(header + 16), bsize = rd32(header + 20);
    if (version != 1 || hsize != HOLO_BUNDLE_HEADER_SIZE || flags != 0 ||
        bsize != HOLO_BUNDLE_BLOCK_SIZE)
        return fail(error, error_len, "unsupported bundle version/geometry");
    uint64_t fsize = rd64(header + 24), doff = rd64(header + 32);
    uint64_t bc = rd64(header + 40), bt = rd64(header + 48);
    uint64_t co = rd64(header + 56), cl = rd64(header + 64);
    if (fsize != actual_size || doff != HOLO_BUNDLE_HEADER_SIZE || bc == 0 ||
        bt < doff || bt > fsize || co != bt + bc * 8 || cl == 0 ||
        co > fsize || cl > fsize - co || fsize - co - cl < 64)
        return fail(error, error_len, "invalid bundle header ranges");
    *block_count = bc; *block_table = bt; *cat_off = co; *cat_len = cl;
    memcpy(cat_sha, header + 72, 32); *block_size = bsize;
    return 0;
}

int holo_bundle_open(const char *path, HoloBundle **out, char *error,
                     size_t error_len) {
    if (out != NULL) *out = NULL;
    if (path == NULL || out == NULL) return fail(error, error_len, "invalid bundle arguments");
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot open bundle %s", path);
        return -1;
    }
    if (bundle_fseek(file, 0, SEEK_END) != 0) {
        fclose(file); return fail(error, error_len, "cannot seek bundle");
    }
    long long actual = bundle_ftell(file);
    if (actual < (long long)(HOLO_BUNDLE_HEADER_SIZE + 64)) {
        fclose(file); return fail(error, error_len, "bundle file is too short");
    }
    uint64_t fsize = (uint64_t)actual;
    if (bundle_fseek(file, 0, SEEK_SET) != 0) {
        fclose(file); return fail(error, error_len, "cannot rewind bundle");
    }
    unsigned char header[HOLO_BUNDLE_HEADER_SIZE];
    if (fread(header, 1, sizeof(header), file) != sizeof(header)) {
        fclose(file); return fail(error, error_len, "cannot read bundle header");
    }
    uint64_t bc = 0, bt = 0, co = 0, cl = 0, bs = 0;
    unsigned char cat_sha[32];
    if (verify_header(header, fsize, &bc, &bt, &co, &cl, cat_sha, &bs, error, error_len) != 0) {
        fclose(file); return -1;
    }
    unsigned char footer[64];
    if (bundle_fseek(file, (long long)(fsize - 64), SEEK_SET) != 0 ||
        fread(footer, 1, 64, file) != 64) {
        fclose(file); return fail(error, error_len, "cannot read bundle footer");
    }
    if (memcmp(footer, BUNDLE_END_MAGIC, 8) != 0 || rd64(footer + 8) != fsize ||
        rd64(footer + 16) != co || rd64(footer + 24) != cl ||
        memcmp(footer + 32, cat_sha, 32) != 0) {
        fclose(file); return fail(error, error_len, "bundle completion marker mismatch");
    }
    if (bc > 100000000ull || cl > (256ull << 20)) {
        fclose(file); return fail(error, error_len, "bundle table/catalog exceeds safety limit");
    }
    HoloBundle *b = (HoloBundle *)calloc(1, sizeof(HoloBundle));
    if (b == NULL) { fclose(file); return fail(error, error_len, "out of memory"); }
    b->file = file; b->file_size = fsize; b->header_size = HOLO_BUNDLE_HEADER_SIZE;
    b->block_size = bs; b->block_count = bc; b->block_table_offset = bt;
    b->catalog_offset = co; b->catalog_len = cl; memcpy(b->catalog_sha, cat_sha, 32);
    b->block_offsets = (uint64_t *)malloc((size_t)bc * sizeof(uint64_t));
    if (b->block_offsets == NULL) goto oom;
    if (bundle_fseek(file, (long long)bt, SEEK_SET) != 0) {
        holo_bundle_close(b); return fail(error, error_len, "cannot seek to block table");
    }
    uint64_t prev = 0;
    for (uint64_t i = 0; i < bc; i++) {
        unsigned char raw[8];
        if (fread(raw, 1, 8, file) != 8) {
            holo_bundle_close(b); return fail(error, error_len, "truncated block table");
        }
        uint64_t off = rd64(raw);
        if (off < HOLO_BUNDLE_HEADER_SIZE || off + 24 > bt || (i > 0 && off <= prev)) {
            holo_bundle_close(b); return fail(error, error_len, "invalid block table offset");
        }
        b->block_offsets[i] = off; prev = off;
    }
    for (int i = 0; i < BUNDLE_CACHE_SLOTS; i++) {
        b->cache[i].data = (unsigned char *)malloc((size_t)bs);
        if (b->cache[i].data == NULL) goto oom;
    }
    char *catalog = (char *)malloc((size_t)cl + 1);
    if (catalog == NULL) goto oom;
    if (bundle_fseek(file, (long long)co, SEEK_SET) != 0 || fread(catalog, 1, (size_t)cl, file) != (size_t)cl) {
        free(catalog); holo_bundle_close(b); return fail(error, error_len, "cannot read bundle catalog");
    }
    catalog[cl] = '\0';
    unsigned char cd[32];
    holo_sha256(catalog, (size_t)cl, cd);
    if (memcmp(cd, cat_sha, 32) != 0) {
        free(catalog); holo_bundle_close(b); return fail(error, error_len, "catalog SHA-256 mismatch");
    }
    char jerr[256];
    b->catalog = holo_json_parse(catalog, (size_t)cl, jerr, sizeof(jerr));
    if (b->catalog == NULL) {
        snprintf(error, error_len, "bundle catalog is not valid JSON: %s", jerr);
        free(catalog); holo_bundle_close(b); return -1;
    }
    free(catalog);
    const HoloJsonValue *root = holo_json_root(b->catalog);
    const char *fmt = holo_json_get_string(holo_json_get(root, "format"), NULL);
    long long ver = 0;
    if (fmt == NULL || strcmp(fmt, "holo.bundle") != 0 ||
        !holo_json_get_integer(holo_json_get(root, "version"), &ver) || ver != 1) {
        holo_bundle_close(b); return fail(error, error_len, "unsupported bundle catalog format");
    }
    b->package_id = holo_json_get_string(holo_json_get(root, "package_id"), NULL);
    const HoloJsonValue *tables = holo_json_get(root, "tables");
    if (b->package_id == NULL || tables == NULL || holo_json_type(tables) != HOLO_JSON_ARRAY) {
        holo_bundle_close(b); return fail(error, error_len, "bundle catalog lacks package/tables");
    }
    b->table_count = holo_json_size(tables);
    if (b->table_count == 0 || b->table_count > 4096) {
        holo_bundle_close(b); return fail(error, error_len, "invalid table count");
    }
    b->tables = (HoloBundleTable *)calloc(b->table_count, sizeof(HoloBundleTable));
    if (b->tables == NULL) goto oom;
    for (size_t ti = 0; ti < b->table_count; ti++) {
        const HoloJsonValue *to = holo_json_at(tables, ti);
        HoloBundleTable *t = &b->tables[ti];
        t->name = holo_json_get_string(holo_json_get(to, "name"), NULL);
        t->origin = holo_json_get_string(holo_json_get(to, "origin"), NULL);
        if (t->origin == NULL) t->origin = "";
        long long rc = 0, does = 0, dol = 0, diroff = 0;
        const HoloJsonValue *cols = holo_json_get(to, "columns");
        if (t->name == NULL || cols == NULL || holo_json_type(cols) != HOLO_JSON_ARRAY ||
            !holo_json_get_integer(holo_json_get(to, "row_count"), &rc) || rc < 0 ||
            !holo_json_get_integer(holo_json_get(to, "data_offset"), &does) || does < 0 ||
            !holo_json_get_integer(holo_json_get(to, "data_length"), &dol) || dol < 0 ||
            !holo_json_get_integer(holo_json_get(to, "dir_offset"), &diroff) || diroff < 0) {
            holo_bundle_close(b); return fail(error, error_len, "invalid table metadata");
        }
        t->row_count = (uint64_t)rc; t->data_offset = (uint64_t)does;
        t->data_length = (uint64_t)dol; t->dir_offset = (uint64_t)diroff;
        t->col_count = holo_json_size(cols);
        if (t->col_count == 0 || t->col_count > 1024) {
            holo_bundle_close(b); return fail(error, error_len, "invalid column count");
        }
        t->columns = (HoloBundleColumn *)calloc(t->col_count, sizeof(HoloBundleColumn));
        if (t->columns == NULL) goto oom;
        for (size_t ci = 0; ci < t->col_count; ci++) {
            const HoloJsonValue *co = holo_json_at(cols, ci);
            t->columns[ci].name = holo_json_get_string(holo_json_get(co, "name"), NULL);
            t->columns[ci].declared_type = holo_json_get_string(holo_json_get(co, "type"), NULL);
            int nn = 0, pk = 0;
            holo_json_get_bool(holo_json_get(co, "not_null"), &nn);
            if (!holo_json_get_bool(holo_json_get(co, "primary_key"), &pk)) {
                long long pki = 0;
                if (holo_json_get_integer(holo_json_get(co, "primary_key"), &pki)) pk = pki != 0;
            }
            t->columns[ci].not_null = nn; t->columns[ci].primary_key = pk;
            if (t->columns[ci].name == NULL) {
                holo_bundle_close(b); return fail(error, error_len, "column lacks a name");
            }
            if (t->columns[ci].declared_type == NULL) t->columns[ci].declared_type = "";
        }
        if (t->row_count > (UINT64_MAX / 8) - 1) {
            holo_bundle_close(b); return fail(error, error_len, "row directory would overflow");
        }
    }
    const HoloJsonValue *atts = holo_json_get(root, "attachments");
    if (atts != NULL && holo_json_type(atts) == HOLO_JSON_ARRAY) {
        b->attachment_count = holo_json_size(atts);
        if (b->attachment_count > 4096) {
            holo_bundle_close(b); return fail(error, error_len, "too many attachments");
        }
        b->attachments = (HoloBundleAttachment *)calloc(b->attachment_count == 0 ? 1 : b->attachment_count,
                                                        sizeof(HoloBundleAttachment));
        if (b->attachments == NULL) goto oom;
        for (size_t ai = 0; ai < b->attachment_count; ai++) {
            const HoloJsonValue *ao = holo_json_at(atts, ai);
            HoloBundleAttachment *a = &b->attachments[ai];
            a->name = holo_json_get_string(holo_json_get(ao, "name"), NULL);
            a->role = holo_json_get_string(holo_json_get(ao, "role"), NULL);
            a->sha256 = holo_json_get_string(holo_json_get(ao, "sha256"), NULL);
            long long lo = 0, ll = 0;
            if (a->name == NULL || a->sha256 == NULL || a->role == NULL ||
                !holo_json_get_integer(holo_json_get(ao, "logical_offset"), &lo) || lo < 0 ||
                !holo_json_get_integer(holo_json_get(ao, "length"), &ll) || ll < 0) {
                holo_bundle_close(b); return fail(error, error_len, "invalid attachment metadata");
            }
            a->logical_offset = (uint64_t)lo; a->length = (uint64_t)ll;
        }
    }
    const HoloJsonValue *idxs = holo_json_get(root, "native_indexes");
    if (idxs != NULL && holo_json_type(idxs) == HOLO_JSON_ARRAY) {
        b->index_count = holo_json_size(idxs);
        if (b->index_count > 4096) {
            holo_bundle_close(b);
            return fail(error, error_len, "too many native indexes");
        }
        if (b->index_count > 0) {
            b->indexes = (HoloBundleNativeIndex *)calloc(b->index_count, sizeof(HoloBundleNativeIndex));
            if (b->indexes == NULL) goto oom;
            for (size_t ii = 0; ii < b->index_count; ii++) {
                const HoloJsonValue *io = holo_json_at(idxs, ii);
                HoloBundleNativeIndex *ix = &b->indexes[ii];
                ix->table = holo_json_get_string(holo_json_get(io, "table"), NULL);
                ix->column = holo_json_get_string(holo_json_get(io, "column"), NULL);
                ix->kind = holo_json_get_string(holo_json_get(io, "kind"), NULL);
                ix->encoding = holo_json_get_string(holo_json_get(io, "encoding"), NULL);
                ix->key_type = holo_json_get_string(holo_json_get(io, "key_type"), NULL);
                ix->sha256 = holo_json_get_string(holo_json_get(io, "sha256"), NULL);
                long long lo = 0, ll = 0, es = 0, ec = 0;
                if (ix->table == NULL || ix->column == NULL || ix->kind == NULL ||
                    ix->encoding == NULL || ix->sha256 == NULL ||
                    !holo_json_get_integer(holo_json_get(io, "logical_offset"), &lo) || lo < 0 ||
                    !holo_json_get_integer(holo_json_get(io, "length"), &ll) || ll < 24) {
                    holo_bundle_close(b);
                    return fail(error, error_len, "invalid native index metadata");
                }
                ix->logical_offset = (uint64_t)lo; ix->length = (uint64_t)ll;
                if (strcmp(ix->kind, "fulltext") == 0) {
                    long long dc = 0, tc = 0, ok = 0;
                    if (strcmp(ix->encoding, "htxt1") != 0 ||
                        !holo_json_get_integer(holo_json_get(io, "doc_count"), &dc) || dc < 0 ||
                        !holo_json_get_integer(holo_json_get(io, "term_count"), &tc) || tc < 0 ||
                        !holo_json_get_integer(holo_json_get(io, "token_count"), &ok) || ok < 0 ||
                        ix->length < 40 || (uint64_t)tc > (ix->length - 40) / 8) {
                        holo_bundle_close(b);
                        return fail(error, error_len, "invalid fulltext index metadata");
                    }
                    ix->doc_count = (uint64_t)dc; ix->term_count = (uint64_t)tc;
                    ix->token_count = (uint64_t)ok;
                    continue;
                }
                if (strcmp(ix->kind, "primary_key") != 0 || strcmp(ix->encoding, "hidx1") != 0 ||
                    ix->key_type == NULL ||
                    (strcmp(ix->key_type, "text") != 0 && strcmp(ix->key_type, "integer") != 0) ||
                    !holo_json_get_integer(holo_json_get(io, "entries_start"), &es) || es < 24 ||
                    !holo_json_get_integer(holo_json_get(io, "entry_count"), &ec) || ec < 0) {
                    holo_bundle_close(b);
                    return fail(error, error_len, "invalid native index metadata");
                }
                ix->entries_start = (uint64_t)es; ix->entry_count = (uint64_t)ec;
                if (ix->entries_start != 24 + (ix->entry_count + 1) * 8 ||
                    ix->entries_start > ix->length) {
                    holo_bundle_close(b);
                    return fail(error, error_len, "invalid native index geometry");
                }
            }
        }
    }
    *out = b;
    return 0;
oom:
    holo_bundle_close(b);
    return fail(error, error_len, "out of memory reading bundle");
}

void holo_bundle_close(HoloBundle *bundle) {
    if (bundle == NULL) return;
    if (bundle->file != NULL) fclose(bundle->file);
    if (bundle->catalog != NULL) holo_json_free(bundle->catalog);
    free(bundle->block_offsets);
    for (int i = 0; i < BUNDLE_CACHE_SLOTS; i++) free(bundle->cache[i].data);
    if (bundle->tables != NULL) {
        for (size_t i = 0; i < bundle->table_count; i++) free(bundle->tables[i].columns);
        free(bundle->tables);
    }
    free(bundle->attachments);
    free(bundle->indexes);
    free(bundle);
}

const char *holo_bundle_package_id(const HoloBundle *bundle) {
    return bundle == NULL ? NULL : bundle->package_id;
}

void holo_bundle_catalog_digest(const HoloBundle *bundle, char out[65]) {
    if (out == NULL) return;
    if (bundle == NULL) { out[0] = '\0'; return; }
    holo_sha256_hex_digest(bundle->catalog_sha, out);
}
uint64_t holo_bundle_file_size(const HoloBundle *bundle) { return bundle == NULL ? 0 : bundle->file_size; }
uint64_t holo_bundle_block_count(const HoloBundle *bundle) { return bundle == NULL ? 0 : bundle->block_count; }
size_t holo_bundle_table_count(const HoloBundle *bundle) { return bundle == NULL ? 0 : bundle->table_count; }
const HoloBundleTable *holo_bundle_table_at(const HoloBundle *bundle, size_t index) {
    return bundle == NULL || index >= bundle->table_count ? NULL : &bundle->tables[index];
}
const HoloBundleTable *holo_bundle_table_by_name(const HoloBundle *bundle, const char *name) {
    if (bundle == NULL || name == NULL) return NULL;
    for (size_t i = 0; i < bundle->table_count; i++)
        if (strcmp(bundle->tables[i].name, name) == 0) return &bundle->tables[i];
    return NULL;
}
const char *holo_bundle_table_name(const HoloBundleTable *table) { return table == NULL ? NULL : table->name; }
const char *holo_bundle_table_origin(const HoloBundleTable *table) {
    return table == NULL ? NULL : (table->origin[0] == '\0' ? NULL : table->origin);
}
size_t holo_bundle_table_row_count(const HoloBundleTable *table) {
    return table == NULL ? 0 : (size_t)table->row_count;
}
size_t holo_bundle_table_column_count(const HoloBundleTable *table) { return table == NULL ? 0 : table->col_count; }
const HoloBundleColumn *holo_bundle_table_column(const HoloBundleTable *table, size_t index) {
    return table == NULL || index >= table->col_count ? NULL : &table->columns[index];
}

void holo_bundle_free_buffer(void *buffer) { free(buffer); }

int holo_bundle_row_record(const HoloBundle *bundle,
                           const HoloBundleTable *table, size_t row,
                           unsigned char **record, size_t *record_len,
                           char *error, size_t error_len) {
    if (record != NULL) *record = NULL;
    if (record_len != NULL) *record_len = 0;
    if (bundle == NULL || table == NULL || record == NULL || record_len == NULL)
        return fail(error, error_len, "invalid row arguments");
    if ((uint64_t)row >= table->row_count) return fail(error, error_len, "row index out of range");
    unsigned char raw[16];
    if (read_logical(bundle, table->dir_offset + (uint64_t)row * 8, raw, 16, error, error_len) != 0)
        return -1;
    uint64_t start = rd64(raw), end = rd64(raw + 8);
    if (start > end || end > table->data_length || end - start < 4)
        return fail(error, error_len, "invalid row directory entry");
    size_t len = (size_t)(end - start);
    if (len > (uint64_t)SIZE_MAX) return fail(error, error_len, "row record is too large");
    unsigned char *buf = (unsigned char *)malloc(len);
    if (buf == NULL) return fail(error, error_len, "out of memory reading row");
    if (read_logical(bundle, table->data_offset + start, buf, len, error, error_len) != 0) {
        free(buf); return -1;
    }
    *record = buf; *record_len = len;
    return 0;
}

size_t holo_bundle_attachment_count(const HoloBundle *bundle) {
    return bundle == NULL ? 0 : bundle->attachment_count;
}
const HoloBundleAttachment *holo_bundle_attachment_at(const HoloBundle *bundle, size_t index) {
    return bundle == NULL || index >= bundle->attachment_count ? NULL : &bundle->attachments[index];
}
int holo_bundle_attachment_read(const HoloBundle *bundle, size_t index,
                                unsigned char **out, size_t *out_len,
                                char *error, size_t error_len) {
    if (out != NULL) *out = NULL;
    if (out_len != NULL) *out_len = 0;
    if (bundle == NULL || out == NULL || out_len == NULL || index >= bundle->attachment_count)
        return fail(error, error_len, "attachment index out of range");
    const HoloBundleAttachment *a = &bundle->attachments[index];
    if (a->length > (uint64_t)SIZE_MAX) return fail(error, error_len, "attachment is too large");
    unsigned char *buf = (unsigned char *)malloc(a->length == 0 ? 1 : (size_t)a->length);
    if (buf == NULL) return fail(error, error_len, "out of memory reading attachment");
    if (read_logical(bundle, a->logical_offset, buf, (size_t)a->length, error, error_len) != 0) {
        free(buf); return -1;
    }
    char hex[65];
    holo_sha256_hex(buf, (size_t)a->length, hex);
    if (strcmp(hex, a->sha256) != 0) {
        free(buf); return fail(error, error_len, "attachment SHA-256 mismatch");
    }
    *out = buf; *out_len = (size_t)a->length;
    return 0;
}

static int btxt_varint(const unsigned char *b, size_t n, size_t *p, uint64_t *v);

/* R4-1: an htxt1 descriptor is only usable when it names a real table and a
 * real column of this bundle and its doc_count equals that table's row count
 * (NULL/non-TEXT rows are rows too). Deep verify and both query paths call
 * this before trusting any header count or posting document id. */
static int btxt_bind_index(const HoloBundle *b, const HoloBundleNativeIndex *ix,
                           char *error, size_t error_len) {
    if (ix == NULL || ix->table == NULL || ix->column == NULL)
        return fail(error, error_len, "native fulltext descriptor lacks table/column");
    const HoloBundleTable *t = holo_bundle_table_by_name(b, ix->table);
    if (t == NULL)
        return fail(error, error_len, "native fulltext descriptor names unknown table");
    int have_column = 0;
    for (size_t ci = 0; ci < t->col_count; ci++)
        if (strcmp(t->columns[ci].name, ix->column) == 0) { have_column = 1; break; }
    if (!have_column)
        return fail(error, error_len, "native fulltext descriptor names unknown column");
    if (ix->doc_count != t->row_count)
        return fail(error, error_len, "native fulltext doc_count differs from table row count");
    return 0;
}

static int verify_native_index(const HoloBundle *b, const HoloBundleNativeIndex *ix,
                               char *error, size_t error_len) {
    if (ix->length > 4ULL * 1024 * 1024 * 1024)
        return fail(error, error_len, "native index too large to verify");
    unsigned char *blob = (unsigned char *)malloc((size_t)ix->length);
    if (blob == NULL) return fail(error, error_len, "out of memory verifying native index");
    int rc = -1;
    if (read_logical(b, ix->logical_offset, blob, (size_t)ix->length, error, error_len) != 0)
        goto done;
    char hex[65];
    holo_sha256_hex(blob, (size_t)ix->length, hex);
    if (strcmp(hex, ix->sha256) != 0) {
        fail(error, error_len, "native index SHA-256 mismatch"); goto done;
    }
    if (strcmp(ix->kind, "fulltext") == 0) {
        if (btxt_bind_index(b, ix, error, error_len) != 0) goto done;
        if (ix->length < 40 || memcmp(blob, "HTXT1\0\0\0", 8) != 0 ||
            rd32(blob + 8) != 1 || rd32(blob + 12) != 0 ||
            rd64(blob + 16) != ix->doc_count || rd64(blob + 24) != ix->term_count) {
            fail(error, error_len, "native fulltext header mismatch"); goto done;
        }
        uint64_t pb = rd64(blob + 32), ds = 40 + (ix->term_count + 1) * 8;
        if (ix->term_count > (ix->length - 40) / 8 - 1 || ds > ix->length ||
            pb < ds || pb > ix->length || rd64(blob + 40) != 0 ||
            rd64(blob + 40 + ix->term_count * 8) != pb - ds) {
            fail(error, error_len, "native fulltext geometry mismatch"); goto done;
        }
        /* Deep verification: dictionary order/bounds and every posting
         * varint, document/occurrence count, monotonic position/offset and
         * total token count. This is deliberately independent of the query
         * workspace caps. */
        uint64_t prev_off = 0, total_occ = 0; int have_prev = 0;
        unsigned char prev_term[65536];
        uint32_t prev_len = 0;
        for (uint64_t ti = 0; ti < ix->term_count; ti++) {
            uint64_t eo = rd64(blob + 40 + ti * 8), next = rd64(blob + 40 + (ti + 1) * 8);
            if (eo >= next || next > pb - ds || pb - ds - eo < 22) {
                fail(error, error_len, "native fulltext dictionary bounds/order"); goto done;
            }
            const unsigned char *e = blob + ds + eo; uint32_t tl = rd16(e);
            if ((uint64_t)tl + 22 > next - eo) {
                fail(error, error_len, "native fulltext dictionary entry bounds"); goto done;
            }
            if (have_prev) {
                uint32_t common = prev_len < tl ? prev_len : tl;
                int cmp = memcmp(prev_term, e + 2, common);
                if (cmp > 0 || (cmp == 0 && prev_len >= tl)) {
                    fail(error, error_len, "native fulltext dictionary not strictly sorted"); goto done;
                }
            }
            memcpy(prev_term, e + 2, tl); prev_len = tl; have_prev = 1; prev_off = eo;
            uint64_t po = rd64(e + 2 + tl); uint32_t nd = rd32(e + 10 + tl);
            uint32_t occ = rd32(e + 14 + tl), plen = rd32(e + 18 + tl);
            if (nd == 0 || occ == 0 || po > ix->length - pb || plen > ix->length - pb - po) {
                fail(error, error_len, "native fulltext posting descriptor bounds"); goto done;
            }
            const unsigned char *p = blob + pb + po; size_t at = 0;
            uint64_t row = 0, got = 0;
            for (uint32_t di = 0; di < nd; di++) {
                uint64_t dd, freq;
                if (btxt_varint(p, plen, &at, &dd) || btxt_varint(p, plen, &at, &freq) ||
                    (di > 0 && dd == 0) || dd > UINT64_MAX - row || (row += dd) >= ix->doc_count ||
                    freq == 0 || freq > occ || got + freq > occ) {
                    fail(error, error_len, "native fulltext document/frequency invalid"); goto done;
                }
                uint64_t pos = 0, off = 0;
                for (uint64_t oi = 0; oi < freq; oi++) {
                    uint64_t dp, dof, ln;
                    if (btxt_varint(p, plen, &at, &dp) || btxt_varint(p, plen, &at, &dof) ||
                        btxt_varint(p, plen, &at, &ln) || (oi > 0 && (dp == 0 || dof == 0)) ||
                        dp > UINT32_MAX - pos || dof > UINT32_MAX - off ||
                        (pos += dp) > UINT32_MAX || (off += dof) > UINT32_MAX ||
                        ln == 0 || ln > UINT32_MAX) {
                        fail(error, error_len, "native fulltext occurrence invalid"); goto done;
                    }
                }
                got += freq;
            }
            if (at != plen || got != occ || total_occ > UINT64_MAX - occ) {
                fail(error, error_len, "native fulltext posting count/length mismatch"); goto done;
            }
            total_occ += occ;
        }
        (void)prev_off;
        if (have_prev != (ix->term_count > 0) || total_occ != ix->token_count) {
            fail(error, error_len, "native fulltext token total/term count mismatch"); goto done;
        }
        rc = 0; goto done;
    }
    if (memcmp(blob, "HIDX1\0\0\0", 8) != 0 || rd32(blob + 8) != 1 ||
        rd32(blob + 12) != 1 ||
        rd64(blob + 16) != ix->entry_count) {
        fail(error, error_len, "native index header mismatch"); goto done;
    }
    const HoloBundleTable *t = holo_bundle_table_by_name(b, ix->table);
    int have_column = 0;
    if (t != NULL) {
        for (size_t ci = 0; ci < t->col_count; ci++)
            if (strcmp(t->columns[ci].name, ix->column) == 0) have_column = 1;
    }
    if (t == NULL || !have_column) {
        fail(error, error_len, "native index names unknown table/column"); goto done;
    }
    int is_int = strcmp(ix->key_type, "integer") == 0;
    int64_t prev_int = 0; const unsigned char *prev_text = NULL; size_t prev_len = 0;
    for (uint64_t i = 0; i < ix->entry_count; i++) {
        uint64_t a = rd64(blob + 24 + i * 8), c = rd64(blob + 24 + (i + 1) * 8);
        if (a > c || c > ix->length - ix->entries_start) {
            fail(error, error_len, "native index offsets out of range"); goto done;
        }
        const unsigned char *e = blob + ix->entries_start + a;
        uint64_t elen = c - a, row;
        if (is_int) {
            if (elen != 16) { fail(error, error_len, "native integer index entry width"); goto done; }
            int64_t key = 0;
            for (int j = 7; j >= 0; j--) key = (int64_t)(((uint64_t)key << 8) | e[j]);
            if (i > 0 && key <= prev_int) {
                fail(error, error_len, "native integer index keys not strictly increasing"); goto done;
            }
            prev_int = key; row = rd64(e + 8);
        } else {
            if (elen < 12) { fail(error, error_len, "native text index entry width"); goto done; }
            uint32_t klen = rd32(e);
            if ((uint64_t)klen + 12 != elen) {
                fail(error, error_len, "native text index entry width"); goto done;
            }
            const unsigned char *key = e + 4;
            if (i > 0) {
                size_t common = klen < prev_len ? klen : prev_len;
                int cmp = memcmp(prev_text, key, common);
                if (cmp > 0 || (cmp == 0 && klen <= prev_len)) {
                    fail(error, error_len, "native text index keys not strictly increasing"); goto done;
                }
            }
            prev_text = key; prev_len = klen; row = rd64(e + 4 + klen);
        }
        if (row >= t->row_count) {
            fail(error, error_len, "native index row out of range"); goto done;
        }
    }
    if (ix->entry_count > 0 && rd64(blob + 24 + ix->entry_count * 8) != ix->length - ix->entries_start) {
        fail(error, error_len, "native index final offset mismatch"); goto done;
    }
    rc = 0;
done:
    free(blob);
    return rc;
}

int holo_bundle_verify(const HoloBundle *bundle, char *out, size_t out_cap,
                       char *error, size_t error_len) {
    if (bundle == NULL || out == NULL || out_cap == 0)
        return fail(error, error_len, "invalid verify arguments");
    for (uint64_t i = 0; i < bundle->block_count; i++) {
        const unsigned char *data = NULL; size_t len = 0;
        if (get_block(bundle, i, &data, &len, error, error_len) != 0) return -1;
    }
    uint64_t total_rows = 0;
    for (size_t ti = 0; ti < bundle->table_count; ti++) {
        const HoloBundleTable *t = &bundle->tables[ti];
        if (t->col_count > 1024) return fail(error, error_len, "column count exceeds verify limit");
        HoloBundleValue *vals = (HoloBundleValue *)calloc(t->col_count, sizeof(HoloBundleValue));
        if (vals == NULL) return fail(error, error_len, "out of memory verifying table");
        unsigned char raw[8];
        if (read_logical(bundle, t->dir_offset, raw, 8, error, error_len) != 0 || rd64(raw) != 0) {
            free(vals);
            if (error != NULL && error[0] == '\0') fail(error, error_len, "row directory does not start at zero");
            return -1;
        }
        uint64_t prev = 0;
        for (uint64_t r = 0; r < t->row_count; r++) {
            if (read_logical(bundle, t->dir_offset + (r + 1) * 8, raw, 8, error, error_len) != 0) {
                free(vals); return -1;
            }
            uint64_t end = rd64(raw);
            if (end < prev || end > t->data_length || end - prev < 4) {
                free(vals); return fail(error, error_len, "non-monotonic or invalid row directory");
            }
            unsigned char *rec = NULL; size_t rlen = 0;
            if (holo_bundle_row_record(bundle, t, (size_t)r, &rec, &rlen, error, error_len) != 0) {
                free(vals); return -1;
            }
            size_t nvals = 0;
            int drc = holo_bundle_row_decode(rec, rlen, vals, t->col_count, &nvals, error, error_len);
            free(rec);
            if (drc != 0 || nvals != t->col_count) {
                free(vals);
                if (drc == 0) fail(error, error_len, "row column count differs from catalog");
                return -1;
            }
            prev = end;
        }
        free(vals);
        if (prev != t->data_length) return fail(error, error_len, "row directory end differs from data length");
        total_rows += t->row_count;
    }
    for (size_t ai = 0; ai < bundle->attachment_count; ai++) {
        unsigned char *buf = NULL; size_t len = 0;
        if (holo_bundle_attachment_read(bundle, ai, &buf, &len, error, error_len) != 0) return -1;
        free(buf);
    }
    for (size_t ii = 0; ii < bundle->index_count; ii++) {
        if (verify_native_index(bundle, &bundle->indexes[ii], error, error_len) != 0) return -1;
    }
    int n = snprintf(out, out_cap,
                     "{\"ok\":true,\"package_id\":\"%s\",\"file_size\":%llu,"
                     "\"blocks\":%llu,\"tables\":%lu,\"rows\":%llu,\"attachments\":%lu}",
                     bundle->package_id, (unsigned long long)bundle->file_size,
                     (unsigned long long)bundle->block_count,
                     (unsigned long)bundle->table_count,
                     (unsigned long long)total_rows,
                     (unsigned long)bundle->attachment_count);
    if (n < 0 || (size_t)n >= out_cap) return fail(error, error_len, "verify output buffer is too small");
    return 0;
}

/* ------------------------------- CLI ---------------------------------- */

static void json_string(FILE *out, const unsigned char *data, size_t len) {
    fputc('"', out);
    for (size_t i = 0; i < len; i++) {
        unsigned c = data[i];
        if (c == '"' || c == '\\') { fputc('\\', out); fputc((int)c, out); }
        else if (c == '\b') fputs("\\b", out);
        else if (c == '\f') fputs("\\f", out);
        else if (c == '\n') fputs("\\n", out);
        else if (c == '\r') fputs("\\r", out);
        else if (c == '\t') fputs("\\t", out);
        else if (c < 0x20) fprintf(out, "\\u%04x", c);
        else fputc((int)c, out);
    }
    fputc('"', out);
}
static void json_cstr(FILE *out, const char *s) { json_string(out, (const unsigned char *)s, strlen(s)); }

static const char b64tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void json_blob(FILE *out, const unsigned char *p, size_t n) {
    fputs("{\"base64\":\"", out);
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16;
        if (i + 1 < n) v |= (uint32_t)p[i + 1] << 8;
        if (i + 2 < n) v |= p[i + 2];
        fputc(b64tab[(v >> 18) & 63], out); fputc(b64tab[(v >> 12) & 63], out);
        fputc(i + 1 < n ? b64tab[(v >> 6) & 63] : '=', out);
        fputc(i + 2 < n ? b64tab[v & 63] : '=', out);
    }
    fputs("\"}", out);
}
static void emit_value(FILE *out, const HoloBundleValue *v) {
    if (v->type == HOLO_BUNDLE_NULL) fputs("null", out);
    else if (v->type == HOLO_BUNDLE_INTEGER) fprintf(out, "%lld", v->integer);
    else if (v->type == HOLO_BUNDLE_REAL) {
        if (isfinite(v->real)) fprintf(out, "%.17g", v->real); else fputs("null", out);
    } else if (v->type == HOLO_BUNDLE_TEXT) json_string(out, v->bytes, v->len);
    else json_blob(out, v->bytes, v->len);
}
static void emit_row(FILE *out, const HoloBundleTable *t, const HoloBundleValue *vals) {
    fputc('{', out);
    for (size_t i = 0; i < t->col_count; i++) {
        if (i) fputc(',', out);
        json_cstr(out, t->columns[i].name); fputc(':', out);
        emit_value(out, &vals[i]);
    }
    fputc('}', out);
}
static int parse_u64(const char *s, uint64_t *out) {
    if (s == NULL || *s == '\0') return -1;
    char *end = NULL; errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno || end == s || *end != '\0') return -1;
    *out = v; return 0;
}

static int btxt_varint(const unsigned char *b, size_t n, size_t *p, uint64_t *v) {
    uint64_t x = 0; unsigned shift = 0; size_t start = *p;
    while (*p < n && shift <= 63) {
        unsigned c = b[(*p)++];
        if (shift == 63 && (c & 0x7f) > 1) return -1;
        x |= (uint64_t)(c & 0x7f) << shift;
        if (!(c & 0x80)) {
            /* R4-2: unsigned LEB128 must be minimal: a multi-byte value never
             * ends in a zero payload group (81 00, 80 00, ... are rejected). */
            if (*p - start > 1 && (c & 0x7f) == 0) return -1;
            *v = x; return 0;
        }
        shift += 7;
    }
    return -1;
}

typedef struct { uint64_t row; uint32_t freq; uint32_t *pos, *off, *len; } BtxtDoc;
static int btxt_decode(const unsigned char *p, size_t n, uint32_t docs,
                       uint32_t occ, uint64_t doc_limit, BtxtDoc **out);

static int btxt_paged_phrase(const HoloBundle *b, const HoloBundleNativeIndex *ix,
                             const char *query, uint64_t limit, FILE *out,
                             char *error, size_t elen) {
    if (btxt_bind_index(b, ix, error, elen) != 0) return -1;
    unsigned char h[40];
    if (read_logical(b, ix->logical_offset, h, sizeof(h), error, elen)) return -1;
    if (memcmp(h, "HTXT1\0\0\0", 8) || rd32(h + 8) != 1 || rd32(h + 12) != 0 ||
        rd64(h + 16) != ix->doc_count || rd64(h + 24) != ix->term_count) {
        return fail(error, elen, "native fulltext header mismatch");
    }
    uint64_t terms_n = rd64(h + 24), post_base = rd64(h + 32), ds = 40 + (terms_n + 1) * 8;
    if (terms_n == 0 || terms_n > (ix->length - 40) / 8 - 1 || ds > post_base || post_base > ix->length)
        return fail(error, elen, "native fulltext geometry mismatch");
    HoloIndexTokenList q = {0};
    if (holo_index_tokenize_all(query, &q) != 0 || q.count == 0) {
        holo_index_token_list_free(&q); return fail(error, elen, "invalid or empty fulltext phrase");
    }
    BtxtDoc **found = (BtxtDoc **)calloc(q.count, sizeof(BtxtDoc *));
    uint32_t *counts = (uint32_t *)calloc(q.count, sizeof(uint32_t));
    int rc = 0;
    if (!found || !counts) { rc = -1; goto cleanup; }
    for (size_t t = 0; t < q.count; t++) {
        size_t tl = strlen(q.tokens[t]); uint64_t lo = 0, hi = terms_n; int absent = 0;
        while (lo < hi) {
            uint64_t mid = lo + (hi - lo) / 2, eo = 0; unsigned char ob[8];
            if (read_logical(b, ix->logical_offset + 40 + mid * 8, ob, 8, error, elen))
                { rc = -1; goto cleanup; }
            eo = rd64(ob);
            if (eo > post_base - ds || post_base - ds - eo < 22) { rc = -1; fail(error, elen, "native fulltext dictionary bounds"); goto cleanup; }
            unsigned char th[24];
            if (read_logical(b, ix->logical_offset + ds + eo, th, 22, error, elen)) { rc = -1; goto cleanup; }
            uint32_t el = rd16(th);
            if (eo + 22 + el > post_base - ds) { rc = -1; fail(error, elen, "native fulltext term bounds"); goto cleanup; }
            unsigned char *eb = (unsigned char *)malloc(22 + el);
            if (!eb) { rc = -1; fail(error, elen, "out of memory reading term"); goto cleanup; }
            if (read_logical(b, ix->logical_offset + ds + eo, eb, 22 + el, error, elen)) { free(eb); rc = -1; goto cleanup; }
            size_t common = el < tl ? el : tl; int cmp = memcmp(eb + 2, q.tokens[t], common);
            if (cmp == 0) cmp = el < tl ? -1 : (el > tl ? 1 : 0);
            if (cmp < 0) lo = mid + 1; else if (cmp > 0) hi = mid;
            else {
                uint64_t po = rd64(eb + 2 + el), plen = rd32(eb + 18 + el);
                uint32_t docs = rd32(eb + 10 + el), occ = rd32(eb + 14 + el);
                free(eb);
                if (po > ix->length - post_base || plen > ix->length - post_base - po) {
                    rc = -1; fail(error, elen, "native fulltext posting bounds"); goto cleanup;
                }
                unsigned char *pbuf = (unsigned char *)malloc((size_t)plen ? (size_t)plen : 1);
                if (!pbuf) { rc = -1; fail(error, elen, "out of memory reading postings"); goto cleanup; }
                if (read_logical(b, ix->logical_offset + post_base + po, pbuf, (size_t)plen, error, elen)) {
                    free(pbuf); rc = -1; fail(error, elen, "native fulltext posting read failed"); goto cleanup;
                }
                int dr = btxt_decode(pbuf, (size_t)plen, docs, occ, ix->doc_count, &found[t]);
                if (dr) {
                    free(pbuf); rc = -1; fail(error, elen, dr == -2 ? "posting exceeds bounded query workspace" : "native fulltext posting corruption"); goto cleanup;
                }
                free(pbuf); counts[t] = docs; break;
            }
            free(eb);
        }
        if (lo >= hi) { absent = 1; }
        if (absent) { fputs("[]\n", out); rc = 0; goto cleanup; }
    }
    fputs("[", out); uint64_t emitted = 0;
    for (uint32_t i = 0; i < counts[0] && emitted < limit; i++) {
        for (uint32_t k = 0; k < found[0][i].freq && emitted < limit; k++) {
            uint32_t start = found[0][i].pos[k], endoff = found[0][i].off[k] + found[0][i].len[k];
            int ok = 1;
            for (size_t t = 1; t < q.count && ok; t++) {
                int hit = 0;
                for (uint32_t j = 0; j < counts[t]; j++) if (found[t][j].row == found[0][i].row) {
                    for (uint32_t kk = 0; kk < found[t][j].freq; kk++) if (found[t][j].pos[kk] == start + (uint32_t)t) {
                        endoff = found[t][j].off[kk] + found[t][j].len[kk]; hit = 1; break;
                    }
                    break;
                }
                ok = hit;
            }
            if (!ok) continue;
            if (emitted) fputc(',', out);
            fprintf(out, "{\"row_index\":%llu,\"byte_start\":%u,\"byte_end\":%u,"
                         "\"access\":\"native_fulltext\",\"index\":\"htxt1\"}",
                    (unsigned long long)found[0][i].row, found[0][i].off[k], endoff);
            emitted++;
        }
    }
    fputs("]\n", out);
cleanup:
    if (found) for (size_t t = 0; t < q.count; t++) if (found[t]) {
        for (uint32_t i = 0; i < counts[t]; i++) free(found[t][i].pos);
        free(found[t]);
    }
    free(found); free(counts); holo_index_token_list_free(&q); return rc;
}

static int btxt_term(const unsigned char *blob, size_t len, const char *term,
                     uint64_t *post_base, uint64_t *po, uint32_t *docs,
                     uint32_t *occ, uint32_t *plen) {
    uint64_t n = rd64(blob + 24), ds = 40 + (n + 1) * 8;
    if (ds > len) return -1;
    if (n == 0) return 1; /* empty dictionary: every term is absent */
    size_t tl = strlen(term); uint64_t lo = 0, hi = n;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2, eo = rd64(blob + 40 + mid * 8);
        if (eo + 2 > len - ds) return -1;
        const unsigned char *e = blob + ds + eo; uint32_t el = rd16(e);
        if (eo + 22 + el > len - ds) return -1;
        size_t common = el < tl ? el : tl; int cmp = memcmp(e + 2, term, common);
        if (cmp == 0) cmp = el < tl ? -1 : (el > tl ? 1 : 0);
        if (cmp < 0) lo = mid + 1; else if (cmp > 0) hi = mid;
        else {
            *post_base = rd64(blob + 32); *po = rd64(blob + 2 + tl + ds + eo);
            *docs = rd32(blob + ds + eo + 2 + tl + 8);
            *occ = rd32(blob + ds + eo + 2 + tl + 12);
            *plen = rd32(blob + ds + eo + 2 + tl + 16);
            if (*post_base > len || *po > len - *post_base || *plen > len - *post_base - *po) return -1;
            return 0;
        }
    }
    return 1; /* absent term */
}

static int btxt_decode(const unsigned char *p, size_t n, uint32_t docs,
                       uint32_t occ, uint64_t doc_limit, BtxtDoc **out) {
    if (docs == 0 || occ == 0) return -1;
    if (docs > 1000000 || occ > 5000000) return -2;
    BtxtDoc *d = (BtxtDoc *)calloc(docs ? docs : 1, sizeof(BtxtDoc));
    if (!d) return -1;
    size_t at = 0; uint64_t row = 0, total = 0;
    for (uint32_t i = 0; i < docs; i++) {
        uint64_t delta, freq;
        if (btxt_varint(p, n, &at, &delta) || btxt_varint(p, n, &at, &freq) ||
            (i > 0 && delta == 0) || delta > UINT64_MAX - row || freq == 0 ||
            freq > 1000000 || freq > occ || total + freq > occ) goto bad;
        row += delta;
        if (row >= doc_limit) goto bad; /* no posting may name a row outside the bound table */
        d[i].row = row; d[i].freq = (uint32_t)freq;
        d[i].pos = (uint32_t *)malloc((size_t)freq * 3 * sizeof(uint32_t));
        if (!d[i].pos) goto bad;
        d[i].off = d[i].pos + freq; d[i].len = d[i].off + freq;
        uint64_t pos = 0, off = 0;
        for (uint64_t j = 0; j < freq; j++) {
            uint64_t dp, dof, ln;
            if (btxt_varint(p, n, &at, &dp) || btxt_varint(p, n, &at, &dof) ||
                btxt_varint(p, n, &at, &ln) || (j > 0 && (dp == 0 || dof == 0)) ||
                dp > UINT32_MAX - pos || dof > UINT32_MAX - off || pos + dp > UINT32_MAX ||
                off + dof > UINT32_MAX || ln == 0 || ln > UINT32_MAX) goto bad;
            pos += dp; off += dof; d[i].pos[j] = (uint32_t)pos; d[i].off[j] = (uint32_t)off; d[i].len[j] = (uint32_t)ln;
        }
        total += freq;
    }
    if (at != n || total != occ) goto bad;
    *out = d; return 0;
bad:
    for (uint32_t i = 0; i < docs; i++) free(d[i].pos);
    free(d); return -1;
}

/* ---- native index query helpers (read-only, shared with holo-query) ----- */

int hq_bundle_lookup_row(const HoloBundle *bundle,
                         const HoloBundleTable *table, const char *column,
                         const HoloBundleValue *key, size_t *row_out,
                         char *error, size_t error_len) {
    if (bundle == NULL || table == NULL || column == NULL || key == NULL ||
        row_out == NULL)
        return fail(error, error_len, "invalid native lookup arguments");
    const HoloBundleNativeIndex *ix = NULL;
    for (size_t i = 0; i < bundle->index_count; i++) {
        const HoloBundleNativeIndex *cand = &bundle->indexes[i];
        if (strcmp(cand->kind, "primary_key") == 0 &&
            strcmp(cand->encoding, "hidx1") == 0 &&
            strcmp(cand->table, table->name) == 0 &&
            strcmp(cand->column, column) == 0) {
            ix = cand;
            break;
        }
    }
    if (ix == NULL) return fail(error, error_len, "no native primary-key index");
    int have_col = 0;
    for (size_t c = 0; c < table->col_count; c++)
        if (strcmp(table->columns[c].name, column) == 0) have_col = 1;
    if (!have_col) return fail(error, error_len, "native index names an unknown column");
    if (ix->key_type == NULL) return fail(error, error_len, "native index has no key type");
    int want_int = strcmp(ix->key_type, "integer") == 0;
    if (want_int && key->type != HOLO_BUNDLE_INTEGER)
        return fail(error, error_len, "native integer index requires an integer key");
    if (!want_int && key->type != HOLO_BUNDLE_TEXT)
        return fail(error, error_len, "native text index requires a text key");
    /* Full-digest verification for indexes that fit in the query workspace.
     * Larger blobs use the bounded logical reader (block CRC checked). */
    if (ix->length > 256ULL * 1024 * 1024)
        return fail(error, error_len, "native primary-key index exceeds lookup workspace");
    if (ix->length < 24) return fail(error, error_len, "native index is truncated");
    unsigned char *blob = (unsigned char *)malloc((size_t)ix->length);
    if (blob == NULL) return fail(error, error_len, "out of memory reading native index");
    if (read_logical(bundle, ix->logical_offset, blob, (size_t)ix->length,
                     error, error_len) != 0) {
        free(blob);
        return -1;
    }
    char hex[65];
    holo_sha256_hex(blob, (size_t)ix->length, hex);
    if (strcmp(hex, ix->sha256) != 0) {
        free(blob);
        return fail(error, error_len, "native index SHA-256 mismatch");
    }
    if (memcmp(blob, "HIDX1\0\0\0", 8) != 0 || rd32(blob + 8) != 1 ||
        rd32(blob + 12) != 1 || rd64(blob + 16) != ix->entry_count) {
        free(blob);
        return fail(error, error_len, "native index header mismatch");
    }
    uint64_t count = ix->entry_count;
    uint64_t entries_start = ix->entries_start;
    if (count > (ix->length - 24) / 8 - 1 ||
        entries_start > ix->length) {
        free(blob);
        return fail(error, error_len, "native index geometry mismatch");
    }
    if (rd64(blob + 24) != 0 ||
        (count > 0 && rd64(blob + 24 + count * 8) > ix->length - entries_start)) {
        free(blob);
        return fail(error, error_len, "native index directory bounds");
    }
    int rc = 1;
    uint64_t low = 0, high = count;
    while (low < high) {
        uint64_t mid = low + (high - low) / 2;
        uint64_t a = rd64(blob + 24 + mid * 8);
        uint64_t c = rd64(blob + 24 + (mid + 1) * 8);
        if (a > c || c > ix->length - entries_start) {
            fail(error, error_len, "native index entry bounds");
            rc = -1;
            break;
        }
        const unsigned char *e = blob + entries_start + a;
        uint64_t elen = c - a;
        int cmp = 0;
        uint64_t row_at = 0;
        if (want_int) {
            if (elen != 16) { fail(error, error_len, "native integer entry width"); rc = -1; break; }
            int64_t got = 0;
            for (int j = 7; j >= 0; j--) got = (int64_t)(((uint64_t)got << 8) | e[j]);
            cmp = got < key->integer ? -1 : (got > key->integer ? 1 : 0);
            row_at = 8;
        } else {
            if (elen < 12) { fail(error, error_len, "native text entry width"); rc = -1; break; }
            uint32_t klen = rd32(e);
            if ((uint64_t)klen + 12 != elen) { fail(error, error_len, "native text entry length"); rc = -1; break; }
            size_t common = klen < key->len ? klen : key->len;
            cmp = common == 0 ? 0 : memcmp(e + 4, key->bytes, common);
            if (cmp == 0) cmp = klen < key->len ? -1 : (klen > key->len ? 1 : 0);
            row_at = 4 + klen;
        }
        if (cmp < 0) low = mid + 1;
        else if (cmp > 0) high = mid;
        else {
            uint64_t row = rd64(e + row_at);
            if (row >= table->row_count) {
                fail(error, error_len, "native index row out of range");
                rc = -1;
            } else {
                *row_out = (size_t)row;
                rc = 1;
            }
            break;
        }
    }
    free(blob);
    if (rc == 1) return 1;
    if (rc == -1) return -1;
    return 0;
}

typedef struct HqBtxtTerms {
    BtxtDoc **found;
    uint32_t *counts;
    size_t nterms;
} HqBtxtTerms;

static void hq_btxt_terms_free(HqBtxtTerms *t) {
    if (t->found != NULL) {
        for (size_t i = 0; i < t->nterms; i++) {
            if (t->found[i] != NULL) {
                for (uint32_t d = 0; d < t->counts[i]; d++) free(t->found[i][d].pos);
                free(t->found[i]);
            }
        }
        free(t->found);
    }
    free(t->counts);
    memset(t, 0, sizeof(*t));
}

static int hq_btxt_paged_term(const HoloBundle *b,
                              const HoloBundleNativeIndex *ix,
                              uint64_t terms_n, uint64_t post_base,
                              uint64_t ds, const char *token,
                              BtxtDoc **docs_out, uint32_t *count_out,
                              int *absent, char *error, size_t elen) {
    size_t tl = strlen(token);
    uint64_t lo = 0, hi = terms_n;
    *absent = 0;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        unsigned char ob[8];
        if (read_logical(b, ix->logical_offset + 40 + mid * 8, ob, 8,
                         error, elen) != 0) return -1;
        uint64_t eo = rd64(ob);
        if (eo > post_base - ds || post_base - ds - eo < 22)
            return fail(error, elen, "native fulltext dictionary bounds");
        unsigned char th[24];
        if (read_logical(b, ix->logical_offset + ds + eo, th, 22,
                         error, elen) != 0) return -1;
        uint32_t el = rd16(th);
        if (eo + 22 + el > post_base - ds)
            return fail(error, elen, "native fulltext term bounds");
        unsigned char *eb = (unsigned char *)malloc(22 + el);
        if (!eb) return fail(error, elen, "out of memory reading term");
        if (read_logical(b, ix->logical_offset + ds + eo, eb, 22 + el,
                         error, elen) != 0) {
            free(eb);
            return -1;
        }
        size_t common = el < tl ? el : tl;
        int cmp = memcmp(eb + 2, token, common);
        if (cmp == 0) cmp = el < tl ? -1 : (el > tl ? 1 : 0);
        if (cmp < 0) { lo = mid + 1; free(eb); continue; }
        if (cmp > 0) { hi = mid; free(eb); continue; }
        uint64_t po = rd64(eb + 2 + el);
        uint32_t nd = rd32(eb + 10 + el);
        uint32_t occ = rd32(eb + 14 + el);
        uint32_t plen = rd32(eb + 18 + el);
        free(eb);
        if (po > ix->length - post_base || plen > ix->length - post_base - po)
            return fail(error, elen, "native fulltext posting bounds");
        if (plen > 256u * 1024u * 1024u)
            return fail(error, elen, "native fulltext posting exceeds query workspace");
        unsigned char *pbuf = (unsigned char *)malloc(plen ? plen : 1);
        if (!pbuf) return fail(error, elen, "out of memory reading postings");
        if (read_logical(b, ix->logical_offset + post_base + po, pbuf, plen,
                         error, elen) != 0) {
            free(pbuf);
            return -1;
        }
        int dr = btxt_decode(pbuf, plen, nd, occ, ix->doc_count, docs_out);
        free(pbuf);
        if (dr != 0)
            return fail(error, elen, dr == -2 ? "posting exceeds bounded query workspace"
                                              : "native fulltext posting corruption");
        *count_out = nd;
        return 0;
    }
    *absent = 1;
    return 0;
}

static int hq_btxt_find_doc(const BtxtDoc *docs, uint32_t count, uint64_t row,
                            uint32_t *index_out) {
    uint32_t lo = 0, hi = count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (docs[mid].row == row) { *index_out = mid; return 1; }
        if (docs[mid].row < row) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

/* Boolean token/phrase/near query against the native htxt1 blob.  Returns
 * rows sorted ascending.  Missing/corrupt/oversized index is reported as -1
 * so the caller can choose the semantic-equivalent scan fallback. */
int hq_bundle_text_search(const HoloBundle *bundle,
                          const HoloBundleTable *table, const char *column,
                          const char *query, int mode, size_t gap,
                          size_t **rows_out, size_t *count_out,
                          char *error, size_t error_len) {
    if (bundle == NULL || table == NULL || column == NULL || query == NULL ||
        rows_out == NULL || count_out == NULL)
        return fail(error, error_len, "invalid native fulltext arguments");
    if (mode < 0 || mode > 2) return fail(error, error_len, "invalid native fulltext mode");
    *rows_out = NULL;
    *count_out = 0;
    const HoloBundleNativeIndex *ix = NULL;
    for (size_t i = 0; i < bundle->index_count; i++) {
        const HoloBundleNativeIndex *cand = &bundle->indexes[i];
        if (strcmp(cand->kind, "fulltext") == 0 &&
            strcmp(cand->encoding, "htxt1") == 0 &&
            strcmp(cand->table, table->name) == 0 &&
            strcmp(cand->column, column) == 0) {
            ix = cand;
            break;
        }
    }
    if (ix == NULL) return fail(error, error_len, "no native fulltext index");
    if (ix->doc_count != table->row_count)
        return fail(error, error_len, "native fulltext doc_count differs from table row count");
    if (ix->length < 40) return fail(error, error_len, "native fulltext blob is truncated");
    HoloIndexTokenList q = {0};
    if (holo_index_tokenize_all(query, &q) != 0 || q.count == 0) {
        holo_index_token_list_free(&q);
        return fail(error, error_len, "invalid or empty fulltext query");
    }
    HqBtxtTerms terms;
    memset(&terms, 0, sizeof(terms));
    terms.nterms = q.count;
    terms.found = (BtxtDoc **)calloc(q.count, sizeof(BtxtDoc *));
    terms.counts = (uint32_t *)calloc(q.count, sizeof(uint32_t));
    int rc = -1, absent = 0;
    unsigned char *blob = NULL;
    uint64_t terms_n = 0, post_base = 0, ds = 0;
    if (terms.found == NULL || terms.counts == NULL) {
        fail(error, error_len, "out of memory in fulltext query");
        goto cleanup;
    }
    if (ix->length <= 64ULL * 1024 * 1024) {
        blob = (unsigned char *)malloc((size_t)ix->length);
        if (!blob) { fail(error, error_len, "out of memory reading fulltext index"); goto cleanup; }
        if (read_logical(bundle, ix->logical_offset, blob, (size_t)ix->length,
                         error, error_len) != 0) goto cleanup;
        char hex[65];
        holo_sha256_hex(blob, (size_t)ix->length, hex);
        if (strcmp(hex, ix->sha256) != 0) {
            fail(error, error_len, "native fulltext SHA-256 mismatch");
            goto cleanup;
        }
        if (memcmp(blob, "HTXT1\0\0\0", 8) != 0 || rd32(blob + 8) != 1 ||
            rd32(blob + 12) != 0 || rd64(blob + 16) != ix->doc_count ||
            rd64(blob + 24) != ix->term_count) {
            fail(error, error_len, "native fulltext header mismatch");
            goto cleanup;
        }
        terms_n = rd64(blob + 24);
        post_base = rd64(blob + 32);
        ds = 40 + (terms_n + 1) * 8;
        if (terms_n > (ix->length - 40) / 8 - 1 || ds > post_base ||
            post_base > ix->length) {
            fail(error, error_len, "native fulltext geometry mismatch");
            goto cleanup;
        }
        for (size_t t = 0; t < q.count; t++) {
            uint64_t pb = 0, po = 0;
            uint32_t docs = 0, occ = 0, plen = 0;
            int tr = btxt_term(blob, (size_t)ix->length, q.tokens[t], &pb, &po,
                               &docs, &occ, &plen);
            if (tr < 0) {
                fail(error, error_len, "fulltext dictionary corruption");
                goto cleanup;
            }
            if (tr > 0) { absent = 1; break; }
            int dr = btxt_decode(blob + pb + po, plen, docs, occ, ix->doc_count,
                                 &terms.found[t]);
            if (dr != 0) {
                fail(error, error_len, dr == -2 ? "posting exceeds bounded query workspace"
                                                : "native fulltext posting corruption");
                goto cleanup;
            }
            terms.counts[t] = docs;
        }
    } else {
        unsigned char h[40];
        if (read_logical(bundle, ix->logical_offset, h, sizeof(h), error, error_len) != 0)
            goto cleanup;
        if (memcmp(h, "HTXT1\0\0\0", 8) != 0 || rd32(h + 8) != 1 ||
            rd32(h + 12) != 0 || rd64(h + 16) != ix->doc_count) {
            fail(error, error_len, "native fulltext header mismatch");
            goto cleanup;
        }
        terms_n = rd64(h + 24);
        post_base = rd64(h + 32);
        ds = 40 + (terms_n + 1) * 8;
        if (terms_n > (ix->length - 40) / 8 - 1 || ds > post_base ||
            post_base > ix->length) {
            fail(error, error_len, "native fulltext geometry mismatch");
            goto cleanup;
        }
        for (size_t t = 0; t < q.count; t++) {
            uint32_t nd = 0;
            int ab = 0;
            if (hq_btxt_paged_term(bundle, ix, terms_n, post_base, ds,
                                   q.tokens[t], &terms.found[t], &nd, &ab,
                                   error, error_len) != 0)
                goto cleanup;
            if (ab) { absent = 1; break; }
            terms.counts[t] = nd;
        }
    }
    if (absent) {
        *rows_out = NULL;
        *count_out = 0;
        rc = 0;
        goto cleanup;
    }
    {
        size_t cap = 64, count = 0;
        size_t *rows = (size_t *)malloc(cap * sizeof(size_t));
        if (rows == NULL) { fail(error, error_len, "out of memory recording hits"); goto cleanup; }
        for (uint32_t i = 0; i < terms.counts[0]; i++) {
            uint64_t row = terms.found[0][i].row;
            int hit = 0;
            if (mode == 0) {
                hit = 1;
                for (size_t t = 1; t < q.count && hit; t++) {
                    uint32_t at = 0;
                    if (!hq_btxt_find_doc(terms.found[t], terms.counts[t], row, &at)) hit = 0;
                }
            } else if (mode == 1) {
                const BtxtDoc *d0 = &terms.found[0][i];
                for (uint32_t k = 0; k < d0->freq && !hit; k++) {
                    uint32_t start = d0->pos[k];
                    int ok = 1;
                    for (size_t t = 1; t < q.count && ok; t++) {
                        uint32_t at = 0;
                        if (!hq_btxt_find_doc(terms.found[t], terms.counts[t], row, &at)) {
                            ok = 0;
                            break;
                        }
                        const BtxtDoc *dt = &terms.found[t][at];
                        int found = 0;
                        for (uint32_t kk = 0; kk < dt->freq; kk++) {
                            if (dt->pos[kk] == start + (uint32_t)t) { found = 1; break; }
                        }
                        if (!found) ok = 0;
                    }
                    if (ok) hit = 1;
                }
            } else {
                /* NEAR: all query tokens fit in a window of `gap` positions. */
                if (gap >= q.count && gap > 0) {
                    /* Build per-token doc pointers for this row. */
                    const BtxtDoc **docs = (const BtxtDoc **)calloc(q.count, sizeof(BtxtDoc *));
                    uint32_t *nexti = (uint32_t *)calloc(q.count, sizeof(uint32_t));
                    size_t *uniq = (size_t *)calloc(q.count, sizeof(size_t));
                    size_t *need = (size_t *)calloc(q.count, sizeof(size_t));
                    size_t *have = (size_t *)calloc(q.count, sizeof(size_t));
                    if (docs && nexti && uniq && need && have) {
                        int all = 1;
                        for (size_t t = 0; t < q.count; t++) {
                            uint32_t at = 0;
                            if (!hq_btxt_find_doc(terms.found[t], terms.counts[t], row, &at)) {
                                all = 0;
                                break;
                            }
                            docs[t] = &terms.found[t][at];
                        }
                        size_t nun = 0;
                        for (size_t t = 0; t < q.count; t++) {
                            size_t u = 0;
                            while (u < nun && strcmp(q.tokens[uniq[u]], q.tokens[t]) != 0) u++;
                            if (u == nun) uniq[nun++] = t;
                            need[u]++;
                        }
                        if (all) {
                            /* merge the sorted occurrence streams by position */
                            size_t covered = 0;
                            uint32_t window[64];
                            size_t wleft = 0, wright = 0;
                            size_t *window_u = (size_t *)malloc(64 * sizeof(size_t));
                            if (window_u != NULL && q.count <= 64) {
                                while (1) {
                                    int best_t = -1;
                                    uint32_t best_pos = UINT32_MAX;
                                    for (size_t t = 0; t < q.count; t++) {
                                        if (nexti[t] < docs[t]->freq) {
                                            uint32_t p = docs[t]->pos[nexti[t]];
                                            if (best_t < 0 || p < best_pos) { best_t = (int)t; best_pos = p; }
                                        }
                                    }
                                    if (best_t < 0) break;
                                    uint32_t p = best_pos;
                                    size_t u = 0;
                                    while (u < nun && strcmp(q.tokens[uniq[u]], q.tokens[best_t]) != 0) u++;
                                    nexti[best_t]++;
                                    if (wright - wleft >= 64) {
                                        /* keep window bounded by dropping oldest entries */
                                        size_t drop = wright - wleft >= 64 ? wleft + 1 : wleft;
                                        while (wleft < drop) {
                                            size_t ou = window_u[wleft % 64];
                                            if (have[ou] <= need[ou]) covered--;
                                            have[ou]--;
                                            wleft++;
                                        }
                                    }
                                    window[wright % 64] = p;
                                    window_u[wright % 64] = u;
                                    wright++;
                                    if (have[u] < need[u]) covered++;
                                    have[u]++;
                                    while (covered == q.count) {
                                        size_t span = (size_t)window[(wright - 1) % 64] -
                                                      (size_t)window[wleft % 64];
                                        if (span < gap) { hit = 1; break; }
                                        size_t ou = window_u[wleft % 64];
                                        if (have[ou] <= need[ou]) covered--;
                                        have[ou]--;
                                        wleft++;
                                    }
                                    if (hit) break;
                                }
                            }
                            free(window_u);
                        }
                    }
                    free(docs); free(nexti); free(uniq); free(need); free(have);
                }
            }
            if (hit) {
                if (count == cap) {
                    size_t next = cap * 2;
                    size_t *grown = (size_t *)realloc(rows, next * sizeof(size_t));
                    if (grown == NULL) {
                        free(rows);
                        fail(error, error_len, "out of memory recording hits");
                        goto cleanup;
                    }
                    rows = grown; cap = next;
                }
                rows[count++] = (size_t)row;
            }
        }
        *rows_out = rows;
        *count_out = count;
        rc = 0;
    }
cleanup:
    free(blob);
    hq_btxt_terms_free(&terms);
    holo_index_token_list_free(&q);
    return rc;
}

static int btxt_phrase(const HoloBundle *b, const HoloBundleNativeIndex *ix,
                       const char *query, uint64_t limit, FILE *out,
                       char *error, size_t elen) {
    if (btxt_bind_index(b, ix, error, elen) != 0) return -1;
    /* Large blobs are queried through bounded logical reads only. */
    if (ix->length > 256ULL * 1024 * 1024)
        return btxt_paged_phrase(b, ix, query, limit, out, error, elen);
    if (ix->length > 4ULL * 1024 * 1024 * 1024) return fail(error, elen, "fulltext index too large");
    unsigned char *blob = (unsigned char *)malloc((size_t)ix->length);
    if (!blob) return fail(error, elen, "out of memory reading fulltext index");
    if (read_logical(b, ix->logical_offset, blob, (size_t)ix->length, error, elen)) { free(blob); return -1; }
    char hex[65]; holo_sha256_hex(blob, (size_t)ix->length, hex);
    if (strcmp(hex, ix->sha256)) { free(blob); return fail(error, elen, "native fulltext SHA-256 mismatch"); }
    if (memcmp(blob, "HTXT1\0\0\0", 8) || rd32(blob + 8) != 1 || rd64(blob + 16) != ix->doc_count ||
        rd64(blob + 24) != ix->term_count) { free(blob); return fail(error, elen, "native fulltext header mismatch"); }
    HoloIndexTokenList q = {0};
    if (holo_index_tokenize_all(query, &q) != 0 || q.count == 0) { holo_index_token_list_free(&q); free(blob); return fail(error, elen, "invalid or empty fulltext phrase"); }
    BtxtDoc **terms = (BtxtDoc **)calloc(q.count, sizeof(BtxtDoc *));
    uint32_t *counts = (uint32_t *)calloc(q.count, sizeof(uint32_t));
    int rc = 0; uint64_t emitted = 0;
    if (!terms || !counts) { rc = -1; goto cleanup; }
    for (size_t t = 0; t < q.count; t++) {
        uint64_t pb, po; uint32_t docs, occ, plen;
        int tr = btxt_term(blob, (size_t)ix->length, q.tokens[t], &pb, &po, &docs, &occ, &plen);
        if (tr != 0) { rc = tr < 0 ? -1 : 0; if (tr > 0) fputs("[]\n", out); if (tr < 0) fail(error, elen, "fulltext dictionary corruption"); goto cleanup; }
        int dr = btxt_decode(blob + pb + po, plen, docs, occ, ix->doc_count, &terms[t]);
        if (dr) { fail(error, elen, dr == -2 ? "posting exceeds bounded query workspace" : "fulltext posting corruption"); rc = -1; goto cleanup; }
        counts[t] = docs;
    }
    fputs("[", out);
    for (uint32_t i = 0; i < counts[0] && emitted < limit; i++) {
        for (uint32_t k = 0; k < terms[0][i].freq && emitted < limit; k++) {
            uint32_t start = terms[0][i].pos[k], endoff = terms[0][i].off[k] + terms[0][i].len[k];
            int ok = 1;
            for (size_t t = 1; t < q.count && ok; t++) {
                int found = 0;
                for (uint32_t j = 0; j < counts[t]; j++) if (terms[t][j].row == terms[0][i].row) {
                    for (uint32_t kk = 0; kk < terms[t][j].freq; kk++) if (terms[t][j].pos[kk] == start + (uint32_t)t) {
                        endoff = terms[t][j].off[kk] + terms[t][j].len[kk]; found = 1; break;
                    }
                    break;
                }
                ok = found;
            }
            if (!ok) continue;
            if (emitted) fputc(',', out);
            fputs("{\"row_index\":", out); fprintf(out, "%llu", (unsigned long long)terms[0][i].row);
            fputs(",\"byte_start\":", out); fprintf(out, "%u", terms[0][i].off[k]);
            fputs(",\"byte_end\":", out); fprintf(out, "%u", endoff);
            fputs(",\"access\":\"native_fulltext\",\"index\":\"htxt1\"}", out); emitted++;
        }
    }
    fputs("]\n", out);
cleanup:
    if (terms) for (size_t t = 0; t < q.count; t++) if (terms[t]) {
        for (uint32_t i = 0; i < counts[t]; i++) free(terms[t][i].pos);
        free(terms[t]);
    }
    free(terms); free(counts); holo_index_token_list_free(&q); free(blob); return rc;
}

typedef struct { char tok[16]; size_t off, len; } BtxtScanTok;

static int btxt_scan_fallback(const HoloBundle *b, const char *table,
                              const char *column, const char *needle,
                              uint64_t limit, FILE *out, char *error, size_t elen) {
    const HoloBundleTable *t = holo_bundle_table_by_name(b, table);
    size_t col = t ? t->col_count : 0; int found = 0;
    for (size_t c = 0; t && c < t->col_count; c++)
        if (strcmp(t->columns[c].name, column) == 0) { col = c; found = 1; break; }
    if (!found) return fail(error, elen, "scan fallback cannot locate table/column");
    HoloIndexTokenList query = {0};
    if (holo_index_tokenize_all(needle, &query) != 0 || query.count == 0) {
        holo_index_token_list_free(&query);
        return fail(error, elen, "scan fallback requires a non-empty token phrase");
    }
    HoloBundleValue *vals = (HoloBundleValue *)calloc(t->col_count, sizeof(HoloBundleValue));
    if (!vals) { holo_index_token_list_free(&query); return fail(error, elen, "out of memory in scan fallback"); }
    uint64_t emitted = 0; fputs("[", out);
    for (uint64_t r = 0; r < t->row_count && emitted < limit; r++) {
        unsigned char *rec = NULL; size_t rlen = 0, nvals = 0;
        if (holo_bundle_row_record(b, t, (size_t)r, &rec, &rlen, error, elen) != 0 ||
            holo_bundle_row_decode(rec, rlen, vals, t->col_count, &nvals, error, elen) != 0 ||
            nvals != t->col_count) {
            holo_bundle_free_buffer(rec); free(vals); holo_index_token_list_free(&query); return -1;
        }
        if (vals[col].type == HOLO_BUNDLE_TEXT) {
            /* Tokenize the full byte length. SQLite TEXT may legally contain
             * embedded NUL bytes: they are ordinary ignored ASCII bytes here,
             * never terminators. The builder's byte-oriented WP05 semantics
             * (and the native index) continue collecting tokens after them. */
            const unsigned char *text = vals[col].bytes; size_t ntok = 0, cap = 0;
            BtxtScanTok *toks = NULL;
            for (size_t i = 0; i < vals[col].len; ) {
                unsigned char c = text[i];
                if (c < 0x80) {
                    if (!isalnum(c)) { i++; continue; }
                    size_t st = i; unsigned used = 0;
                    while (i < vals[col].len && text[i] < 0x80 && isalnum(text[i])) {
                        if (used < 15) {
                            if (!toks && ntok >= cap) {
                                size_t nc = cap ? cap * 2 : 32;
                                BtxtScanTok *nt = (BtxtScanTok *)realloc(toks, nc * sizeof(*toks));
                                if (!nt) { free(toks); holo_bundle_free_buffer(rec); free(vals); holo_index_token_list_free(&query); return fail(error, elen, "out of memory tokenizing scan fallback"); }
                                toks = nt; cap = nc;
                            }
                            toks[ntok].tok[used++] = (char)tolower(text[i]);
                        }
                        i++;
                    }
                    if (!toks) {
                        toks = (BtxtScanTok *)malloc(sizeof(*toks)); if (!toks) { holo_bundle_free_buffer(rec); free(vals); holo_index_token_list_free(&query); return fail(error, elen, "out of memory tokenizing scan fallback"); }
                        cap = 1;
                    }
                    toks[ntok].tok[used] = 0; toks[ntok].off = st; toks[ntok].len = i - st; ntok++;
                } else {
                    size_t n = (c & 0xe0) == 0xc0 ? 2 : (c & 0xf0) == 0xe0 ? 3 : (c & 0xf8) == 0xf0 ? 4 : 1;
                    if (i + n > vals[col].len) n = vals[col].len - i;
                    if (ntok >= cap) {
                        size_t nc = cap ? cap * 2 : 32;
                        BtxtScanTok *nt = (BtxtScanTok *)realloc(toks, nc * sizeof(*toks));
                        if (!nt) { free(toks); holo_bundle_free_buffer(rec); free(vals); holo_index_token_list_free(&query); return fail(error, elen, "out of memory tokenizing scan fallback"); }
                        toks = nt; cap = nc;
                    }
                    memcpy(toks[ntok].tok, text + i, n); toks[ntok].tok[n] = 0;
                    toks[ntok].off = i; toks[ntok].len = n; ntok++; i += n;
                }
            }
            for (size_t i = 0; i + query.count <= ntok && emitted < limit; i++) {
                size_t j = 0;
                while (j < query.count && strcmp(toks[i+j].tok, query.tokens[j]) == 0) j++;
                if (j == query.count) {
                    if (emitted) fputc(',', out);
                    size_t first = toks[i].off, last = i + query.count - 1;
                    size_t last_off = toks[last].off, last_len = toks[last].len;
                    fprintf(out, "{\"row_index\":%llu,\"byte_start\":%zu,\"byte_end\":%zu,"
                                 "\"access\":\"scan_fallback\",\"index\":\"htxt1\",\"degraded\":true}",
                            (unsigned long long)r, first, last_off + last_len);
                    emitted++;
                }
            }
            free(toks);
        }
        holo_bundle_free_buffer(rec);
    }
    fputs("]\n", out); free(vals); holo_index_token_list_free(&query); return 0;
}

/* Exact primary-key lookup over an embedded sorted index.  The whole index
 * blob is decompressed into a temporary buffer for this command; row data is
 * untouched and no external index file is needed. */
static int bundle_native_lookup(const HoloBundle *b, const char *table,
                                const char *column, const char *value,
                                uint64_t *out_row, char *error, size_t error_len) {
    const HoloBundleNativeIndex *ix = NULL;
    for (size_t i = 0; i < b->index_count; i++) {
        if (strcmp(b->indexes[i].table, table) == 0 &&
            strcmp(b->indexes[i].column, column) == 0) { ix = &b->indexes[i]; break; }
    }
    if (ix == NULL) return fail(error, error_len, "no native index for that table/column");
    if (ix->length > 512ULL * 1024 * 1024) return fail(error, error_len, "native index too large");
    unsigned char *blob = (unsigned char *)malloc((size_t)ix->length);
    if (blob == NULL) return fail(error, error_len, "out of memory reading native index");
    if (read_logical(b, ix->logical_offset, blob, (size_t)ix->length, error, error_len) != 0) {
        free(blob); return -1;
    }
    int rc = -1;
    if (memcmp(blob, "HIDX1\0\0\0", 8) != 0 || rd32(blob + 8) != 1 || rd32(blob + 12) != 1 ||
        rd64(blob + 16) != ix->entry_count) {
        fail(error, error_len, "native index header mismatch"); goto done;
    }
    if (ix->entries_start > ix->length) { fail(error, error_len, "native index bounds"); goto done; }
    size_t vlen = strlen(value);
    int want_int = strcmp(ix->key_type, "integer") == 0;
    int64_t signed_value = 0;
    if (want_int) {
        char *end = NULL; errno = 0;
        long long parsed = strtoll(value, &end, 10);
        if (errno != 0 || end == value || *end != '\0') {
            fail(error, error_len, "native integer index expects a decimal key"); goto done;
        }
        signed_value = (int64_t)parsed;
    }
    uint64_t low = 0, high = ix->entry_count;
    while (low < high) {
        uint64_t mid = low + (high - low) / 2;
        uint64_t a = rd64(blob + 24 + mid * 8), c = rd64(blob + 24 + (mid + 1) * 8);
        if (c < a + 4 || c > ix->length - ix->entries_start) {
            fail(error, error_len, "native index entry offsets"); goto done;
        }
        const unsigned char *e = blob + ix->entries_start + a;
        uint64_t elen = c - a;
        int cmp;
        uint64_t row_at;
        if (want_int) {
            if (elen != 16) { fail(error, error_len, "native integer index entry"); goto done; }
            int64_t got = 0;
            for (int j = 7; j >= 0; j--) got = (int64_t)(((uint64_t)got << 8) | e[j]);
            cmp = got < signed_value ? -1 : (got > signed_value ? 1 : 0);
            row_at = 8;
        } else {
            uint32_t klen = rd32(e);
            if ((uint64_t)klen + 4 + 8 > elen) { fail(error, error_len, "native index entry"); goto done; }
            size_t common = klen < vlen ? klen : vlen;
            cmp = memcmp(e + 4, value, common);
            if (cmp == 0) cmp = klen < vlen ? -1 : (klen > vlen ? 1 : 0);
            row_at = 4 + klen;
        }
        if (cmp < 0) low = mid + 1;
        else if (cmp > 0) high = mid;
        else {
            *out_row = rd64(e + row_at);
            rc = 0; goto done;
        }
    }
    fail(error, error_len, "native index key not found");
done:
    free(blob);
    return rc;
}

static void bundle_usage(void) {
    fputs("holotheca bundle <file.holobundle> <command> ...\n"
          "  info                         package header/catalog summary\n"
          "  tables                       list tables (name, rows, columns, origin)\n"
          "  indexes                      list embedded native lookup indexes\n"
          "  schema <table>               list typed columns and primary-key marks\n"
          "  rows <table> [--offset N] [--limit N] [--jsonl]\n"
          "  get <table> <row-index>      point read one zero-based row\n"
          "  lookup <table> <column> <value>   exact native primary-key index lookup\n"
          "  text <table> <column> <phrase> [--limit N]  native compressed phrase index\n"
          "  search <text> [--table T] [--limit N]   literal UTF-8 scan of text columns\n"
          "  attachments                  list embedded attachments\n"
          "  extract <attachment-name> <out-file>\n"
          "  verify                       deep verify every block, row and attachment\n"
          "Exit codes: 0 ok, 2 usage, 1 rejected (diagnostic on stderr).\n", stdout);
}

int holo_bundle_main(int argc, const char *const *argv) {
    if (argc < 4) { bundle_usage(); return 2; }
    const char *file = argv[2];
    const char *cmd = argv[3];
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0) { bundle_usage(); return 0; }
    HoloBundle *b = NULL;
    char error[1024]; error[0] = '\0';
    if (holo_bundle_open(file, &b, error, sizeof(error)) != 0) {
        fprintf(stderr, "bundle: %s\n", error); return 1;
    }
    int rc = 1;
    if (strcmp(cmd, "info") == 0 && argc == 4) {
        uint64_t rows = 0;
        for (size_t i = 0; i < holo_bundle_table_count(b); i++)
            rows += holo_bundle_table_at(b, i)->row_count;
        printf("{\"format\":\"holo.bundle.v1\",\"package_id\":\"%s\",\"file_size\":%llu,"
               "\"blocks\":%llu,\"block_size\":%llu,\"tables\":%lu,\"rows\":%llu,"
               "\"attachments\":%lu}\n", holo_bundle_package_id(b),
               (unsigned long long)holo_bundle_file_size(b),
               (unsigned long long)holo_bundle_block_count(b),
               (unsigned long long)b->block_size,
               (unsigned long)holo_bundle_table_count(b), (unsigned long long)rows,
               (unsigned long)holo_bundle_attachment_count(b));
        rc = 0;
    } else if (strcmp(cmd, "tables") == 0 && argc == 4) {
        fputc('[', stdout);
        for (size_t i = 0; i < holo_bundle_table_count(b); i++) {
            const HoloBundleTable *t = holo_bundle_table_at(b, i);
            if (i) fputc(',', stdout);
            fputs("{\"name\":", stdout); json_cstr(stdout, t->name);
            fprintf(stdout, ",\"rows\":%llu,\"columns\":%lu,\"origin\":",
                    (unsigned long long)t->row_count, (unsigned long)t->col_count);
            json_cstr(stdout, t->origin); fputc('}', stdout);
        }
        fputs("]\n", stdout); rc = 0;
    } else if (strcmp(cmd, "indexes") == 0 && argc == 4) {
        fputc('[', stdout);
        for (size_t i = 0; i < b->index_count; i++) {
            const HoloBundleNativeIndex *ix = &b->indexes[i];
            if (i) fputc(',', stdout);
            fputs("{\"table\":", stdout); json_cstr(stdout, ix->table);
            fputs(",\"column\":", stdout); json_cstr(stdout, ix->column);
            fputs(",\"key_type\":", stdout); json_cstr(stdout, ix->key_type != NULL ? ix->key_type : "");
            fputs(",\"kind\":", stdout); json_cstr(stdout, ix->kind);
            fputs(",\"encoding\":", stdout); json_cstr(stdout, ix->encoding);
            fprintf(stdout, ",\"entry_count\":%llu,\"length\":%llu,\"sha256\":\"%s\"}",
                    (unsigned long long)ix->entry_count, (unsigned long long)ix->length,
                    ix->sha256);
        }
        fputs("]\n", stdout); rc = 0;
    } else if (strcmp(cmd, "schema") == 0 && argc == 5) {
        const HoloBundleTable *t = holo_bundle_table_by_name(b, argv[4]);
        if (t == NULL) { fprintf(stderr, "bundle: no such table: %s\n", argv[4]); }
        else {
            fputs("{\"table\":", stdout); json_cstr(stdout, t->name);
            fputs(",\"columns\":[", stdout);
            for (size_t i = 0; i < t->col_count; i++) {
                const HoloBundleColumn *c = &t->columns[i];
                if (i) fputc(',', stdout);
                fputs("{\"name\":", stdout); json_cstr(stdout, c->name);
                fputs(",\"type\":", stdout); json_cstr(stdout, c->declared_type);
                fprintf(stdout, ",\"not_null\":%s,\"primary_key\":%s}",
                        c->not_null ? "true" : "false", c->primary_key ? "true" : "false");
            }
            fputs("]}\n", stdout); rc = 0;
        }
    } else if ((strcmp(cmd, "rows") == 0 || strcmp(cmd, "get") == 0) && argc >= 5) {
        const HoloBundleTable *t = holo_bundle_table_by_name(b, argv[4]);
        if (t == NULL) { fprintf(stderr, "bundle: no such table: %s\n", argv[4]); }
        else {
            uint64_t offset = 0, limit = strcmp(cmd, "get") == 0 ? 1 : 50;
            int ok = 1, jsonl = 0;
            if (strcmp(cmd, "get") == 0) {
                if (argc != 6 || parse_u64(argv[5], &offset) != 0) { ok = 0; rc = 2; }
            } else {
                for (int i = 5; i < argc; i++) {
                    if (strcmp(argv[i], "--jsonl") == 0) jsonl = 1;
                    else if (strcmp(argv[i], "--offset") == 0 && i + 1 < argc) {
                        if (parse_u64(argv[++i], &offset) != 0) { ok = 0; rc = 2; }
                    } else if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc) {
                        if (parse_u64(argv[++i], &limit) != 0) { ok = 0; rc = 2; }
                    } else { ok = 0; rc = 2; break; }
                }
            }
            if (!ok) { fprintf(stderr, "bundle: invalid rows/get arguments\n"); }
            else if (limit > 10000000) { fprintf(stderr, "bundle: page limit is too large\n"); }
            else {
                HoloBundleValue *vals = (HoloBundleValue *)calloc(t->col_count, sizeof(HoloBundleValue));
                if (vals == NULL) { fprintf(stderr, "bundle: out of memory\n"); }
                else {
                    if (strcmp(cmd, "rows") == 0 && !jsonl) fputc('[', stdout);
                    int emitted = 0; rc = 0;
                    for (uint64_t r = offset; r < t->row_count && (uint64_t)emitted < limit; r++) {
                        unsigned char *rec = NULL; size_t rlen = 0, nvals = 0;
                        if (holo_bundle_row_record(b, t, (size_t)r, &rec, &rlen, error, sizeof(error)) != 0 ||
                            holo_bundle_row_decode(rec, rlen, vals, t->col_count, &nvals, error, sizeof(error)) != 0 ||
                            nvals != t->col_count) {
                            holo_bundle_free_buffer(rec);
                            fprintf(stderr, "bundle: row %llu: %s\n", (unsigned long long)r, error);
                            rc = 1; break;
                        }
                        if (emitted) {
                            if (jsonl) fputc('\n', stdout);
                            else if (strcmp(cmd, "rows") == 0) fputc(',', stdout);
                        }
                        emit_row(stdout, t, vals);
                        holo_bundle_free_buffer(rec);
                        emitted++;
                    }
                    if (strcmp(cmd, "rows") == 0 && !jsonl) fputs("]\n", stdout);
                    else if (emitted) fputc('\n', stdout);
                    if (rc != 0 && strcmp(cmd, "rows") == 0 && !jsonl) fputc('\n', stdout);
                    free(vals);
                }
            }
        }
    } else if (strcmp(cmd, "text") == 0 && argc >= 7) {
        uint64_t limit = 20; int ok = argc == 7;
        if (argc == 9 && strcmp(argv[7], "--limit") == 0) ok = parse_u64(argv[8], &limit) == 0;
        if (!ok || limit > 1000000) { fprintf(stderr, "bundle: invalid text arguments\n"); rc = 2; }
        else {
            const HoloBundleNativeIndex *found = NULL;
            for (size_t i = 0; i < b->index_count; i++)
                if (strcmp(b->indexes[i].kind, "fulltext") == 0 &&
                    strcmp(b->indexes[i].table, argv[4]) == 0 &&
                    strcmp(b->indexes[i].column, argv[5]) == 0) { found = &b->indexes[i]; break; }
            if (!found) fprintf(stderr, "bundle: no native fulltext index for that table/column\n");
            else if (btxt_phrase(b, found, argv[6], limit, stdout, error, sizeof(error)) == 0) rc = 0;
            else {
                fprintf(stderr, "bundle: fulltext degraded: %s; answered by scanning\n", error);
                if (btxt_scan_fallback(b, argv[4], argv[5], argv[6], limit, stdout,
                                       error, sizeof(error)) == 0) rc = 0;
                else fprintf(stderr, "bundle: scan fallback failed: %s\n", error);
            }
        }
    } else if (strcmp(cmd, "lookup") == 0 && argc == 7) {
        uint64_t row = 0;
        if (bundle_native_lookup(b, argv[4], argv[5], argv[6], &row,
                                 error, sizeof(error)) != 0) {
            fprintf(stderr, "bundle: %s\n", error);
        } else {
            fputs("{\"table\":", stdout); json_cstr(stdout, argv[4]);
            fputs(",\"column\":", stdout); json_cstr(stdout, argv[5]);
            fputs(",\"value\":", stdout); json_cstr(stdout, argv[6]);
            printf(",\"row_index\":%llu,\"access\":\"native_index\",\"index\":\"hidx1\"}\n",
                   (unsigned long long)row);
            rc = 0;
        }
    } else if (strcmp(cmd, "attachments") == 0 && argc == 4) {
        fputc('[', stdout);
        for (size_t i = 0; i < holo_bundle_attachment_count(b); i++) {
            const HoloBundleAttachment *a = holo_bundle_attachment_at(b, i);
            if (i) fputc(',', stdout);
            fputs("{\"name\":", stdout); json_cstr(stdout, a->name);
            fputs(",\"role\":", stdout); json_cstr(stdout, a->role);
            fprintf(stdout, ",\"length\":%llu,\"sha256\":\"%s\"}",
                    (unsigned long long)a->length, a->sha256);
        }
        fputs("]\n", stdout); rc = 0;
    } else if (strcmp(cmd, "extract") == 0 && argc == 6) {
        size_t found = (size_t)-1;
        for (size_t i = 0; i < holo_bundle_attachment_count(b); i++)
            if (strcmp(holo_bundle_attachment_at(b, i)->name, argv[4]) == 0) { found = i; break; }
        if (found == (size_t)-1) fprintf(stderr, "bundle: no such attachment: %s\n", argv[4]);
        else {
            unsigned char *buf = NULL; size_t len = 0;
            if (holo_bundle_attachment_read(b, found, &buf, &len, error, sizeof(error)) != 0)
                fprintf(stderr, "bundle: %s\n", error);
            else {
                FILE *o = holo_fopen(argv[5], "wb");
                if (o == NULL || fwrite(buf, 1, len, o) != len || fclose(o) != 0) {
                    if (o != NULL) fclose(o);
                    fprintf(stderr, "bundle: cannot write %s\n", argv[5]);
                } else { printf("{\"extracted\":%zu,\"bytes\":%zu}\n", found, len); rc = 0; }
                free(buf);
            }
        }
    } else if (strcmp(cmd, "verify") == 0 && argc == 4) {
        char summary[1024];
        if (holo_bundle_verify(b, summary, sizeof(summary), error, sizeof(error)) == 0) {
            printf("%s\n", summary); rc = 0;
        } else fprintf(stderr, "bundle: verify failed: %s\n", error);
    } else if (strcmp(cmd, "search") == 0 && argc >= 5) {
        const char *needle = argv[4]; size_t nlen = strlen(needle);
        uint64_t limit = 10; int ok = nlen > 0; const char *only = NULL;
        for (int i = 5; i < argc; i++) {
            if (i + 1 >= argc) { ok = 0; break; }
            if (strcmp(argv[i], "--limit") == 0) { if (parse_u64(argv[++i], &limit) != 0) ok = 0; }
            else if (strcmp(argv[i], "--table") == 0) only = argv[++i];
            else ok = 0;
        }
        if (!ok) { fprintf(stderr, "bundle: invalid search arguments\n"); rc = 2; }
        else {
            uint64_t found = 0;
            fputc('[', stdout);
            for (size_t ti = 0; ti < holo_bundle_table_count(b) && found < limit; ti++) {
                const HoloBundleTable *t = holo_bundle_table_at(b, ti);
                if (only != NULL && strcmp(only, t->name) != 0) continue;
                HoloBundleValue *vals = (HoloBundleValue *)calloc(t->col_count, sizeof(HoloBundleValue));
                if (vals == NULL) { rc = 1; break; }
                for (uint64_t r = 0; r < t->row_count && found < limit; r++) {
                    unsigned char *rec = NULL; size_t rlen = 0, nvals = 0;
                    if (holo_bundle_row_record(b, t, (size_t)r, &rec, &rlen, error, sizeof(error)) != 0 ||
                        holo_bundle_row_decode(rec, rlen, vals, t->col_count, &nvals, error, sizeof(error)) != 0) {
                        holo_bundle_free_buffer(rec); free(vals); rc = 1; goto done;
                    }
                    for (size_t ci = 0; ci < nvals && found < limit; ci++) {
                        if (vals[ci].type != HOLO_BUNDLE_TEXT || vals[ci].len < nlen) continue;
                        for (size_t p = 0; p + nlen <= vals[ci].len; p++) {
                            if (memcmp(vals[ci].bytes + p, needle, nlen) == 0) {
                                if (found) fputc(',', stdout);
                                fputs("{\"table\":", stdout); json_cstr(stdout, t->name);
                                fprintf(stdout, ",\"row\":%llu,\"column\":", (unsigned long long)r);
                                json_cstr(stdout, t->columns[ci].name);
                                fprintf(stdout, ",\"byte_offset\":%zu}", p);
                                found++; break;
                            }
                        }
                    }
                    holo_bundle_free_buffer(rec);
                }
                free(vals);
            }
            fputs("]\n", stdout); rc = 0;
        }
    } else {
        bundle_usage(); rc = 2;
    }
done:
    holo_bundle_close(b);
    return rc;
}
