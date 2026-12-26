/* SPDX-License-Identifier: Apache-2.0 */
/* holo-query table providers: Holobundle (read-only native access) and
 * delimited text (CSV/TSV) sources. */
#include "query_internal.h"
#include "holo/sha256.h"
#include "holo/io.h"
#include "holo/table.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <windows.h>
#endif

int holo_query_path_kind(const char *path) {
    if (path == NULL || path[0] == '\0') return 0;
#ifdef _WIN32
    int wn = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    if (wn <= 0) return 0;
    wchar_t *wpath = (wchar_t *)malloc((size_t)wn * sizeof(wchar_t));
    if (wpath == NULL) return 0;
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wpath, wn);
    struct _stat64 st;
    int rc = _wstat64(wpath, &st);
    free(wpath);
    if (rc != 0) return 0;
    if ((st.st_mode & _S_IFDIR) != 0) return 2;
    if ((st.st_mode & _S_IFREG) != 0) return 1;
    return 0;
#else
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    if (S_ISDIR(st.st_mode)) return 2;
    if (S_ISREG(st.st_mode)) return 1;
    return 0;
#endif
}

/* ---- catalog ----------------------------------------------------------- */

HoloQueryCatalog *holo_query_catalog_new(void) {
    return (HoloQueryCatalog *)calloc(1, sizeof(HoloQueryCatalog));
}

void holo_query_catalog_free(HoloQueryCatalog *catalog) {
    if (catalog == NULL) return;
    for (size_t i = 0; i < catalog->count; i++) {
        HqTable *t = catalog->tables[i];
        if (t != NULL) {
            if (t->destroy != NULL) t->destroy(t);
            free(t);
        }
    }
    free(catalog->tables);
    for (size_t i = 0; i < catalog->owner_count; i++) {
        HoloBundle **owner = (HoloBundle **)catalog->owners[i];
        if (owner != NULL) {
            if (*owner != NULL) holo_bundle_close(*owner);
            free(owner);
        }
    }
    free(catalog->owners);
    free(catalog);
}

int hq_catalog_add_owner(HoloQueryCatalog *catalog, void *owner) {
    if (catalog->owner_count == catalog->owner_cap) {
        size_t next = catalog->owner_cap ? catalog->owner_cap * 2 : 4;
        void **grown = (void **)realloc(catalog->owners, next * sizeof(void *));
        if (grown == NULL) return -1;
        catalog->owners = grown;
        catalog->owner_cap = next;
    }
    catalog->owners[catalog->owner_count++] = owner;
    return 0;
}

int hq_catalog_add_table(HoloQueryCatalog *catalog, HqTable *table) {
    if (catalog->count == catalog->cap) {
        size_t next = catalog->cap ? catalog->cap * 2 : 8;
        HqTable **grown = (HqTable **)realloc(catalog->tables, next * sizeof(HqTable *));
        if (grown == NULL) return -1;
        catalog->tables = grown;
        catalog->cap = next;
    }
    catalog->tables[catalog->count++] = table;
    return 0;
}

/* ---- Holobundle provider ----------------------------------------------- */

typedef struct HqBundleImpl {
    HoloBundle *bundle;
    const HoloBundleTable *btable;
    size_t row_count;
    size_t col_count;
    size_t cursor;
    HoloBundleValue *hvals;
    HqVal *row_vals;
    char scratch_error[512];
} HqBundleImpl;

static int hq_bundle_read(HqTable *table, size_t row, HqRowBuf *out,
                          char *error, size_t error_len) {
    HqBundleImpl *impl = (HqBundleImpl *)table->impl;
    const HoloBundleTable *bt = impl->btable;
    size_t row_count = impl->row_count;
    size_t col_count = impl->col_count;
    unsigned char *record = NULL;
    size_t rlen = 0, nvals = 0;
    if (row >= row_count) {
        snprintf(error, error_len, "row %lu is out of range for table %s",
                 (unsigned long)row, table->bare_name);
        return -1;
    }
    if (holo_bundle_row_record(impl->bundle, bt, row, &record, &rlen,
                               error, error_len) != 0)
        return -1;
    if (holo_bundle_row_decode(record, rlen, impl->hvals, col_count,
                               &nvals, error, error_len) != 0 ||
        nvals != col_count) {
        if (error != NULL && error_len > 0 && error[0] == '\0')
            snprintf(error, error_len, "row %lu column count differs from catalog",
                     (unsigned long)row);
        holo_bundle_free_buffer(record);
        return -1;
    }
    for (size_t c = 0; c < col_count; c++) {
        HqVal *v = &impl->row_vals[c];
        memset(v, 0, sizeof(*v));
        const HoloBundleValue *hv = &impl->hvals[c];
        switch (hv->type) {
        case HOLO_BUNDLE_NULL: v->type = HQ_NULL; break;
        case HOLO_BUNDLE_INTEGER: v->type = HQ_INT; v->i = hv->integer; break;
        case HOLO_BUNDLE_REAL: v->type = HQ_REAL; v->r = hv->real; break;
        case HOLO_BUNDLE_TEXT:
            v->type = HQ_TEXT; v->p = hv->bytes; v->n = hv->len;
            break;
        case HOLO_BUNDLE_BLOB:
            v->type = HQ_BLOB; v->p = hv->bytes; v->n = hv->len;
            break;
        default:
            holo_bundle_free_buffer(record);
            snprintf(error, error_len, "row %lu has an unknown value type",
                     (unsigned long)row);
            return -1;
        }
    }
    out->vals = impl->row_vals;
    out->count = col_count;
    out->backing = record;
    out->raw = record;
    out->raw_len = rlen;
    return 0;
}

static void hq_bundle_release(HqTable *table, HqRowBuf *row) {
    (void)table;
    if (row->backing != NULL) {
        holo_bundle_free_buffer(row->backing);
        row->backing = NULL;
    }
    row->raw = NULL;
    row->raw_len = 0;
}

static int hq_bundle_scan_open(HqTable *table, char *error, size_t error_len) {
    (void)error; (void)error_len;
    HqBundleImpl *impl = (HqBundleImpl *)table->impl;
    impl->cursor = 0;
    return 0;
}

static int hq_bundle_scan_next(HqTable *table, HqRowBuf *row, char *error,
                               size_t error_len) {
    HqBundleImpl *impl = (HqBundleImpl *)table->impl;
    if (impl->cursor >= impl->row_count) return 0;
    size_t at = impl->cursor++;
    if (hq_bundle_read(table, at, row, error, error_len) != 0) return -1;
    return 1;
}

static void hq_bundle_scan_close(HqTable *table) {
    (void)table;
}

static int hq_bundle_index_probe(HqTable *table, const char *column,
                                 const HqVal *value, size_t *rows, size_t cap,
                                 size_t *count, int *usable, char *error,
                                 size_t error_len) {
    HqBundleImpl *impl = (HqBundleImpl *)table->impl;
    *usable = 0;
    *count = 0;
    if (cap == 0) {
        snprintf(error, error_len, "index probe output is too small");
        return -1;
    }
    HoloBundleValue key;
    memset(&key, 0, sizeof(key));
    if (value->type == HQ_INT) {
        key.type = HOLO_BUNDLE_INTEGER;
        key.integer = value->i;
    } else if (value->type == HQ_TEXT) {
        key.type = HOLO_BUNDLE_TEXT;
        key.bytes = value->p;
        key.len = value->n;
    } else if (value->type == HQ_REAL) {
        long long iv = 0;
        if (!hq_val_to_int64(value, &iv)) return 0;
        key.type = HOLO_BUNDLE_INTEGER;
        key.integer = iv;
    } else {
        return 0;
    }
    size_t row = 0;
    char reason[256];
    reason[0] = '\0';
    int rc = hq_bundle_lookup_row(impl->bundle, impl->btable, column, &key,
                                   &row, reason, sizeof(reason));
    if (rc < 0) {
        /* No usable index or damaged index: the caller falls back to scan. */
        return 0;
    }
    *usable = 1;
    if (rc == 1) {
        rows[0] = row;
        *count = 1;
    }
    return 0;
}

static int hq_bundle_text_probe(HqTable *table, const char *column,
                                const char *query, int mode, size_t gap,
                                size_t **rows, size_t *count, int *used_index,
                                char *error, size_t error_len) {
    HqBundleImpl *impl = (HqBundleImpl *)table->impl;
    *rows = NULL;
    *count = 0;
    *used_index = 0;
    char reason[256];
    reason[0] = '\0';
    size_t *found = NULL;
    size_t nfound = 0;
    int rc = hq_bundle_text_search(impl->bundle, impl->btable, column, query,
                                   mode, gap, &found, &nfound, reason,
                                   sizeof(reason));
    if (rc != 0) {
        /* Reason is intentionally available for EXPLAIN diagnostics; query
           execution falls back to the exact row-wise scan. */
        (void)error; (void)error_len;
        return 0;
    }
    *rows = found;
    *count = nfound;
    *used_index = 1;
    return 0;
}

static void hq_bundle_table_destroy(HqTable *table) {
    if (table == NULL) return;
    HqBundleImpl *impl = (HqBundleImpl *)table->impl;
    if (impl != NULL) {
        free(impl->hvals);
        free(impl->row_vals);
        free(impl);
    }
    for (size_t i = 0; i < table->column_count; i++) {
        free(table->columns[i].name);
        free(table->columns[i].declared_type);
    }
    free(table->columns);
    free(table->exposed_name);
    free(table->bare_name);
    free(table->source_alias);
}

static char *dup_str(const char *s) {
    if (s == NULL) s = "";
    size_t n = strlen(s);
    char *copy = (char *)malloc(n + 1);
    if (copy != NULL) memcpy(copy, s, n + 1);
    return copy;
}

HqTable *hq_table_new_bundle(const char *alias, HoloBundle *bundle,
                             const HoloBundleTable *btable, HqArena *arena,
                             char *error, size_t error_len) {
    (void)arena;
    HqTable *table = (HqTable *)calloc(1, sizeof(HqTable));
    HqBundleImpl *impl = (HqBundleImpl *)calloc(1, sizeof(HqBundleImpl));
    if (table == NULL || impl == NULL) {
        free(table); free(impl);
        snprintf(error, error_len, "out of memory creating bundle table");
        return NULL;
    }
    impl->bundle = bundle;
    impl->btable = btable;
    impl->row_count = holo_bundle_table_row_count(btable);
    impl->col_count = holo_bundle_table_column_count(btable);
    table->impl = impl;
    table->bare_name = dup_str(holo_bundle_table_name(btable));
    if (table->bare_name == NULL) {
        hq_bundle_table_destroy(table);
        free(table);
        snprintf(error, error_len, "out of memory creating bundle table");
        return NULL;
    }
    if (alias != NULL && alias[0] != '\0') {
        size_t n = strlen(alias) + 1 + strlen(table->bare_name) + 1;
        table->exposed_name = (char *)malloc(n);
        if (table->exposed_name != NULL)
            snprintf(table->exposed_name, n, "%s.%s", alias, table->bare_name);
        table->source_alias = dup_str(alias);
    } else {
        table->exposed_name = dup_str(table->bare_name);
        table->source_alias = NULL;
    }
    if (table->bare_name == NULL || table->exposed_name == NULL) {
        hq_bundle_table_destroy(table);
        free(table);
        snprintf(error, error_len, "out of memory creating bundle table");
        return NULL;
    }
    table->column_count = impl->col_count;
    table->columns = (HqColumn *)calloc(impl->col_count == 0 ? 1 : impl->col_count,
                                        sizeof(HqColumn));
    impl->hvals = (HoloBundleValue *)calloc(impl->col_count == 0 ? 1 : impl->col_count,
                                            sizeof(HoloBundleValue));
    impl->row_vals = (HqVal *)calloc(impl->col_count == 0 ? 1 : impl->col_count,
                                     sizeof(HqVal));
    if (table->columns == NULL || impl->hvals == NULL || impl->row_vals == NULL) {
        hq_bundle_table_destroy(table);
        free(table);
        snprintf(error, error_len, "out of memory creating bundle table columns");
        return NULL;
    }
    for (size_t c = 0; c < impl->col_count; c++) {
        const HoloBundleColumn *hc = holo_bundle_table_column(btable, c);
        table->columns[c].name = dup_str(hc->name);
        table->columns[c].declared_type = dup_str(hc->declared_type);
        table->columns[c].not_null = hc->not_null;
        table->columns[c].primary_key = hc->primary_key;
        table->columns[c].affinity = hq_affinity_from_type(hc->declared_type);
        if (table->columns[c].name == NULL || table->columns[c].declared_type == NULL) {
            hq_bundle_table_destroy(table);
            free(table);
            snprintf(error, error_len, "out of memory creating bundle column names");
            return NULL;
        }
    }
    table->row_count = impl->row_count;
    table->row_count_known = 1;
    table->destroy = hq_bundle_table_destroy;
    table->scan_open = hq_bundle_scan_open;
    table->scan_next = hq_bundle_scan_next;
    table->scan_close = hq_bundle_scan_close;
    table->read_row = hq_bundle_read;
    table->release_row = hq_bundle_release;
    table->index_probe = hq_bundle_index_probe;
    table->text_probe = hq_bundle_text_probe;
    table->has_bundle_identity = 1;
    table->package_id = holo_bundle_package_id(bundle);
    holo_bundle_catalog_digest(bundle, table->catalog_sha256);
    table->source_file_size = holo_bundle_file_size(bundle);
    return table;
}

int holo_query_catalog_add_bundle(HoloQueryCatalog *catalog, const char *alias,
                                  const char *path, char *error,
                                  size_t error_len) {
    if (catalog == NULL || path == NULL) {
        snprintf(error, error_len, "invalid bundle catalog arguments");
        return -1;
    }
    HoloBundle *bundle = NULL;
    if (holo_bundle_open(path, &bundle, error, error_len) != 0) return -1;
    size_t before = catalog->count;
    for (size_t i = 0; i < holo_bundle_table_count(bundle); i++) {
        const HoloBundleTable *bt = holo_bundle_table_at(bundle, i);
        HqTable *table = hq_table_new_bundle(alias, bundle, bt, NULL, error, error_len);
        if (table == NULL) goto fail;
        if ((catalog->owner_count == 0 ||
             catalog->owners[catalog->owner_count - 1] != bundle) &&
            catalog->count == before) {
            /* owner registered lazily once the first table is accepted */
        }
        if (hq_catalog_add_table(catalog, table) != 0) {
            if (table->destroy) table->destroy(table);
            free(table);
            snprintf(error, error_len, "out of memory adding bundle tables");
            goto fail;
        }
    }
    {
        HoloBundle **owner = (HoloBundle **)calloc(1, sizeof(HoloBundle *));
        if (owner == NULL) {
            snprintf(error, error_len, "out of memory adding bundle owner");
            goto fail;
        }
        *owner = bundle;
        if (hq_catalog_add_owner(catalog, owner) != 0) {
            free(owner);
            snprintf(error, error_len, "out of memory adding bundle owner");
            goto fail;
        }
    }
    return 0;
fail:
    /* Remove tables added by this call; their impl points at `bundle`. */
    while (catalog->count > before) {
        HqTable *t = catalog->tables[--catalog->count];
        if (t->destroy) t->destroy(t);
        free(t);
    }
    /* Note: catalog owns owner records that close bundles; on this failure
       path the owner record was not yet added. */
    holo_bundle_close(bundle);
    return -1;
}

/* ---- CSV/TSV provider -------------------------------------------------- */

typedef struct HqCsvImpl {
    HoloTable *rows;
    char delimiter;
    int has_header;
    size_t data_rows;
    size_t cursor;
    HqVal *row_vals;
    char *scratch;
    size_t scratch_cap;
    char *package_id;
    char *file_path;
    char file_sha256[65];
    uint64_t file_size;
} HqCsvImpl;

static int csv_split_fields(const char *row, size_t len, char delim,
                            const char **starts, size_t *lens, size_t cap,
                            size_t *count, char *scratch, size_t scratch_cap,
                            size_t *scratch_used, int *overflow) {
    size_t fields = 0, i = 0, su = 0;
    *overflow = 0;
    while (1) {
        const char *start = NULL;
        size_t flen = 0;
        if (i < len && row[i] == '"') {
            i++;
            start = scratch + su;
            while (i < len) {
                if (row[i] == '"') {
                    if (i + 1 < len && row[i + 1] == '"') {
                        if (su + 1 >= scratch_cap) { *overflow = 1; return -1; }
                        scratch[su++] = '"';
                        i += 2;
                        continue;
                    }
                    i++;
                    break;
                }
                if (su + 1 >= scratch_cap) { *overflow = 1; return -1; }
                scratch[su++] = row[i++];
            }
            while (i < len && row[i] != delim) {
                if (su + 1 >= scratch_cap) { *overflow = 1; return -1; }
                scratch[su++] = row[i++];
            }
            flen = (size_t)(scratch + su - start);
        } else {
            start = row + i;
            while (i < len && row[i] != delim) i++;
            flen = (size_t)((row + i) - start);
        }
        if (fields < cap) {
            starts[fields] = start;
            lens[fields] = flen;
        }
        fields++;
        if (i >= len) break;
        i++; /* delimiter */
        if (i == len) {
            /* trailing delimiter creates one empty field */
            if (fields < cap) { starts[fields] = row + len; lens[fields] = 0; scratch[su] = '\0'; }
            fields++;
            break;
        }
    }
    *count = fields;
    *scratch_used = su;
    return 0;
}

static int hq_csv_read(HqTable *table, size_t row, HqRowBuf *out,
                       char *error, size_t error_len) {
    HqCsvImpl *impl = (HqCsvImpl *)table->impl;
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (row >= impl->data_rows) {
        snprintf(error, error_len, "row %lu is out of range for table %s",
                 (unsigned long)row, table->bare_name);
        return -1;
    }
    size_t phys = row + (impl->has_header ? 1 : 0);
    if (holo_table_row_view(impl->rows, phys, &raw, &raw_len) != 0) {
        snprintf(error, error_len, "cannot read CSV row %lu", (unsigned long)row);
        return -1;
    }
    size_t need = raw_len + 1;
    if (need > impl->scratch_cap) {
        char *grown = (char *)realloc(impl->scratch, need);
        if (grown == NULL) {
            snprintf(error, error_len, "out of memory reading CSV row");
            return -1;
        }
        impl->scratch = grown;
        impl->scratch_cap = need;
    }
    const char **starts = (const char **)malloc((table->column_count + 2) * sizeof(char *));
    size_t *lens = (size_t *)malloc((table->column_count + 2) * sizeof(size_t));
    if (starts == NULL || lens == NULL) {
        free(starts); free(lens);
        snprintf(error, error_len, "out of memory reading CSV row");
        return -1;
    }
    size_t count = 0, scratch_used = 0;
    int overflow = 0;
    if (csv_split_fields((const char *)raw, raw_len, impl->delimiter, starts,
                         lens, table->column_count, &count, impl->scratch,
                         impl->scratch_cap, &scratch_used, &overflow) != 0) {
        free(starts); free(lens);
        snprintf(error, error_len, "CSV row %lu is malformed or too wide",
                 (unsigned long)row);
        return -1;
    }
    if (count > table->column_count) {
        /* Fields beyond the declared width would be silently dropped; reject
           the row instead so no data is lost without notice. */
        free(starts); free(lens);
        snprintf(error, error_len, "CSV row %lu has %lu fields; expected at most %lu",
                 (unsigned long)row, (unsigned long)count,
                 (unsigned long)table->column_count);
        return -1;
    }
    for (size_t c = 0; c < table->column_count; c++) {
        HqVal *v = &impl->row_vals[c];
        memset(v, 0, sizeof(*v));
        if (c >= count) {
            v->type = HQ_NULL;
            continue;
        }
        v->type = HQ_TEXT;
        unsigned char *copy = (unsigned char *)malloc(lens[c] + 1);
        if (copy == NULL) {
            free(starts); free(lens);
            snprintf(error, error_len, "out of memory reading CSV field");
            return -1;
        }
        if (lens[c] != 0) memcpy(copy, starts[c], lens[c]);
        copy[lens[c]] = '\0';
        v->p = copy;
        v->n = lens[c];
        v->owned = 1;
    }
    free(starts); free(lens);
    out->vals = impl->row_vals;
    out->count = table->column_count;
    out->backing = NULL;
    out->raw = raw;
    out->raw_len = raw_len;
    return 0;
}

static void hq_csv_release(HqTable *table, HqRowBuf *row) {
    HqCsvImpl *impl = (HqCsvImpl *)table->impl;
    if (impl != NULL && impl->row_vals != NULL) {
        for (size_t c = 0; c < table->column_count; c++) {
            if (impl->row_vals[c].owned) {
                free((void *)impl->row_vals[c].p);
                impl->row_vals[c].owned = 0;
                impl->row_vals[c].p = NULL;
            }
        }
    }
    row->backing = NULL;
    row->raw = NULL;
    row->raw_len = 0;
}

static int hq_csv_scan_open(HqTable *table, char *error, size_t error_len) {
    (void)error; (void)error_len;
    HqCsvImpl *impl = (HqCsvImpl *)table->impl;
    impl->cursor = 0;
    return 0;
}

static int hq_csv_scan_next(HqTable *table, HqRowBuf *row, char *error,
                            size_t error_len) {
    HqCsvImpl *impl = (HqCsvImpl *)table->impl;
    if (impl->cursor >= impl->data_rows) return 0;
    size_t at = impl->cursor++;
    if (hq_csv_read(table, at, row, error, error_len) != 0) return -1;
    return 1;
}

static void hq_csv_scan_close(HqTable *table) {
    (void)table;
}

static void hq_csv_table_destroy(HqTable *table) {
    if (table == NULL) return;
    HqCsvImpl *impl = (HqCsvImpl *)table->impl;
    if (impl != NULL) {
        if (impl->row_vals != NULL) {
            for (size_t c = 0; c < table->column_count; c++)
                if (impl->row_vals[c].owned) free((void *)impl->row_vals[c].p);
            free(impl->row_vals);
        }
        free(impl->scratch);
        free(impl->package_id);
        free(impl->file_path);
        if (impl->rows != NULL) holo_table_free(impl->rows);
        free(impl);
    }
    for (size_t i = 0; i < table->column_count; i++) {
        free(table->columns[i].name);
        free(table->columns[i].declared_type);
    }
    free(table->columns);
    free(table->exposed_name);
    free(table->bare_name);
    free(table->source_alias);
}

static int csv_hash_file(const char *path, char hex[65], uint64_t *size_out,
                         char *error, size_t error_len) {
    FILE *f = holo_fopen(path, "rb");
    if (f == NULL) {
        snprintf(error, error_len, "cannot open delimited source for identity digest");
        return -1;
    }
    HoloSha256 ctx;
    holo_sha256_init(&ctx);
    unsigned char buf[65536];
    uint64_t total = 0;
    int bad = 0;
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), f);
        if (n > 0) { holo_sha256_update(&ctx, buf, n); total += n; }
        if (n < sizeof(buf)) {
            if (ferror(f)) bad = 1;
            break;
        }
    }
    fclose(f);
    if (bad) {
        snprintf(error, error_len, "cannot read delimited source for identity digest");
        return -1;
    }
    unsigned char digest[32];
    holo_sha256_final(&ctx, digest);
    holo_sha256_hex_digest(digest, hex);
    *size_out = total;
    return 0;
}

HqTable *hq_table_new_csv(const char *alias, const char *table_name,
                          const char *path, char delimiter, int has_header,
                          HqArena *arena, char *error, size_t error_len) {
    (void)arena;
    if (delimiter == 0) {
        size_t n = strlen(path);
        delimiter = (n >= 4 && (strcmp(path + n - 4, ".tsv") == 0 ||
                                strcmp(path + n - 4, ".TSV") == 0)) ? '\t' : ',';
    }
    HoloTable *rows = holo_table_open(path, error, error_len);
    if (rows == NULL) return NULL;
    HqCsvImpl *impl = (HqCsvImpl *)calloc(1, sizeof(HqCsvImpl));
    HqTable *table = (HqTable *)calloc(1, sizeof(HqTable));
    if (impl == NULL || table == NULL) {
        free(impl); free(table);
        holo_table_free(rows);
        snprintf(error, error_len, "out of memory creating CSV table");
        return NULL;
    }
    impl->rows = rows;
    impl->delimiter = delimiter;
    impl->has_header = has_header;
    table->impl = impl;
    impl->file_path = dup_str(path);
    const char *path_base = strrchr(path, '/');
    const char *back = strrchr(path, '\\');
    if (back != NULL && (path_base == NULL || back > path_base)) path_base = back;
    impl->package_id = dup_str(path_base != NULL ? path_base + 1 : path);
    if (impl->file_path == NULL || impl->package_id == NULL) {
        hq_csv_table_destroy(table);
        free(table);
        snprintf(error, error_len, "out of memory copying CSV source identity");
        return NULL;
    }
    if (csv_hash_file(path, impl->file_sha256, &impl->file_size, error, error_len) != 0) {
        hq_csv_table_destroy(table);
        free(table);
        return NULL;
    }
    size_t physical = holo_table_rows(rows);
    if (has_header && physical == 0) {
        snprintf(error, error_len, "CSV file has no header row");
        hq_csv_table_destroy(table);
        free(table);
        return NULL;
    }
    impl->data_rows = physical > (size_t)(has_header ? 1 : 0)
                          ? physical - (size_t)(has_header ? 1 : 0) : 0;
    /* Determine column names and width from the header (or first data row). */
    size_t probe_index = has_header ? 0 : 0;
    const uint8_t *probe_raw = NULL;
    size_t probe_len = 0;
    if (physical > 0 && holo_table_row_view(rows, probe_index, &probe_raw, &probe_len) == 0) {
    } else {
        probe_raw = (const uint8_t *)"";
        probe_len = 0;
    }
    /* First pass counts delimiter fields outside quotes. */
    size_t ncols = 1, scratch_cap = probe_len + 1;
    {
        char *tmp = (char *)malloc(scratch_cap);
        const char **starts = (const char **)malloc((64) * sizeof(char *));
        size_t *lens = (size_t *)malloc(64 * sizeof(size_t));
        if (tmp == NULL || starts == NULL || lens == NULL) {
            free(tmp); free(starts); free(lens);
            hq_csv_table_destroy(table);
            free(table);
            snprintf(error, error_len, "out of memory reading CSV header");
            return NULL;
        }
        /* use a generous cap by growing arrays if needed */
        size_t cap = 64, count = 0, used = 0;
        int overflow = 0;
        while (1) {
            if (csv_split_fields((const char *)probe_raw, probe_len, delimiter,
                                 starts, lens, cap, &count, tmp, scratch_cap,
                                 &used, &overflow) == 0 && !overflow) break;
            if (!overflow) break;
            cap *= 2;
            const char **ns = (const char **)realloc((void *)starts, cap * sizeof(char *));
            size_t *nl = (size_t *)realloc(lens, cap * sizeof(size_t));
            if (ns == NULL || nl == NULL) {
                free(tmp); free((void *)ns ? (void *)ns : (void *)starts); free(nl ? nl : lens);
                hq_csv_table_destroy(table);
                free(table);
                snprintf(error, error_len, "out of memory reading CSV header");
                return NULL;
            }
            starts = ns; lens = nl;
        }
        ncols = count == 0 ? 1 : count;
        /* If no header, column names c1..cN; otherwise unescaped names. */
        table->column_count = ncols;
        table->columns = (HqColumn *)calloc(ncols, sizeof(HqColumn));
        impl->row_vals = (HqVal *)calloc(ncols, sizeof(HqVal));
        if (table->columns == NULL || impl->row_vals == NULL) {
            free(tmp); free(starts); free(lens);
            table->impl = impl;
            hq_csv_table_destroy(table);
            free(table);
            snprintf(error, error_len, "out of memory creating CSV columns");
            return NULL;
        }
        for (size_t c = 0; c < ncols; c++) {
            char *name = NULL;
            if (has_header && c < count) {
                name = (char *)malloc(lens[c] + 1);
                if (name != NULL) {
                    memcpy(name, starts[c], lens[c]);
                    name[lens[c]] = '\0';
                }
            }
            if (name == NULL || name[0] == '\0') {
                free(name);
                name = (char *)malloc(32);
                if (name != NULL) snprintf(name, 32, "c%lu", (unsigned long)(c + 1));
            }
            table->columns[c].name = name;
            table->columns[c].declared_type = dup_str("TEXT");
            table->columns[c].not_null = 0;
            table->columns[c].primary_key = 0;
            table->columns[c].affinity = HQ_AFF_TEXT;
            if (name == NULL || table->columns[c].declared_type == NULL) {
                free(tmp); free(starts); free(lens);
                table->impl = impl;
                hq_csv_table_destroy(table);
                free(table);
                snprintf(error, error_len, "out of memory creating CSV column names");
                return NULL;
            }
        }
        free(tmp); free(starts); free(lens);
    }
    table->impl = impl;
    const char *base = table_name;
    if (base == NULL || base[0] == '\0') {
        /* derive from path basename without the final extension */
        const char *slash = strrchr(path, '/');
        const char *bslash = strrchr(path, '\\');
        if (bslash != NULL && (slash == NULL || bslash > slash)) slash = bslash;
        base = slash != NULL ? slash + 1 : path;
    }
    {
        size_t blen = strlen(base);
        const char *dot = strrchr(base, '.');
        if (dot != NULL && dot != base && (size_t)(dot - base) > 0 &&
            strchr(base, '/') == NULL && strchr(base, '\\') == NULL)
            blen = (size_t)(dot - base);
        char *stem = (char *)malloc(blen + 1);
        if (stem == NULL) {
            hq_csv_table_destroy(table);
            free(table);
            snprintf(error, error_len, "out of memory naming CSV table");
            return NULL;
        }
        memcpy(stem, base, blen);
        stem[blen] = '\0';
        table->bare_name = stem;
        base = stem;
    }
    if (alias != NULL && alias[0] != '\0') {
        size_t n = strlen(alias) + 1 + strlen(base) + 1;
        table->exposed_name = (char *)malloc(n);
        if (table->exposed_name != NULL)
            snprintf(table->exposed_name, n, "%s.%s", alias, base);
        table->source_alias = dup_str(alias);
    } else {
        table->exposed_name = dup_str(base);
        table->source_alias = NULL;
    }
    if (table->bare_name == NULL || table->exposed_name == NULL) {
        hq_csv_table_destroy(table);
        free(table);
        snprintf(error, error_len, "out of memory naming CSV table");
        return NULL;
    }
    table->row_count = impl->data_rows;
    table->row_count_known = 1;
    table->destroy = hq_csv_table_destroy;
    table->scan_open = hq_csv_scan_open;
    table->scan_next = hq_csv_scan_next;
    table->scan_close = hq_csv_scan_close;
    table->read_row = hq_csv_read;
    table->release_row = hq_csv_release;
    table->has_csv_identity = 1;
    table->package_id = impl->package_id;
    memcpy(table->catalog_sha256, impl->file_sha256, 65);
    table->source_file_size = impl->file_size;
    table->source_file_path = impl->file_path;
    table->source_format = delimiter == '\t' ? "holo.tsv.v1" : "holo.csv.v1";
    return table;
}

int holo_query_catalog_add_csv(HoloQueryCatalog *catalog, const char *alias,
                               const char *table_name, const char *path,
                               char delimiter, int has_header, char *error,
                               size_t error_len) {
    if (catalog == NULL || path == NULL) {
        snprintf(error, error_len, "invalid CSV catalog arguments");
        return -1;
    }
    HqTable *table = hq_table_new_csv(alias, table_name, path, delimiter,
                                      has_header, NULL, error, error_len);
    if (table == NULL) return -1;
    if (hq_catalog_add_table(catalog, table) != 0) {
        if (table->destroy) table->destroy(table);
        free(table);
        snprintf(error, error_len, "out of memory adding CSV table");
        return -1;
    }
    return 0;
}

/* ---- catalog metadata getters ------------------------------------------ */

size_t holo_query_catalog_table_count(const HoloQueryCatalog *catalog) {
    return catalog != NULL ? catalog->count : 0;
}

const char *holo_query_catalog_table_name(const HoloQueryCatalog *catalog,
                                          size_t table_index) {
    if (catalog == NULL || table_index >= catalog->count) return NULL;
    return catalog->tables[table_index]->exposed_name;
}

size_t holo_query_table_column_count(const HoloQueryCatalog *catalog,
                                     size_t table_index) {
    if (catalog == NULL || table_index >= catalog->count) return 0;
    return catalog->tables[table_index]->column_count;
}

const char *holo_query_table_column_name(const HoloQueryCatalog *catalog,
                                         size_t table_index, size_t column) {
    if (catalog == NULL || table_index >= catalog->count) return NULL;
    HqTable *t = catalog->tables[table_index];
    if (column >= t->column_count) return NULL;
    return t->columns[column].name;
}

const char *holo_query_table_column_type(const HoloQueryCatalog *catalog,
                                         size_t table_index, size_t column) {
    if (catalog == NULL || table_index >= catalog->count) return NULL;
    HqTable *t = catalog->tables[table_index];
    if (column >= t->column_count) return NULL;
    return t->columns[column].declared_type;
}

int holo_query_table_column_class(const HoloQueryCatalog *catalog,
                                  size_t table_index, size_t column) {
    if (catalog == NULL || table_index >= catalog->count) return 0;
    HqTable *t = catalog->tables[table_index];
    if (column >= t->column_count) return 0;
    HqAffinity aff = t->columns[column].affinity;
    const char *decl = t->columns[column].declared_type;
    char up[64];
    size_t n = decl ? strlen(decl) : 0;
    if (n >= sizeof(up)) n = sizeof(up) - 1;
    for (size_t i = 0; i < n; i++) up[i] = (char)toupper((unsigned char)decl[i]);
    up[n] = '\0';
    if (strstr(up, "BLOB") != NULL) return 4;
    if (strstr(up, "REAL") != NULL || strstr(up, "FLOA") != NULL ||
        strstr(up, "DOUB") != NULL) return 2;
    if (aff == HQ_AFF_NUMERIC) {
        if (strstr(up, "INT") != NULL || strstr(up, "BOOL") != NULL) return 1;
        return 2;
    }
    if (aff == HQ_AFF_TEXT) return 3;
    return 0;
}

/* ---- virtual table provider -------------------------------------------- */

typedef struct HqVirtualImpl {
    HoloQueryVirtualTable def;
    size_t next_row;
    int virtual_prepared;
    HqVal *row_vals;
    HoloQueryValue *tmp;
    size_t col_count;
} HqVirtualImpl;

static int hq_val_set_copied_bytes(HqVal *v, int type, const unsigned char *p,
                                   size_t n) {
    memset(v, 0, sizeof(*v));
    v->type = (unsigned char)type;
    unsigned char *copy = (unsigned char *)malloc(n + 1);
    if (copy == NULL) return -1;
    if (n) memcpy(copy, p, n);
    copy[n] = '\0';
    v->p = copy;
    v->n = n;
    v->owned = 1;
    return 0;
}

static int hq_virtual_read(HqTable *table, size_t row, HqRowBuf *out,
                           char *error, size_t error_len) {
    HqVirtualImpl *impl = (HqVirtualImpl *)table->impl;
    if (row >= table->row_count) {
        snprintf(error, error_len, "row %lu is out of range for virtual table %s",
                 (unsigned long)row, table->bare_name);
        return -1;
    }
    for (size_t c = 0; c < impl->col_count; c++) {
        hq_val_clear(&impl->row_vals[c]);
        memset(&impl->row_vals[c], 0, sizeof(HqVal));
        memset(&impl->tmp[c], 0, sizeof(HoloQueryValue));
    }
    if (row == impl->next_row) {
        int rc = impl->def.next(impl->def.impl, impl->tmp, error, error_len);
        if (rc <= 0) {
            if (rc == 0) snprintf(error, error_len, "virtual table ended before its declared row_count");
            return -1;
        }
        impl->next_row++;
    } else if (impl->def.read_row != NULL) {
        if (impl->def.read_row(impl->def.impl, row, impl->tmp, error,
                               error_len) != 0)
            return -1;
        impl->next_row = row + 1;
    } else {
        snprintf(error, error_len, "virtual table rows must be read sequentially");
        return -1;
    }
    for (size_t c = 0; c < impl->col_count; c++) {
        const HoloQueryValue *v = &impl->tmp[c];
        switch (v->type) {
        case 0: impl->row_vals[c].type = HQ_NULL; break;
        case 1: impl->row_vals[c].type = HQ_INT; impl->row_vals[c].i = v->integer; break;
        case 2: impl->row_vals[c].type = HQ_REAL; impl->row_vals[c].r = v->real; break;
        case 3:
        case 4:
            if (hq_val_set_copied_bytes(&impl->row_vals[c], v->type,
                                        v->bytes ? v->bytes : (const unsigned char *)"",
                                        v->len) != 0) {
                snprintf(error, error_len, "out of memory copying virtual table value");
                return -1;
            }
            break;
        default:
            snprintf(error, error_len, "virtual table produced an unknown value type");
            return -1;
        }
    }
    out->vals = impl->row_vals;
    out->count = impl->col_count;
    out->backing = NULL;
    out->raw = NULL;
    out->raw_len = 0;
    return 0;
}

static void hq_virtual_release(HqTable *table, HqRowBuf *row) {
    (void)table;
    (void)row;
}

static int hq_virtual_scan_open(HqTable *table, char *error, size_t error_len) {
    (void)error; (void)error_len;
    HqVirtualImpl *impl = (HqVirtualImpl *)table->impl;
    impl->next_row = 0;
    return 0;
}

static int hq_virtual_scan_next(HqTable *table, HqRowBuf *row, char *error,
                                size_t error_len) {
    HqVirtualImpl *impl = (HqVirtualImpl *)table->impl;
    if (impl->next_row >= table->row_count) return 0;
    if (hq_virtual_read(table, impl->next_row, row, error, error_len) != 0) return -1;
    return 1;
}

static void hq_virtual_scan_close(HqTable *table) {
    (void)table;
}

static void hq_virtual_destroy(HqTable *table) {
    if (table == NULL) return;
    HqVirtualImpl *impl = (HqVirtualImpl *)table->impl;
    if (impl != NULL) {
        if (impl->row_vals != NULL) {
            for (size_t c = 0; c < impl->col_count; c++) hq_val_clear(&impl->row_vals[c]);
            free(impl->row_vals);
        }
        free(impl->tmp);
        if (impl->def.close != NULL) impl->def.close(impl->def.impl);
        free(impl);
    }
    for (size_t i = 0; i < table->column_count; i++) {
        free(table->columns[i].name);
        free(table->columns[i].declared_type);
    }
    free(table->columns);
    free(table->exposed_name);
    free(table->bare_name);
    free(table->source_alias);
}

void hq_virtual_set_needed_columns(HqTable *table,
                                   const unsigned char *needed,
                                   size_t column_count) {
    if (table == NULL || !table->is_virtual_table || table->impl == NULL)
        return;
    HqVirtualImpl *impl = (HqVirtualImpl *)table->impl;
    if (impl->def.set_needed_columns != NULL)
        impl->def.set_needed_columns(impl->def.impl, needed, column_count);
}

int hq_virtual_prepare(HqTable *table, char *error, size_t error_len) {
    if (table == NULL || !table->is_virtual_table || table->impl == NULL)
        return 0;
    HqVirtualImpl *impl = (HqVirtualImpl *)table->impl;
    if (impl->virtual_prepared) return 0;
    if (impl->def.prepare != NULL) {
        size_t rows = 0;
        if (impl->def.prepare(impl->def.impl, &rows, error, error_len) != 0)
            return -1;
        table->row_count = rows;
        table->row_count_known = 1;
    }
    impl->virtual_prepared = 1;
    return 0;
}

static int hq_virtual_index_probe(HqTable *table, const char *column,
                                  const HqVal *value, size_t *rows, size_t cap,
                                  size_t *count, int *usable, char *error,
                                  size_t error_len) {
    HqVirtualImpl *impl = (HqVirtualImpl *)table->impl;
    *count = 0;
    *usable = 0;
    if (impl->def.index_probe == NULL) return 0;
    HoloQueryValue qv;
    memset(&qv, 0, sizeof(qv));
    if (value->type == HQ_INT) {
        qv.type = 1;
        qv.integer = value->i;
    } else if (value->type == HQ_REAL) {
        qv.type = 2;
        qv.real = value->r;
    } else if (value->type == HQ_TEXT || value->type == HQ_BLOB) {
        qv.type = value->type == HQ_TEXT ? 3 : 4;
        qv.bytes = value->p;
        qv.len = value->n;
    } else {
        return 0;
    }
    return impl->def.index_probe(impl->def.impl, column, &qv, rows, cap,
                                 count, usable, error, error_len);
}

static int hq_virtual_to_qvalue(const HqVal *in, HoloQueryValue *out) {
    memset(out, 0, sizeof(*out));
    if (in->type == HQ_INT) {
        out->type = 1;
        out->integer = in->i;
        return 0;
    }
    if (in->type == HQ_REAL) {
        out->type = 2;
        out->real = in->r;
        return 0;
    }
    if (in->type == HQ_TEXT || in->type == HQ_BLOB) {
        out->type = in->type == HQ_TEXT ? 3 : 4;
        out->bytes = in->p;
        out->len = in->n;
        return 0;
    }
    return -1;
}

static int hq_virtual_range_probe(HqTable *table, const char *column,
                                  const HqVal *low, int low_inclusive,
                                  const HqVal *high, int high_inclusive,
                                  size_t *rows, size_t cap, size_t *count,
                                  int *usable, char *error,
                                  size_t error_len) {
    HqVirtualImpl *impl = (HqVirtualImpl *)table->impl;
    *count = 0;
    *usable = 0;
    if (impl->def.range_probe == NULL) return 0;
    HoloQueryValue low_v, high_v;
    if (low != NULL && hq_virtual_to_qvalue(low, &low_v) != 0) return 0;
    if (high != NULL && hq_virtual_to_qvalue(high, &high_v) != 0) return 0;
    return impl->def.range_probe(impl->def.impl, column,
                                 low != NULL ? &low_v : NULL, low_inclusive,
                                 high != NULL ? &high_v : NULL, high_inclusive,
                                 rows, cap, count, usable, error, error_len);
}

int holo_query_catalog_add_virtual(HoloQueryCatalog *catalog, const char *alias,
                                   const HoloQueryVirtualTable *definition,
                                   char *error, size_t error_len) {
    if (catalog == NULL || definition == NULL || definition->name == NULL ||
        definition->next == NULL || definition->column_count > 100000 ||
        (definition->column_count > 0 && definition->columns == NULL)) {
        snprintf(error, error_len, "invalid virtual table definition");
        return -1;
    }
    HqTable *table = (HqTable *)calloc(1, sizeof(HqTable));
    HqVirtualImpl *impl = (HqVirtualImpl *)calloc(1, sizeof(HqVirtualImpl));
    if (table == NULL || impl == NULL) {
        free(table); free(impl);
        snprintf(error, error_len, "out of memory creating virtual table");
        return -1;
    }
    impl->def = *definition;
    impl->col_count = definition->column_count;
    impl->row_vals = (HqVal *)calloc(impl->col_count ? impl->col_count : 1, sizeof(HqVal));
    impl->tmp = (HoloQueryValue *)calloc(impl->col_count ? impl->col_count : 1,
                                         sizeof(HoloQueryValue));
    table->impl = impl;
    table->columns = (HqColumn *)calloc(impl->col_count ? impl->col_count : 1,
                                        sizeof(HqColumn));
    table->bare_name = dup_str(definition->name);
    if (alias != NULL && alias[0] != '\0') {
        size_t n = strlen(alias) + 1 + strlen(definition->name) + 1;
        table->exposed_name = (char *)malloc(n);
        if (table->exposed_name != NULL)
            snprintf(table->exposed_name, n, "%s.%s", alias, definition->name);
        table->source_alias = dup_str(alias);
    } else {
        table->exposed_name = dup_str(definition->name);
        table->source_alias = NULL;
    }
    if (impl->row_vals == NULL || impl->tmp == NULL || table->columns == NULL ||
        table->bare_name == NULL || table->exposed_name == NULL) {
        hq_virtual_destroy(table);
        free(table);
        snprintf(error, error_len, "out of memory creating virtual table");
        return -1;
    }
    table->column_count = impl->col_count;
    for (size_t c = 0; c < impl->col_count; c++) {
        const HoloQueryVirtualColumn *vc = &definition->columns[c];
        table->columns[c].name = dup_str(vc->name ? vc->name : "");
        table->columns[c].declared_type = dup_str(vc->declared_type ? vc->declared_type : "TEXT");
        table->columns[c].not_null = vc->not_null;
        table->columns[c].primary_key = vc->primary_key;
        table->columns[c].affinity = hq_affinity_from_type(table->columns[c].declared_type);
        if (table->columns[c].name == NULL || table->columns[c].declared_type == NULL) {
            hq_virtual_destroy(table);
            free(table);
            snprintf(error, error_len, "out of memory creating virtual table columns");
            return -1;
        }
    }
    table->row_count = definition->row_count;
    table->row_count_known = 1;
    table->destroy = hq_virtual_destroy;
    table->scan_open = hq_virtual_scan_open;
    table->scan_next = hq_virtual_scan_next;
    table->scan_close = hq_virtual_scan_close;
    table->read_row = hq_virtual_read;
    table->release_row = hq_virtual_release;
    table->has_virtual_evidence = definition->evidence != NULL;
    table->virtual_evidence = definition->evidence;
    table->evidence_impl = definition->impl;
    table->is_virtual_table = 1;
    if (definition->index_probe != NULL)
        table->index_probe = hq_virtual_index_probe;
    if (definition->range_probe != NULL)
        table->range_probe = hq_virtual_range_probe;
    if (hq_catalog_add_table(catalog, table) != 0) {
        hq_virtual_destroy(table);
        free(table);
        snprintf(error, error_len, "out of memory adding virtual table");
        return -1;
    }
    return 0;
}
