/* SPDX-License-Identifier: Apache-2.0 */
/* Read-only JSON/JSONL table provider for holo-query.  Whole-file JSON arrays
 * (or a single object) and newline-delimited JSON objects become in-memory
 * rows (prototype; nested arrays/objects are rejected). */
#include "query_internal.h"
#include "holo/json.h"
#include "holo/sha256.h"
#include "holo/io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>

typedef struct HqJsonImpl {
    size_t col_count, row_count;
    char **names;
    HqVal *cells; /* row-major row_count * col_count, owned */
    HoloJson **docs;
    size_t doc_count;
    char *file_bytes;
    char *package_id;
    char *file_path;
    char file_sha256[65];
    uint64_t file_size;
} HqJsonImpl;

static char *jdup(const char *s) {
    if (s == NULL) return NULL;
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (p != NULL) memcpy(p, s, n + 1);
    return p;
}

static void json_impl_free(HqJsonImpl *impl) {
    if (impl == NULL) return;
    if (impl->cells != NULL) {
        for (size_t i = 0; i < impl->row_count * impl->col_count; i++)
            hq_val_clear(&impl->cells[i]);
        free(impl->cells);
    }
    if (impl->names != NULL) {
        for (size_t i = 0; i < impl->col_count; i++) free(impl->names[i]);
        free(impl->names);
    }
    if (impl->docs != NULL) {
        for (size_t i = 0; i < impl->doc_count; i++) holo_json_free(impl->docs[i]);
        free(impl->docs);
    }
    free(impl->file_bytes);
    free(impl->package_id);
    free(impl->file_path);
    free(impl);
}

static void json_table_destroy(HqTable *table) {
    if (table == NULL) return;
    json_impl_free((HqJsonImpl *)table->impl);
    for (size_t i = 0; i < table->column_count; i++) {
        free(table->columns[i].name);
        free(table->columns[i].declared_type);
    }
    free(table->columns);
    free(table->exposed_name);
    free(table->bare_name);
    free(table->source_alias);
}

static int json_read_row(HqTable *table, size_t row, HqRowBuf *out,
                         char *error, size_t error_len) {
    HqJsonImpl *impl = (HqJsonImpl *)table->impl;
    if (row >= impl->row_count) {
        snprintf(error, error_len, "row %lu is out of range for table %s",
                 (unsigned long)row, table->bare_name);
        return -1;
    }
    out->vals = &impl->cells[row * impl->col_count];
    out->count = impl->col_count;
    out->backing = NULL;
    out->raw = NULL;
    out->raw_len = 0;
    return 0;
}

static void json_release_row(HqTable *table, HqRowBuf *row) {
    (void)table;
    (void)row;
}

static int read_all(const char *path, char **out, size_t *out_len,
                    char *error, size_t error_len) {
    FILE *f = holo_fopen(path, "rb");
    if (f == NULL) { snprintf(error, error_len, "cannot open JSON source"); return -1; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); snprintf(error, error_len, "cannot seek JSON source"); return -1; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); snprintf(error, error_len, "cannot size JSON source"); return -1; }
    if ((unsigned long)sz > 512UL * 1024 * 1024) {
        fclose(f); snprintf(error, error_len, "JSON source exceeds the 512 MiB prototype limit");
        return -1;
    }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); snprintf(error, error_len, "cannot rewind JSON source"); return -1; }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (buf == NULL) { fclose(f); snprintf(error, error_len, "out of memory reading JSON source"); return -1; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    int bad = got != (size_t)sz && ferror(f);
    fclose(f);
    if (bad) { free(buf); snprintf(error, error_len, "cannot read JSON source"); return -1; }
    buf[got] = '\0';
    *out = buf; *out_len = got;
    return 0;
}

static int json_is_lines_file(const char *path) {
    size_t n = strlen(path);
    return (n >= 6 && strcasecmp(path + n - 6, ".jsonl") == 0) ||
           (n >= 6 && strcasecmp(path + n - 6, ".ndjson") == 0);
}

static int add_column_name(HqJsonImpl *impl, const char *key, size_t *cap,
                           char *error, size_t error_len) {
    if (key == NULL) return 0;
    for (size_t i = 0; i < impl->col_count; i++)
        if (strcmp(impl->names[i], key) == 0) return 0;
    if (impl->col_count >= 4096) {
        snprintf(error, error_len, "JSON table exceeds the 4096-column limit");
        return -1;
    }
    if (impl->col_count == *cap) {
        size_t next = *cap ? *cap * 2 : 16;
        char **grown = (char **)realloc(impl->names, next * sizeof(char *));
        if (grown == NULL) { snprintf(error, error_len, "out of memory collecting JSON keys"); return -1; }
        impl->names = grown; *cap = next;
    }
    char *copy = jdup(key);
    if (copy == NULL) { snprintf(error, error_len, "out of memory copying JSON key"); return -1; }
    impl->names[impl->col_count++] = copy;
    return 0;
}

static int set_cell(const HoloJsonValue *v, HqVal *out, char *error, size_t error_len) {
    memset(out, 0, sizeof(*out));
    if (v == NULL) { out->type = HQ_NULL; return 0; }
    HoloJsonType t = holo_json_type(v);
    if (t == HOLO_JSON_NULL) { out->type = HQ_NULL; return 0; }
    if (t == HOLO_JSON_BOOL) {
        int b = 0;
        if (holo_json_get_bool(v, &b) != 1) { snprintf(error, error_len, "invalid JSON boolean"); return -1; }
        out->type = HQ_INT; out->i = b ? 1 : 0; return 0;
    }
    if (t == HOLO_JSON_INTEGER) {
        long long i = 0;
        if (holo_json_get_integer(v, &i) != 1) { snprintf(error, error_len, "invalid JSON integer"); return -1; }
        out->type = HQ_INT; out->i = i; return 0;
    }
    if (t == HOLO_JSON_REAL) {
        double real = 0;
        if (holo_json_get_real(v, &real) != 1) {
            snprintf(error, error_len, "invalid JSON real number");
            return -1;
        }
        out->type = HQ_REAL; out->r = real; return 0;
    }
    if (t == HOLO_JSON_STRING) {
        size_t len = 0;
        const char *s = holo_json_get_string(v, &len);
        if (s == NULL) { snprintf(error, error_len, "invalid JSON string"); return -1; }
        char *copy = (char *)malloc(len + 1);
        if (copy == NULL) { snprintf(error, error_len, "out of memory copying JSON string"); return -1; }
        memcpy(copy, s, len);
        copy[len] = '\0';
        out->type = HQ_TEXT; out->p = (unsigned char *)copy; out->n = len; out->owned = 1;
        return 0;
    }
    if (t == HOLO_JSON_ARRAY || t == HOLO_JSON_OBJECT) {
        size_t len = 0;
        char *text = holo_json_stringify(v, &len);
        if (text == NULL) {
            snprintf(error, error_len, "out of memory serializing nested JSON value");
            return -1;
        }
        out->type = HQ_TEXT;
        out->p = (unsigned char *)text;
        out->n = len;
        out->owned = 1;
        return 0;
    }
    snprintf(error, error_len, "unsupported JSON value type %d", (int)t);
    return -1;
}

static char *derive_json_table_name(const char *table_name, const char *path) {
    if (table_name != NULL && table_name[0] != '\0') return jdup(table_name);
    const char *base = strrchr(path, '/');
    const char *back = strrchr(path, '\\');
    if (back != NULL && (base == NULL || back > base)) base = back;
    base = base != NULL ? base + 1 : path;
    size_t n = strlen(base);
    const char *dot = strrchr(base, '.');
    if (dot != NULL && dot > base) n = (size_t)(dot - base);
    if (n == 0) { base = "json"; n = 4; }
    char *out = (char *)malloc(n + 1);
    if (out == NULL) return NULL;
    memcpy(out, base, n); out[n] = '\0';
    return out;
}

HqTable *hq_table_new_json(const char *alias, const char *table_name,
                           const char *path, HqArena *arena, char *error,
                           size_t error_len) {
    (void)arena;
    HqJsonImpl *impl = (HqJsonImpl *)calloc(1, sizeof(HqJsonImpl));
    HqTable *table = (HqTable *)calloc(1, sizeof(HqTable));
    if (impl == NULL || table == NULL) {
        free(impl); free(table);
        snprintf(error, error_len, "out of memory creating JSON table");
        return NULL;
    }
    table->impl = impl;
    size_t len = 0;
    if (read_all(path, &impl->file_bytes, &len, error, error_len) != 0) {
        json_table_destroy(table); free(table); return NULL;
    }
    impl->file_size = len;
    holo_sha256_hex(impl->file_bytes, len, impl->file_sha256);
    impl->file_path = jdup(path);
    const char *pbase = strrchr(path, '/');
    const char *pback = strrchr(path, '\\');
    if (pback != NULL && (pbase == NULL || pback > pbase)) pbase = pback;
    impl->package_id = jdup(pbase != NULL ? pbase + 1 : path);
    if (impl->file_path == NULL || impl->package_id == NULL) {
        snprintf(error, error_len, "out of memory copying JSON source identity");
        json_table_destroy(table); free(table); return NULL;
    }
    int lines_mode = json_is_lines_file(path);
    const HoloJsonValue **roots = NULL;
    size_t root_count = 0;
    if (lines_mode) {
        size_t pos = 0;
        while (pos < len) {
            size_t start = pos;
            while (pos < len && impl->file_bytes[pos] != '\n') pos++;
            size_t end = pos;
            if (pos < len) pos++;
            while (end > start && (impl->file_bytes[end - 1] == '\r' ||
                                   impl->file_bytes[end - 1] == ' ' ||
                                   impl->file_bytes[end - 1] == '\t')) end--;
            while (start < end && (impl->file_bytes[start] == ' ' || impl->file_bytes[start] == '\t')) start++;
            if (start >= end) continue;
            HoloJson *doc = holo_json_parse(impl->file_bytes + start, end - start, error, error_len);
            if (doc == NULL) {
                snprintf(error, error_len, "JSONL parse error near line chunk %lu",
                         (unsigned long)(impl->doc_count + 1));
                free(roots); json_table_destroy(table); free(table); return NULL;
            }
            HoloJson **grown = (HoloJson **)realloc(impl->docs, (impl->doc_count + 1) * sizeof(HoloJson *));
            if (grown == NULL) {
                holo_json_free(doc);
                snprintf(error, error_len, "out of memory storing JSONL rows");
                free(roots); json_table_destroy(table); free(table); return NULL;
            }
            impl->docs = grown;
            impl->docs[impl->doc_count++] = doc;
            if (holo_json_type(holo_json_root(doc)) != HOLO_JSON_OBJECT) {
                snprintf(error, error_len, "JSONL line %lu is not an object", (unsigned long)impl->doc_count);
                free(roots); json_table_destroy(table); free(table); return NULL;
            }
        }
        root_count = impl->doc_count;
    } else {
        HoloJson *doc = holo_json_parse(impl->file_bytes, len, error, error_len);
        if (doc == NULL) { json_table_destroy(table); free(table); return NULL; }
        impl->docs = (HoloJson **)malloc(sizeof(HoloJson *));
        if (impl->docs == NULL) {
            holo_json_free(doc);
            snprintf(error, error_len, "out of memory storing JSON document");
            json_table_destroy(table); free(table); return NULL;
        }
        impl->docs[0] = doc; impl->doc_count = 1;
        const HoloJsonValue *root = holo_json_root(doc);
        if (holo_json_type(root) == HOLO_JSON_ARRAY) root_count = holo_json_size(root);
        else if (holo_json_type(root) == HOLO_JSON_OBJECT) root_count = 1;
        else {
            snprintf(error, error_len, "JSON root must be an array of objects or an object");
            json_table_destroy(table); free(table); return NULL;
        }
    }
    if (root_count > 0) {
        roots = (const HoloJsonValue **)malloc(root_count * sizeof(HoloJsonValue *));
        if (roots == NULL) {
            snprintf(error, error_len, "out of memory indexing JSON rows");
            json_table_destroy(table); free(table); return NULL;
        }
    }
    for (size_t i = 0; i < root_count; i++) {
        const HoloJsonValue *row;
        if (lines_mode) {
            row = holo_json_root(impl->docs[i]);
        } else {
            const HoloJsonValue *root = holo_json_root(impl->docs[0]);
            row = holo_json_type(root) == HOLO_JSON_ARRAY ? holo_json_at(root, i) : root;
        }
        if (row == NULL || holo_json_type(row) != HOLO_JSON_OBJECT) {
            snprintf(error, error_len, "JSON row %lu is not an object (rows must be objects)", (unsigned long)i);
            free(roots); json_table_destroy(table); free(table); return NULL;
        }
        roots[i] = row;
    }
    size_t cap = 0;
    for (size_t i = 0; i < root_count; i++) {
        size_t kc = holo_json_size(roots[i]);
        for (size_t k = 0; k < kc; k++) {
            if (add_column_name(impl, holo_json_key(roots[i], k), &cap, error, error_len) != 0) {
                free(roots); json_table_destroy(table); free(table); return NULL;
            }
        }
    }
    if (impl->col_count == 0) {
        snprintf(error, error_len, "JSON source contains no object keys (no columns)");
        free(roots); json_table_destroy(table); free(table); return NULL;
    }
    if (root_count > (size_t)-1 / impl->col_count) {
        snprintf(error, error_len, "JSON source is too large");
        free(roots); json_table_destroy(table); free(table); return NULL;
    }
    impl->row_count = root_count;
    impl->cells = (HqVal *)calloc(root_count * impl->col_count, sizeof(HqVal));
    if (impl->cells == NULL) {
        snprintf(error, error_len, "out of memory allocating JSON rows");
        free(roots); json_table_destroy(table); free(table); return NULL;
    }
    for (size_t r = 0; r < root_count; r++) {
        for (size_t c = 0; c < impl->col_count; c++) {
            const HoloJsonValue *v = holo_json_get(roots[r], impl->names[c]);
            char cellerr[256]; cellerr[0] = '\0';
            if (set_cell(v, &impl->cells[r * impl->col_count + c], cellerr, sizeof(cellerr)) != 0) {
                snprintf(error, error_len, "JSON row %lu column '%s': %s",
                         (unsigned long)r, impl->names[c], cellerr);
                free(roots); json_table_destroy(table); free(table); return NULL;
            }
        }
    }
    free(roots);
    const char *table_base = table_name;
    char *derived = NULL;
    if (table_base == NULL || table_base[0] == '\0') {
        derived = derive_json_table_name(NULL, path);
        if (derived == NULL) {
            snprintf(error, error_len, "out of memory naming JSON table");
            json_table_destroy(table); free(table); return NULL;
        }
        table_base = derived;
    }
    table->bare_name = jdup(table_base);
    free(derived);
    if (table->bare_name == NULL) {
        json_table_destroy(table); free(table);
        snprintf(error, error_len, "out of memory naming JSON table"); return NULL;
    }
    if (alias != NULL && alias[0] != '\0') {
        size_t n = strlen(alias) + 1 + strlen(table->bare_name) + 1;
        table->exposed_name = (char *)malloc(n);
        if (table->exposed_name != NULL)
            snprintf(table->exposed_name, n, "%s.%s", alias, table->bare_name);
        table->source_alias = jdup(alias);
    } else {
        table->exposed_name = jdup(table->bare_name);
    }
    table->columns = (HqColumn *)calloc(impl->col_count, sizeof(HqColumn));
    if (table->columns == NULL || table->exposed_name == NULL ||
        (alias != NULL && alias[0] != '\0' && table->source_alias == NULL)) {
        json_table_destroy(table); free(table);
        snprintf(error, error_len, "out of memory creating JSON table schema"); return NULL;
    }
    table->column_count = impl->col_count;
    for (size_t c = 0; c < impl->col_count; c++) {
        int has_text = 0, has_int = 0, has_real = 0;
        for (size_t r = 0; r < impl->row_count; r++) {
            HqVal *v = &impl->cells[r * impl->col_count + c];
            if (v->type == HQ_TEXT || v->type == HQ_BLOB) has_text = 1;
            else if (v->type == HQ_INT) has_int = 1;
            else if (v->type == HQ_REAL) has_real = 1;
        }
        table->columns[c].name = jdup(impl->names[c]);
        const char *declared = has_text ? "TEXT" : has_real ? "REAL" :
                               has_int ? "INTEGER" : "TEXT";
        table->columns[c].declared_type = jdup(declared);
        if (table->columns[c].name == NULL || table->columns[c].declared_type == NULL) {
            json_table_destroy(table); free(table);
            snprintf(error, error_len, "out of memory creating JSON column names"); return NULL;
        }
        table->columns[c].not_null = 0;
        table->columns[c].primary_key = 0;
        table->columns[c].affinity = hq_affinity_from_type(table->columns[c].declared_type);
    }
    table->row_count = impl->row_count;
    table->row_count_known = 1;
    table->destroy = json_table_destroy;
    table->read_row = json_read_row;
    table->release_row = json_release_row;
    table->has_json_identity = 1;
    table->package_id = impl->package_id;
    memcpy(table->catalog_sha256, impl->file_sha256, 65);
    table->source_file_size = impl->file_size;
    table->source_file_path = impl->file_path;
    table->source_format = lines_mode ? "holo.jsonl.v1" : "holo.json.v1";
    return table;
}

int holo_query_catalog_add_json(HoloQueryCatalog *catalog, const char *alias,
                                const char *table_name, const char *path,
                                char *error, size_t error_len) {
    if (catalog == NULL || path == NULL) {
        snprintf(error, error_len, "invalid JSON catalog arguments");
        return -1;
    }
    HqTable *table = hq_table_new_json(alias, table_name, path, NULL, error, error_len);
    if (table == NULL) return -1;
    if (hq_catalog_add_table(catalog, table) != 0) {
        if (table->destroy) table->destroy(table);
        free(table);
        snprintf(error, error_len, "out of memory adding JSON table");
        return -1;
    }
    return 0;
}
