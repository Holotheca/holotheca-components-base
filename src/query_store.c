/* SPDX-License-Identifier: Apache-2.0 */
/* Unified read-only query provider for Store directories (prototype):
 * nodes(id, type, <discovered string/integer/real props...>) and edges(src,label,dst).
 * Rows are read through HoloStore's snapshot/lazy node accessors. */
#include "query_internal.h"
#include "holo/store.h"
#include "holo/sha256.h"
#include "holo/io.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    QSTORE_COL_TEXT = 0,
    QSTORE_COL_INTEGER = 1,
    QSTORE_COL_REAL = 2
};

typedef struct HqStoreProp {
    char *key;
    char *name;
    int type;        /* QSTORE_COL_* */
    int has_real;    /* property index cannot serve columns with real values */
} HqStoreProp;

typedef struct HqStoreSeen {
    char *key;
    unsigned char seen_string, seen_integer, seen_real, seen_other;
} HqStoreSeen;

typedef struct HqStoreImpl {
    HoloStore *store;
    int is_edges;
    HqStoreProp *props;
    size_t prop_count;
    size_t col_count;
    size_t row_count;
    size_t cursor;
    HqVal *row_vals;
    char *text_buf;      /* one 32-byte numeric text slot per property column */
    char *package_id;
    char *source_path;
} HqStoreImpl;

static char *qstore_strdup(const char *s) {
    if (s == NULL) return NULL;
    size_t n = strlen(s) + 1;
    char *copy = (char *)malloc(n);
    if (copy != NULL) memcpy(copy, s, n);
    return copy;
}

/* SHA-256 of edges.jsonl.  A Store without edges.jsonl hashes the empty
 * sequence (same digest as a zero-byte file); read errors return -1. */
static int qstore_edges_digest(const char *dir, char out[65]) {
    if (dir == NULL) return -1;
#ifdef _WIN32
    const char *sep = "\\";
#else
    const char *sep = "/";
#endif
    size_t len = strlen(dir) + strlen(sep) + strlen("edges.jsonl") + 1;
    char *path = (char *)malloc(len);
    if (path == NULL) return -1;
    snprintf(path, len, "%s%sedges.jsonl", dir, sep);
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        int missing = errno == ENOENT;
        free(path);
        if (!missing) return -1;
        holo_sha256_hex("", 0, out);
        return 0;
    }
    free(path);
    HoloSha256 ctx;
    holo_sha256_init(&ctx);
    unsigned char buf[65536];
    int bad = 0;
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), file);
        if (n > 0) holo_sha256_update(&ctx, buf, n);
        if (n < sizeof(buf)) {
            if (ferror(file)) bad = 1;
            break;
        }
    }
    fclose(file);
    if (bad) return -1;
    unsigned char digest[32];
    holo_sha256_final(&ctx, digest);
    holo_sha256_hex_digest(digest, out);
    return 0;
}

static int seen_mark(HqStoreSeen **items, size_t *count, size_t *cap,
                     const char *key, int type, char *error, size_t error_len) {
    for (size_t i = 0; i < *count; i++) {
        if (strcmp((*items)[i].key, key) == 0) {
            if (type == HOLO_PROP_STRING) (*items)[i].seen_string = 1;
            else if (type == HOLO_PROP_INTEGER) (*items)[i].seen_integer = 1;
            else if (type == HOLO_PROP_REAL) (*items)[i].seen_real = 1;
            else if (type == HOLO_PROP_OTHER) (*items)[i].seen_other = 1;
            return 0;
        }
    }
    if (*count == *cap) {
        size_t next = *cap ? *cap * 2 : 16;
        HqStoreSeen *grown = (HqStoreSeen *)realloc(*items, next * sizeof(HqStoreSeen));
        if (grown == NULL) {
            snprintf(error, error_len, "out of memory collecting Store property keys");
            return -1;
        }
        *items = grown;
        *cap = next;
    }
    char *copy = qstore_strdup(key);
    if (copy == NULL) {
        snprintf(error, error_len, "out of memory copying Store property key");
        return -1;
    }
    HqStoreSeen *s = &(*items)[*count];
    memset(s, 0, sizeof(*s));
    s->key = copy;
    if (type == HOLO_PROP_STRING) s->seen_string = 1;
    else if (type == HOLO_PROP_INTEGER) s->seen_integer = 1;
    else if (type == HOLO_PROP_REAL) s->seen_real = 1;
    else if (type == HOLO_PROP_OTHER) s->seen_other = 1;
    (*count)++;
    return 0;
}

static int seen_compare(const void *a, const void *b) {
    const HqStoreSeen *x = (const HqStoreSeen *)a;
    const HqStoreSeen *y = (const HqStoreSeen *)b;
    return strcmp(x->key, y->key);
}

static int name_conflicts(const char *name, HqStoreProp *props, size_t count) {
    if (strcmp(name, "id") == 0 || strcmp(name, "type") == 0 ||
        strcmp(name, "src") == 0 || strcmp(name, "label") == 0 ||
        strcmp(name, "dst") == 0)
        return 1;
    for (size_t i = 0; i < count; i++)
        if (props[i].name != NULL && strcmp(props[i].name, name) == 0) return 1;
    return 0;
}

static char *unique_prop_name(const char *key, HqStoreProp *props, size_t count) {
    if (!name_conflicts(key, props, count)) return qstore_strdup(key);
    size_t cap = strlen(key) + 8;
    char *candidate = (char *)malloc(cap);
    if (candidate == NULL) return NULL;
    snprintf(candidate, cap, "prop_%s", key);
    while (name_conflicts(candidate, props, count)) {
        size_t n = strlen(candidate);
        char *grown = (char *)realloc(candidate, n + 2);
        if (grown == NULL) {
            free(candidate);
            return NULL;
        }
        candidate = grown;
        candidate[n] = '_';
        candidate[n + 1] = '\0';
    }
    return candidate;
}

static int qstore_set_column(HqColumn *column, const char *name, const char *type,
                             int not_null, int primary_key) {
    column->name = qstore_strdup(name);
    column->declared_type = qstore_strdup(type);
    column->not_null = not_null;
    column->primary_key = primary_key;
    column->affinity = hq_affinity_from_type(type);
    return (column->name == NULL || column->declared_type == NULL) ? -1 : 0;
}

static const char *qstore_value_text(const HqVal *value, char *stack,
                                     size_t stack_cap, char **heap) {
    *heap = NULL;
    if (value == NULL) return NULL;
    if (value->type == HQ_INT) {
        snprintf(stack, stack_cap, "%lld", value->i);
        return stack;
    }
    if (value->type == HQ_REAL) {
        double number = value->r;
        if (number == 0) number = 0; /* normalize -0 */
        snprintf(stack, stack_cap, "%.17g", number);
        return stack;
    }
    if (value->type == HQ_TEXT) {
        if (value->n < stack_cap) {
            memcpy(stack, value->p, value->n);
            stack[value->n] = '\0';
            return stack;
        }
        char *copy = (char *)malloc(value->n + 1);
        if (copy == NULL) return NULL;
        memcpy(copy, value->p, value->n);
        copy[value->n] = '\0';
        *heap = copy;
        return copy;
    }
    return NULL;
}

static int qstore_index_probe(HqTable *table, const char *column,
                              const HqVal *value, size_t *rows, size_t cap,
                              size_t *count, int *usable, char *error,
                              size_t error_len) {
    (void)error; (void)error_len;
    HqStoreImpl *impl = (HqStoreImpl *)table->impl;
    *count = 0;
    *usable = 0;
    if (!impl->is_edges) {
        for (size_t i = 0; i < impl->prop_count; i++) {
            if (strcmp(impl->props[i].name, column) != 0) continue;
            if (impl->props[i].type == QSTORE_COL_REAL) {
                if (!holo_store_has_real_prop_index(impl->store)) return 0;
                if (value->type != HQ_REAL && value->type != HQ_INT) return 0;
                double wanted = value->type == HQ_REAL ? value->r : (double)value->i;
                size_t total = holo_store_find_prop_real(impl->store,
                                                         impl->props[i].key,
                                                         wanted, rows, cap);
                if (total > cap) return 0;
                *usable = 1;
                *count = total;
                return 0;
            }
            break;
        }
    }
    char stack[512];
    char *heap = NULL;
    const char *text = qstore_value_text(value, stack, sizeof(stack), &heap);
    if (text == NULL) return 0;
    size_t total = 0;
    int known = 0;
    if (impl->is_edges) {
        if (!holo_store_has_edge_index(impl->store)) {
            free(heap);
            return 0;
        }
        if (strcmp(column, "src") == 0) {
            total = holo_store_edges_from_index(impl->store, text, NULL, rows, cap);
            known = 1;
        } else if (strcmp(column, "dst") == 0) {
            total = holo_store_edges_to_index(impl->store, text, NULL, rows, cap);
            known = 1;
        } else if (strcmp(column, "label") == 0) {
            total = holo_store_edges_by_label_index(impl->store, text, rows, cap);
            known = 1;
        } else if (holo_store_has_edge_prop_index(impl->store)) {
            for (size_t i = 0; i < impl->prop_count; i++) {
                if (strcmp(impl->props[i].name, column) != 0) continue;
                total = holo_store_find_edge_prop(impl->store, impl->props[i].key,
                                                  text, rows, cap);
                known = 1;
                break;
            }
        }
    } else if (strcmp(column, "type") == 0) {
        if (!holo_store_has_type_index(impl->store)) {
            free(heap);
            return 0;
        }
        total = holo_store_find_type_index(impl->store, text, rows, cap);
        known = 1;
    } else if (strcmp(column, "id") == 0) {
        if (value->type == HQ_TEXT) {
            long row = holo_store_index_of_id(impl->store, text);
            *usable = 1;
            if (row >= 0) {
                if (cap > 0) rows[0] = (size_t)row;
                *count = 1;
            }
        }
        free(heap);
        return 0;
    } else if (holo_store_has_index(impl->store)) {
        for (size_t i = 0; i < impl->prop_count; i++) {
            if (strcmp(impl->props[i].name, column) == 0) {
                if (impl->props[i].has_real) {
                    free(heap);
                    return 0;
                }
                total = holo_store_find_prop(impl->store, impl->props[i].key,
                                             text, rows, cap);
                known = 1;
                break;
            }
        }
    }
    free(heap);
    if (!known || total > cap) return 0;
    *usable = 1;
    *count = total;
    return 0;
}

static int qstore_text_probe(HqTable *table, const char *column,
                             const char *query, int mode, size_t gap,
                             size_t **rows, size_t *count, int *used_index,
                             char *error, size_t error_len) {
    HqStoreImpl *impl = (HqStoreImpl *)table->impl;
    *rows = NULL;
    *count = 0;
    *used_index = 0;
    if (impl->is_edges || query == NULL) return 0;
    const char *key = holo_store_text_index_key(impl->store);
    if (key == NULL) return 0;
    int is_target = 0;
    for (size_t i = 0; i < impl->prop_count; i++) {
        if (strcmp(impl->props[i].name, column) == 0 &&
            strcmp(impl->props[i].key, key) == 0) {
            is_target = 1;
            break;
        }
    }
    if (!is_target) return 0;
    HoloQueryStatus status = HOLO_QUERY_FAILED;
    size_t total = mode == 0
        ? holo_store_match_ex(impl->store, query, NULL, NULL, 0, &status)
        : holo_store_match_phrase_ex(impl->store, query, mode == 1 ? 0 : gap,
                                     NULL, NULL, NULL, 0, &status);
    if (status != HOLO_QUERY_OK) return 0;
    if (total == 0) {
        *used_index = 1;
        return 0;
    }
    size_t *found = (size_t *)malloc(total * sizeof(size_t));
    if (found == NULL) {
        snprintf(error, error_len, "out of memory collecting Store text matches");
        return -1;
    }
    status = HOLO_QUERY_FAILED;
    size_t got = mode == 0
        ? holo_store_match_ex(impl->store, query, found, NULL, total, &status)
        : holo_store_match_phrase_ex(impl->store, query, mode == 1 ? 0 : gap,
                                     found, NULL, NULL, total, &status);
    if (status != HOLO_QUERY_OK || got != total) {
        free(found);
        return 0;
    }
    *rows = found;
    *count = total;
    *used_index = 1;
    return 0;
}

static int qstore_read(HqTable *table, size_t row, HqRowBuf *out,
                       char *error, size_t error_len) {
    HqStoreImpl *impl = (HqStoreImpl *)table->impl;
    if (row >= impl->row_count) {
        snprintf(error, error_len, "row %lu is out of range for Store table %s",
                 (unsigned long)row, table->bare_name);
        return -1;
    }
    memset(impl->row_vals, 0, impl->col_count * sizeof(HqVal));
    if (impl->is_edges) {
        const char *src = holo_store_edge_src(impl->store, row);
        const char *label = holo_store_edge_label(impl->store, row);
        const char *dst = holo_store_edge_dst(impl->store, row);
        if (src != NULL) hq_val_set_text_borrowed(&impl->row_vals[0], src, strlen(src));
        if (label != NULL) hq_val_set_text_borrowed(&impl->row_vals[1], label, strlen(label));
        if (dst != NULL) hq_val_set_text_borrowed(&impl->row_vals[2], dst, strlen(dst));
    } else {
        const char *id = holo_store_node_id(impl->store, row);
        const char *type = holo_store_node_type(impl->store, row);
        if (id != NULL) hq_val_set_text_borrowed(&impl->row_vals[0], id, strlen(id));
        if (type != NULL) hq_val_set_text_borrowed(&impl->row_vals[1], type, strlen(type));
    }
    size_t base = impl->is_edges ? 3 : 2;
    for (size_t i = 0; i < impl->prop_count; i++) {
        HqVal *v = &impl->row_vals[base + i];
        const char *key = impl->props[i].key;
        int col_type = impl->props[i].type;
        const char *sv = impl->is_edges
            ? holo_store_edge_prop_string_at(impl->store, row, key)
            : holo_store_prop_string(impl->store, row, key);
        long long iv = 0;
        int have_int = impl->is_edges
            ? holo_store_edge_prop_integer(impl->store, row, key, &iv)
            : holo_store_prop_integer(impl->store, row, key, &iv);
        double rv = 0;
        int have_real = impl->is_edges
            ? holo_store_edge_prop_real(impl->store, row, key, &rv)
            : holo_store_prop_real(impl->store, row, key, &rv);
        if (col_type == QSTORE_COL_INTEGER) {
            if (have_int) hq_val_set_int(v, iv);
        } else if (col_type == QSTORE_COL_REAL) {
            if (have_real) {
                v->type = HQ_REAL;
                v->r = rv;
            } else if (have_int) {
                v->type = HQ_REAL;
                v->r = (double)iv;
            }
        } else if (sv != NULL) {
            hq_val_set_text_borrowed(v, sv, strlen(sv));
        } else if (have_int) {
            char *slot = impl->text_buf + i * 32;
            snprintf(slot, 32, "%lld", iv);
            hq_val_set_text_borrowed(v, slot, strlen(slot));
        } else if (have_real) {
            char *slot = impl->text_buf + i * 32;
            snprintf(slot, 32, "%.17g", rv);
            hq_val_set_text_borrowed(v, slot, strlen(slot));
        }
        /* HOLO_PROP_OTHER values are not exposed (NULL in this prototype). */
    }
    out->vals = impl->row_vals;
    out->count = impl->col_count;
    out->backing = NULL;
    out->raw = NULL;
    out->raw_len = 0;
    return 0;
}

static void qstore_release(HqTable *table, HqRowBuf *row) {
    (void)table;
    if (row != NULL) {
        row->backing = NULL;
        row->raw = NULL;
        row->raw_len = 0;
    }
}

static int qstore_scan_open(HqTable *table, char *error, size_t error_len) {
    (void)error; (void)error_len;
    HqStoreImpl *impl = (HqStoreImpl *)table->impl;
    impl->cursor = 0;
    return 0;
}

static int qstore_scan_next(HqTable *table, HqRowBuf *row, char *error,
                            size_t error_len) {
    HqStoreImpl *impl = (HqStoreImpl *)table->impl;
    if (impl->cursor >= impl->row_count) return 0;
    int rc = qstore_read(table, impl->cursor, row, error, error_len);
    if (rc == 0) impl->cursor++;
    return rc;
}

static void qstore_scan_close(HqTable *table) {
    (void)table;
}

static void qstore_destroy(HqTable *table) {
    if (table == NULL) return;
    HqStoreImpl *impl = (HqStoreImpl *)table->impl;
    if (impl != NULL) {
        for (size_t i = 0; i < impl->prop_count; i++) {
            free(impl->props[i].key);
            free(impl->props[i].name);
        }
        free(impl->props);
        free(impl->row_vals);
        free(impl->text_buf);
        free(impl->package_id);
        free(impl->source_path);
        if (impl->store != NULL) holo_store_free(impl->store);
        free(impl);
        table->impl = NULL;
    }
    for (size_t i = 0; i < table->column_count; i++) {
        free(table->columns[i].name);
        free(table->columns[i].declared_type);
    }
    free(table->columns);
    free(table->exposed_name);
    free(table->bare_name);
    free(table->source_alias);
    table->columns = NULL;
    table->column_count = 0;
    table->exposed_name = NULL;
    table->bare_name = NULL;
    table->source_alias = NULL;
}

static HqTable *qstore_make_table(const char *alias, const char *dir,
                                  HoloStore *store, int is_edges,
                                  HqStoreProp *specs, size_t prop_count,
                                  const char *nodes_digest,
                                  char *error, size_t error_len) {
    HqTable *table = (HqTable *)calloc(1, sizeof(HqTable));
    HqStoreImpl *impl = (HqStoreImpl *)calloc(1, sizeof(HqStoreImpl));
    size_t col_count = (is_edges ? 3 : 2) + prop_count;
    if (table == NULL || impl == NULL) goto oom;
    impl->store = store;
    impl->is_edges = is_edges;
    impl->col_count = col_count;
    impl->prop_count = prop_count;
    impl->row_count = is_edges ? holo_store_edge_count(store) : holo_store_node_count(store);
    impl->row_vals = (HqVal *)calloc(col_count ? col_count : 1, sizeof(HqVal));
    if (impl->row_vals == NULL) goto oom;
    if (impl->prop_count > 0) {
        impl->props = (HqStoreProp *)calloc(impl->prop_count, sizeof(HqStoreProp));
        if (impl->props == NULL) goto oom;
        impl->text_buf = (char *)calloc(impl->prop_count, 32);
        if (impl->text_buf == NULL) goto oom;
    }
    table->columns = (HqColumn *)calloc(col_count ? col_count : 1, sizeof(HqColumn));
    if (table->columns == NULL) goto oom;
    table->column_count = col_count;
    size_t base_cols = 0;
    if (is_edges) {
        if (qstore_set_column(&table->columns[0], "src", "TEXT", 0, 0) != 0 ||
            qstore_set_column(&table->columns[1], "label", "TEXT", 0, 0) != 0 ||
            qstore_set_column(&table->columns[2], "dst", "TEXT", 0, 0) != 0) goto oom;
        base_cols = 3;
    } else {
        if (qstore_set_column(&table->columns[0], "id", "TEXT", 1, 1) != 0 ||
            qstore_set_column(&table->columns[1], "type", "TEXT", 0, 0) != 0) goto oom;
        base_cols = 2;
    }
    for (size_t i = 0; i < impl->prop_count; i++) {
        impl->props[i].type = specs[i].type;
        impl->props[i].has_real = specs[i].has_real;
        impl->props[i].key = qstore_strdup(specs[i].key);
        impl->props[i].name = unique_prop_name(specs[i].key, impl->props, i);
        if (impl->props[i].key == NULL || impl->props[i].name == NULL) goto oom;
        const char *declared = impl->props[i].type == QSTORE_COL_INTEGER
                                   ? "INTEGER"
                                   : impl->props[i].type == QSTORE_COL_REAL
                                         ? "REAL" : "TEXT";
        if (qstore_set_column(&table->columns[base_cols + i], impl->props[i].name,
                              declared, 0, 0) != 0) goto oom;
    }
    table->impl = impl;
    table->bare_name = qstore_strdup(is_edges ? "edges" : "nodes");
    if (alias != NULL && alias[0] != '\0') {
        size_t n = strlen(alias) + 1 + strlen(is_edges ? "edges" : "nodes") + 1;
        table->exposed_name = (char *)malloc(n);
        table->source_alias = qstore_strdup(alias);
        if (table->exposed_name == NULL || table->source_alias == NULL) goto oom;
        snprintf(table->exposed_name, n, "%s.%s", alias, is_edges ? "edges" : "nodes");
    } else {
        table->exposed_name = qstore_strdup(is_edges ? "edges" : "nodes");
        if (table->exposed_name == NULL) goto oom;
    }
    if (table->bare_name == NULL) goto oom;
    table->row_count = impl->row_count;
    table->row_count_known = 1;
    char snapshot[65];
    snapshot[0] = '\0';
    if (is_edges) {
        if (qstore_edges_digest(dir, snapshot) != 0) snapshot[0] = '\0';
    } else if (nodes_digest != NULL && nodes_digest[0] != '\0') {
        snprintf(snapshot, sizeof(snapshot), "%s", nodes_digest);
    }
    const char *snap = snapshot[0] != '\0' ? snapshot : "unverified";
    snprintf(table->catalog_sha256, sizeof(table->catalog_sha256), "%s", snap);
    const char *pkg_digest = (nodes_digest != NULL && nodes_digest[0] != '\0')
                                 ? nodes_digest : "unverified";
    size_t pkg_len = strlen("holo:store:") + strlen(pkg_digest) + 1;
    impl->package_id = (char *)malloc(pkg_len);
    impl->source_path = qstore_strdup(dir);
    if (impl->package_id == NULL || impl->source_path == NULL) goto oom;
    snprintf(impl->package_id, pkg_len, "holo:store:%s", pkg_digest);
    table->package_id = impl->package_id;
    table->source_file_path = impl->source_path;
    table->has_store_identity = 1;
    table->destroy = qstore_destroy;
    table->scan_open = qstore_scan_open;
    table->scan_next = qstore_scan_next;
    table->scan_close = qstore_scan_close;
    table->read_row = qstore_read;
    table->release_row = qstore_release;
    table->index_probe = qstore_index_probe;
    table->text_probe = qstore_text_probe;
    table->source_format = is_edges ? "holo.store.edges.v1" : "holo.store.nodes.v1";
    return table;

oom:
    /* Caller still owns `store` when creation fails. */
    if (impl != NULL) {
        for (size_t i = 0; i < impl->prop_count; i++) {
            free(impl->props != NULL ? impl->props[i].key : NULL);
            free(impl->props != NULL ? impl->props[i].name : NULL);
        }
        free(impl->props);
        free(impl->row_vals);
        free(impl->text_buf);
        free(impl->package_id);
        free(impl->source_path);
        free(impl);
    }
    if (table != NULL) {
        for (size_t i = 0; i < table->column_count; i++) {
            free(table->columns[i].name);
            free(table->columns[i].declared_type);
        }
        free(table->columns);
        free(table->exposed_name);
        free(table->bare_name);
        free(table->source_alias);
        free(table);
    }
    snprintf(error, error_len, "out of memory creating Store unified table");
    return NULL;
}

static int qstore_collect_specs(HoloStore *store, int is_edges,
                                HqStoreProp **specs_out, size_t *count_out,
                                char *error, size_t error_len) {
    *specs_out = NULL;
    *count_out = 0;
    HqStoreSeen *seen = NULL;
    size_t seen_count = 0, seen_cap = 0;
    size_t total = is_edges ? holo_store_edge_count(store)
                            : holo_store_node_count(store);
    int failed = 0;
    for (size_t n = 0; n < total && !failed; n++) {
        size_t pc = is_edges ? holo_store_edge_prop_count(store, n)
                             : holo_store_prop_count(store, n);
        for (size_t j = 0; j < pc; j++) {
            const char *key = is_edges ? holo_store_edge_prop_key_at(store, n, j)
                                       : holo_store_prop_key_at(store, n, j);
            if (key == NULL) continue;
            int type = (int)(is_edges ? holo_store_edge_prop_type(store, n, key)
                                      : holo_store_prop_type(store, n, key));
            if (seen_mark(&seen, &seen_count, &seen_cap, key, type,
                          error, error_len) != 0) {
                failed = 1;
                break;
            }
        }
    }
    if (failed) {
        for (size_t i = 0; i < seen_count; i++) free(seen[i].key);
        free(seen);
        return -1;
    }
    if (seen_count > 1) qsort(seen, seen_count, sizeof(HqStoreSeen), seen_compare);
    HqStoreProp *specs = (HqStoreProp *)calloc(seen_count ? seen_count : 1,
                                               sizeof(HqStoreProp));
    if (specs == NULL) {
        snprintf(error, error_len, "out of memory building Store schema");
        for (size_t i = 0; i < seen_count; i++) free(seen[i].key);
        free(seen);
        return -1;
    }
    size_t prop_count = 0;
    for (size_t i = 0; i < seen_count; i++) {
        if (!seen[i].seen_string && !seen[i].seen_integer && !seen[i].seen_real)
            continue;
        specs[prop_count].key = seen[i].key;
        specs[prop_count].has_real = seen[i].seen_real;
        specs[prop_count].type = seen[i].seen_string
                                     ? QSTORE_COL_TEXT
                                     : seen[i].seen_real ? QSTORE_COL_REAL
                                                         : QSTORE_COL_INTEGER;
        seen[i].key = NULL;
        prop_count++;
    }
    for (size_t i = 0; i < seen_count; i++) free(seen[i].key);
    free(seen);
    *specs_out = specs;
    *count_out = prop_count;
    return 0;
}

int holo_query_catalog_add_store(HoloQueryCatalog *catalog, const char *alias,
                                 const char *dir, char *error, size_t error_len) {
    if (catalog == NULL || dir == NULL) {
        snprintf(error, error_len, "invalid Store catalog arguments");
        return -1;
    }
    HoloStore *node_store = holo_store_open(dir, error, error_len);
    if (node_store == NULL) return -1;
    char nodes_digest[65];
    nodes_digest[0] = '\0';
    if (holo_store_content_digest(node_store, nodes_digest) != 0)
        nodes_digest[0] = '\0';
    HqStoreProp *node_specs = NULL;
    size_t node_prop_count = 0;
    if (qstore_collect_specs(node_store, 0, &node_specs, &node_prop_count,
                             error, error_len) != 0) {
        holo_store_free(node_store);
        return -1;
    }
    HqTable *nodes = qstore_make_table(alias, dir, node_store, 0, node_specs,
                                       node_prop_count, nodes_digest,
                                       error, error_len);
    free(node_specs);
    if (nodes == NULL) {
        holo_store_free(node_store);
        return -1;
    }
    node_store = NULL; /* owned by nodes */
    HoloStore *edge_store = holo_store_open(dir, error, error_len);
    if (edge_store == NULL) {
        qstore_destroy(nodes);
        free(nodes);
        return -1;
    }
    HqStoreProp *edge_specs = NULL;
    size_t edge_prop_count = 0;
    if (qstore_collect_specs(edge_store, 1, &edge_specs, &edge_prop_count,
                             error, error_len) != 0) {
        holo_store_free(edge_store);
        qstore_destroy(nodes);
        free(nodes);
        return -1;
    }
    HqTable *edges = qstore_make_table(alias, dir, edge_store, 1, edge_specs,
                                       edge_prop_count, nodes_digest,
                                       error, error_len);
    free(edge_specs);
    if (edges == NULL) {
        holo_store_free(edge_store);
        qstore_destroy(nodes);
        free(nodes);
        return -1;
    }
    edge_store = NULL; /* owned by edges */
    size_t before = catalog->count;
    if (hq_catalog_add_table(catalog, nodes) != 0) {
        snprintf(error, error_len, "out of memory adding Store tables");
        qstore_destroy(nodes); free(nodes);
        qstore_destroy(edges); free(edges);
        return -1;
    }
    if (hq_catalog_add_table(catalog, edges) != 0) {
        catalog->count = before;
        snprintf(error, error_len, "out of memory adding Store tables");
        qstore_destroy(nodes); free(nodes);
        qstore_destroy(edges); free(edges);
        return -1;
    }
    return 0;
}
