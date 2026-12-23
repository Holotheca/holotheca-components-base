/* SPDX-License-Identifier: Apache-2.0 */
/* holo-sql (F12): cursor, JOIN, aggregation and LIMIT/OFFSET execution.
 *
 * Consumes the fixed Query built by sql_parse.c, the access path chosen by
 * sql_plan.c and the table catalog resolved in sql.c.  Row ownership, sort
 * materialization, grouping, pagination, cancellation and cleanup all stay
 * in this translation unit. */
#include "sql_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int sql_append_text(char *out, size_t cap, size_t *used, const char *text) {
    size_t len = strlen(text);
    if (*used + len >= cap) {
        return -1;
    }
    memcpy(out + *used, text, len);
    *used += len;
    return 0;
}

static int append_json_escape(char *out, size_t cap, size_t *used,
                              unsigned char byte) {
    static const char hex[] = "0123456789abcdef";
    if (*used + 6 >= cap) {
        return -1;
    }
    out[(*used)++] = '\\';
    switch (byte) {
    case '\b':
        out[(*used)++] = 'b';
        return 0;
    case '\f':
        out[(*used)++] = 'f';
        return 0;
    case '\n':
        out[(*used)++] = 'n';
        return 0;
    case '\r':
        out[(*used)++] = 'r';
        return 0;
    case '\t':
        out[(*used)++] = 't';
        return 0;
    default:
        out[(*used)++] = 'u';
        out[(*used)++] = '0';
        out[(*used)++] = '0';
        out[(*used)++] = hex[(byte >> 4) & 0xF];
        out[(*used)++] = hex[byte & 0xF];
        return 0;
    }
}

static int append_json_string(char *out, size_t cap, size_t *used,
                              const char *text) {
    if (*used + 1 >= cap) {
        return -1;
    }
    out[(*used)++] = '"';
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++) {
        unsigned char byte = *p;
        if (byte == '"' || byte == '\\') {
            if (*used + 2 >= cap) {
                return -1;
            }
            out[(*used)++] = '\\';
            out[(*used)++] = (char)byte;
        } else if (byte < 0x20) {
            if (append_json_escape(out, cap, used, byte) != 0) {
                return -1;
            }
        } else {
            if (*used + 1 >= cap) {
                return -1;
            }
            out[(*used)++] = (char)byte;
        }
    }
    if (*used + 1 >= cap) {
        return -1;
    }
    out[(*used)++] = '"';
    return 0;
}

/* ---- typed values (G4) ------------------------------------------------ */

typedef enum {
    SQL_VALUE_NULL = 0,
    SQL_VALUE_TEXT = 1,
    SQL_VALUE_INTEGER = 2
} SqlValueKind;

typedef struct SqlValue {
    SqlValueKind kind;
    const char *text;
    long long number;
} SqlValue;

static int parse_full_integer(const char *text, long long *out) {
    if (text == NULL || text[0] == '\0') {
        return 0;
    }
    char *end = NULL;
    long long parsed = strtoll(text, &end, 10);
    if (end == text || *end != '\0') {
        return 0;
    }
    *out = parsed;
    return 1;
}

static void node_value(const HoloStore *store, size_t index, const Field *field,
                       SqlValue *out) {
    out->kind = SQL_VALUE_NULL;
    out->text = NULL;
    out->number = 0;
    if (field->kind == 0 || field->kind == 1) {
        const char *text = field->kind == 0 ? holo_store_node_id(store, index)
                                            : holo_store_node_type(store, index);
        if (text != NULL) {
            out->kind = SQL_VALUE_TEXT;
            out->text = text;
        }
        return;
    }
    HoloPropType type = holo_store_prop_type(store, index, field->name);
    if (type == HOLO_PROP_STRING) {
        const char *text = holo_store_prop_string(store, index, field->name);
        if (text != NULL) {
            out->kind = SQL_VALUE_TEXT;
            out->text = text;
        }
    } else if (type == HOLO_PROP_INTEGER) {
        long long number = 0;
        if (holo_store_prop_integer(store, index, field->name, &number)) {
            out->kind = SQL_VALUE_INTEGER;
            out->number = number;
        }
    }
}

static int value_as_integer(const SqlValue *value, long long *out) {
    if (value->kind == SQL_VALUE_INTEGER) {
        *out = value->number;
        return 1;
    }
    if (value->kind == SQL_VALUE_TEXT) {
        return parse_full_integer(value->text, out);
    }
    return 0;
}

static const char *value_text(const SqlValue *value, char *scratch,
                              size_t scratch_len) {
    if (value->kind != SQL_VALUE_INTEGER) {
        return value->text;
    }
    snprintf(scratch, scratch_len, "%lld", value->number);
    return scratch;
}

/* Total order: NULL first, numbers numerically, everything else by bytes. */
static int compare_values(const SqlValue *a, const SqlValue *b) {
    if (a->kind == SQL_VALUE_NULL && b->kind == SQL_VALUE_NULL) {
        return 0;
    }
    if (a->kind == SQL_VALUE_NULL) {
        return -1;
    }
    if (b->kind == SQL_VALUE_NULL) {
        return 1;
    }
    long long number_a = 0;
    long long number_b = 0;
    if (value_as_integer(a, &number_a) && value_as_integer(b, &number_b)) {
        if (number_a < number_b) {
            return -1;
        }
        return number_a > number_b ? 1 : 0;
    }
    char scratch_a[32];
    char scratch_b[32];
    const char *text_a = value_text(a, scratch_a, sizeof(scratch_a));
    const char *text_b = value_text(b, scratch_b, sizeof(scratch_b));
    if (text_a == NULL || text_b == NULL) {
        return text_a == text_b ? 0 : (text_a == NULL ? -1 : 1);
    }
    return strcmp(text_a, text_b);
}

/* A literal is compared against the stored type: integers numerically, strings
 * by bytes. A string prop never equals an integer literal, and vice versa. */
static int value_equals_literal(const SqlValue *value, const char *wanted) {
    if (value->kind == SQL_VALUE_INTEGER) {
        long long number = 0;
        if (!parse_full_integer(wanted, &number)) {
            return 0;
        }
        return number == value->number;
    }
    if (value->kind == SQL_VALUE_TEXT) {
        return value->text != NULL && strcmp(value->text, wanted) == 0;
    }
    return 0;
}

static int prop_equals(const HoloStore *store, size_t index, const Cond *cond) {
    Field field;
    field.kind = 2;
    snprintf(field.name, sizeof(field.name), "%s", cond->name);
    SqlValue value;
    node_value(store, index, &field, &value);
    return value_equals_literal(&value, cond->value);
}

typedef struct SortKey {
    SqlValue value;
    size_t index;
} SortKey;

static int compare_sort_keys(const void *left, const void *right) {
    const SortKey *a = (const SortKey *)left;
    const SortKey *b = (const SortKey *)right;
    return compare_values(&a->value, &b->value);
}

/* ---- condition matching ------------------------------------------------ */

static int cell_matches(const HoloTableSchema *schema, int column,
                        const char *cell, const char *wanted) {
    if (schema->columns[column].is_integer) {
        long long actual = 0;
        long long expected = 0;
        if (!parse_full_integer(cell, &actual) ||
            !parse_full_integer(wanted, &expected)) {
            return 0;
        }
        return actual == expected;
    }
    return strcmp(cell, wanted) == 0;
}

static int grow_cell(char **cell, size_t *cell_cap, size_t wanted) {
    if (*cell_cap >= wanted) {
        return 0;
    }
    char *grown = (char *)realloc(*cell, wanted);
    if (grown == NULL) {
        return -1;
    }
    *cell = grown;
    *cell_cap = wanted;
    return 0;
}

static const char *edge_cell(const HoloStore *store, size_t index,
                             const char *name) {
    if (strcmp(name, "src") == 0) {
        return holo_store_edge_src(store, index);
    }
    if (strcmp(name, "label") == 0) {
        return holo_store_edge_label(store, index);
    }
    if (strcmp(name, "dst") == 0) {
        return holo_store_edge_dst(store, index);
    }
    return NULL;
}

/* ---- ordered match lists ----------------------------------------------- */

static void sort_keys_by_source(SortKey *ordered, size_t count, int desc) {
    qsort(ordered, count, sizeof(SortKey), compare_sort_keys);
    if (desc) {
        for (size_t left = 0, right = count - 1; left < right; left++, right--) {
            SortKey swap = ordered[left];
            ordered[left] = ordered[right];
            ordered[right] = swap;
        }
    }
}

static int order_nodes(const HoloStore *store, const Query *query,
                       size_t *matches, size_t count, char *error,
                       size_t error_len) {
    if (!query->has_order || count < 2) {
        return 0;
    }
    SortKey *ordered = (SortKey *)malloc(count * sizeof(SortKey));
    if (ordered == NULL) {
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    for (size_t m = 0; m < count; m++) {
        node_value(store, matches[m], &query->order_field, &ordered[m].value);
        ordered[m].index = matches[m];
    }
    sort_keys_by_source(ordered, count, query->order_desc);
    for (size_t m = 0; m < count; m++) {
        matches[m] = ordered[m].index;
    }
    free(ordered);
    return 0;
}

static int order_edges(const HoloStore *store, const Query *query,
                       size_t *matches, size_t count, char *error,
                       size_t error_len) {
    if (!query->has_order || count < 2) {
        return 0;
    }
    SortKey *ordered = (SortKey *)malloc(count * sizeof(SortKey));
    if (ordered == NULL) {
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    for (size_t m = 0; m < count; m++) {
        const char *text = edge_cell(store, matches[m], query->order_field.name);
        ordered[m].index = matches[m];
        ordered[m].value.kind = SQL_VALUE_NULL;
        ordered[m].value.text = NULL;
        ordered[m].value.number = 0;
        if (text != NULL) {
            ordered[m].value.kind = SQL_VALUE_TEXT;
            ordered[m].value.text = text;
        }
    }
    sort_keys_by_source(ordered, count, query->order_desc);
    for (size_t m = 0; m < count; m++) {
        matches[m] = ordered[m].index;
    }
    free(ordered);
    return 0;
}

/* ---- match collection -------------------------------------------------- */

static int collect_nodes(const HoloStore *store, const Query *query,
                         size_t **out, size_t *out_count, char *error,
                         size_t error_len) {
    size_t total = holo_store_node_count(store);
    AccessPlan access = sql_plan_access(query, store);
    size_t slot_count = total == 0 ? 1 : total;

    size_t *candidates = NULL;
    size_t candidate_count = 0;
    if (access == ACCESS_PROP_INDEX) {
        const Cond *driver = NULL;
        for (size_t c = 0; c < query->cond_count; c++) {
            const Cond *cond = &query->conds[c];
            if (!cond->is_match && !cond->is_edge && !cond->is_type) {
                driver = cond;
                break;
            }
        }
        if (driver != NULL) {
            candidates = (size_t *)malloc(slot_count * sizeof(size_t));
            if (candidates == NULL) {
                snprintf(error, error_len, "out of memory");
                return -1;
            }
            candidate_count = holo_store_find_prop(store, driver->name,
                                                   driver->value, candidates, total);
            if (candidate_count > total) {
                candidate_count = total;
            }
        }
    } else if (access == ACCESS_TYPE_INDEX) {
        const Cond *driver = NULL;
        for (size_t c = 0; c < query->cond_count; c++) {
            if (query->conds[c].is_type) {
                driver = &query->conds[c];
                break;
            }
        }
        if (driver != NULL) {
            candidates = (size_t *)malloc(slot_count * sizeof(size_t));
            if (candidates == NULL) {
                snprintf(error, error_len, "out of memory");
                return -1;
            }
            candidate_count = holo_store_find_type_index(
                store, driver->value, candidates, total);
            if (candidate_count > total) {
                candidate_count = total;
            }
        }
    }

    unsigned char *text_hit = NULL;
    unsigned char *scratch = NULL;
    int wants_match = 0;
    for (size_t c = 0; c < query->cond_count; c++) {
        if (query->conds[c].is_match) {
            wants_match = 1;
            break;
        }
    }
    if (wants_match) {
        text_hit = (unsigned char *)malloc(slot_count);
        scratch = (unsigned char *)calloc(slot_count, 1);
        if (text_hit == NULL || scratch == NULL) {
            free(candidates);
            free(text_hit);
            free(scratch);
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        memset(text_hit, 1, total);
        for (size_t c = 0; c < query->cond_count; c++) {
            if (!query->conds[c].is_match) {
                continue;
            }
            size_t *hit = (size_t *)malloc(slot_count * sizeof(size_t));
            if (hit == NULL) {
                free(candidates);
                free(text_hit);
                free(scratch);
                snprintf(error, error_len, "out of memory");
                return -1;
            }
            const Cond *mcond = &query->conds[c];
            size_t hit_count;
            /* A failed query must not be answered with a smaller result set:
             * surface it as an error instead of an empty/partial match. */
            HoloQueryStatus query_status = HOLO_QUERY_OK;
            if (mcond->match_mode == 0) {
                hit_count = holo_store_match_ex(store, mcond->value, hit, NULL,
                                                total, &query_status);
            } else {
                hit_count = holo_store_match_phrase_ex(
                    store, mcond->value, mcond->match_mode == 1 ? 0 : mcond->match_gap,
                    hit, NULL, NULL, total, &query_status);
            }
            if (query_status == HOLO_QUERY_FAILED) {
                free(hit);
                free(candidates);
                free(text_hit);
                free(scratch);
                snprintf(error, error_len,
                         "MATCH could not complete: the query ran out of memory "
                         "and must not be reported as a result");
                return -1;
            }
            if (hit_count > total) {
                hit_count = total;
            }
            memset(scratch, 0, total);
            for (size_t i = 0; i < hit_count; i++) {
                scratch[hit[i]] = 1;
            }
            free(hit);
            for (size_t i = 0; i < total; i++) {
                text_hit[i] &= scratch[i];
            }
        }
        free(scratch);
    }

    size_t *matches = (size_t *)malloc(slot_count * sizeof(size_t));
    if (matches == NULL) {
        free(candidates);
        free(text_hit);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    size_t matched = 0;
    size_t scan_count = candidates != NULL ? candidate_count : total;
    for (size_t s = 0; s < scan_count; s++) {
        size_t i = candidates != NULL ? candidates[s] : s;
        int ok = 1;
        for (size_t c = 0; c < query->cond_count; c++) {
            const Cond *cond = &query->conds[c];
            if (cond->is_match) {
                if (text_hit == NULL || !text_hit[i]) {
                    ok = 0;
                    break;
                }
            } else if (cond->is_edge) {
                const char *node_id = holo_store_node_id(store, i);
                int linked = cond->edge_in
                    ? holo_store_has_edge_to(store, node_id, cond->label,
                                             cond->value)
                    : holo_store_has_edge_from(store, node_id, cond->label,
                                               cond->value);
                if (!linked) {
                    ok = 0;
                    break;
                }
            } else if (cond->is_type) {
                const char *node_type = holo_store_node_type(store, i);
                if (node_type == NULL || strcmp(node_type, cond->value) != 0) {
                    ok = 0;
                    break;
                }
            } else if (!prop_equals(store, i, cond)) {
                ok = 0;
                break;
            }
        }
        if (ok) {
            matches[matched++] = i;
        }
    }
    free(candidates);
    free(text_hit);
    if (order_nodes(store, query, matches, matched, error, error_len) != 0) {
        free(matches);
        return -1;
    }
    *out = matches;
    *out_count = matched;
    return 0;
}

static int collect_edges(const HoloStore *store, const Query *query,
                         size_t **out, size_t *out_count, char *error,
                         size_t error_len) {
    size_t total = holo_store_edge_count(store);
    size_t *matches = (size_t *)malloc((total == 0 ? 1 : total) * sizeof(size_t));
    if (matches == NULL) {
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    size_t matched = 0;
    for (size_t i = 0; i < total; i++) {
        int ok = 1;
        for (size_t c = 0; c < query->cond_count; c++) {
            const Cond *cond = &query->conds[c];
            const char *cell = edge_cell(store, i, cond->name);
            if (cell == NULL || strcmp(cell, cond->value) != 0) {
                ok = 0;
                break;
            }
        }
        if (ok) {
            matches[matched++] = i;
        }
    }
    if (order_edges(store, query, matches, matched, error, error_len) != 0) {
        free(matches);
        return -1;
    }
    *out = matches;
    *out_count = matched;
    return 0;
}

static int order_table(const HoloTable *rows, const HoloTableSchema *schema,
                       const Query *query, size_t *matches, size_t count,
                       char **cell, size_t *cell_cap, char *error,
                       size_t error_len) {
    if (!query->has_order || count < 2) {
        return 0;
    }
    int column = holo_table_column_index(schema, query->order_field.name);
    SortKey *ordered = (SortKey *)calloc(count, sizeof(SortKey));
    if (ordered == NULL) {
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    for (size_t m = 0; m < count; m++) {
        const uint8_t *row = NULL;
        size_t row_len = 0;
        ordered[m].index = matches[m];
        if (holo_table_row_view(rows, matches[m], &row, &row_len) != 0) {
            continue;
        }
        if (grow_cell(cell, cell_cap, row_len + 1) != 0) {
            free(ordered);
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        if (column < 0 ||
            holo_table_field(schema, (const char *)row, row_len,
                             (size_t)column, *cell, *cell_cap) != 0) {
            continue;
        }
        if (schema->columns[column].is_integer) {
            long long number = 0;
            if (parse_full_integer(*cell, &number)) {
                ordered[m].value.kind = SQL_VALUE_INTEGER;
                ordered[m].value.number = number;
            }
        } else {
            size_t len = strlen(*cell);
            char *copy = (char *)malloc(len + 1);
            if (copy == NULL) {
                for (size_t p = 0; p < count; p++) {
                    if (ordered[p].value.kind == SQL_VALUE_TEXT) {
                        free((void *)ordered[p].value.text);
                    }
                }
                free(ordered);
                snprintf(error, error_len, "out of memory");
                return -1;
            }
            memcpy(copy, *cell, len + 1);
            ordered[m].value.kind = SQL_VALUE_TEXT;
            ordered[m].value.text = copy;
        }
    }
    sort_keys_by_source(ordered, count, query->order_desc);
    for (size_t m = 0; m < count; m++) {
        matches[m] = ordered[m].index;
        if (ordered[m].value.kind == SQL_VALUE_TEXT) {
            free((void *)ordered[m].value.text);
        }
    }
    free(ordered);
    return 0;
}

static int collect_table(const HoloSqlTable *table, const Query *query,
                         HoloTable **rows_out, size_t **out, size_t *out_count,
                         char **cell, size_t *cell_cap, char *error,
                         size_t error_len) {
    const HoloTableSchema *schema = &table->schema;
    HoloTable *rows = holo_table_open(table->path, error, error_len);
    if (rows == NULL) {
        return -1;
    }
    size_t total = holo_table_rows(rows);
    size_t header = total > 0 ? 1 : 0; /* row 0 is the CSV header */
    size_t data_rows = total > header ? total - header : 0;
    size_t *matches = (size_t *)malloc((data_rows == 0 ? 1 : data_rows) * sizeof(size_t));
    if (matches == NULL || grow_cell(cell, cell_cap, 256) != 0) {
        free(matches);
        holo_table_free(rows);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    size_t matched = 0;
    for (size_t r = 0; r < data_rows; r++) {
        const uint8_t *row = NULL;
        size_t row_len = 0;
        if (holo_table_row_view(rows, header + r, &row, &row_len) != 0) {
            continue;
        }
        if (grow_cell(cell, cell_cap, row_len + 1) != 0) {
            free(matches);
            holo_table_free(rows);
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        int keep = 1;
        for (size_t c = 0; c < query->cond_count; c++) {
            const Cond *cond = &query->conds[c];
            int column = holo_table_column_index(schema, cond->name);
            if (column < 0 ||
                holo_table_field(schema, (const char *)row, row_len,
                                 (size_t)column, *cell, *cell_cap) != 0 ||
                !cell_matches(schema, column, *cell, cond->value)) {
                keep = 0;
                break;
            }
        }
        if (keep) {
            matches[matched++] = header + r;
        }
    }
    if (order_table(rows, schema, query, matches, matched, cell, cell_cap,
                    error, error_len) != 0) {
        free(matches);
        holo_table_free(rows);
        return -1;
    }
    *rows_out = rows;
    *out = matches;
    *out_count = matched;
    return 0;
}

/* ---- row emission ------------------------------------------------------ */

static int emit_key(char *out, size_t cap, size_t *used, const Field *field) {
    char key[96];
    if (field->kind == 0) {
        snprintf(key, sizeof(key), "id");
    } else if (field->kind == 1) {
        snprintf(key, sizeof(key), "type");
    } else if (field->as_prop) {
        snprintf(key, sizeof(key), "prop:%s", field->name);
    } else {
        snprintf(key, sizeof(key), "%s", field->name);
    }
    if (append_json_string(out, cap, used, key) != 0 ||
        sql_append_text(out, cap, used, ":") != 0) {
        return -1;
    }
    return 0;
}

static int node_join_cond(const HoloStore *store, size_t index,
                          const Cond *cond) {
    if (cond->is_id) {
        const char *id = holo_store_node_id(store, index);
        return id != NULL && strcmp(id, cond->value) == 0;
    }
    if (cond->is_type) {
        const char *type = holo_store_node_type(store, index);
        return type != NULL && strcmp(type, cond->value) == 0;
    }
    return prop_equals(store, index, cond);
}

typedef struct JoinKey {
    SqlValue value;
    size_t node_index;
    size_t edge_index;
} JoinKey;

static int compare_join_keys(const void *left, const void *right) {
    const JoinKey *a = (const JoinKey *)left;
    const JoinKey *b = (const JoinKey *)right;
    return compare_values(&a->value, &b->value);
}

static int collect_join(const HoloStore *store, const Query *query,
                        size_t **out, size_t *out_count, char *error,
                        size_t error_len) {
    size_t node_total = holo_store_node_count(store);
    size_t edge_total = holo_store_edge_count(store);
    size_t capacity = 64;
    size_t *pairs = (size_t *)malloc(capacity * 2 * sizeof(size_t));
    size_t *edge_scratch =
        (size_t *)malloc((edge_total == 0 ? 1 : edge_total) * sizeof(size_t));
    if (pairs == NULL || edge_scratch == NULL) {
        free(pairs);
        free(edge_scratch);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    size_t count = 0;
    for (size_t i = 0; i < node_total; i++) {
        int node_ok = 1;
        for (size_t c = 0; c < query->cond_count; c++) {
            const Cond *cond = &query->conds[c];
            if (cond->source == 0 && !node_join_cond(store, i, cond)) {
                node_ok = 0;
                break;
            }
        }
        if (!node_ok) {
            continue;
        }
        const char *node_id = holo_store_node_id(store, i);
        if (node_id == NULL) {
            continue;
        }
        size_t found = query->join_via_src
                           ? holo_store_edges_from_index(store, node_id, NULL,
                                                         edge_scratch, edge_total)
                           : holo_store_edges_to_index(store, node_id, NULL,
                                                       edge_scratch, edge_total);
        if (found > edge_total) {
            found = edge_total;
        }
        for (size_t k = 0; k < found; k++) {
            size_t e = edge_scratch[k];
            int edge_ok = 1;
            for (size_t c = 0; c < query->cond_count; c++) {
                const Cond *cond = &query->conds[c];
                if (cond->source != 1) {
                    continue;
                }
                const char *cell = edge_cell(store, e, cond->name);
                if (cell == NULL || strcmp(cell, cond->value) != 0) {
                    edge_ok = 0;
                    break;
                }
            }
            if (!edge_ok) {
                continue;
            }
            if (count == capacity) {
                size_t next = capacity * 2;
                size_t *grown = (size_t *)realloc(pairs, next * 2 * sizeof(size_t));
                if (grown == NULL) {
                    free(pairs);
                    free(edge_scratch);
                    snprintf(error, error_len, "out of memory");
                    return -1;
                }
                pairs = grown;
                capacity = next;
            }
            pairs[count * 2] = i;
            pairs[count * 2 + 1] = e;
            count++;
        }
    }
    free(edge_scratch);
    if (query->has_order && count > 1) {
        JoinKey *keys = (JoinKey *)calloc(count, sizeof(JoinKey));
        if (keys == NULL) {
            free(pairs);
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        for (size_t m = 0; m < count; m++) {
            keys[m].node_index = pairs[m * 2];
            keys[m].edge_index = pairs[m * 2 + 1];
            if (query->order_field.source == 0) {
                node_value(store, keys[m].node_index, &query->order_field,
                           &keys[m].value);
            } else {
                const char *cell = edge_cell(store, keys[m].edge_index,
                                             query->order_field.name);
                if (cell != NULL) {
                    keys[m].value.kind = SQL_VALUE_TEXT;
                    keys[m].value.text = cell;
                }
            }
        }
        qsort(keys, count, sizeof(JoinKey), compare_join_keys);
        if (query->order_desc) {
            for (size_t left = 0, right = count - 1; left < right;
                 left++, right--) {
                JoinKey swap = keys[left];
                keys[left] = keys[right];
                keys[right] = swap;
            }
        }
        for (size_t m = 0; m < count; m++) {
            pairs[m * 2] = keys[m].node_index;
            pairs[m * 2 + 1] = keys[m].edge_index;
        }
        free(keys);
    }
    *out = pairs;
    *out_count = count;
    return 0;
}

static int emit_join_object(const HoloStore *store, const Query *query,
                            size_t node_index, size_t edge_index, char *out,
                            size_t cap, size_t *used) {
    if (sql_append_text(out, cap, used, "{") != 0) {
        return -1;
    }
    for (size_t f = 0; f < query->field_count; f++) {
        const Field *field = &query->fields[f];
        if (f > 0 && sql_append_text(out, cap, used, ",") != 0) {
            return -1;
        }
        if (emit_key(out, cap, used, field) != 0) {
            return -1;
        }
        int rc;
        if (field->source == 0) {
            SqlValue value;
            node_value(store, node_index, field, &value);
            if (value.kind == SQL_VALUE_NULL) {
                rc = sql_append_text(out, cap, used, "null");
            } else if (value.kind == SQL_VALUE_INTEGER) {
                char number[32];
                snprintf(number, sizeof(number), "%lld", value.number);
                rc = sql_append_text(out, cap, used, number);
            } else {
                rc = append_json_string(out, cap, used, value.text);
            }
        } else {
            const char *cell = edge_cell(store, edge_index, field->name);
            rc = cell == NULL ? sql_append_text(out, cap, used, "null")
                              : append_json_string(out, cap, used, cell);
        }
        if (rc != 0) {
            return -1;
        }
    }
    return sql_append_text(out, cap, used, "}");
}

static int emit_node_object(const HoloStore *store, const Query *query,
                            size_t index, char *out, size_t cap, size_t *used) {
    if (sql_append_text(out, cap, used, "{") != 0) {
        return -1;
    }
    for (size_t f = 0; f < query->field_count; f++) {
        const Field *field = &query->fields[f];
        if (f > 0 && sql_append_text(out, cap, used, ",") != 0) {
            return -1;
        }
        if (emit_key(out, cap, used, field) != 0) {
            return -1;
        }
        SqlValue value;
        node_value(store, index, field, &value);
        int rc;
        if (value.kind == SQL_VALUE_NULL) {
            rc = sql_append_text(out, cap, used, "null");
        } else if (value.kind == SQL_VALUE_INTEGER) {
            char number[32];
            snprintf(number, sizeof(number), "%lld", value.number);
            rc = sql_append_text(out, cap, used, number);
        } else {
            rc = append_json_string(out, cap, used, value.text);
        }
        if (rc != 0) {
            return -1;
        }
    }
    return sql_append_text(out, cap, used, "}");
}

static int emit_edge_object(const HoloStore *store, const Query *query,
                            size_t index, char *out, size_t cap, size_t *used) {
    if (sql_append_text(out, cap, used, "{") != 0) {
        return -1;
    }
    for (size_t f = 0; f < query->field_count; f++) {
        const Field *field = &query->fields[f];
        if (f > 0 && sql_append_text(out, cap, used, ",") != 0) {
            return -1;
        }
        if (emit_key(out, cap, used, field) != 0) {
            return -1;
        }
        const char *cell = edge_cell(store, index, field->name);
        int rc = cell == NULL ? sql_append_text(out, cap, used, "null")
                              : append_json_string(out, cap, used, cell);
        if (rc != 0) {
            return -1;
        }
    }
    return sql_append_text(out, cap, used, "}");
}

static int emit_table_object(const HoloTableSchema *schema, const HoloTable *rows,
                             const Query *query, size_t index, char *out,
                             size_t cap, size_t *used, char **cell,
                             size_t *cell_cap) {
    const uint8_t *row = NULL;
    size_t row_len = 0;
    if (holo_table_row_view(rows, index, &row, &row_len) != 0) {
        return -1;
    }
    if (grow_cell(cell, cell_cap, row_len + 1) != 0) {
        return -1;
    }
    if (sql_append_text(out, cap, used, "{") != 0) {
        return -1;
    }
    for (size_t f = 0; f < query->field_count; f++) {
        const Field *field = &query->fields[f];
        if (f > 0 && sql_append_text(out, cap, used, ",") != 0) {
            return -1;
        }
        if (emit_key(out, cap, used, field) != 0) {
            return -1;
        }
        int column = holo_table_column_index(schema, field->name);
        int have = column >= 0 &&
                   holo_table_field(schema, (const char *)row, row_len,
                                    (size_t)column, *cell, *cell_cap) == 0;
        int rc;
        if (!have) {
            rc = sql_append_text(out, cap, used, "null");
        } else if (schema->columns[column].is_integer) {
            long long number = 0;
            if (parse_full_integer(*cell, &number)) {
                char text[32];
                snprintf(text, sizeof(text), "%lld", number);
                rc = sql_append_text(out, cap, used, text);
            } else {
                rc = append_json_string(out, cap, used, *cell);
            }
        } else {
            rc = append_json_string(out, cap, used, *cell);
        }
        if (rc != 0) {
            return -1;
        }
    }
    return sql_append_text(out, cap, used, "}");
}

/* ---- cursor ------------------------------------------------------------ */

typedef struct SqlGroup {
    char *key;
    size_t count;
    int is_integer;
    long long number;
} SqlGroup;

struct HoloSqlCursor {
    const HoloStore *store;
    const HoloSqlTables *tables;
    Query query;
    HoloTable *rows;   /* table source only */
    char *cell;
    size_t cell_cap;
    size_t *matches;
    size_t match_count;
    size_t stride; /* 1 normally, 2 for a join (node, edge) */
    SqlGroup *groups; /* aggregate mode: one entry per group */
    size_t group_count;
    size_t position;
    size_t skip;
    long limit;        /* -1 = none */
    int eof;
};

static int row_field_value(const HoloSqlCursor *cursor, size_t index,
                           const Field *field, char *text, size_t cap,
                           long long *number) {
    const Query *query = &cursor->query;
    if (query->source == SQL_SOURCE_NODES) {
        SqlValue value;
        node_value(cursor->store, index, field, &value);
        if (value.kind == SQL_VALUE_NULL) {
            return 0;
        }
        if (value.kind == SQL_VALUE_INTEGER) {
            *number = value.number;
            snprintf(text, cap, "%lld", value.number);
            return 2;
        }
        snprintf(text, cap, "%s", value.text);
        return 1;
    }
    if (query->source == SQL_SOURCE_EDGES) {
        const char *cell = edge_cell(cursor->store, index, field->name);
        if (cell == NULL) {
            return 0;
        }
        snprintf(text, cap, "%s", cell);
        return 1;
    }
    const HoloTableSchema *schema = &cursor->tables->items[query->source].schema;
    int column = holo_table_column_index(schema, field->name);
    if (column < 0) {
        return 0;
    }
    const uint8_t *row = NULL;
    size_t row_len = 0;
    if (holo_table_row_view(cursor->rows, index, &row, &row_len) != 0) {
        return 0;
    }
    if (holo_table_field(schema, (const char *)row, row_len, (size_t)column,
                         text, cap) != 0) {
        return -1;
    }
    if (schema->columns[column].is_integer) {
        long long parsed = 0;
        if (parse_full_integer(text, &parsed)) {
            *number = parsed;
            return 2;
        }
    }
    return 1;
}

typedef struct GroupRow {
    char *key;
    int counted;
    int is_integer;
    long long number;
} GroupRow;

static int compare_group_rows(const void *left, const void *right) {
    return strcmp(((const GroupRow *)left)->key, ((const GroupRow *)right)->key);
}

static int compare_group_counts_asc(const void *left, const void *right) {
    const SqlGroup *a = (const SqlGroup *)left;
    const SqlGroup *b = (const SqlGroup *)right;
    if (a->count < b->count) return -1;
    if (a->count > b->count) return 1;
    return strcmp(a->key != NULL ? a->key : "", b->key != NULL ? b->key : "");
}

static int compare_group_counts_desc(const void *left, const void *right) {
    const SqlGroup *a = (const SqlGroup *)left;
    const SqlGroup *b = (const SqlGroup *)right;
    if (a->count > b->count) return -1;
    if (a->count < b->count) return 1;
    return strcmp(a->key != NULL ? a->key : "", b->key != NULL ? b->key : "");
}

static int having_keep_count(const Query *query, long long c) {
    if (!query->has_having) return 1;
    switch (query->having_op) {
    case 0: return c > query->having_count;
    case 1: return c >= query->having_count;
    case 2: return c < query->having_count;
    case 3: return c <= query->having_count;
    case 4: return c == query->having_count;
    case 6: return c >= query->having_count && c <= query->having_count2;
    case 7: return c < query->having_count || c > query->having_count2;
    default: return c != query->having_count;
    }
}

static int build_groups(HoloSqlCursor *cursor, char *error, size_t error_len) {
    const Query *query = &cursor->query;
    int wildcard = query->fields[0].name[0] == '*' &&
                   query->fields[0].name[1] == '\0';
    size_t total = cursor->match_count;
    char text[1024];
    long long number = 0;
    /* A plain aggregate has one implicit group.  It does not need a sort key
     * per input row; counting directly also avoids owning temporary keys. */
    if (!query->has_group) {
        if (total == 0) {
            return 0; /* no matched rows: the aggregate emits no row */
        }
        size_t count = 0;
        for (size_t m = 0; m < total; m++) {
            int counted = 1;
            if (!wildcard) {
                int kind = row_field_value(cursor, cursor->matches[m],
                                           &query->fields[0], text,
                                           sizeof(text), &number);
                if (kind < 0) {
                    snprintf(error, error_len, "COUNT field is too long");
                    return -1;
                }
                counted = kind != 0;
            }
            if (counted) {
                count++;
            }
        }
        SqlGroup *groups = (SqlGroup *)calloc(1, sizeof(SqlGroup));
        if (groups == NULL) {
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        groups[0].key = NULL;
        groups[0].count = count;
        cursor->groups = groups;
        cursor->group_count = having_keep_count(query, (long long)count) ? 1 : 0;
        return 0;
    }
    GroupRow *rows = (GroupRow *)calloc(total == 0 ? 1 : total, sizeof(GroupRow));
    if (rows == NULL) {
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    size_t used = 0;
    for (size_t m = 0; m < total; m++) {
        size_t index = cursor->matches[m];
        int counted = 1;
        if (!wildcard) {
            int kind = row_field_value(cursor, index, &query->fields[0], text,
                                       sizeof(text), &number);
            if (kind < 0) {
                snprintf(error, error_len, "COUNT field is too long");
                goto fail;
            }
            counted = kind != 0;
        }
        int key_kind = row_field_value(cursor, index, &query->group_field, text,
                                       sizeof(text), &number);
        if (key_kind < 0) {
            snprintf(error, error_len, "GROUP BY key is too long");
            goto fail;
        }
        if (key_kind == 0) {
            continue; /* NULL keys are not grouped */
        }
        char *key = strdup(text);
        if (key == NULL) {
            snprintf(error, error_len, "out of memory");
            goto fail;
        }
        rows[used].key = key;
        rows[used].counted = counted;
        rows[used].is_integer = key_kind == 2;
        rows[used].number = number;
        used++;
    }
    qsort(rows, used, sizeof(GroupRow), compare_group_rows);
    SqlGroup *groups =
        (SqlGroup *)calloc(used == 0 ? 1 : used, sizeof(SqlGroup));
    if (groups == NULL) {
        snprintf(error, error_len, "out of memory");
        goto fail;
    }
    size_t group_count = 0;
    for (size_t i = 0; i < used;) {
        size_t j = i;
        size_t count = 0;
        while (j < used && strcmp(rows[j].key, rows[i].key) == 0) {
            if (rows[j].counted) {
                count++;
            }
            j++;
        }
        groups[group_count].key = rows[i].key;
        rows[i].key = NULL;
        /* Every input row allocated a sort key.  Only the representative key
         * above is retained; release the duplicate keys of this group. */
        for (size_t k = i + 1; k < j; k++) {
            free(rows[k].key);
            rows[k].key = NULL;
        }
        groups[group_count].count = count;
        groups[group_count].is_integer = rows[i].is_integer;
        groups[group_count].number = rows[i].number;
        group_count++;
        i = j;
    }
    free(rows);
    if (query->has_having) {
        size_t kept = 0;
        for (size_t i = 0; i < group_count; i++) {
            long long c = (long long)groups[i].count;
            int keep = having_keep_count(query, c);
            if (keep) groups[kept++] = groups[i];
            else free(groups[i].key);
        }
        group_count = kept;
    }
    if (query->has_order && query->order_field.kind == 4) {
        qsort(groups, group_count, sizeof(SqlGroup),
              query->order_desc ? compare_group_counts_desc : compare_group_counts_asc);
    }
    cursor->groups = groups;
    cursor->group_count = group_count;
    if (query->has_order && query->order_field.kind != 4 &&
        query->order_desc && group_count > 1) {
        for (size_t i = 0; i < group_count / 2; i++) {
            SqlGroup tmp = groups[i];
            groups[i] = groups[group_count - 1 - i];
            groups[group_count - 1 - i] = tmp;
        }
    }
    return 0;

fail:
    for (size_t i = 0; i < used; i++) {
        free(rows[i].key);
    }
    free(rows);
    return -1;
}

static int emit_group_object(const HoloSqlCursor *cursor,
                             const SqlGroup *group, char *out, size_t cap,
                             size_t *used) {
    const Query *query = &cursor->query;
    if (sql_append_text(out, cap, used, "{") != 0) {
        return -1;
    }
    if (query->has_group) {
        if (emit_key(out, cap, used, &query->group_field) != 0) {
            return -1;
        }
        int rc;
        if (group->is_integer) {
            char number[32];
            snprintf(number, sizeof(number), "%lld", group->number);
            rc = sql_append_text(out, cap, used, number);
        } else {
            rc = append_json_string(out, cap, used, group->key);
        }
        if (rc != 0 || sql_append_text(out, cap, used, ",") != 0) {
            return -1;
        }
    }
    if (sql_append_text(out, cap, used, "\"count\":") != 0) {
        return -1;
    }
    char count_text[32];
    snprintf(count_text, sizeof(count_text), "%lu", (unsigned long)group->count);
    if (sql_append_text(out, cap, used, count_text) != 0) {
        return -1;
    }
    return sql_append_text(out, cap, used, "}");
}

static int cursor_build(HoloSqlCursor *cursor, char *error, size_t error_len) {
    const Query *query = &cursor->query;
    int rc;
    if (query->joined) {
        cursor->stride = 2;
        rc = collect_join(cursor->store, query, &cursor->matches,
                          &cursor->match_count, error, error_len);
    } else if (query->source == SQL_SOURCE_EDGES) {
        rc = collect_edges(cursor->store, query, &cursor->matches,
                           &cursor->match_count, error, error_len);
    } else if (query->source == SQL_SOURCE_NODES) {
        rc = collect_nodes(cursor->store, query, &cursor->matches,
                           &cursor->match_count, error, error_len);
    } else if (cursor->tables == NULL) {
        snprintf(error, error_len, "no table catalog");
        return -1;
    } else {
        rc = collect_table(&cursor->tables->items[query->source], query,
                           &cursor->rows, &cursor->matches,
                           &cursor->match_count, &cursor->cell, &cursor->cell_cap,
                           error, error_len);
    }
    if (rc != 0) {
        return rc;
    }
    if (query->aggregate) {
        return build_groups(cursor, error, error_len);
    }
    return 0;
}

HoloSqlCursor *sql_exec_cursor_open(const HoloStore *store,
                                    const HoloSqlTables *tables,
                                    const char *sql, char *error,
                                    size_t error_len) {
    HoloSqlCursor *cursor = (HoloSqlCursor *)calloc(1, sizeof(HoloSqlCursor));
    if (cursor == NULL) {
        snprintf(error, error_len, "out of memory");
        return NULL;
    }
    if (sql_prepare(store, tables, sql, &cursor->query, error, error_len) != 0) {
        free(cursor);
        return NULL;
    }
    cursor->store = store;
    cursor->tables = tables;
    cursor->stride = 1;
    cursor->skip = cursor->query.offset > 0 ? (size_t)cursor->query.offset : 0;
    cursor->limit = cursor->query.limit;
    if (cursor_build(cursor, error, error_len) != 0) {
        sql_exec_cursor_close(cursor);
        return NULL;
    }
    return cursor;
}

int sql_exec_cursor_next(HoloSqlCursor *cursor, char *out, size_t out_cap,
                         char *error, size_t error_len) {
    if (cursor == NULL || out == NULL || out_cap == 0) {
        snprintf(error, error_len, "invalid cursor arguments");
        return -1;
    }
    if (cursor->groups != NULL) {
        while (!cursor->eof && cursor->position < cursor->group_count) {
            if (cursor->limit == 0) {
                cursor->eof = 1;
                return 0;
            }
            const SqlGroup *group = &cursor->groups[cursor->position++];
            if (cursor->skip > 0) {
                cursor->skip--;
                continue;
            }
            size_t used = 0;
            if (emit_group_object(cursor, group, out, out_cap, &used) != 0) {
                snprintf(error, error_len, "output buffer is too small");
                return -1;
            }
            out[used] = '\0';
            if (cursor->limit > 0) {
                cursor->limit--;
            }
            return 1;
        }
        cursor->eof = 1;
        return 0;
    }
    while (!cursor->eof && cursor->position < cursor->match_count) {
        if (cursor->limit == 0) {
            cursor->eof = 1;
            return 0;
        }
        size_t slot = cursor->position++;
        size_t index = cursor->matches[slot * cursor->stride];
        if (cursor->skip > 0) {
            cursor->skip--;
            continue;
        }
        size_t used = 0;
        int rc;
        if (cursor->query.joined) {
            rc = emit_join_object(cursor->store, &cursor->query, index,
                                  cursor->matches[slot * cursor->stride + 1],
                                  out, out_cap, &used);
        } else if (cursor->query.source == SQL_SOURCE_NODES) {
            rc = emit_node_object(cursor->store, &cursor->query, index, out,
                                  out_cap, &used);
        } else if (cursor->query.source == SQL_SOURCE_EDGES) {
            rc = emit_edge_object(cursor->store, &cursor->query, index, out,
                                  out_cap, &used);
        } else {
            const HoloTableSchema *schema =
                &cursor->tables->items[cursor->query.source].schema;
            rc = emit_table_object(schema, cursor->rows, &cursor->query, index,
                                   out, out_cap, &used, &cursor->cell,
                                   &cursor->cell_cap);
        }
        if (rc != 0) {
            snprintf(error, error_len, "output buffer is too small");
            return -1;
        }
        out[used] = '\0';
        if (cursor->limit > 0) {
            cursor->limit--;
        }
        return 1;
    }
    cursor->eof = 1;
    return 0;
}

size_t sql_exec_cursor_row_count(const HoloSqlCursor *cursor) {
    if (cursor == NULL) {
        return 0;
    }
    return cursor->groups != NULL ? cursor->group_count : cursor->match_count;
}

void sql_exec_cursor_close(HoloSqlCursor *cursor) {
    if (cursor == NULL) {
        return;
    }
    if (cursor->groups != NULL) {
        for (size_t g = 0; g < cursor->group_count; g++) {
            free(cursor->groups[g].key);
        }
        free(cursor->groups);
    }
    free(cursor->matches);
    free(cursor->cell);
    if (cursor->rows != NULL) {
        holo_table_free(cursor->rows);
    }
    free(cursor);
}

/* ---- entry points ------------------------------------------------------ */

int sql_exec_run(const HoloStore *store, const HoloSqlTables *tables,
                             const char *sql, char *out, size_t out_cap,
                             char *error, size_t error_len) {
    if (store == NULL || sql == NULL || out == NULL || out_cap == 0) {
        snprintf(error, error_len, "invalid sql arguments");
        return -1;
    }
    Query query;
    if (sql_prepare(store, tables, sql, &query, error, error_len) != 0) {
        return -1;
    }
    if (query.explain) {
        return sql_plan_explain(store, tables, &query, out, out_cap, error, error_len);
    }
    HoloSqlCursor *cursor =
        sql_exec_cursor_open(store, tables, sql, error, error_len);
    if (cursor == NULL) {
        return -1;
    }
    size_t used = 0;
    int rc = -1;
    if (sql_append_text(out, out_cap, &used, "[") != 0) {
        snprintf(error, error_len, "output buffer is too small");
        goto done;
    }
    int emitted = 0;
    while (1) {
        char row[65536];
        int step = sql_exec_cursor_next(cursor, row, sizeof(row), error,
                                        error_len);
        if (step < 0) {
            goto done;
        }
        if (step == 0) {
            break;
        }
        if (emitted > 0 && sql_append_text(out, out_cap, &used, ",") != 0) {
            snprintf(error, error_len, "output buffer is too small");
            goto done;
        }
        if (sql_append_text(out, out_cap, &used, row) != 0) {
            snprintf(error, error_len, "output buffer is too small");
            goto done;
        }
        emitted++;
    }
    if (sql_append_text(out, out_cap, &used, "]\n") != 0) {
        snprintf(error, error_len, "output buffer is too small");
        goto done;
    }
    out[used] = '\0';
    rc = 0;

done:
    sql_exec_cursor_close(cursor);
    return rc;
}
