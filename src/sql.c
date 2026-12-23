/* SPDX-License-Identifier: Apache-2.0 */
/* holo-sql: SELECT-only subset over a holo-store.
 *
 * sql.c keeps the table catalog, name resolution/glue and the public C entry
 * points (ABI-compatible thin wrappers).  The implementation is split by
 * responsibility into:
 *   sql_parse.c  lexer and SELECT parser (fixed-size Query ownership)
 *   sql_plan.c   one access-path decision shared by EXPLAIN and execution
 *   sql_exec.c   cursor, JOIN, aggregation, LIMIT/OFFSET and cleanup
 */
#include "holo/sql.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "holo/store.h"
#include "holo/table.h"
#include "sql_internal.h"

/* ---- table catalog (D5: table.json is the truth about columns) --------- */

static int join2(char *out, size_t out_len, const char *a, const char *b) {
    int n = snprintf(out, out_len, "%s/%s", a, b);
    return n > 0 && (size_t)n < out_len ? 0 : -1;
}

void holo_sql_tables_free(HoloSqlTables *tables) {
    if (tables == NULL) {
        return;
    }
    free(tables->items);
    free(tables);
}

HoloSqlTables *holo_sql_tables_open(const HoloStore *store,
                                    const char *units_dir, char *error,
                                    size_t error_len) {
    if (store == NULL || units_dir == NULL) {
        snprintf(error, error_len, "invalid table catalog arguments");
        return NULL;
    }
    size_t total = holo_store_node_count(store);
    HoloSqlTables *tables = (HoloSqlTables *)calloc(1, sizeof(HoloSqlTables));
    if (tables == NULL) {
        snprintf(error, error_len, "out of memory");
        return NULL;
    }
    tables->items = (HoloSqlTable *)calloc(total == 0 ? 1 : total,
                                           sizeof(HoloSqlTable));
    if (tables->items == NULL) {
        free(tables);
        snprintf(error, error_len, "out of memory");
        return NULL;
    }
    for (size_t i = 0; i < total; i++) {
        const char *type = holo_store_node_type(store, i);
        if (type == NULL || strcmp(type, "table") != 0) {
            continue;
        }
        const char *unit = holo_store_prop_string(store, i, "unit");
        if (unit == NULL || unit[0] == '\0') {
            continue; /* a table node whose body lives elsewhere */
        }
        char unit_dir[2048];
        char payload_dir[2048];
        char schema_path[2048];
        if (join2(unit_dir, sizeof(unit_dir), units_dir, unit) != 0 ||
            join2(payload_dir, sizeof(payload_dir), unit_dir, "payload") != 0 ||
            join2(schema_path, sizeof(schema_path), payload_dir,
                  "table.json") != 0) {
            snprintf(error, error_len, "table catalog path is too long");
            goto fail;
        }
        HoloTableSchema schema;
        char schema_error[256];
        if (holo_table_schema_read(schema_path, &schema, schema_error,
                                   sizeof(schema_error)) != 0) {
            snprintf(error, error_len, "%s: %s", schema_path, schema_error);
            goto fail;
        }
        for (size_t p = 0; p < tables->count; p++) {
            if (strcmp(tables->items[p].schema.name, schema.name) == 0) {
                snprintf(error, error_len, "duplicate table '%s'", schema.name);
                goto fail;
            }
        }
        const char *file = schema.file[0] != '\0'
                               ? schema.file
                               : holo_store_prop_string(store, i, "file");
        if (file == NULL || file[0] == '\0') {
            snprintf(error, error_len, "table '%s' has no payload file",
                     schema.name);
            goto fail;
        }
        HoloSqlTable *item = &tables->items[tables->count];
        item->schema = schema;
        if (join2(item->path, sizeof(item->path), payload_dir, file) != 0) {
            snprintf(error, error_len, "table catalog path is too long");
            goto fail;
        }
        tables->count++;
    }
    return tables;

fail:
    holo_sql_tables_free(tables);
    return NULL;
}

/* ---- source resolution ------------------------------------------------- */

static int resolve_field(Field *field, const HoloTableSchema *schema,
                         char *error, size_t error_len) {
    int column = -1;
    const char *wanted = field->name;
    if (field->kind == 0) {
        wanted = "id";
        column = holo_table_column_index(schema, wanted);
    } else if (field->kind == 1) {
        wanted = "type";
        column = holo_table_column_index(schema, wanted);
    } else {
        column = holo_table_column_index(schema, field->name);
    }
    if (column < 0) {
        snprintf(error, error_len, "table '%s' has no column '%s'",
                 schema->name, wanted);
        return -1;
    }
    snprintf(field->name, sizeof(field->name), "%s", wanted);
    field->kind = 3;
    return 0;
}

static int is_edge_column(const char *name) {
    return strcmp(name, "src") == 0 || strcmp(name, "label") == 0 ||
           strcmp(name, "dst") == 0;
}

static int resolve_edge_field(Field *field, char *error, size_t error_len) {
    const char *wanted = field->name;
    if (field->kind == 0) {
        wanted = "id";
    } else if (field->kind == 1) {
        wanted = "type";
    }
    if (field->kind == 2 || !is_edge_column(wanted)) {
        snprintf(error, error_len, "edges has no column '%s'", wanted);
        return -1;
    }
    snprintf(field->name, sizeof(field->name), "%s", wanted);
    field->kind = 3;
    return 0;
}

static int resolve_join(Query *query, char *error, size_t error_len);

static int resolve_source_query(Query *query, const HoloSqlTables *tables,
                                char *error, size_t error_len) {
    if (query->joined) {
        return resolve_join(query, error, error_len);
    }
    if (query->source == SQL_SOURCE_NODES) {
        for (size_t f = 0; f < query->field_count; f++) {
            if (query->fields[f].kind == 4) {
                continue; /* COUNT(...) is resolved by resolve_aggregate */
            }
            if (query->fields[f].kind == 3) {
                snprintf(error, error_len, "unknown field '%s' for table nodes",
                         query->fields[f].name);
                return -1;
            }
        }
        if (query->has_order && query->order_field.kind == 3) {
            snprintf(error, error_len, "unknown field '%s' for table nodes",
                     query->order_field.name);
            return -1;
        }
        for (size_t c = 0; c < query->cond_count; c++) {
            if (query->conds[c].is_column) {
                snprintf(error, error_len, "unknown field '%s' for table nodes",
                         query->conds[c].name);
                return -1;
            }
        }
        return 0;
    }
    if (query->source == SQL_SOURCE_EDGES) {
        for (size_t f = 0; f < query->field_count; f++) {
            if (query->fields[f].kind == 4) {
                continue; /* COUNT(...) */
            }
            if (resolve_edge_field(&query->fields[f], error, error_len) != 0) {
                return -1;
            }
        }
        if (query->has_order && query->order_field.kind != 4 &&
            resolve_edge_field(&query->order_field, error, error_len) != 0) {
            return -1;
        }
        for (size_t c = 0; c < query->cond_count; c++) {
            Cond *cond = &query->conds[c];
            if (cond->is_match) {
                snprintf(error, error_len,
                         "MATCH is not available on edges");
                return -1;
            }
            if (cond->is_edge) {
                snprintf(error, error_len,
                         "out()/in() are not available on edges");
                return -1;
            }
            if (!is_edge_column(cond->name)) {
                snprintf(error, error_len, "edges has no column '%s'",
                         cond->name);
                return -1;
            }
            cond->is_column = 1;
            cond->is_type = 0;
        }
        return 0;
    }
    if (query->source == SQL_SOURCE_UNRESOLVED) {
        if (tables == NULL) {
            snprintf(error, error_len,
                     "unknown table '%s' (no table catalog: pass --units)",
                     query->table_name);
            return -1;
        }
        long found = -1;
        for (size_t i = 0; i < tables->count; i++) {
            if (strcmp(tables->items[i].schema.name, query->table_name) == 0) {
                found = (long)i;
                break;
            }
        }
        if (found < 0) {
            snprintf(error, error_len, "unknown table '%s'", query->table_name);
            return -1;
        }
        query->source = found;
    }
    const HoloTableSchema *schema = &tables->items[query->source].schema;
    for (size_t f = 0; f < query->field_count; f++) {
        if (query->fields[f].kind == 4) {
            continue; /* COUNT(...) */
        }
        if (resolve_field(&query->fields[f], schema, error, error_len) != 0) {
            return -1;
        }
    }
    if (query->has_order && query->order_field.kind != 4 &&
        resolve_field(&query->order_field, schema, error, error_len) != 0) {
        return -1;
    }
    for (size_t c = 0; c < query->cond_count; c++) {
        Cond *cond = &query->conds[c];
        if (cond->is_match) {
            snprintf(error, error_len, "MATCH is not available on table sources");
            return -1;
        }
        if (cond->is_edge) {
            snprintf(error, error_len,
                     "out()/in() are not available on table sources");
            return -1;
        }
        const char *wanted = cond->is_type ? "type" : cond->name;
        if (holo_table_column_index(schema, wanted) < 0) {
            snprintf(error, error_len, "table '%s' has no column '%s'",
                     schema->name, wanted);
            return -1;
        }
        snprintf(cond->name, sizeof(cond->name), "%s", wanted);
        cond->is_column = 1;
        cond->is_type = 0;
    }
    return 0;
}

static int resolve_group_field(Query *query, const HoloSqlTables *tables,
                               char *error, size_t error_len) {
    Field *group = &query->group_field;
    if (group->kind == 4) {
        snprintf(error, error_len, "GROUP BY needs a column, not COUNT(...)");
        return -1;
    }
    if (query->source == SQL_SOURCE_NODES) {
        if (group->kind == 0) {
            snprintf(group->name, sizeof(group->name), "id");
        } else if (group->kind == 1) {
            snprintf(group->name, sizeof(group->name), "type");
        } else if (group->kind == 3) {
            if (strcmp(group->name, "id") == 0) {
                group->kind = 0;
            } else if (strcmp(group->name, "type") == 0) {
                group->kind = 1;
            } else {
                snprintf(error, error_len, "nodes has no column '%s'",
                         group->name);
                return -1;
            }
        }
        return 0;
    }
    if (query->source == SQL_SOURCE_EDGES) {
        if (!is_edge_column(group->name)) {
            snprintf(error, error_len, "edges has no column '%s'", group->name);
            return -1;
        }
        group->kind = 3;
        return 0;
    }
    const HoloTableSchema *schema = &tables->items[query->source].schema;
    if (group->kind == 0) {
        snprintf(group->name, sizeof(group->name), "id");
    } else if (group->kind == 1) {
        snprintf(group->name, sizeof(group->name), "type");
    }
    if (holo_table_column_index(schema, group->name) < 0) {
        snprintf(error, error_len, "table '%s' has no column '%s'",
                 schema->name, group->name);
        return -1;
    }
    group->kind = 3;
    return 0;
}

static int resolve_aggregate(Query *query, const HoloSqlTables *tables,
                             char *error, size_t error_len) {
    Field *count = &query->fields[query->field_count == 1 ? 0 : 1];
    int wildcard = count->name[0] == '*' && count->name[1] == '\0';
    if (query->has_order && !query->has_group) {
        snprintf(error, error_len,
                 "ORDER BY with COUNT(...) requires GROUP BY");
        return -1;
    }
    if (query->source == SQL_SOURCE_NODES) {
        if (!wildcard) {
            if (strcmp(count->name, "id") == 0) {
                count->kind = 0;
            } else if (strcmp(count->name, "type") == 0) {
                count->kind = 1;
            } else {
                snprintf(error, error_len,
                         "COUNT(%s) is not supported on nodes (use COUNT(*), "
                         "COUNT(id) or COUNT(type))",
                         count->name);
                return -1;
            }
        }
    } else if (query->source == SQL_SOURCE_EDGES) {
        if (!wildcard) {
            if (!is_edge_column(count->name)) {
                snprintf(error, error_len, "edges has no column '%s'",
                         count->name);
                return -1;
            }
            count->kind = 3;
        }
    } else {
        const HoloTableSchema *schema = &tables->items[query->source].schema;
        if (!wildcard) {
            if (count->kind == 0) {
                snprintf(count->name, sizeof(count->name), "id");
            } else if (count->kind == 1) {
                snprintf(count->name, sizeof(count->name), "type");
            }
            if (holo_table_column_index(schema, count->name) < 0) {
                snprintf(error, error_len, "table '%s' has no column '%s'",
                         schema->name, count->name);
                return -1;
            }
            count->kind = 3;
        }
    }
    if (query->has_group) {
        if (resolve_group_field(query, tables, error, error_len) != 0) return -1;
        if (query->has_order) {
            Field *ord = &query->order_field;
            if (ord->kind != 4) {
                int same = ord->kind == query->group_field.kind;
                if (same && (ord->kind == 2 || ord->kind == 3))
                    same = strcmp(ord->name, query->group_field.name) == 0;
                if (!same) {
                    snprintf(error, error_len,
                             "ORDER BY column must match the GROUP BY column");
                    return -1;
                }
            }
        }
        if (query->field_count == 2) {
            Field *selected = &query->fields[0];
            int same = selected->kind == query->group_field.kind;
            if (same && (selected->kind == 2 || selected->kind == 3))
                same = strcmp(selected->name, query->group_field.name) == 0;
            if (!same) {
                snprintf(error, error_len,
                         "GROUP BY column must match the selected non-aggregate column");
                return -1;
            }
        }
        return 0;
    }
    return 0;
}

static int resolve_query(Query *query, const HoloSqlTables *tables, char *error,
                         size_t error_len) {
    if (query->aggregate && query->joined) {
        snprintf(error, error_len, "aggregation on a JOIN is not supported yet");
        return -1;
    }
    if (resolve_source_query(query, tables, error, error_len) != 0) {
        return -1;
    }
    if (query->aggregate) {
        return resolve_aggregate(query, tables, error, error_len);
    }
    if (query->has_group) {
        snprintf(error, error_len, "GROUP BY requires COUNT(...)");
        return -1;
    }
    return 0;
}

/* ---- JOIN ------------------------------------------------------------- */

static int join_column_side(const Query *query, const Field *field, int *side,
                            const char **column, char *error, size_t error_len) {
    if (field->qualifier[0] != '\0') {
        if (strcmp(field->qualifier, query->main_name) == 0) {
            *side = 0;
        } else if (strcmp(field->qualifier, query->join_name) == 0) {
            *side = 1;
        } else {
            snprintf(error, error_len, "unknown source '%s'", field->qualifier);
            return -1;
        }
        *column = field->name;
        return 0;
    }
    if (field->kind == 0) {
        *side = 0;
        *column = "id";
        return 0;
    }
    if (field->kind == 1) {
        *side = 0;
        *column = "type";
        return 0;
    }
    if (field->kind == 2) {
        *side = 0;
        *column = field->name;
        return 0;
    }
    if (is_edge_column(field->name)) {
        *side = 1;
        *column = field->name;
        return 0;
    }
    snprintf(error, error_len,
             "qualify '%s' with '%s' or '%s' in a JOIN", field->name,
             query->main_name, query->join_name);
    return -1;
}

static int resolve_join_field(const Query *query, Field *field, char *error,
                              size_t error_len) {
    int side = 0;
    const char *column = NULL;
    if (join_column_side(query, field, &side, &column, error, error_len) != 0) {
        return -1;
    }
    field->source = side;
    if (side == 0) {
        if (field->kind == 3) {
            if (strcmp(column, "id") == 0) {
                field->kind = 0;
            } else if (strcmp(column, "type") == 0) {
                field->kind = 1;
            } else {
                snprintf(error, error_len, "nodes has no column '%s'", column);
                return -1;
            }
        }
        return 0;
    }
    if (field->kind == 2 || !is_edge_column(column)) {
        snprintf(error, error_len, "edges has no column '%s'", column);
        return -1;
    }
    field->kind = 3;
    snprintf(field->name, sizeof(field->name), "%s", column);
    return 0;
}

static int resolve_join_cond(const Query *query, Cond *cond, char *error,
                             size_t error_len) {
    if (cond->is_match || cond->is_edge) {
        snprintf(error, error_len,
                 "MATCH and out()/in() are not available in a JOIN");
        return -1;
    }
    Field field;
    memset(&field, 0, sizeof(field));
    field.kind = cond->is_type ? 1 : (cond->is_column ? 3 : 2);
    snprintf(field.name, sizeof(field.name), "%s", cond->name);
    snprintf(field.qualifier, sizeof(field.qualifier), "%s", cond->qualifier);
    int side = 0;
    const char *column = NULL;
    if (join_column_side(query, &field, &side, &column, error, error_len) != 0) {
        return -1;
    }
    cond->source = side;
    if (side == 0) {
        if (cond->is_column) {
            if (strcmp(column, "id") == 0) {
                cond->is_id = 1;
                cond->is_column = 0;
            } else if (strcmp(column, "type") == 0) {
                cond->is_type = 1;
                cond->is_column = 0;
            } else {
                snprintf(error, error_len, "nodes has no column '%s'", column);
                return -1;
            }
        }
        return 0;
    }
    if (!is_edge_column(column)) {
        snprintf(error, error_len, "edges has no column '%s'", column);
        return -1;
    }
    snprintf(cond->name, sizeof(cond->name), "%s", column);
    cond->is_column = 1;
    cond->is_type = 0;
    return 0;
}

static int resolve_join(Query *query, char *error, size_t error_len) {
    if (strcmp(query->main_name, "nodes") != 0 ||
        strcmp(query->join_name, "edges") != 0) {
        snprintf(error, error_len,
                 "supported join: FROM nodes JOIN edges ON nodes.id = edges.src|dst");
        return -1;
    }
    int left_side = 0;
    int right_side = 0;
    const char *left_column = NULL;
    const char *right_column = NULL;
    if (join_column_side(query, &query->join_left, &left_side, &left_column,
                         error, error_len) != 0 ||
        join_column_side(query, &query->join_right, &right_side, &right_column,
                         error, error_len) != 0) {
        return -1;
    }
    if (left_side == right_side) {
        snprintf(error, error_len, "JOIN needs one column from each side");
        return -1;
    }
    const char *node_column = left_side == 0 ? left_column : right_column;
    const char *edge_column = left_side == 1 ? left_column : right_column;
    if (strcmp(node_column, "id") != 0) {
        snprintf(error, error_len,
                 "JOIN on nodes.%s is not supported (join on nodes.id)",
                 node_column);
        return -1;
    }
    if (strcmp(edge_column, "src") != 0 && strcmp(edge_column, "dst") != 0) {
        snprintf(error, error_len,
                 "JOIN on edges.%s is not supported (join on src or dst)",
                 edge_column);
        return -1;
    }
    query->join_via_src = strcmp(edge_column, "src") == 0;
    for (size_t f = 0; f < query->field_count; f++) {
        if (resolve_join_field(query, &query->fields[f], error, error_len) != 0) {
            return -1;
        }
    }
    if (query->has_order &&
        resolve_join_field(query, &query->order_field, error, error_len) != 0) {
        return -1;
    }
    for (size_t c = 0; c < query->cond_count; c++) {
        if (resolve_join_cond(query, &query->conds[c], error, error_len) != 0) {
            return -1;
        }
    }
    return 0;
}

/* Parses and resolves a statement without running it. */
int sql_prepare(const HoloStore *store, const HoloSqlTables *tables,
                   const char *sql, Query *query, char *error,
                   size_t error_len) {
    if (store == NULL || sql == NULL) {
        snprintf(error, error_len, "invalid sql arguments");
        return -1;
    }
    if (sql_parse_query(sql, query, error, error_len) != 0) {
        return -1;
    }
    return resolve_query(query, tables, error, error_len);
}

/* ---- public entry points (thin ABI-compatible wrappers) ------------------ */

HoloSqlCursor *holo_sql_cursor_open(const HoloStore *store,
                                    const HoloSqlTables *tables,
                                    const char *sql, char *error,
                                    size_t error_len) {
    return sql_exec_cursor_open(store, tables, sql, error, error_len);
}

int holo_sql_cursor_next(HoloSqlCursor *cursor, char *out, size_t out_cap,
                         char *error, size_t error_len) {
    return sql_exec_cursor_next(cursor, out, out_cap, error, error_len);
}

size_t holo_sql_cursor_row_count(const HoloSqlCursor *cursor) {
    return sql_exec_cursor_row_count(cursor);
}

void holo_sql_cursor_close(HoloSqlCursor *cursor) {
    sql_exec_cursor_close(cursor);
}

int holo_sql_run_with_tables(const HoloStore *store, const HoloSqlTables *tables,
                             const char *sql, char *out, size_t out_cap,
                             char *error, size_t error_len) {
    return sql_exec_run(store, tables, sql, out, out_cap, error, error_len);
}

int holo_sql_run(const HoloStore *store, const char *sql, char *out,
                 size_t out_cap, char *error, size_t error_len) {
    return holo_sql_run_with_tables(store, NULL, sql, out, out_cap, error,
                                    error_len);
}
