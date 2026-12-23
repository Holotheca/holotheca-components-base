/* SPDX-License-Identifier: Apache-2.0 */
/* holo-sql (F10): byte-oriented lexer and SELECT-only parser. */
#include "sql_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct Cursor {
    const char *text;
    size_t position;
    size_t length;
    char *error;
    size_t error_len;
} Cursor;

static void fail(Cursor *cursor, const char *message) {
    if (cursor->error != NULL && cursor->error_len > 0) {
        snprintf(cursor->error, cursor->error_len, "%s at byte %lu", message,
                 (unsigned long)cursor->position);
    }
}

static void skip_ws(Cursor *cursor) {
    while (cursor->position < cursor->length &&
           isspace((unsigned char)cursor->text[cursor->position])) {
        cursor->position++;
    }
}

static int eat(Cursor *cursor, char wanted) {
    skip_ws(cursor);
    if (cursor->position < cursor->length &&
        cursor->text[cursor->position] == wanted) {
        cursor->position++;
        return 1;
    }
    return 0;
}

static int match_word(Cursor *cursor, const char *word) {
    skip_ws(cursor);
    size_t len = strlen(word);
    if (cursor->position + len > cursor->length) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        if (toupper((unsigned char)cursor->text[cursor->position + i]) !=
            toupper((unsigned char)word[i])) {
            return 0;
        }
    }
    if (cursor->position + len < cursor->length) {
        char next = cursor->text[cursor->position + len];
        if (isalnum((unsigned char)next) || next == '_' ||
            (unsigned char)next >= 0x80) {
            return 0;
        }
    }
    cursor->position += len;
    return 1;
}

static int parse_ident(Cursor *cursor, char *out, size_t out_len) {
    skip_ws(cursor);
    size_t start = cursor->position;
    while (cursor->position < cursor->length) {
        char c = cursor->text[cursor->position];
        /* Bytes >= 0x80 are part of a UTF-8 name (column names are Chinese
         * in the real corpus); the scanner stays byte-oriented on purpose. */
        if (isalnum((unsigned char)c) || c == '_' || (unsigned char)c >= 0x80) {
            cursor->position++;
        } else {
            break;
        }
    }
    size_t len = cursor->position - start;
    if (len == 0 || len >= out_len) {
        fail(cursor, "expected an identifier");
        return -1;
    }
    memcpy(out, cursor->text + start, len);
    out[len] = '\0';
    return 0;
}

static int parse_string(Cursor *cursor, char *out, size_t out_len) {
    skip_ws(cursor);
    if (cursor->position >= cursor->length ||
        cursor->text[cursor->position] != '\'') {
        fail(cursor, "expected a quoted value");
        return -1;
    }
    cursor->position++;
    size_t used = 0;
    while (cursor->position < cursor->length) {
        char c = cursor->text[cursor->position++];
        if (c == '\'') {
            if (cursor->position < cursor->length &&
                cursor->text[cursor->position] == '\'') {
                cursor->position++;
                if (used + 1 >= out_len) {
                    fail(cursor, "value is too long");
                    return -1;
                }
                out[used++] = '\'';
                continue;
            }
            out[used] = '\0';
            return 0;
        }
        if (used + 1 >= out_len) {
            fail(cursor, "value is too long");
            return -1;
        }
        out[used++] = c;
    }
    fail(cursor, "unterminated value");
    return -1;
}

/* A column reference:
ame or source.name. The qualifier is resolved after
 * FROM, so one field list serves simple and joined sources. */
static int parse_column_ref(Cursor *cursor, char *qualifier, char *name,
                            size_t name_len, char *error_unused) {
    (void)error_unused;
    char first[HOLO_SQL_NAME];
    if (parse_ident(cursor, first, sizeof(first)) != 0) {
        return -1;
    }
    if (eat(cursor, '.')) {
        if (parse_ident(cursor, name, name_len) != 0) {
            fail(cursor, "expected a column name after '.'");
            return -1;
        }
        snprintf(qualifier, HOLO_SQL_NAME, "%s", first);
        return 0;
    }
    qualifier[0] = '\0';
    snprintf(name, name_len, "%s", first);
    return 0;
}

static int parse_field(Cursor *cursor, Field *field) {
    skip_ws(cursor);
    field->as_prop = 0;
    field->source = 0;
    field->qualifier[0] = '\0';
    if (match_word(cursor, "count")) {
        if (!eat(cursor, '(')) {
            fail(cursor, "expected '(' after COUNT");
            return -1;
        }
        if (eat(cursor, '*')) {
            field->name[0] = '*';
            field->name[1] = '\0';
        } else if (parse_column_ref(cursor, field->qualifier, field->name,
                                    sizeof(field->name), NULL) != 0) {
            fail(cursor, "expected '*' or a column in COUNT(...)");
            return -1;
        }
        if (!eat(cursor, ')')) {
            fail(cursor, "expected ')' after COUNT(...)");
            return -1;
        }
        field->kind = 4;
        return 0;
    }
    if (match_word(cursor, "id")) {
        field->kind = 0;
        field->name[0] = '\0';
        return 0;
    }
    if (match_word(cursor, "type")) {
        field->kind = 1;
        field->name[0] = '\0';
        return 0;
    }
    if (match_word(cursor, "prop")) {
        if (!eat(cursor, '(')) {
            fail(cursor, "expected '(' after prop");
            return -1;
        }
        if (parse_string(cursor, field->name, sizeof(field->name)) != 0) {
            return -1;
        }
        if (!eat(cursor, ')')) {
            fail(cursor, "expected ')' after the property name");
            return -1;
        }
        field->kind = 2;
        field->as_prop = 1;
        return 0;
    }
    if (parse_column_ref(cursor, field->qualifier, field->name,
                         sizeof(field->name), NULL) != 0) {
        fail(cursor, "expected id, type, prop('name') or a column name");
        return -1;
    }
    field->kind = 3;
    return 0;
}

static int parse_condition(Cursor *cursor, Cond *cond) {
    skip_ws(cursor);
    cond->is_match = 0;
    cond->match_mode = 0;
    cond->match_gap = 0;
    cond->is_edge = 0;
    cond->is_column = 0;
    cond->edge_in = 0;
    cond->source = 0;
    cond->qualifier[0] = '\0';
    cond->label[0] = '\0';
    if (match_word(cursor, "out") || match_word(cursor, "in")) {
        /* match_word for "in" must be checked without consuming "out" first */
        cond->is_edge = 1;
        cond->edge_in = (cursor->text[cursor->position - 2] == 'i') ? 1 : 0;
        if (!eat(cursor, '(')) {
            fail(cursor, "expected '(' after out/in");
            return -1;
        }
        if (parse_string(cursor, cond->label, sizeof(cond->label)) != 0) {
            return -1;
        }
        if (!eat(cursor, ',')) {
            fail(cursor, "expected ',' between label and id");
            return -1;
        }
        if (parse_string(cursor, cond->value, sizeof(cond->value)) != 0) {
            return -1;
        }
        if (!eat(cursor, ')')) {
            fail(cursor, "expected ')' after out/in");
            return -1;
        }
        return 0;
    }
    if (match_word(cursor, "match")) {
        cond->is_match = 1;
        cond->is_type = 0;
        cond->name[0] = '\0';
        if (match_word(cursor, "phrase")) {
            cond->match_mode = 1;
        } else if (match_word(cursor, "near")) {
            cond->match_mode = 2;
        }
        if (!eat(cursor, '(')) {
            fail(cursor, "expected '(' after MATCH");
            return -1;
        }
        int result = parse_string(cursor, cond->value, sizeof(cond->value));
        if (result != 0) {
            return result;
        }
        if (cond->match_mode == 2) {
            if (!eat(cursor, ',')) {
                fail(cursor, "expected ',' and a window size after the NEAR query");
                return -1;
            }
            char number[32];
            if (parse_ident(cursor, number, sizeof(number)) != 0) {
                fail(cursor, "expected a window size in NEAR");
                return -1;
            }
            for (const char *p = number; *p != '\0'; p++) {
                if (!isdigit((unsigned char)*p)) {
                    fail(cursor, "NEAR window must be a positive number");
                    return -1;
                }
            }
            long gap = strtol(number, NULL, 10);
            if (gap <= 0) {
                fail(cursor, "NEAR window must be positive");
                return -1;
            }
            cond->match_gap = (size_t)gap;
        }
        if (!eat(cursor, ')')) {
            fail(cursor, "expected ')' after the MATCH query");
            return -1;
        }
        return 0;
    }
    if (match_word(cursor, "type")) {
        cond->is_type = 1;
        cond->name[0] = '\0';
    } else if (match_word(cursor, "prop")) {
        cond->is_type = 0;
        if (!eat(cursor, '(')) {
            fail(cursor, "expected '(' after prop");
            return -1;
        }
        if (parse_string(cursor, cond->name, sizeof(cond->name)) != 0) {
            return -1;
        }
        if (!eat(cursor, ')')) {
            fail(cursor, "expected ')' after the property name");
            return -1;
        }
    } else {
        /* Column reference; resolved against the source after FROM. */
        if (parse_column_ref(cursor, cond->qualifier, cond->name,
                             sizeof(cond->name), NULL) != 0) {
            fail(cursor, "expected type, prop('name') or a column name in WHERE");
            return -1;
        }
        cond->is_type = 0;
        cond->is_column = 1;
    }
    if (!eat(cursor, '=')) {
        fail(cursor, "expected '=' in a condition");
        return -1;
    }
    return parse_string(cursor, cond->value, sizeof(cond->value));
}

int sql_parse_query(const char *sql, Query *query, char *error,
                       size_t error_len) {
    Cursor cursor = {sql, 0, strlen(sql), error, error_len};
    query->field_count = 0;
    query->cond_count = 0;
    query->limit = -1;
    query->offset = -1;
    query->explain = 0;
    query->has_order = 0;
    query->order_desc = 0;
    query->source = SQL_SOURCE_NODES;
    query->table_name[0] = '\0';
    query->main_name[0] = '\0';
    query->joined = 0;
    query->join_name[0] = '\0';
    query->aggregate = 0;
    query->has_group = 0;

    query->explain = match_word(&cursor, "EXPLAIN");
    if (!match_word(&cursor, "SELECT")) {
        fail(&cursor, "only SELECT is supported");
        return -1;
    }
    while (1) {
        if (query->field_count >= HOLO_SQL_MAX_FIELDS) {
            fail(&cursor, "too many selected fields");
            return -1;
        }
        if (parse_field(&cursor, &query->fields[query->field_count]) != 0) {
            return -1;
        }
        query->field_count++;
        if (!eat(&cursor, ',')) {
            break;
        }
    }
    if (!match_word(&cursor, "FROM")) {
        fail(&cursor, "expected FROM");
        return -1;
    }
    if (query->field_count == 1 && query->fields[0].kind == 4) {
        query->aggregate = 1;
    }
    char table[HOLO_SQL_NAME];
    if (parse_ident(&cursor, table, sizeof(table)) != 0) {
        fail(&cursor, "expected a table name after FROM");
        return -1;
    }
    memcpy(query->main_name, table, sizeof(table));
    if (strcmp(table, "nodes") == 0) {
        query->source = SQL_SOURCE_NODES;
    } else if (strcmp(table, "edges") == 0) {
        query->source = SQL_SOURCE_EDGES;
    } else {
        query->source = SQL_SOURCE_UNRESOLVED; /* resolved after parsing */
        memcpy(query->table_name, table, sizeof(table));
    }
    if (match_word(&cursor, "JOIN")) {
        char joined_table[HOLO_SQL_NAME];
        if (parse_ident(&cursor, joined_table, sizeof(joined_table)) != 0) {
            fail(&cursor, "expected a table name after JOIN");
            return -1;
        }
        if (!match_word(&cursor, "ON")) {
            fail(&cursor, "expected ON after JOIN <table>");
            return -1;
        }
        if (parse_field(&cursor, &query->join_left) != 0) {
            return -1;
        }
        if (!eat(&cursor, '=')) {
            fail(&cursor, "expected '=' in the JOIN condition");
            return -1;
        }
        if (parse_field(&cursor, &query->join_right) != 0) {
            return -1;
        }
        query->joined = 1;
        memcpy(query->join_name, joined_table, sizeof(table));
    }
    if (match_word(&cursor, "WHERE")) {
        while (1) {
            if (query->cond_count >= HOLO_SQL_MAX_CONDS) {
                fail(&cursor, "too many conditions");
                return -1;
            }
            if (parse_condition(&cursor, &query->conds[query->cond_count]) != 0) {
                return -1;
            }
            query->cond_count++;
            if (!match_word(&cursor, "AND")) {
                break;
            }
        }
    }
    if (match_word(&cursor, "GROUP")) {
        if (!match_word(&cursor, "BY")) {
            fail(&cursor, "expected BY after GROUP");
            return -1;
        }
        if (parse_field(&cursor, &query->group_field) != 0) {
            return -1;
        }
        query->has_group = 1;
        if (query->field_count == 2 && query->fields[1].kind == 4 &&
            query->fields[0].kind != 4) {
            query->aggregate = 1;
        }
    }
    if (match_word(&cursor, "HAVING")) {
        if (!query->aggregate) {
            fail(&cursor, "HAVING requires COUNT(*)");
            return -1;
        }
        if (!match_word(&cursor, "COUNT") || !eat(&cursor, '(')) {
            fail(&cursor, "HAVING only supports COUNT comparison");
            return -1;
        }
        if (!eat(&cursor, '*')) {
            char having_col[64];
            if (parse_ident(&cursor, having_col, sizeof(having_col)) != 0) {
                return -1;
            }
        }
        if (!eat(&cursor, ')')) {
            fail(&cursor, "HAVING only supports COUNT(*) or COUNT(column) comparison");
            return -1;
        }
        int neg_between = 0, is_between = 0;
        if (match_word(&cursor, "NOT")) {
            if (!match_word(&cursor, "BETWEEN")) {
                fail(&cursor, "expected BETWEEN after HAVING COUNT(...) NOT");
                return -1;
            }
            neg_between = 1;
            is_between = 1;
        } else if (match_word(&cursor, "BETWEEN")) {
            is_between = 1;
        }
        if (is_between) {
            char low[32], high[32];
            if (parse_ident(&cursor, low, sizeof(low)) != 0 ||
                !match_word(&cursor, "AND") ||
                parse_ident(&cursor, high, sizeof(high)) != 0) {
                fail(&cursor, "HAVING COUNT(...) BETWEEN needs two non-negative numbers");
                return -1;
            }
            for (const char *p = low; *p != '\0'; p++)
                if (!isdigit((unsigned char)*p)) {
                    fail(&cursor, "HAVING COUNT(...) BETWEEN needs non-negative numbers");
                    return -1;
                }
            for (const char *p = high; *p != '\0'; p++)
                if (!isdigit((unsigned char)*p)) {
                    fail(&cursor, "HAVING COUNT(...) BETWEEN needs non-negative numbers");
                    return -1;
                }
            query->has_having = 1;
            query->having_op = neg_between ? 7 : 6;
            query->having_count = strtoll(low, NULL, 10);
            query->having_count2 = strtoll(high, NULL, 10);
        } else {
        int op = -1;
        if (match_word(&cursor, ">=")) op = 1;
        else if (match_word(&cursor, "<=")) op = 3;
        else if (match_word(&cursor, "!=") || match_word(&cursor, "<>")) op = 5;
        else if (eat(&cursor, '>')) op = 0;
        else if (eat(&cursor, '<')) op = 2;
        else if (eat(&cursor, '=')) op = 4;
        if (op < 0) {
            fail(&cursor, "expected comparison operator in HAVING");
            return -1;
        }
        char number[32];
        if (parse_ident(&cursor, number, sizeof(number)) != 0) {
            return -1;
        }
        for (const char *p = number; *p != '\0'; p++) {
            if (!isdigit((unsigned char)*p)) {
                fail(&cursor, "HAVING COUNT(*) requires a non-negative number");
                return -1;
            }
        }
        query->has_having = 1;
        query->having_op = op;
        query->having_count = strtoll(number, NULL, 10);
        }
    }
    if (match_word(&cursor, "ORDER")) {
        if (!match_word(&cursor, "BY")) {
            fail(&cursor, "expected BY after ORDER");
            return -1;
        }
        if (parse_field(&cursor, &query->order_field) != 0) {
            return -1;
        }
        query->has_order = 1;
        if (match_word(&cursor, "DESC")) {
            query->order_desc = 1;
        } else {
            (void)match_word(&cursor, "ASC");
        }
    }
    if (match_word(&cursor, "LIMIT")) {
        char number[32];
        if (parse_ident(&cursor, number, sizeof(number)) != 0) {
            return -1;
        }
        for (const char *p = number; *p != '\0'; p++) {
            if (!isdigit((unsigned char)*p)) {
                fail(&cursor, "LIMIT must be a non-negative number");
                return -1;
            }
        }
        query->limit = strtol(number, NULL, 10);
        if (query->limit < 0) {
            fail(&cursor, "LIMIT must be non-negative");
            return -1;
        }
    }
    if (match_word(&cursor, "OFFSET")) {
        char number[32];
        if (parse_ident(&cursor, number, sizeof(number)) != 0) {
            return -1;
        }
        for (const char *p = number; *p != '\0'; p++) {
            if (!isdigit((unsigned char)*p)) {
                fail(&cursor, "OFFSET must be a non-negative number");
                return -1;
            }
        }
        query->offset = strtol(number, NULL, 10);
        if (query->offset < 0) {
            fail(&cursor, "OFFSET must be non-negative");
            return -1;
        }
    }
    skip_ws(&cursor);
    if (eat(&cursor, ';')) {
        skip_ws(&cursor);
    }
    if (cursor.position != cursor.length) {
        fail(&cursor, "unexpected trailing input");
        return -1;
    }
    return 0;
}
