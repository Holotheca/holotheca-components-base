/* SPDX-License-Identifier: Apache-2.0 */
/* holo-table: row offsets for a delimited text table (ADR-0015). */
#include "holo/table.h"
#include "holo/io.h"
#include "holo/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct HoloTable {
    uint8_t *bytes;
    size_t size;
    size_t *offsets; /* start of each row, in bytes */
    size_t *lengths; /* row length without the line ending */
    size_t rows;
    size_t capacity;
};

static int push_row(HoloTable *table, size_t start, size_t length) {
    if (table->rows == table->capacity) {
        size_t next = table->capacity == 0 ? 1024 : table->capacity * 2;
        size_t *offsets = (size_t *)realloc(table->offsets, next * sizeof(size_t));
        if (offsets == NULL) {
            return -1;
        }
        table->offsets = offsets;
        size_t *lengths = (size_t *)realloc(table->lengths, next * sizeof(size_t));
        if (lengths == NULL) {
            return -1;
        }
        table->lengths = lengths;
        table->capacity = next;
    }
    table->offsets[table->rows] = start;
    table->lengths[table->rows] = length;
    table->rows++;
    return 0;
}

/*
 * Splits on LF, but a LF inside a double-quoted field does not end the row
 * (RFC 4180). A doubled quote inside a quoted field is an escaped quote.
 */
static int build_index(HoloTable *table, char *error, size_t error_len) {
    size_t row_start = 0;
    if (table->size >= 3 && table->bytes[0] == 0xEF && table->bytes[1] == 0xBB &&
        table->bytes[2] == 0xBF) {
        row_start = 3; /* skip the UTF-8 BOM */
    }
    int in_quotes = 0;
    for (size_t i = 0; i < table->size; i++) {
        uint8_t c = table->bytes[i];
        if (c == '"') {
            if (in_quotes && i + 1 < table->size && table->bytes[i + 1] == '"') {
                i++; /* escaped quote */
            } else {
                in_quotes = !in_quotes;
            }
            continue;
        }
        if (c == '\n' && !in_quotes) {
            size_t end = i;
            if (end > row_start && table->bytes[end - 1] == '\r') {
                end--;
            }
            if (push_row(table, row_start, end - row_start) != 0) {
                snprintf(error, error_len, "out of memory");
                return -1;
            }
            row_start = i + 1;
        }
    }
    if (in_quotes) {
        snprintf(error, error_len, "unterminated quoted field");
        return -1;
    }
    if (row_start < table->size) {
        size_t end = table->size;
        if (end > row_start && table->bytes[end - 1] == '\r') {
            end--;
        }
        if (push_row(table, row_start, end - row_start) != 0) {
            snprintf(error, error_len, "out of memory");
            return -1;
        }
    }
    return 0;
}

HoloTable *holo_table_open(const char *path, char *error, size_t error_len) {
    if (path == NULL) {
        snprintf(error, error_len, "invalid table path");
        return NULL;
    }
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot open %s", path);
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        snprintf(error, error_len, "cannot seek %s", path);
        return NULL;
    }
    long size = ftell(file);
    if (size < 0) {
        fclose(file);
        snprintf(error, error_len, "cannot size %s", path);
        return NULL;
    }
    rewind(file);
    HoloTable *table = (HoloTable *)calloc(1, sizeof(HoloTable));
    if (table == NULL) {
        fclose(file);
        snprintf(error, error_len, "out of memory");
        return NULL;
    }
    table->bytes = (uint8_t *)malloc((size_t)size == 0 ? 1 : (size_t)size);
    if (table->bytes == NULL) {
        fclose(file);
        free(table);
        snprintf(error, error_len, "out of memory");
        return NULL;
    }
    if (size > 0 && fread(table->bytes, 1, (size_t)size, file) != (size_t)size) {
        fclose(file);
        free(table->bytes);
        free(table);
        snprintf(error, error_len, "cannot read %s", path);
        return NULL;
    }
    fclose(file);
    table->size = (size_t)size;
    if (build_index(table, error, error_len) != 0) {
        holo_table_free(table);
        return NULL;
    }
    return table;
}

void holo_table_free(HoloTable *table) {
    if (table == NULL) {
        return;
    }
    free(table->bytes);
    free(table->offsets);
    free(table->lengths);
    free(table);
}

size_t holo_table_rows(const HoloTable *table) {
    return table == NULL ? 0 : table->rows;
}

int holo_table_row_view(const HoloTable *table, size_t index,
                        const uint8_t **data, size_t *len) {
    if (table == NULL || data == NULL || len == NULL || index >= table->rows) {
        return -1;
    }
    *data = table->bytes + table->offsets[index];
    *len = table->lengths[index];
    return 0;
}

int holo_table_row(const HoloTable *table, size_t index, uint8_t **data,
                   size_t *len, char *error, size_t error_len) {
    const uint8_t *view = NULL;
    size_t view_len = 0;
    if (holo_table_row_view(table, index, &view, &view_len) != 0) {
        snprintf(error, error_len, "row %lu is out of range",
                 (unsigned long)index);
        return -1;
    }
    uint8_t *copy = (uint8_t *)malloc(view_len == 0 ? 1 : view_len);
    if (copy == NULL) {
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    if (view_len > 0) {
        memcpy(copy, view, view_len);
    }
    *data = copy;
    *len = view_len;
    return 0;
}

/* ---- schema: table.json is the only truth about columns (D5) ----------- */

static char *read_text_file(const char *path, size_t *out_len, char *error,
                            size_t error_len) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot open %s", path);
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        snprintf(error, error_len, "cannot seek %s", path);
        return NULL;
    }
    long size = ftell(file);
    if (size < 0) {
        fclose(file);
        snprintf(error, error_len, "cannot size %s", path);
        return NULL;
    }
    rewind(file);
    char *text = (char *)malloc((size_t)size + 1);
    if (text == NULL) {
        fclose(file);
        snprintf(error, error_len, "out of memory");
        return NULL;
    }
    if (size > 0 && fread(text, 1, (size_t)size, file) != (size_t)size) {
        fclose(file);
        free(text);
        snprintf(error, error_len, "cannot read %s", path);
        return NULL;
    }
    fclose(file);
    text[size] = '\0';
    if (out_len != NULL) {
        *out_len = (size_t)size;
    }
    return text;
}

static int copy_name(char *out, size_t out_len, const char *name) {
    size_t len = strlen(name);
    if (len == 0 || len >= out_len) {
        return -1;
    }
    memcpy(out, name, len + 1);
    return 0;
}

int holo_table_schema_read(const char *table_json_path, HoloTableSchema *out,
                           char *error, size_t error_len) {
    if (table_json_path == NULL || out == NULL) {
        snprintf(error, error_len, "invalid schema arguments");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->delimiter = ',';
    size_t length = 0;
    char read_error[256];
    char *text = read_text_file(table_json_path, &length, read_error,
                                sizeof(read_error));
    if (text == NULL) {
        snprintf(error, error_len, "cannot read %s", table_json_path);
        return -1;
    }
    char json_error[256];
    HoloJson *document =
        holo_json_parse(text, length, json_error, sizeof(json_error));
    free(text);
    if (document == NULL) {
        snprintf(error, error_len, "table.json is not valid JSON");
        return -1;
    }
    const HoloJsonValue *root = holo_json_root(document);
    int rc = -1;
    if (holo_json_type(root) != HOLO_JSON_OBJECT) {
        snprintf(error, error_len, "table.json is not an object");
        goto done;
    }
    const char *name = holo_json_get_string(holo_json_get(root, "name"), NULL);
    if (name == NULL || copy_name(out->name, sizeof(out->name), name) != 0) {
        snprintf(error, error_len, "table.json needs a name of at most %d bytes",
                 HOLO_TABLE_NAME_MAX - 1);
        goto done;
    }
    {
        const HoloJsonValue *file_value = holo_json_get(root, "file");
        if (file_value != NULL) {
            const char *file = holo_json_get_string(file_value, NULL);
            if (file == NULL ||
                copy_name(out->file, sizeof(out->file), file) != 0) {
                snprintf(error, error_len,
                         "table.json \"file\" must be a short non-empty string");
                goto done;
            }
        }
    }
    {
        const HoloJsonValue *delimiter = holo_json_get(root, "delimiter");
        if (delimiter != NULL) {
            const char *text_value = holo_json_get_string(delimiter, NULL);
            if (text_value == NULL || text_value[0] == '\0' ||
                text_value[1] != '\0') {
                snprintf(error, error_len,
                         "table.json \"delimiter\" must be one byte");
                goto done;
            }
            out->delimiter = text_value[0];
        }
    }
    {
        const HoloJsonValue *columns = holo_json_get(root, "columns");
        if (columns == NULL || holo_json_type(columns) != HOLO_JSON_ARRAY) {
            snprintf(error, error_len, "table.json has no columns array");
            goto done;
        }
        size_t count = holo_json_size(columns);
        if (count == 0) {
            snprintf(error, error_len, "table.json has an empty columns array");
            goto done;
        }
        if (count > HOLO_TABLE_MAX_COLUMNS) {
            snprintf(error, error_len, "table.json has more than %d columns",
                     HOLO_TABLE_MAX_COLUMNS);
            goto done;
        }
        for (size_t c = 0; c < count; c++) {
            const HoloJsonValue *column = holo_json_at(columns, c);
            if (holo_json_type(column) != HOLO_JSON_OBJECT) {
                snprintf(error, error_len, "column %lu is not an object",
                         (unsigned long)c);
                goto done;
            }
            const char *column_name =
                holo_json_get_string(holo_json_get(column, "name"), NULL);
            if (column_name == NULL ||
                copy_name(out->columns[c].name, HOLO_TABLE_NAME_MAX,
                          column_name) != 0) {
                snprintf(error, error_len, "column %lu has no usable name",
                         (unsigned long)c);
                goto done;
            }
            const char *type =
                holo_json_get_string(holo_json_get(column, "type"), NULL);
            out->columns[c].is_integer =
                type != NULL && strcmp(type, "integer") == 0;
            for (size_t p = 0; p < c; p++) {
                if (strcmp(out->columns[p].name, out->columns[c].name) == 0) {
                    snprintf(error, error_len, "duplicate column '%s'",
                             out->columns[c].name);
                    goto done;
                }
            }
        }
        out->column_count = count;
    }
    rc = 0;
done:
    holo_json_free(document);
    return rc;
}

int holo_table_column_index(const HoloTableSchema *schema, const char *name) {
    if (schema == NULL || name == NULL) {
        return -1;
    }
    for (size_t c = 0; c < schema->column_count; c++) {
        if (strcmp(schema->columns[c].name, name) == 0) {
            return (int)c;
        }
    }
    return -1;
}

static char field_delimiter(const HoloTableSchema *schema) {
    return schema != NULL && schema->delimiter != '\0' ? schema->delimiter : ',';
}

/*
 * Locates field `index` in a raw row. A quoted field keeps RFC 4180 semantics:
 * the content may contain the delimiter and newlines, `""` is an escaped quote.
 */
static int locate_field(const char *row, size_t len, char delimiter,
                        size_t index, size_t *content_start,
                        size_t *content_end, int *quoted) {
    size_t field = 0;
    size_t i = 0;
    while (1) {
        int is_quoted = 0;
        size_t start = i;
        size_t end = i;
        if (i < len && row[i] == '"') {
            is_quoted = 1;
            start = i + 1;
            size_t j = start;
            while (j < len) {
                if (row[j] == '"') {
                    if (j + 1 < len && row[j + 1] == '"') {
                        j += 2;
                        continue;
                    }
                    break;
                }
                j++;
            }
            if (j >= len) {
                return -1; /* unterminated quoted field */
            }
            end = j;
            j++;
            while (j < len && row[j] != delimiter) {
                j++;
            }
            i = j;
        } else {
            while (i < len && row[i] != delimiter) {
                i++;
            }
            end = i;
        }
        if (field == index) {
            *content_start = start;
            *content_end = end;
            *quoted = is_quoted;
            return 0;
        }
        if (i >= len) {
            return -1;
        }
        i++; /* skip the delimiter */
        field++;
    }
}

int holo_table_field_count(const HoloTableSchema *schema, const char *row,
                           size_t len) {
    if (row == NULL) {
        return -1;
    }
    char delimiter = field_delimiter(schema);
    int count = 1;
    int in_quotes = 0;
    for (size_t i = 0; i < len; i++) {
        char c = row[i];
        if (c == '"') {
            if (in_quotes && i + 1 < len && row[i + 1] == '"') {
                i++;
            } else {
                in_quotes = !in_quotes;
            }
            continue;
        }
        if (c == delimiter && !in_quotes) {
            count++;
        }
    }
    return in_quotes ? -1 : count;
}

int holo_table_field(const HoloTableSchema *schema, const char *row, size_t len,
                     size_t index, char *out, size_t out_cap) {
    if (row == NULL || out == NULL || out_cap == 0) {
        return -1;
    }
    size_t start = 0;
    size_t end = 0;
    int quoted = 0;
    if (locate_field(row, len, field_delimiter(schema), index, &start, &end,
                     &quoted) != 0) {
        return -1;
    }
    size_t used = 0;
    for (size_t i = start; i < end; i++) {
        char c = row[i];
        if (quoted && c == '"' && i + 1 < end && row[i + 1] == '"') {
            i++;
        }
        if (used + 1 >= out_cap) {
            return -1;
        }
        out[used++] = c;
    }
    out[used] = '\0';
    return 0;
}
