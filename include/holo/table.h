#ifndef HOLO_TABLE_H
#define HOLO_TABLE_H

/*
 * holo-table: row offsets for a delimited text table (ADR-0015 table facet).
 *
 * A table is a single immutable byte blob (CSV/TSV) plus this derived index.
 * Rows are NOT nodes: they are addressed by number, and only a row that needs
 * independent identity is promoted to a node (ADR-0015 §"表").
 *
 * The index is derived and rebuildable: open scans the table once, then row
 * access is O(1) and does not touch the file again.
 *
 * Scope: LF / CRLF line endings, optional RFC 4180 double-quote escaping
 * (quoted fields may contain the delimiter and newlines). No type conversion.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct HoloTable HoloTable;

/*
 * Scans `path` and builds the row index. Returns NULL on failure and writes
 * `error`. The file is read once; the table keeps the bytes for row reads.
 */
HoloTable *holo_table_open(const char *path, char *error, size_t error_len);

void holo_table_free(HoloTable *table);

/* Number of rows (a trailing newline does not create an extra row). */
size_t holo_table_rows(const HoloTable *table);

/*
 * Row `index` (0-based). Writes the raw row bytes (without the line ending)
 * into a malloc'd buffer. Out-of-range is an error, never an empty row.
 */
int holo_table_row(const HoloTable *table, size_t index, uint8_t **data,
                   size_t *len, char *error, size_t error_len);

/* Raw pointer into the table for zero-copy reads; length excludes the EOL. */
int holo_table_row_view(const HoloTable *table, size_t index,
                        const uint8_t **data, size_t *len);

/*
 * Schema facets of a table, read from `payload/table.json` (ADR-0017 D5:
 * table.json is the only truth about columns; nodes do not copy it).
 *
 * The first CSV row is the header and is never returned as data: rows are
 * addressed 0-based here, and SQL starts at row 1.
 */
#define HOLO_TABLE_MAX_COLUMNS 16
#define HOLO_TABLE_NAME_MAX 64
#define HOLO_TABLE_FILE_MAX 256

typedef struct HoloTableColumn {
    char name[HOLO_TABLE_NAME_MAX];
    int is_integer; /* "type":"integer"; everything else is text */
} HoloTableColumn;

typedef struct HoloTableSchema {
    char name[HOLO_TABLE_NAME_MAX];
    char file[HOLO_TABLE_FILE_MAX]; /* table.json "file"; may be empty */
    char delimiter;
    size_t column_count;
    HoloTableColumn columns[HOLO_TABLE_MAX_COLUMNS];
} HoloTableSchema;

/* Reads the schema from a table.json path. Returns 0 on success. */
int holo_table_schema_read(const char *table_json_path, HoloTableSchema *out,
                           char *error, size_t error_len);

/* Column index by exact name; -1 when absent. */
int holo_table_column_index(const HoloTableSchema *schema, const char *name);

/* Fields actually present in `row`; -1 when the row is malformed. */
int holo_table_field_count(const HoloTableSchema *schema, const char *row,
                           size_t len);

/*
 * Copies field `index` of `row` into `out`, unquoted (RFC 4180 `""` becomes
 * `"`) and NUL-terminated. Returns 0 on success, -1 when the field is absent,
 * the row is malformed, or `out` is too small.
 */
int holo_table_field(const HoloTableSchema *schema, const char *row, size_t len,
                     size_t index, char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_TABLE_H */
