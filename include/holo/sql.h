#ifndef HOLO_SQL_H
#define HOLO_SQL_H

/*
 * holo-sql: the SQL subset over a holo-store (ADR-0015 §3).
 *
 * Grammar (case-insensitive keywords, single-quoted string literals):
 *
 *   [EXPLAIN] SELECT <field>[, <field>...]
 *   FROM nodes [JOIN edges ON nodes.id = edges.src|dst] | edges | <table>
 *   [WHERE <cond> [AND <cond>...]]
 *   [GROUP BY <field>]
 *   [ORDER BY <field> [ASC|DESC]]
 *   [LIMIT <n>] [OFFSET <m>]
 *
 *   field := [source.]id | [source.]type | prop('name') | [source.]column
 *          | COUNT(* | <field>)
 *
 * Aggregates: the selected list must be exactly one COUNT(...), optionally
 * with GROUP BY one field. Results are `{"count":N}` or
 * `{"<group>":<value>,"count":N}`; integer group keys print as numbers, NULL
 * group keys are skipped. LIMIT/OFFSET apply to groups. Not supported yet
 * (rejected with a message, not ignored): ORDER BY alongside COUNT, and
 * aggregation over a JOIN.
 *
 * The one supported join is `FROM nodes JOIN edges ON nodes.id = edges.src`
 * (or `edges.dst`), driven by the edge index: for each matching node the
 * traversal returns only that node's edges, so the result is never a
 * cartesian product. The outer node collection is always scanned; predicates
 * on the node side filter that scan, and edge-side predicates filter the
 * probed adjacency. In a join, columns must be qualified (`nodes.id`,
 * `edges.dst`) or be an unambiguous edge column (src/label/dst); `prop('x')`
 * and `id`/`type` refer to the node side. EXPLAIN reports the join order and
 * the index it uses; its outer `access` is therefore `full_scan`, and the
 * `join.access` field reports the inner `edge_index`.
 *
 *   field := id | type | prop('name') | <column>
 *   cond  := prop('name') = 'value' | type = 'value' | <column> = 'value'
 *          | MATCH('query') | MATCH PHRASE('query') | MATCH NEAR('query', k)
 *          | out('label','id') | in('label','id')
 *
 * MATCH is a token AND. MATCH PHRASE requires the tokens to be consecutive
 * and in order (中國 matches 中國, never 國中). MATCH NEAR(k) requires them to
 * fit inside a window of k token positions in any order. Both are answered
 * from the per-posting position recorded by the text index; the matcher also
 * computes an idf*tf score per document, exposed through
 * holo_store_match_phrase.
 *
 * `FROM nodes` reads the store's node collection. `FROM <table>` reads a
 * delimited table whose schema comes from the unit's payload/table.json (D5:
 * table.json is the only truth about columns). For a table source, `prop('x')`,
 * `type`, `id` and a bare identifier all name a column; `id`/`type` on a table
 * only work when it really has such a column. Column names may be UTF-8.
 *
 * Read-only by construction: there is no INSERT/UPDATE/DELETE and a statement
 * must start with SELECT. Results are a JSON array of objects; each selected
 * field becomes "id", "type", "prop:<name>" or the column name. Integer props
 * and integer columns are emitted as JSON numbers, strings as JSON strings
 * (control characters escaped), and absent values as null.
 *
 * EXPLAIN reports the access path the executor will actually take
 * (full_scan | index | text_index | edge_index), the table it reads, and
 * `materialized` (true when ORDER BY forces a sorted buffer before the first
 * row can be emitted). LIMIT/OFFSET are applied at the cursor, not by
 * truncating a materialized result.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>

#include "holo/store.h"

#ifdef __cplusplus
extern "C" {
#endif



/*
 * Runs `sql` against `store`. Writes a JSON array into `out` (NUL-terminated);
 * returns 0 on success. On failure writes a message with a byte offset into
 * `error`.
 */
int holo_sql_run(const HoloStore *store, const char *sql, char *out,
                 size_t out_cap, char *error, size_t error_len);

/*
 * Table catalog for `FROM <table>`.
 *
 * Built from the store's `type == "table"` nodes: each node's `unit` prop names
 * a directory under `units_dir`, and that unit's payload/table.json supplies
 * the schema. Table nodes without a `unit` prop are skipped (a store may carry
 * tables whose body lives elsewhere). Two tables with the same name is an
 * error, not a silent winner.
 */
typedef struct HoloSqlTables HoloSqlTables;

HoloSqlTables *holo_sql_tables_open(const HoloStore *store, const char *units_dir,
                                    char *error, size_t error_len);
void holo_sql_tables_free(HoloSqlTables *tables);

/* Same as holo_sql_run, but `FROM <table>` resolves through `tables`. */
int holo_sql_run_with_tables(const HoloStore *store, const HoloSqlTables *tables,
                             const char *sql, char *out, size_t out_cap,
                             char *error, size_t error_len);

/*
 * A cursor over one statement: rows come out one JSON object at a time, so a
 * caller can stream (JSON Lines) without an output buffer sized for the whole
 * result. EXPLAIN statements are not cursors; ask holo_sql_run for those.
 */
typedef struct HoloSqlCursor HoloSqlCursor;

HoloSqlCursor *holo_sql_cursor_open(const HoloStore *store,
                                    const HoloSqlTables *tables,
                                    const char *sql, char *error,
                                    size_t error_len);

/* 1 = one object written into `out`, 0 = end, -1 = error. */
int holo_sql_cursor_next(HoloSqlCursor *cursor, char *out, size_t out_cap,
                         char *error, size_t error_len);

/* Number of matched rows (before LIMIT/OFFSET). */
size_t holo_sql_cursor_row_count(const HoloSqlCursor *cursor);
void holo_sql_cursor_close(HoloSqlCursor *cursor);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_SQL_H */
