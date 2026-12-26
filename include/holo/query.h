#ifndef HOLO_QUERY_H
#define HOLO_QUERY_H

/*
 * holo-query: unified read-only relational query interface.
 *
 * A catalog is an explicit set of local data sources opened by the caller.
 * Queries are single read-only SELECT statements (optionally with EXPLAIN).
 * Statements that modify data, attach databases or read files from inside SQL
 * are rejected by the parser; there is no SQL-level file or network access.
 *
 *   [EXPLAIN] SELECT [DISTINCT] <item>[, ...]
 *   FROM <source-table> [[AS] alias] [[INNER] JOIN ... ON <expr>]...
 *   [WHERE <expr>] [GROUP BY <expr>[, ...]] [HAVING <expr>]
 *   [ORDER BY <expr> [ASC|DESC][, ...]]
 *   [LIMIT n] [OFFSET m]
 *
 * Added in the native analytics work; additive C API, unrelated to the plugin
 * ABI (plugins keep ABI 4). Results are JSON arrays (holo_query_run) or one
 * JSON object per holo_query_next call.
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct HoloQueryCatalog HoloQueryCatalog;
typedef struct HoloQueryCursor HoloQueryCursor;

/* Typed read-only row batches shared by optional consumers (for example the
 * DuckDB prototype).  Byte pointers are borrowed and remain valid only until
 * the next holo_query_next_batch / holo_query_next call or cursor close;
 * consumers copy what they need before calling again. */
typedef struct HoloQueryValue {
    int type;               /* 0 null, 1 integer, 2 real, 3 text, 4 blob */
    long long integer;
    double real;
    const unsigned char *bytes;
    size_t len;
} HoloQueryValue;

typedef struct HoloQueryBatch {
    size_t row_count;
    size_t column_count;
    HoloQueryValue *values;       /* row-major row_count * column_count */
    const char *const *column_names;
    void *owner;
} HoloQueryBatch;

/* Creates an empty catalog. Never reads a data source implicitly. */
HoloQueryCatalog *holo_query_catalog_new(void);
void holo_query_catalog_free(HoloQueryCatalog *catalog);

/*
 * Adds one Holobundle file (read-only). When `alias` is NULL or empty, its
 * tables are exposed by bare table name. With an alias they are exposed as
 * "<alias>.<table>" and, when unambiguous, also by bare table name.
 * Returns 0 on success, -1 with `error` on failure.
 */
int holo_query_catalog_add_bundle(HoloQueryCatalog *catalog, const char *alias,
                                  const char *path, char *error,
                                  size_t error_len);

/*
 * Adds a delimited text file (CSV/TSV). `has_header` reads the first row as
 * column names; otherwise columns are named c1..cN. All values are TEXT.
 * `delimiter` 0 selects comma for .csv/.tsv detection ('.tsv' -> TAB).
 */
int holo_query_catalog_add_csv(HoloQueryCatalog *catalog, const char *alias,
                               const char *table_name, const char *path,
                               char delimiter, int has_header, char *error,
                               size_t error_len);
/* Adds a read-only JSON source (whole-file array/object, .jsonl/.ndjson lines).
 * Objects become rows; the column set is the union of keys; nested arrays or
 * objects are rejected.  Strings are TEXT, integers/booleans INTEGER, null is
 * NULL; all rows are loaded into memory for this prototype. */
int holo_query_catalog_add_json(HoloQueryCatalog *catalog, const char *alias,
                                const char *table_name, const char *path,
                                char *error, size_t error_len);

/*
 * Adds a Store directory (nodes.jsonl + edges.jsonl) as two read-only tables:
 * `nodes` (id, type, plus the union of string/integer/real props keys) and `edges`
 * (src, label, dst).  Property columns are discovered by scanning nodes at
 * add time; a key with any string value is TEXT, otherwise any real value
 * makes it REAL (mixed with integers), and integer-only keys are INTEGER.
 * Values of other JSON types are NULL. Edge props are exposed after the base
 * src/label/dst columns using the same rules; edge props are not indexed.
 * Row reads go through HoloStore's pinned/lazy snapshot.  Intended as a
 * unified-source prototype (no evidence/index pushdown yet).
 */
int holo_query_catalog_add_store(HoloQueryCatalog *catalog, const char *alias,
                                 const char *dir, char *error, size_t error_len);

/* Optional virtual read-only table injected by an external driver (for
 * example the ZIM prototype).  Column names/types are copied by the catalog.
 * `next` is called sequentially for rows 0..row_count-1 and fills
 * `row[0..column_count-1]`; TEXT/BLOB byte pointers may be borrowed until the
 * next call.  `close` (optional) releases `impl` when the table is destroyed. */
typedef struct HoloQueryVirtualColumn {
    const char *name;
    const char *declared_type;
    int not_null;
    int primary_key;
} HoloQueryVirtualColumn;

/* Optional row-level evidence supplied by an evidence-capable driver after
 * each `next` call.  String pointers may point into driver-owned storage and
 * must remain valid until the next call or close.  The engine copies them and
 * computes row_sha256 from the canonical serialized virtual-row values. */
typedef struct HoloQueryVirtualEvidence {
    const char *format;             /* e.g. "holo.zim.entry.v1" */
    const char *package_id;         /* stable archive/data-source identity */
    const char *snapshot;           /* optional immutable snapshot/version */
    const char *file_path;          /* optional actual source file path */
    unsigned long long file_size;   /* 0 when unknown */
    const char *table;              /* optional table name override */
    const char *object_id;          /* row object/relation identity if any */
    const char *primary_key_column; /* optional */
    const char *primary_key_value;  /* optional string form */
    const char *relation_type;      /* optional derived relation kind */
} HoloQueryVirtualEvidence;

/* Optional ABI-2 exact-match index probe for a virtual table.  `value` is an
 * INTEGER/REAL/TEXT HoloQueryValue valid only during the call.  A driver sets
 * *usable=1 and writes up to `cap` matching sequential row indices into `rows`
 * (with the total in *count) only when the index answers the predicate with
 * full SQL table semantics; otherwise it leaves *usable=0 and the host scans.
 * *count may exceed `cap`: for a bounded candidate set the host then calls
 * again with `rows` of size *count to collect all indices.  A driver that
 * cannot supply the full list in that second call must leave *usable=0.
 * The host also uses the probe for exact IN lists, unions/deduplicates the
 * per-literal candidates, and falls back to scanning if any literal is not
 * answerable. */
typedef int (*HoloQueryVirtualIndexProbe)(
    void *impl, const char *column, const HoloQueryValue *value,
    size_t *rows, size_t cap, size_t *count, int *usable,
    char *error, size_t error_len);

/* Optional ABI-2 range probe for one column.  Either bound may be NULL.
 * Values are INTEGER/REAL/TEXT HoloQueryValue objects valid only during the
 * call; inclusive flags apply to present bounds.  A driver sets *usable=1 and
 * returns candidates/count only when the index answers the combined range
 * with full SQL semantics; otherwise it leaves *usable=0 for a host scan. */
typedef int (*HoloQueryVirtualRangeProbe)(
    void *impl, const char *column,
    const HoloQueryValue *low, int low_inclusive,
    const HoloQueryValue *high, int high_inclusive,
    size_t *rows, size_t cap, size_t *count, int *usable,
    char *error, size_t error_len);

typedef struct HoloQueryVirtualTable {
    const char *name;
    size_t row_count;
    size_t column_count;
    const HoloQueryVirtualColumn *columns;
    void *impl;
    int (*next)(void *impl, HoloQueryValue *row, char *error,
                size_t error_len);
    void (*close)(void *impl);
    /* Optional evidence hook (zero when unsupported). */
    int (*evidence)(void *impl, HoloQueryVirtualEvidence *out, char *error,
                    size_t error_len);
    /* Optional ABI-2 column-pruning hint.  Before a single-table scan the host
     * may call this once with needed[c] != 0 for every column whose value can
     * affect the query result (WHERE, projection, GROUP BY, HAVING, ORDER BY
     * and aggregates).  Columns with needed[c] == 0 may be left zeroed by
     * `next`; the host treats them as unread NULL placeholders and never
     * exposes them.  Evidence queries and SELECT * leave all columns needed,
     * in which case the host does not call this hook.  The mask is valid only
     * for the duration of the call. */
    void (*set_needed_columns)(void *impl, const unsigned char *needed,
                               size_t column_count);
    /* Optional ABI-2 lazy-table initializer.  The host calls this once before
     * a referenced virtual table is planned or scanned (EXPLAIN included) and
     * updates the table's row count from *row_count.  Unreferenced catalog
     * tables are never prepared, so drivers can defer expensive content scans
     * and table-specific derived state until their table is actually used. */
    int (*prepare)(void *impl, size_t *row_count, char *error,
                   size_t error_len);
    /* Optional ABI-2 exact-match index probe (NULL when unsupported). */
    HoloQueryVirtualIndexProbe index_probe;
    /* Optional ABI-2 ordered range probe (NULL when unsupported). */
    HoloQueryVirtualRangeProbe range_probe;
    /* Optional ABI-2 random-access row reader used when an index probe or
     * join probes non-sequential row indices.  Returns 0 on success and -1 on
     * error; row value ownership matches `next`.  NULL keeps the original
     * strictly sequential virtual-table contract. */
    int (*read_row)(void *impl, size_t row, HoloQueryValue *values,
                    char *error, size_t error_len);
} HoloQueryVirtualTable;

int holo_query_catalog_add_virtual(HoloQueryCatalog *catalog, const char *alias,
                                   const HoloQueryVirtualTable *definition,
                                   char *error, size_t error_len);

/*
 * Query a catalog. `holo_query_open` parses/plans without running the scan;
 * EXPLAIN yields the plan document as the first (and only) row.
 * `holo_query_next`: 1 = one JSON object in `out`, 0 = end, -1 = error.
 */
HoloQueryCursor *holo_query_open(HoloQueryCatalog *catalog, const char *sql,
                                 char *error, size_t error_len);
#define HOLO_QUERY_OPEN_EVIDENCE 1u
/* T01 extension: same single-table evidence path, emitted as a v2 result
 * envelope (source id, analysis digest, score, hit total/truncation).  The
 * legacy v1 flag is unchanged and never emits v2 fields. */
#define HOLO_QUERY_OPEN_EVIDENCE_V2 2u
typedef struct HoloQueryOptions {
    unsigned flags;              /* HOLO_QUERY_OPEN_* */
    size_t memory_limit_bytes;   /* 0 = default 64 MiB sort buffer */
    const char *temp_dir;        /* explicit dir for spill runs; NULL disables spill */
    /* 0 = default 256 MiB budget for GROUP BY / DISTINCT / JOIN hash state.
     * Both a non-zero hash_memory_limit_bytes and temp_dir enable partitioned
     * GROUP BY input spill, and partitioned build/probe spill for a two-table
     * JOIN without evidence (aggregated or not; joined GROUP BY can use both
     * spills under the shared budget).  Aggregate-internal DISTINCT sets and
     * other JOIN shapes remain in-memory only. */
    size_t hash_memory_limit_bytes;
    /* T02 analysis profile: 0 = original/htxt1 (default), 1 = nfc, 2 = compat.
     * Zero-initialised options keep the legacy behaviour. */
    int text_profile;
    /* T04: path to a local holo.tradsimpl.v1 TSV dictionary; NULL = disabled.
     * Missing/unreadable resource is a capability error, never silent off. */
    const char *tradsimpl_dict;
} HoloQueryOptions;
/* Versioned extension; the legacy HoloQueryOptions layout/ABI above is
 * unchanged (48 bytes on Windows x64).  New callers allocate this structure,
 * set struct_size to sizeof(HoloQueryOptionsV2), and call the _v2 entry.
 * Legacy callers keep using holo_query_open_options with 48-byte options. */
typedef struct HoloQueryOptionsV2 {
    HoloQueryOptions base;
    size_t struct_size;
    /* T05 scan-row budget for candidate/result evaluation (zero = unlimited).
     * Counts every source row read by the row-producing pass, including rows
     * later rejected by WHERE, and stops before exceeding the budget. */
    size_t max_scan_rows;
} HoloQueryOptionsV2;
/* Extended open with an explicit sort-memory budget and optional spill dir. */
HoloQueryCursor *holo_query_open_options(HoloQueryCatalog *catalog,
                                         const char *sql,
                                         const HoloQueryOptions *options,
                                         char *error, size_t error_len);
HoloQueryCursor *holo_query_open_options_v2(HoloQueryCatalog *catalog,
                                            const char *sql,
                                            const HoloQueryOptionsV2 *options,
                                            char *error, size_t error_len);
/* Extended open: HOLO_QUERY_OPEN_EVIDENCE makes each JSON row an envelope
 * {"row":...,"evidence":...} for verifiable single-table bundle scans. */
HoloQueryCursor *holo_query_open_ex(HoloQueryCatalog *catalog, const char *sql,
                                    unsigned flags, char *error,
                                    size_t error_len);
int holo_query_next(HoloQueryCursor *cursor, char *out, size_t out_cap,
                    char *error, size_t error_len);
void holo_query_close(HoloQueryCursor *cursor);
/* 1 when the opened statement is an EXPLAIN plan document, 0 otherwise. */
int holo_query_is_explain(const HoloQueryCursor *cursor);
/* T05 observability: rows read by the row-producing pass, and whether its
 * explicit max_scan_rows budget stopped the scan before natural end. */
size_t holo_query_rows_scanned(const HoloQueryCursor *cursor);
int holo_query_scan_budget_hit(const HoloQueryCursor *cursor);
/* Fills up to `max_rows` typed rows (max_rows 0 means 256).  Returns 1 when
 * rows were produced, 0 at end of result, -1 on error. */
int holo_query_next_batch(HoloQueryCursor *cursor, HoloQueryBatch *batch,
                          size_t max_rows, char *error, size_t error_len);
void holo_query_batch_free(HoloQueryBatch *batch);
int holo_query_run(HoloQueryCatalog *catalog, const char *sql, char *out,
                   size_t out_cap, char *error, size_t error_len);
int holo_query_run_ex(HoloQueryCatalog *catalog, const char *sql,
                      unsigned flags, char *out, size_t out_cap,
                      char *error, size_t error_len);
int holo_query_run_options(HoloQueryCatalog *catalog, const char *sql,
                           const HoloQueryOptions *options, char *out,
                           size_t out_cap, char *error, size_t error_len);

/* 1 regular file, 2 directory, 0 missing/other. UTF-8 path. */
int holo_query_path_kind(const char *path);

/* Catalog metadata getters (stable pointers owned by the catalog). */
size_t holo_query_catalog_table_count(const HoloQueryCatalog *catalog);
const char *holo_query_catalog_table_name(const HoloQueryCatalog *catalog,
                                          size_t table_index);
size_t holo_query_table_column_count(const HoloQueryCatalog *catalog,
                                     size_t table_index);
const char *holo_query_table_column_name(const HoloQueryCatalog *catalog,
                                         size_t table_index, size_t column);
const char *holo_query_table_column_type(const HoloQueryCatalog *catalog,
                                         size_t table_index, size_t column);
/* Declared-type storage class: 1 integer, 2 real, 3 text, 4 blob, 0 other. */
int holo_query_table_column_class(const HoloQueryCatalog *catalog,
                                  size_t table_index, size_t column);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_QUERY_H */
