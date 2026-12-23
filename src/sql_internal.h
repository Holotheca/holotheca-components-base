/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HOLO_SQL_INTERNAL_H
#define HOLO_SQL_INTERNAL_H

/*
 * Internal declarations shared by the holo-sql translation units.  This
 * header is not installed and is not part of the public ABI; public callers
 * only see include/holo/sql.h, whose prototypes are unchanged.
 */
#include <stddef.h>

#include "holo/sql.h"
#include "holo/store.h"
#include "holo/table.h"

#define HOLO_SQL_MAX_FIELDS 8
#define HOLO_SQL_MAX_CONDS 16
#define HOLO_SQL_NAME 64
#define HOLO_SQL_VALUE 256

/* Sources. nodes is the store's node collection, edges its edge list, and
 * any other name is resolved as a table through the catalog. */
#define SQL_SOURCE_NODES (-1)
#define SQL_SOURCE_UNRESOLVED (-2)
#define SQL_SOURCE_EDGES (-3)

typedef struct Field {
    int kind;    /* 0 = id, 1 = type, 2 = prop, 3 = column, 4 = COUNT(...) */
    int as_prop; /* emit "prop:<name>" instead of "<name>" */
    int source;  /* 0 = main source, 1 = joined source */
    char qualifier[HOLO_SQL_NAME]; /* "nodes" / "edges" / table name, or "" */
    char name[HOLO_SQL_NAME];
} Field;

typedef struct Cond {
    int is_type;
    int is_match;
    int match_mode;   /* 0 = AND tokens, 1 = PHRASE, 2 = NEAR */
    size_t match_gap; /* NEAR window, in token positions */
    int is_edge;
    int is_id;
    int is_column;
    int edge_in; /* 0 = out(...), 1 = in(...) */
    int source;  /* 0 = main source, 1 = joined source */
    char qualifier[HOLO_SQL_NAME];
    char name[HOLO_SQL_NAME];
    char label[HOLO_SQL_NAME];
    char value[HOLO_SQL_VALUE];
} Cond;

/*
 * Syntax tree.  Fixed-size value type: it owns no heap memory, copies every
 * identifier and literal into inline buffers (it never borrows the SQL text),
 * and therefore has no destructor.  The caller owns the Query storage; a
 * parse failure may leave a partially filled tree but never an allocation.
 */
typedef struct Query {
    Field fields[HOLO_SQL_MAX_FIELDS];
    size_t field_count;
    Cond conds[HOLO_SQL_MAX_CONDS];
    size_t cond_count;
    long limit;  /* -1 = none */
    long offset; /* -1 = none */
    int explain;
    int has_order;
    int order_desc;
    Field order_field;
    long source; /* SQL_SOURCE_*, or >= 0 as a catalog index */
    char table_name[HOLO_SQL_NAME];
    char main_name[HOLO_SQL_NAME];
    int joined;
    char join_name[HOLO_SQL_NAME];
    Field join_left;
    Field join_right;
    int join_via_src;
    int aggregate; /* the single selected field is COUNT(...) */
    int has_group;
    Field group_field;
    int has_having;
    int having_op; /* 0=> 1=>= 2=< 3=<= 4== 5=!= */
    long long having_count;
    long long having_count2;
} Query;

/*
 * Table catalog entries: one resolved payload path and schema per `table`
 * node that names a unit.  The opaque public HoloSqlTables handle points at
 * this definition; the planner needs the schema name for EXPLAIN (F11).
 */
typedef struct HoloSqlTable {
    HoloTableSchema schema;
    char path[2048];
} HoloSqlTable;

struct HoloSqlTables {
    HoloSqlTable *items;
    size_t count;
};

/* ---- F10: lexer and parser (sql_parse.c) ------------------------------- */

/*
 * Parses SQL text into a caller-owned Query.  Returns 0 on success; on
 * failure returns -1 and writes "message at byte <offset>" into `error`.
 * It allocates nothing, so repeated failures cannot leak.
 */
int sql_parse_query(const char *sql, Query *query, char *error,
                    size_t error_len);

/* ---- F11: access plan and EXPLAIN (sql_plan.c) ------------------------- */

/*
 * AccessPlan is the one access-path decision shared by EXPLAIN and execution.
 * It is computed from the resolved conditions and the store's live index
 * state, so a stale, failed or absent index always selects ACCESS_FULL_SCAN
 * and can never be reported (or used) as an index.
 */
typedef enum {
    ACCESS_FULL_SCAN = 0,
    ACCESS_PROP_INDEX = 1,
    ACCESS_TEXT_INDEX = 2,
    ACCESS_EDGE_INDEX = 3,
    ACCESS_TYPE_INDEX = 4
} AccessPlan;

AccessPlan sql_plan_access(const Query *query, const HoloStore *store);
const char *sql_plan_access_name(AccessPlan plan);
/* True when rows/groups must be materialized before the first one is emitted
 * (ORDER BY forces a sorted buffer; COUNT/GROUP BY builds the group table). */
int sql_plan_materializes(const Query *query);
/* Emits the EXPLAIN JSON line for the same plan execution will take. */
int sql_plan_explain(const HoloStore *store, const HoloSqlTables *tables,
                     const Query *query, char *out, size_t out_cap, char *error,
                     size_t error_len);

/* ---- F12: statement/execution glue (sql.c and sql_exec.c) -------------- */

/*
 * Parses and resolves one statement into `query` without allocating.  The
 * syntax tree is parser-owned, name resolution/catalog validation stays in
 * sql.c; both holo_sql_run* and the cursor open path call this.
 */
int sql_prepare(const HoloStore *store, const HoloSqlTables *tables,
                const char *sql, Query *query, char *error, size_t error_len);

/*
 * Bounded append used by EXPLAIN and row emission.  Defined in sql_exec.c
 * (execution owns output formatting); the name is stable so sql_plan.c does
 * not depend on executor internals.
 */
int sql_append_text(char *out, size_t cap, size_t *used, const char *text);

/* sql_exec.c: one-shot run (EXPLAIN or full JSON array), delegating rows to
 * the same cursor implementation the public cursor API exposes. */
int sql_exec_run(const HoloStore *store, const HoloSqlTables *tables,
                 const char *sql, char *out, size_t out_cap, char *error,
                 size_t error_len);

/* sql_exec.c: cursor implementation behind the public holo_sql_cursor_*
 * wrappers in sql.c.  Ownership and cleanup match the original cursor:
 * rows/groups/matches and the table handle are released by _close. */
HoloSqlCursor *sql_exec_cursor_open(const HoloStore *store,
                                    const HoloSqlTables *tables, const char *sql,
                                    char *error, size_t error_len);
int sql_exec_cursor_next(HoloSqlCursor *cursor, char *out, size_t out_cap,
                         char *error, size_t error_len);
size_t sql_exec_cursor_row_count(const HoloSqlCursor *cursor);
void sql_exec_cursor_close(HoloSqlCursor *cursor);

#endif /* HOLO_SQL_INTERNAL_H */
