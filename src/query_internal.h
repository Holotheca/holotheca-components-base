/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HOLO_QUERY_INTERNAL_H
#define HOLO_QUERY_INTERNAL_H

#include "holo/query.h"
#include "holo/bundle.h"

#include <stddef.h>
#include <stdint.h>

/* ---- arena ------------------------------------------------------------- */

typedef struct HqArenaBlock {
    struct HqArenaBlock *next;
    size_t used;
    size_t cap;
    unsigned char data[1];
} HqArenaBlock;

typedef struct HqArena {
    HqArenaBlock *head;
    size_t total;
    size_t limit;
} HqArena;

void hq_arena_init(HqArena *arena, size_t limit);
void hq_arena_free(HqArena *arena);
void *hq_arena_alloc(HqArena *arena, size_t size);
char *hq_arena_strdup(HqArena *arena, const char *text);
char *hq_arena_strndup(HqArena *arena, const char *text, size_t len);

/* ---- values ------------------------------------------------------------ */

typedef enum {
    HQ_NULL = 0,
    HQ_INT = 1,
    HQ_REAL = 2,
    HQ_TEXT = 3,
    HQ_BLOB = 4
} HqType;

typedef struct HqVal {
    unsigned char type;
    unsigned char owned;
    unsigned char json; /* TEXT carries a validated JSON payload */
    long long i;
    double r;
    const unsigned char *p;
    size_t n;
} HqVal;

void hq_val_clear(HqVal *v);
void hq_val_copy(HqVal *dst, const HqVal *src); /* deep copy into heap */
void hq_val_clone_arena(HqVal *dst, const HqVal *src, HqArena *arena);
void hq_val_set_null(HqVal *v);
void hq_val_set_int(HqVal *v, long long number);
void hq_val_set_real(HqVal *v, double number);
void hq_val_set_text(HqVal *v, const char *text, size_t len); /* copies */
void hq_val_set_text_borrowed(HqVal *v, const char *text, size_t len);
int hq_val_truth(const HqVal *v); /* -1 unknown, 0 false, 1 true */
int hq_val_to_int64(const HqVal *v, long long *out); /* coercion, 0 if not */
int hq_val_to_double(const HqVal *v, double *out);
int hq_val_compare(const HqVal *a, const HqVal *b); /* SQL storage order */
int hq_val_equals_num(const HqVal *a, const HqVal *b);
int hq_val_serialize(const HqVal *v, unsigned char **out, size_t *len); /* grouping key */

/* ---- tokens ------------------------------------------------------------ */

typedef struct HqTok {
    char bytes[16];
    unsigned char len;
    size_t offset;
    size_t full_len;
    /* Full token value for profiles nfc/compat (owned); NULL for the legacy
     * htxt1 prefix comparison where bytes[0..len) is compared instead. */
    unsigned char *value;
    size_t value_len;
} HqTok;

typedef struct HqTokList {
    HqTok *items;
    size_t count;
    size_t cap;
} HqTokList;

int hq_tokenize_bytes(const unsigned char *text, size_t len, HqTokList *out);
/* Profile-aware tokenizer: profile 0 keeps legacy hq_tokenize_bytes;
 * profiles 1 (nfc) and 2 (compat) use holo_text_analyze + unicode-words-v1
 * and return full-token values plus original-byte offsets. */
int hq_tokenize_profile(int profile, const unsigned char *text, size_t len,
                        HqTokList *out, char *error, size_t error_len);
void hq_tok_list_free(HqTokList *list);

/* ---- T03 generic injected-token contract (query-side internal only) ----- */

typedef enum HqTokenCategory {
    HQ_TCAT_WORD = 1,
    HQ_TCAT_NUMBER,
    HQ_TCAT_MIXED,
    HQ_TCAT_WHITESPACE,
    HQ_TCAT_PUNCT,
    HQ_TCAT_SYMBOL,
    HQ_TCAT_EMOJI,
    HQ_TCAT_OTHER
} HqTokenCategory;

#define HQ_TOKEN_ROLE_DOC 0
#define HQ_TOKEN_ROLE_QUERY 1

typedef struct HqTokenInput {
    int segment;
    size_t position;          /* raw position, resets to 0 per segment */
    size_t analysis_start, analysis_end;
    size_t original_start, original_end;
    HqTokenCategory category;
    int exact;                /* 1 exact mapping, 0 enclosing */
} HqTokenInput;

typedef struct HqTokenSegmentInput {
    int segment;
    size_t original_start, original_end;
    size_t analysis_start, analysis_end;
} HqTokenSegmentInput;

typedef struct HqTokenDocumentInput {
    const unsigned char *original;
    size_t original_len;
    const unsigned char *analysis;
    size_t analysis_len;
    const char *config_id;
    const char *config_digest;
    const HqTokenSegmentInput *segments;
    size_t segment_count;
    const HqTokenInput *tokens;
    size_t token_count;
} HqTokenDocumentInput;

/* One retrieval-view token produced by a provider (pointers owned by provider
 * until release_tokens). */
typedef struct HqRetrievalTokenInput {
    const unsigned char *text;
    size_t text_len;
    size_t original_start, original_end;
} HqRetrievalTokenInput;

typedef struct HqTokenProvider {
    void *ctx;
    const char *config_id;
    const char *config_digest;
    int (*tokenize)(void *ctx, int role, const unsigned char *text, size_t len,
                    HqRetrievalTokenInput **out, size_t *count,
                    char *error, size_t error_len);
    void (*release_tokens)(void *ctx, HqRetrievalTokenInput *tokens, size_t count);
} HqTokenProvider;

/* Validate a complete holo.tokens.v1 document (segments, raw token stream,
 * UTF-8 boundaries, contiguous coverage, config identity) and build its
 * retrieval view (whitespace/punct filtered, positions dense).  Any error
 * rejects the whole input; no partial view is returned. */
int hq_tokens_validate(const HqTokenDocumentInput *in,
                       HqRetrievalTokenInput **view_out, size_t *view_count,
                       char *error, size_t error_len);
void hq_tokens_free_view(HqRetrievalTokenInput *view);

/* ---- T05 fuzzy/edit-distance helpers ------------------------------------ */
int hq_utf8_to_cps(const unsigned char *s, size_t len, uint32_t **out,
                   size_t *count, char *error, size_t error_len);
int hq_levenshtein_cps(const uint32_t *a, size_t na, const uint32_t *b, size_t nb,
                       int threshold, size_t step_budget, size_t *steps_out,
                       int *dist_out, char *error, size_t error_len);

/* ---- T04 traditional/simplified transform (dictionary-driven) ----------- */

typedef struct HqTradSimp HqTradSimp;

typedef struct HqTradSimpMap {
    size_t out_start, out_end;
    size_t orig_start, orig_end;
    char rule_id[32];
    int changed;
} HqTradSimpMap;

typedef struct HqTradSimpHit {
    size_t orig_start, orig_end;
    const char *source;
    const char *target;
    char rule_id[32];
    int changed;
} HqTradSimpHit;

HqTradSimp *hq_tradsimpl_load(const char *path, char *error, size_t error_len);
void hq_tradsimpl_free(HqTradSimp *ts);
const char *hq_tradsimpl_digest(const HqTradSimp *ts);
const char *hq_tradsimpl_config_json(const HqTradSimp *ts);
int hq_tradsimpl_transform(const HqTradSimp *ts, const unsigned char *text,
                           size_t len, unsigned char **out_text, size_t *out_len,
                           HqTradSimpMap **out_map, size_t *out_map_count,
                           HqTradSimpHit **out_hits, size_t *out_hit_count,
                           char *error, size_t error_len);

/* Tokenize with either an injected provider, a T02 analysis profile, or the
 * legacy profile-0 htxt1 path.  Implemented in query_eval.c. */
int hq_tokenize_env(int profile, const HqTokenProvider *provider, int role,
                    const unsigned char *text, size_t len, HqTokList *out,
                    char *error, size_t error_len);
int hq_tokenize_fuzzy_terms(int profile, const HqTokenProvider *provider,
                               const HqTradSimp *ts, int role,
                               const unsigned char *text, size_t len,
                               HqTokList *out, char *error, size_t error_len);
int hq_tokenize_env_ts(int profile, const HqTokenProvider *provider,
                       const HqTradSimp *ts, int role,
                       const unsigned char *text, size_t len, HqTokList *out,
                       char *error, size_t error_len);

/* Corpus-level BM25 statistics for one single-table TEXT column and query.
 * Computed by the executor over the complete fixed column before WHERE,
 * LIMIT or offset; never a row-local scalar.  The legacy htxt1 tokenizer is
 * the analysis used by the T01 fixed contract. */
typedef struct HqBm25 {
    int active;
    size_t table_index;
    size_t column_index;
    int output_index;
    size_t N;
    size_t total_doc_len;
    double avgdl;
    double k1;
    double b;
    HqTok *terms;       /* distinct query tokens (htxt1, first 15 bytes) */
    size_t *df;         /* documents containing the term */
    double *idf;        /* precomputed ln(1+(N-df+0.5)/(df+0.5)) */
    size_t term_count;
    size_t term_cap;
    size_t elapsed_ms;
    int cache_hit;
    int force_empty;    /* N==0 or avgdl==0: the result set is empty */
    const unsigned char *query;
    size_t query_len;
} HqBm25;

/* ---- AST --------------------------------------------------------------- */

typedef struct HqTable HqTable;

typedef enum {
    HQE_LITERAL = 1,
    HQE_COLUMN,
    HQE_STAR,
    HQE_UNARY,
    HQE_BINARY,
    HQE_FUNC,
    HQE_AGG,
    HQE_BETWEEN,
    HQE_IN,
    HQE_LIKE,
    HQE_ISNULL,
    HQE_ISBOOL,
    HQE_ISDISTINCT,
    HQE_MATCH
} HqExprKind;

enum {
    HQOP_OR = 1,
    HQOP_AND,
    HQOP_NOT,
    HQOP_NEG,
    HQOP_POS,
    HQOP_EQ,
    HQOP_NE,
    HQOP_LT,
    HQOP_LE,
    HQOP_GT,
    HQOP_GE,
    HQOP_CONCAT,
    HQOP_ADD,
    HQOP_SUB,
    HQOP_MUL,
    HQOP_DIV,
    HQOP_MOD
};

typedef enum {
    HQ_AFF_NONE = 0,
    HQ_AFF_TEXT = 1,
    HQ_AFF_NUMERIC = 2
} HqAffinity;

typedef struct HqExpr HqExpr;
struct HqExpr {
    HqExprKind kind;
    int op;
    int negated;      /* NOT BETWEEN / NOT IN / NOT LIKE / IS NOT NULL */
    int match_mode;   /* 0 AND / 1 PHRASE / 2 NEAR */
    int distinct;     /* aggregate DISTINCT */
    int is_star;      /* COUNT(*) */
    HqExpr *a;
    HqExpr *b;
    HqExpr *c;
    HqExpr **args;
    size_t arg_count;
    char *name;       /* column or function name */
    char *table;      /* optional column qualifier */
    HqVal literal;
    /* resolution */
    int resolved;
    int table_index;
    int column_index;
    int flat_column;
    int agg_index;
    HqAffinity affinity;
};

typedef struct HqSelectItem {
    HqExpr *expr;
    char *alias;
    int is_star;
    char *star_table;
} HqSelectItem;

typedef struct HqTableRef {
    char *name;
    char *alias;
} HqTableRef;

typedef struct HqJoin {
    HqExpr *on;
} HqJoin;

typedef struct HqOrderItem {
    HqExpr *expr;
    int desc;
    int out_col;      /* resolved to a projected output column, or -1 */
    int nulls_set;
    int nulls_first;
} HqOrderItem;

typedef struct HqStmt {
    int explain;
    int distinct;
    HqSelectItem *items;
    size_t item_count;
    HqTableRef *tables;
    size_t table_count;
    HqJoin *joins;
    size_t join_count;
    HqExpr *where;
    HqExpr **group;
    size_t group_count;
    HqExpr *having;
    HqOrderItem *order;
    size_t order_count;
    long long limit;
    long long offset;
    int has_limit;
    int has_offset;
    /* aggregates collected during resolution */
    HqExpr **aggs;
    size_t agg_count;
    size_t agg_cap;
    /* set of flat columns needed outside aggregates for grouped queries */
    size_t *needed_columns;
    size_t needed_count;
    size_t flat_width;
    int aggregated;
    HqTable **resolved_tables;
    size_t *table_offsets;
} HqStmt;

int hq_parse_select(HqArena *arena, const char *sql, HqStmt **out,
                    char *error, size_t error_len);

/* ---- table providers --------------------------------------------------- */

typedef struct HqColumn {
    char *name;
    char *declared_type;
    int not_null;
    int primary_key;
    HqAffinity affinity;
} HqColumn;

typedef struct HqRowBuf {
    HqVal *vals;
    size_t count;
    void *backing;
    const unsigned char *raw;
    size_t raw_len;
} HqRowBuf;

typedef int (*HqIndexProbe)(HqTable *table, const char *column,
                            const HqVal *value, size_t *rows, size_t cap,
                            size_t *count, int *usable, char *error,
                            size_t error_len);
typedef int (*HqRangeProbe)(HqTable *table, const char *column,
                            const HqVal *low, int low_inclusive,
                            const HqVal *high, int high_inclusive,
                            size_t *rows, size_t cap, size_t *count,
                            int *usable, char *error, size_t error_len);
typedef int (*HqTextProbe)(HqTable *table, const char *column,
                           const char *query, int mode, size_t gap,
                           size_t **rows, size_t *count, int *used_index,
                           char *error, size_t error_len);

struct HqTable {
    char *exposed_name;   /* alias.table or table */
    char *bare_name;
    char *source_alias;
    size_t column_count;
    HqColumn *columns;
    size_t row_count;
    int row_count_known;
    void *impl;
    void (*destroy)(HqTable *table);
    int (*scan_open)(HqTable *table, char *error, size_t error_len);
    int (*scan_next)(HqTable *table, HqRowBuf *row, char *error,
                     size_t error_len);
    void (*scan_close)(HqTable *table);
    int (*read_row)(HqTable *table, size_t row, HqRowBuf *out, char *error,
                    size_t error_len);
    void (*release_row)(HqTable *table, HqRowBuf *row);
    HqIndexProbe index_probe;
    HqRangeProbe range_probe;
    HqTextProbe text_probe;
    int has_bundle_identity;
    int has_csv_identity;
    int has_json_identity;
    int has_store_identity;
    int has_virtual_evidence;
    int (*virtual_evidence)(void *impl, HoloQueryVirtualEvidence *out,
                            char *error, size_t error_len);
    void *evidence_impl;
    int is_virtual_table;
    const char *package_id;
    char catalog_sha256[65];
    uint64_t source_file_size;
    const char *source_file_path;
    const char *source_format;
};

struct HoloQueryCatalog {
    HqTable **tables;
    size_t count;
    size_t cap;
    void **owners;
    size_t owner_count;
    size_t owner_cap;
};

int hq_catalog_add_table(HoloQueryCatalog *catalog, HqTable *table);
int hq_catalog_add_owner(HoloQueryCatalog *catalog, void *owner);
void hq_virtual_set_needed_columns(HqTable *table,
                                   const unsigned char *needed,
                                   size_t column_count);
int hq_virtual_prepare(HqTable *table, char *error, size_t error_len);
HqTable *hq_table_new_bundle(const char *alias, HoloBundle *bundle,
                             const HoloBundleTable *btable, HqArena *arena,
                             char *error, size_t error_len);
HqTable *hq_table_new_csv(const char *alias, const char *table_name,
                          const char *path, char delimiter, int has_header,
                          HqArena *arena, char *error, size_t error_len);

/* ---- evaluation / execution -------------------------------------------- */

typedef struct HqAggState {
    long long count;      /* non-null input count (or rows for COUNT(*)) */
    long long isum;
    int int_overflow;
    double dsum;
    int is_real;
    int have;
    HqVal extrema;
    char *concat;
    size_t concat_len;
    size_t concat_cap;
    char *concat_sep;
    size_t concat_sep_len;
    /* exact distinct support for COUNT(DISTINCT) / SUM(DISTINCT) / AVG */
    void *distinct_set;
    size_t distinct_bytes;
    size_t distinct_limit;
} HqAggState;

typedef struct HqGroup {
    unsigned char *key;
    size_t key_len;
    uint64_t hash;
    HqVal *rep;          /* needed columns snapshot (owned copies) */
    HqAggState *aggs;
    int had_rows;
} HqGroup;

typedef struct HqEval {
    const HqStmt *stmt;
    const HqTable **tables;
    size_t table_count;
    const HqVal *flat;     /* current pre-group row, flat_width entries */
    const HqVal *grp_rep;  /* grouped representative snapshot (needed columns aligned) */
    const int *grp_map;    /* flat column -> snapshot index, or -1 */
    const HqAggState *grp_aggs;
    uint64_t *next_row;    /* optional per-table row indices for evidence */
    const HqBm25 *bm25;    /* T01 corpus statistics when active */
    int text_profile;      /* 0 original/htxt1, 1 nfc, 2 compat */
    const HqTokenProvider *token_provider; /* T03 injected tokens (NULL = none) */
    const HqTradSimp *tradsimpl; /* T04 dictionary transform (NULL = off) */
    char *error;
    size_t error_len;
} HqEval;

int hq_eval_expr(HqEval *ctx, const HqExpr *expr, HqVal *out);
int hq_eval_truth(HqEval *ctx, const HqExpr *expr, int *out);
int hq_agg_feed(const HqExpr *agg, HqAggState *state, const HqVal *value,
                const HqVal *separator, char *error, size_t error_len);
void hq_agg_init(HqAggState *state);
void hq_agg_clear(HqAggState *state);
int hq_agg_finalize(const HqExpr *agg, HqAggState *state, HqVal *out,
                    char *error, size_t error_len);
int hq_apply_affinity(HqVal *v, HqAffinity affinity);
HqAffinity hq_affinity_from_type(const char *declared);

typedef struct HqRange {
    size_t start;
    size_t end;
} HqRange;
/* Locate token/phrase/near spans in a TEXT value using hq_tokenize_bytes.
 * Returns 0 success (count may be capped by `cap`), -1 on allocation error. */
int hq_match_ranges(const HqVal *value, const unsigned char *query,
                    size_t query_len, int mode, size_t gap, int profile,
                    const HqTokenProvider *provider, const HqTradSimp *ts,
                    HqRange *out, size_t cap, size_t *count);
/* Count every match without materialising ranges.  For mode 0/3 this counts
 * distinct query terms present (matching hq_match_ranges); mode 1 counts all
 * overlapping phrases; mode 2 counts NEAR windows. */
int hq_match_range_total(const HqVal *value, const unsigned char *query,
                         size_t query_len, int mode, size_t gap, int profile,
                         const HqTokenProvider *provider, const HqTradSimp *ts,
                         size_t *total);

/* ---- external merge sort for materialized ORDER BY rows ---------------- */
#define HQ_DEFAULT_SORT_MEMORY_BYTES (64u * 1024u * 1024u)

typedef struct HqExtRow {
    HqVal *keys;        /* owned; stmt->order_count values */
    size_t nkeys;
    uint64_t ordinal;
    char *json;         /* owned formatted row (with optional evidence envelope) */
    size_t json_len;
} HqExtRow;

typedef struct HqExternalSort HqExternalSort;
/* `stmt` must outlive the sorter.  `memory_limit_bytes` 0 means the default;
 * `temp_dir` is copied and may be NULL (then overflow is an explicit error).
 * Created only for non-grouped ORDER BY queries without LIMIT/DISTINCT. */
int hq_ext_sort_new(HqExternalSort **out, const HqStmt *stmt,
                    size_t memory_limit_bytes, const char *temp_dir,
                    char *error, size_t error_len);
/* Always consumes row->keys/row->json (row is zeroed, also on failure); the
 * sorter owns and frees them thereafter.  May spill the memory buffer. */
int hq_ext_sort_push(HqExternalSort *sort, HqExtRow *row, char *error,
                     size_t error_len);
int hq_ext_sort_finish(HqExternalSort *sort, char *error, size_t error_len);
/* Returns 1 with *json pointing to an internal string valid until the next
 * call/free, 0 at end, -1 on read error. */
int hq_ext_sort_next(HqExternalSort *sort, const char **json, size_t *len,
                     char *error, size_t error_len);
void hq_ext_sort_free(HqExternalSort *sort);

/* ---- partitioned input spill for GROUP BY ------------------------------- */

typedef struct HqGroupSpool HqGroupSpool;
typedef struct HqGroupSpoolCallbacks {
    void *ctx;
    /* Called before replaying a non-empty partition. */
    int (*begin_partition)(void *ctx, char *error, size_t error_len);
    /* Replay one opaque record.  Return 0 on success, -1 on an error, or -2
     * when this partition exceeded the memory budget and must be split. */
    int (*record)(void *ctx, const unsigned char *record, size_t len,
                  char *error, size_t error_len);
    /* Called after every record of a partition was accepted. */
    int (*end_partition)(void *ctx, char *error, size_t error_len);
} HqGroupSpoolCallbacks;

/* A spool holds opaque input records plus a 64-bit grouping hash.  Files are
 * created only below the explicit temp_dir and removed by free/replay. */
int hq_group_spool_new(HqGroupSpool **out, const char *temp_dir,
                       size_t memory_limit, char *error, size_t error_len);
int hq_group_spool_push(HqGroupSpool *spool, uint64_t hash,
                        const unsigned char *record, size_t len,
                        char *error, size_t error_len);
/* Partition the spool by hash and replay one partition at a time.  A recorded
 * overflow (-2) causes that partition to be hash-split again and replayed;
 * the callback's begin_partition is invoked before every retry. */
int hq_group_spool_replay(HqGroupSpool *spool,
                          const HqGroupSpoolCallbacks *callbacks,
                          char *error, size_t error_len);
void hq_group_spool_free(HqGroupSpool *spool);

/* ---- partitioned two-table hash JOIN build/probe spill ------------------ */

typedef struct HqJoinSpill HqJoinSpill;
typedef struct HqJoinSpillReader HqJoinSpillReader;

#define HQ_JOIN_SPILL_MAX_DEPTH 12u

/* Row-index spools: each record is a (mixed hash, table row index) pair.  The
 * original tables remain the only data copy; partitions are created below the
 * explicit temp_dir and removed by free/remove_file. */
int hq_join_spill_new(HqJoinSpill **out, const char *temp_dir,
                      char *error, size_t error_len);
int hq_join_spill_push_build(HqJoinSpill *spill, uint64_t hash,
                             uint64_t row_index, char *error,
                             size_t error_len);
/* Close/partition the build spool at depth 0 and open probe partition files. */
int hq_join_spill_start_probe(HqJoinSpill *spill, char *error,
                              size_t error_len);
int hq_join_spill_push_probe(HqJoinSpill *spill, uint64_t hash,
                             uint64_t row_index, char *error,
                             size_t error_len);
/* Close probe files and return owned arrays of non-empty aligned partition
 * file path pairs. */
int hq_join_spill_finish_probe(HqJoinSpill *spill, char ***build_paths_out,
                               char ***probe_paths_out, size_t *count_out,
                               char *error, size_t error_len);
/* Split one aligned pair using the given mixed-hash depth and return owned
 * arrays of non-empty aligned child path pairs. */
int hq_join_spill_split(HqJoinSpill *spill, const char *build_path,
                        const char *probe_path, unsigned depth,
                        char ***build_paths_out, char ***probe_paths_out,
                        size_t *count_out, char *error, size_t error_len);
int hq_join_spill_reader_open(HqJoinSpill *spill, const char *path,
                              HqJoinSpillReader **out, char *error,
                              size_t error_len);
/* 1 row, 0 clean EOF, -1 error. */
int hq_join_spill_reader_next(HqJoinSpillReader *reader, uint64_t *hash_out,
                              uint64_t *row_index_out, char *error,
                              size_t error_len);
void hq_join_spill_reader_close(HqJoinSpillReader *reader);
void hq_join_spill_remove_file(HqJoinSpill *spill, const char *path);
void hq_join_spill_free(HqJoinSpill *spill);

int hq_bundle_lookup_row(const HoloBundle *bundle,
                         const HoloBundleTable *table, const char *column,
                         const HoloBundleValue *key, size_t *row_out,
                         char *error, size_t error_len);
int hq_bundle_text_search(const HoloBundle *bundle,
                          const HoloBundleTable *table, const char *column,
                          const char *query, int mode, size_t gap,
                          size_t **rows_out, size_t *count_out,
                          char *error, size_t error_len);

/* T03: open a query with an optional injected-token provider.  provider==NULL
 * and require_word_tokens!=0 is an explicit capability error (never a silent
 * fallback to the by-character path). */
HoloQueryCursor *hq_query_open_with_tokens(HoloQueryCatalog *catalog,
                                           const char *sql,
                                           const HoloQueryOptions *options,
                                           const HqTokenProvider *provider,
                                           int require_word_tokens,
                                           char *error, size_t error_len);

#endif /* HOLO_QUERY_INTERNAL_H */
