/* SPDX-License-Identifier: Apache-2.0 */
/* holo-query planning, execution, grouping, hash join, ordering and JSON
 * output.  Everything is read-only over the explicit catalog tables. */
#include "query_internal.h"
#include "holo/sha256.h"
#include "holo/text_analysis.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

typedef struct HqKeySet {
    unsigned char **keys;
    size_t *lens;
    uint64_t *hashes;
    size_t cap;
    size_t count;
    size_t bytes;
    size_t limit;
} HqKeySet;

typedef struct HqResultRow {
    HqVal *vals;
    size_t nvals;
    HqVal *keys;
    size_t nkeys;
    size_t ordinal;
    struct HqRowEvidence *evidence;
} HqResultRow;

#define HQ_EV_MAX_RANGES 32
typedef struct HqEvidenceRange {
    char column[128];
    char hit_kind[16];
    size_t start;
    size_t end;
} HqEvidenceRange;

typedef struct HqRowEvidence {
    uint64_t row_index;
    size_t row_record_bytes;
    char row_sha256[65];
    char pk_column[128];
    int has_pk;
    HqVal pk_value;
    size_t range_count;
    size_t range_total;
    int range_truncated;
    HqEvidenceRange ranges[HQ_EV_MAX_RANGES];
    /* generic virtual-table source evidence */
    int generic;
    int generic_raw_hash;
    uint64_t v_file_size;
    char *v_format, *v_package_id, *v_snapshot, *v_file_path, *v_table;
    char *v_object_id, *v_pk_column, *v_pk_value, *v_relation;
    int is_join;
    struct HqRowEvidence *join_ev[4];
    HqVal *join_vals[4];
    size_t join_nvals[4];
} HqRowEvidence;

typedef struct HqJoinEntry {
    HqVal *vals;
    size_t row_index;
    unsigned char *key;
    size_t key_len;
    size_t next; /* index + 1, 0 = none */
    HqRowEvidence *evidence;
} HqJoinEntry;

typedef struct HqJoinPlan {
    int build_idx;
    size_t nkeys;
    HqExpr **build_keys;
    HqExpr **probe_keys;
    HqExpr **res_where;
    size_t nres_where;
    HqExpr **res_on;
    size_t nres_on;
    HqExpr **push[2];
    size_t npush[2];
    HqJoinEntry *entries;
    size_t entry_count, entry_cap;
    size_t *buckets;
    size_t nbuckets;
    int opened;
    int probe_done;
    int probe_row_valid;
    size_t probe_next_row;
    size_t probe_row_index;
    HqRowBuf probe_row;
    HqVal *probe_row_vals;
    HqVal *probe_key_vals;
    unsigned char *probe_key;
    size_t probe_key_len;
    size_t chain_next; /* index+1 of next candidate entry, 0 = end */
    HqRowEvidence probe_ev;
    size_t *probe_cand_rows;
    size_t probe_cand_count;
    size_t probe_cand_pos;
    int probe_cand_ready;
    size_t *build_cand_rows;
    size_t build_cand_count;
    int build_cand_ready;
    /* partitioned build/probe spill for a two-table join */
    int spill_mode;
    int spill_prepared;
    HqJoinSpillReader *spill_reader;
    HqJoinSpillReader *spill_build_reader;
    int spill_chunk_mode;
    int spill_chunk_more;
    int spill_have_pending_build;
    uint64_t spill_pending_build_hash;
    uint64_t spill_pending_build_row;
    char *spill_build_path;
    char *spill_probe_path;
    unsigned spill_depth;
    char **spill_pending_build;
    char **spill_pending_probe;
    unsigned *spill_pending_depth;
    size_t spill_pending_count, spill_pending_cap;
} HqJoinPlan;

typedef struct HqJoin3Plan {
    int enabled;
    int table_index;
    HqJoinEntry *entries;
    size_t entry_count, entry_cap;
    size_t *buckets;
    size_t nbuckets;
    HqExpr **build_keys;
    HqExpr **probe_keys;
    size_t nkeys;
    HqExpr **res_on;
    size_t nres_on;
    HqExpr **res_where;
    size_t nres_where;
    HqExpr **push2;
    size_t npush2;
    size_t chain_next;
    int opened;
    unsigned char *probe_key;
    size_t probe_key_len;
    size_t *build_cand_rows;
    size_t build_cand_count;
    int build_cand_ready;
    /* Bounded chunked build for the third table (from-table index 2). */
    int chunk_enabled;
    int chunk_more;
    size_t build_pos;
    size_t chunk_entry_bytes;
    size_t chunk_budget_limit; /* optional absolute byte cap for one chunk */
} HqJoin3Plan;

struct HoloQueryCursor {
    HqArena arena;
    HqStmt *stmt;
    HoloQueryCatalog *catalog;
    HqTable **tables;
    size_t table_count;
    char access_name[64];
    char access_detail[256];
    char **out_names;
    size_t out_count;
    int is_explain;
    int explain_emitted;
    char *explain_text;
    long long offset_left;
    long long limit_left; /* -1 unlimited */
    int materialized;
    int results_ready;
    HqResultRow *results;
    size_t result_count, result_cap, result_pos;
    int metadata_count_used;
    /* grouping */
    HqGroup *groups;
    size_t group_count, group_cap;
    size_t *group_buckets;
    size_t group_nbuckets;
    int *grp_map;
    size_t needed_count;
    /* candidate rows from native index */
    size_t *cand_rows;
    size_t cand_count, cand_pos;
    int cand_mode;
    /* single-table streaming */
    size_t next_seq_row;
    HqRowBuf cur_row;
    int cur_row_valid;
    size_t cur_row_index;
    int stream_done;
    /* join streaming */
    HqJoinPlan join;
    HqJoin3Plan tail[2];
    size_t tail_count;
    int join_is_open;
    HqVal *flat_buf;
    size_t flat_width;
    size_t current_rows[2];
    /* output row scratch */
    char *out_buf;
    size_t out_len, out_cap;
    HqVal *stream_vals;
    size_t stream_count;
    /* optional verifiable evidence envelope (JSON presentation only) */
    int evidence_enabled;
    int evidence_v2;
    int text_profile;      /* 0 original/htxt1, 1 nfc, 2 compat */
    const HqTokenProvider *token_provider; /* T03 injected tokens, NULL = none */
    const HqTradSimp *tradsimpl; /* T04 dictionary transform, NULL = off */
    HqExpr **evidence_matches;
    size_t evidence_match_count;
    HqRowEvidence cur_ev;
    HqRowEvidence *current_ev;
    /* optional external merge sort (bounded ORDER BY buffer) */
    HqExternalSort *ext_sort;
    int ext_distinct;
    HqStmt ext_distinct_stmt;
    char *ext_prev_json;
    size_t ext_prev_len;
    size_t memory_limit_bytes;
    char *temp_dir;
    size_t hash_memory_limit_bytes;
    size_t max_scan_rows;
    size_t scanned_rows;
    int scan_budget_hit;
    size_t hash_bytes;
    size_t join_hash_bytes;
    HqGroupSpool *group_spool;
    int group_spill_enabled;
    HqJoinSpill *join_spill;
    int join_spill_enabled;
    int group_spill_force_overflow;
    HqRowEvidence *join_side_ev[4];
    /* T01 corpus BM25 state (single-table projection) */
    HqBm25 bm25;
    int has_bm25;
    int bm25_seen;
    HqExpr *bm25_expr;
    int current_rank;
};

static void free_groups(HoloQueryCursor *cursor);
static void free_join_plan(HoloQueryCursor *cursor);

static void evidence_reset(HqRowEvidence *ev) {
    if (ev == NULL) return;
    hq_val_clear(&ev->pk_value);
    free(ev->v_format); free(ev->v_package_id); free(ev->v_snapshot);
    free(ev->v_file_path); free(ev->v_table); free(ev->v_object_id);
    free(ev->v_pk_column); free(ev->v_pk_value); free(ev->v_relation);
    for (int i = 0; i < 4; i++) {
        if (ev->join_ev[i] != NULL) { evidence_reset(ev->join_ev[i]); free(ev->join_ev[i]); }
        if (ev->join_vals[i] != NULL) {
            for (size_t c = 0; c < ev->join_nvals[i]; c++) hq_val_clear(&ev->join_vals[i][c]);
            free(ev->join_vals[i]);
        }
    }
    memset(ev, 0, sizeof(*ev));
}

static int evidence_capture_for(HoloQueryCursor *cursor, HqTable *table,
                                const HqRowBuf *rb, size_t row_index,
                                const HqVal *flat, HqRowEvidence *ev,
                                char *error, size_t error_len);

/* ---- small helpers ----------------------------------------------------- */

static int ci_eq(const char *a, const char *b) {
    return strcasecmp(a == NULL ? "" : a, b == NULL ? "" : b) == 0;
}

static uint64_t fnv1a(const unsigned char *p, size_t n) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static unsigned char *concat_bytes(const unsigned char *a, size_t alen,
                                   const unsigned char *b, size_t blen,
                                   size_t *out_len) {
    unsigned char *p = (unsigned char *)malloc(alen + blen + 1);
    if (p == NULL) return NULL;
    if (alen) memcpy(p, a, alen);
    if (blen) memcpy(p + alen, b, blen);
    *out_len = alen + blen;
    return p;
}

static size_t hq_val_memory_bytes(const HqVal *v) {
    size_t bytes = sizeof(HqVal);
    if (v->owned && (v->type == HQ_TEXT || v->type == HQ_BLOB)) bytes += v->n + 1;
    return bytes;
}

static int keyset_init(HqKeySet *set) {
    memset(set, 0, sizeof(*set));
    return 0;
}

static void keyset_free(HqKeySet *set) {
    for (size_t i = 0; i < set->cap; i++) free(set->keys[i]);
    free(set->keys); free(set->lens); free(set->hashes);
    memset(set, 0, sizeof(*set));
}

static int keyset_add(HqKeySet *set, const unsigned char *key, size_t len,
                      int *added) {
    uint64_t h = fnv1a(key, len);
    if (set->cap == 0 || (set->count + 1) * 10 >= set->cap * 7) {
        size_t next = set->cap ? set->cap * 2 : 64;
        unsigned char **nk = (unsigned char **)calloc(next, sizeof(unsigned char *));
        size_t *nl = (size_t *)calloc(next, sizeof(size_t));
        uint64_t *nh = (uint64_t *)calloc(next, sizeof(uint64_t));
        if (nk == NULL || nl == NULL || nh == NULL) {
            free(nk); free(nl); free(nh);
            return -1;
        }
        for (size_t i = 0; i < set->cap; i++) {
            if (set->keys[i] == NULL) continue;
            size_t pos = (size_t)(set->hashes[i] & (next - 1));
            while (nk[pos] != NULL) pos = (pos + 1) & (next - 1);
            nk[pos] = set->keys[i];
            nl[pos] = set->lens[i];
            nh[pos] = set->hashes[i];
        }
        free(set->keys); free(set->lens); free(set->hashes);
        set->keys = nk; set->lens = nl; set->hashes = nh; set->cap = next;
    }
    size_t pos = (size_t)(h & (set->cap - 1));
    while (set->keys[pos] != NULL) {
        if (set->hashes[pos] == h && set->lens[pos] == len &&
            (len == 0 || memcmp(set->keys[pos], key, len) == 0)) {
            *added = 0;
            return 0;
        }
        pos = (pos + 1) & (set->cap - 1);
    }
    size_t add_bytes = len + 24; /* key bytes + pointer/length/hash/table overhead */
    if (set->limit > 0 && (set->bytes > set->limit || add_bytes > set->limit - set->bytes))
        return -2;
    unsigned char *copy = (unsigned char *)malloc(len == 0 ? 1 : len);
    if (copy == NULL) return -1;
    if (len) memcpy(copy, key, len);
    set->keys[pos] = copy; set->lens[pos] = len; set->hashes[pos] = h;
    set->count++;
    set->bytes += add_bytes;
    *added = 1;
    return 0;
}

/* Serialize several values into one key with length prefixes. */
static int serialize_values(const HqVal *vals, size_t n, unsigned char **out,
                            size_t *out_len) {
    size_t total = 0;
    unsigned char **parts = NULL;
    size_t *lens = NULL;
    if (n > 0) {
        parts = (unsigned char **)calloc(n, sizeof(unsigned char *));
        lens = (size_t *)calloc(n, sizeof(size_t));
        if (parts == NULL || lens == NULL) { free(parts); free(lens); return -1; }
    }
    for (size_t i = 0; i < n; i++) {
        if (hq_val_serialize(&vals[i], &parts[i], &lens[i]) != 0) {
            for (size_t k = 0; k < i; k++) free(parts[k]);
            free(parts); free(lens);
            return -1;
        }
        if (lens[i] > (size_t)-1 - total - 4) {
            for (size_t k = 0; k <= i; k++) free(parts[k]);
            free(parts); free(lens);
            return -1;
        }
        total += 4 + lens[i];
    }
    unsigned char *buf = (unsigned char *)malloc(total == 0 ? 1 : total);
    if (buf == NULL) {
        for (size_t k = 0; k < n; k++) free(parts[k]);
        free(parts); free(lens);
        return -1;
    }
    size_t used = 0;
    for (size_t i = 0; i < n; i++) {
        uint32_t l = (uint32_t)lens[i];
        memcpy(buf + used, &l, 4); used += 4;
        if (lens[i]) memcpy(buf + used, parts[i], lens[i]);
        used += lens[i];
        free(parts[i]);
    }
    free(parts); free(lens);
    *out = buf; *out_len = total;
    return 0;
}

static int serialize_part_append(unsigned char **buf, size_t *len, size_t *cap,
                                 const HqVal *v) {
    unsigned char *part = NULL;
    size_t plen = 0;
    if (hq_val_serialize(v, &part, &plen) != 0) return -1;
    if (*len + 4 + plen > *cap) {
        size_t next = *cap ? *cap * 2 : 128;
        while (next < *len + 4 + plen) next *= 2;
        unsigned char *grown = (unsigned char *)realloc(*buf, next);
        if (grown == NULL) { free(part); return -1; }
        *buf = grown; *cap = next;
    }
    uint32_t l = (uint32_t)plen;
    memcpy(*buf + *len, &l, 4); *len += 4;
    if (plen) memcpy(*buf + *len, part, plen);
    *len += plen;
    free(part);
    return 0;
}

/* ---- resolution -------------------------------------------------------- */

static int table_base_name_eq(const HqTableRef *ref, const HqTable *t) {
    if (ci_eq(ref->alias, t->bare_name)) return 1;
    return 0;
}

static int find_table_ref_index(const HqStmt *stmt, const char *qualifier) {
    int found = -1;
    for (size_t t = 0; t < stmt->table_count; t++) {
        if (ci_eq(stmt->tables[t].alias, qualifier)) {
            if (found >= 0) return -2;
            found = (int)t;
        } else if (ci_eq(stmt->tables[t].name, qualifier)) {
            if (found >= 0) return -2;
            found = (int)t;
        } else {
            const char *name = stmt->tables[t].name;
            if (strlen(name) > strlen(qualifier) + 1) {
                const char *dot = strrchr(name, '.');
                if (dot != NULL && dot[1] != '\0' && ci_eq(dot + 1, qualifier)) {
                    if (found >= 0) return -2;
                    found = (int)t;
                }
            }
        }
    }
    return found;
}

static HqExpr *new_arena_expr(HqArena *arena, HqExprKind kind) {
    HqExpr *e = (HqExpr *)hq_arena_alloc(arena, sizeof(HqExpr));
    if (e == NULL) return NULL;
    memset(e, 0, sizeof(*e));
    e->kind = kind;
    e->table_index = -1; e->column_index = -1; e->flat_column = -1;
    e->agg_index = -1;
    return e;
}

typedef struct HqJw {
    char *buf;
    size_t len;
    size_t cap;
    int failed;
} HqJw;

static void jw_reserve(HqJw *w, size_t extra) {
    if (w->failed) return;
    if (w->len + extra + 1 <= w->cap) return;
    size_t next = w->cap ? w->cap * 2 : 256;
    while (next < w->len + extra + 1) next *= 2;
    char *grown = (char *)realloc(w->buf, next);
    if (grown == NULL) { w->failed = 1; return; }
    w->buf = grown;
    w->cap = next;
}

static void jw_raw(HqJw *w, const char *s) {
    size_t n = strlen(s);
    jw_reserve(w, n);
    if (w->failed) return;
    memcpy(w->buf + w->len, s, n);
    w->len += n;
    w->buf[w->len] = '\0';
}

static void jw_char(HqJw *w, char c) {
    jw_reserve(w, 1);
    if (w->failed) return;
    w->buf[w->len++] = c;
    w->buf[w->len] = '\0';
}

static int utf8_sequence_len(const unsigned char *p, size_t n) {
    if (n == 0) return -1;
    unsigned char c = p[0];
    if (c < 0x80) return 1;
    int len;
    unsigned int cp;
    if (c >= 0xc2 && c <= 0xdf) { len = 2; cp = c & 0x1f; }
    else if (c >= 0xe0 && c <= 0xef) { len = 3; cp = c & 0x0f; }
    else if (c >= 0xf0 && c <= 0xf4) { len = 4; cp = c & 0x07; }
    else return -1;
    if ((size_t)len > n) return -1;
    for (int i = 1; i < len; i++) {
        if ((p[i] & 0xc0) != 0x80) return -1;
        cp = (cp << 6) | (p[i] & 0x3f);
    }
    if (len == 3 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) return -1;
    if (len == 4 && (cp < 0x10000 || cp > 0x10ffff)) return -1;
    return len;
}

/* Writes a JSON string; returns -1 on invalid UTF-8. */
static int jw_json_string(HqJw *w, const unsigned char *p, size_t n) {
    jw_char(w, '"');
    for (size_t i = 0; i < n;) {
        unsigned char c = p[i];
        if (c < 0x80) {
            if (c == '"' || c == '\\') { jw_char(w, '\\'); jw_char(w, (char)c); }
            else if (c == '\b') jw_raw(w, "\\b");
            else if (c == '\f') jw_raw(w, "\\f");
            else if (c == '\n') jw_raw(w, "\\n");
            else if (c == '\r') jw_raw(w, "\\r");
            else if (c == '\t') jw_raw(w, "\\t");
            else if (c < 0x20) {
                char esc[8];
                snprintf(esc, sizeof(esc), "\\u%04x", c);
                jw_raw(w, esc);
            } else jw_char(w, (char)c);
            i++;
        } else {
            int len = utf8_sequence_len(p + i, n - i);
            if (len < 0) return -1;
            jw_reserve(w, (size_t)len);
            if (w->failed) return -2;
            memcpy(w->buf + w->len, p + i, (size_t)len);
            w->len += (size_t)len;
            w->buf[w->len] = '\0';
            i += (size_t)len;
        }
    }
    jw_char(w, '"');
    if (w->failed) return -2;
    return 0;
}

static int jw_cstr(HqJw *w, const char *s) {
    return jw_json_string(w, (const unsigned char *)(s ? s : ""),
                          s ? strlen(s) : 0);
}

/* ---- name resolution --------------------------------------------------- */

static int expr_table_mask(const HqExpr *e) {
    if (e == NULL) return 0;
    if (e->kind == HQE_COLUMN) return e->table_index >= 0 ? (1 << e->table_index) : 0;
    int m = expr_table_mask(e->a) | expr_table_mask(e->b) | expr_table_mask(e->c);
    for (size_t i = 0; i < e->arg_count; i++) m |= expr_table_mask(e->args[i]);
    return m;
}

static int resolve_expr(HoloQueryCursor *cursor, HqExpr *e, int allow_agg,
                        int inside_agg, char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    if (e == NULL) return 0;
    switch (e->kind) {
    case HQE_LITERAL:
        return 0;
    case HQE_COLUMN: {
        if (e->resolved) return 0;
        int found_table = -1, found_col = -1, matches = 0;
        if (e->table != NULL && e->table[0] != '\0') {
            int ti = find_table_ref_index(stmt, e->table);
            if (ti < 0) {
                snprintf(error, error_len, "unknown or ambiguous table qualifier '%s'",
                         e->table);
                return -1;
            }
            for (size_t c = 0; c < cursor->tables[ti]->column_count; c++) {
                if (ci_eq(cursor->tables[ti]->columns[c].name, e->name)) {
                    found_table = ti; found_col = (int)c; matches = 1; break;
                }
            }
            if (matches == 0) {
                snprintf(error, error_len, "table '%s' has no column '%s'",
                         stmt->tables[ti].alias, e->name);
                return -1;
            }
        } else {
            for (size_t t = 0; t < cursor->table_count; t++) {
                for (size_t c = 0; c < cursor->tables[t]->column_count; c++) {
                    if (ci_eq(cursor->tables[t]->columns[c].name, e->name)) {
                        matches++;
                        if (matches == 1) { found_table = (int)t; found_col = (int)c; }
                    }
                }
            }
            if (matches == 0) {
                snprintf(error, error_len, "unknown column '%s'", e->name);
                return -1;
            }
            if (matches > 1) {
                snprintf(error, error_len, "ambiguous column '%s' (qualify it with a table alias)",
                         e->name);
                return -1;
            }
        }
        e->table_index = found_table;
        e->column_index = found_col;
        e->flat_column = (int)(stmt->table_offsets[found_table] + (size_t)found_col);
        e->affinity = cursor->tables[found_table]->columns[found_col].affinity;
        e->resolved = 1;
        return 0;
    }
    case HQE_STAR:
        snprintf(error, error_len, "'*' is only valid as a top-level select item");
        return -1;
    case HQE_UNARY:
        return resolve_expr(cursor, e->a, allow_agg, inside_agg, error, error_len);
    case HQE_BINARY:
        if (resolve_expr(cursor, e->a, allow_agg, inside_agg, error, error_len) != 0)
            return -1;
        return resolve_expr(cursor, e->b, allow_agg, inside_agg, error, error_len);
    case HQE_BETWEEN:
        if (resolve_expr(cursor, e->a, allow_agg, inside_agg, error, error_len) != 0)
            return -1;
        if (resolve_expr(cursor, e->b, allow_agg, inside_agg, error, error_len) != 0)
            return -1;
        return resolve_expr(cursor, e->c, allow_agg, inside_agg, error, error_len);
    case HQE_IN:
        if (resolve_expr(cursor, e->a, allow_agg, inside_agg, error, error_len) != 0)
            return -1;
        for (size_t i = 0; i < e->arg_count; i++)
            if (resolve_expr(cursor, e->args[i], allow_agg, inside_agg, error, error_len) != 0)
                return -1;
        return 0;
    case HQE_LIKE:
        if (resolve_expr(cursor, e->a, allow_agg, inside_agg, error, error_len) != 0)
            return -1;
        return resolve_expr(cursor, e->b, allow_agg, inside_agg, error, error_len);
    case HQE_ISNULL:
    case HQE_ISBOOL:
        return resolve_expr(cursor, e->a, allow_agg, inside_agg, error, error_len);
    case HQE_ISDISTINCT:
        if (resolve_expr(cursor, e->a, allow_agg, inside_agg, error, error_len) != 0)
            return -1;
        return resolve_expr(cursor, e->b, allow_agg, inside_agg, error, error_len);
    case HQE_MATCH:
        if (inside_agg) {
            snprintf(error, error_len, "full-text predicates inside aggregates are not supported");
            return -1;
        }
        if (resolve_expr(cursor, e->a, allow_agg, inside_agg, error, error_len) != 0)
            return -1;
        if (e->a == NULL || e->a->kind != HQE_COLUMN) {
            snprintf(error, error_len, "MATCH expects a table column as its first argument");
            return -1;
        }
        if (e->b == NULL || e->b->kind != HQE_LITERAL || e->b->literal.type != HQ_TEXT) {
            snprintf(error, error_len, "MATCH query must be a text literal");
            return -1;
        }
        if (memchr(e->b->literal.p, '\0', e->b->literal.n) != NULL) {
            snprintf(error, error_len, "MATCH query may not contain a NUL byte");
            return -1;
        }
        if (e->match_mode == 2) {
            if (e->c == NULL) {
                snprintf(error, error_len, "NEAR requires a positive window size");
                return -1;
            }
            if (resolve_expr(cursor, e->c, 0, 1, error, error_len) != 0) return -1;
            long long g = 0;
            if (e->c->kind != HQE_LITERAL || !hq_val_to_int64(&e->c->literal, &g) || g <= 0) {
                snprintf(error, error_len, "NEAR window must be a positive integer literal");
                return -1;
            }
        } else if (e->match_mode == 4) {
            if (e->c == NULL) {
                snprintf(error, error_len, "MATCH_FUZZY requires a threshold of 0, 1 or 2");
                return -1;
            }
            if (resolve_expr(cursor, e->c, 0, 1, error, error_len) != 0) return -1;
            long long g = 0;
            if (e->c->kind != HQE_LITERAL || !hq_val_to_int64(&e->c->literal, &g) || g < 0 || g > 2) {
                snprintf(error, error_len, "fuzzy threshold must be 0, 1 or 2 integer literal");
                return -1;
            }
        }
        e->resolved = 1;
        return 0;
    case HQE_FUNC:
        for (size_t i = 0; i < e->arg_count; i++)
            if (resolve_expr(cursor, e->args[i], allow_agg, inside_agg, error, error_len) != 0)
                return -1;
        return 0;
    case HQE_AGG: {
        if (!allow_agg) {
            snprintf(error, error_len, "aggregate functions are not allowed here");
            return -1;
        }
        if (inside_agg) {
            snprintf(error, error_len, "nested aggregate functions are not supported");
            return -1;
        }
        const char *name = e->name ? e->name : "";
        int is_count = ci_eq(name, "COUNT");
        if (!(is_count || ci_eq(name, "SUM") || ci_eq(name, "AVG") ||
              ci_eq(name, "TOTAL") || ci_eq(name, "MIN") || ci_eq(name, "MAX") ||
              ci_eq(name, "GROUP_CONCAT") || ci_eq(name, "JSON_GROUP_ARRAY") ||
              ci_eq(name, "JSON_GROUP_OBJECT"))) {
            snprintf(error, error_len, "unknown aggregate function '%s'", name);
            return -1;
        }
        if (e->is_star) {
            if (!is_count || e->arg_count != 0) {
                snprintf(error, error_len, "'*' is only valid in COUNT(*)");
                return -1;
            }
        } else if (e->arg_count != 1 &&
                   !((ci_eq(name, "GROUP_CONCAT") || ci_eq(name, "JSON_GROUP_OBJECT")) &&
                     e->arg_count == 2)) {
            snprintf(error, error_len, "aggregate %s expects exactly one argument", name);
            return -1;
        }
        if (e->distinct && ci_eq(name, "JSON_GROUP_OBJECT")) {
            snprintf(error, error_len, "DISTINCT is not supported for JSON_GROUP_OBJECT");
            return -1;
        }
        for (size_t i = 0; i < e->arg_count; i++)
            if (resolve_expr(cursor, e->args[i], allow_agg, 1, error, error_len) != 0)
                return -1;
        if (stmt->agg_count == stmt->agg_cap) {
            size_t next = stmt->agg_cap ? stmt->agg_cap * 2 : 8;
            HqExpr **grown = (HqExpr **)hq_arena_alloc(&cursor->arena,
                                                        next * sizeof(HqExpr *));
            if (grown == NULL) {
                snprintf(error, error_len, "out of memory collecting aggregates");
                return -1;
            }
            if (stmt->agg_count)
                memcpy(grown, stmt->aggs, stmt->agg_count * sizeof(HqExpr *));
            stmt->aggs = grown;
            stmt->agg_cap = next;
        }
        e->agg_index = (int)stmt->agg_count;
        stmt->aggs[stmt->agg_count++] = e;
        e->resolved = 1;
        return 0;
    }
    }
    snprintf(error, error_len, "unsupported expression");
    return -1;
}

static int table_matches_name(const HqTable *t, const char *name) {
    /* Tables from an aliased source are addressed as alias.table so that two
       attached sources with the same table name never collide.  An unaliased
       catalog exposes bare table names (exposed_name == bare_name). */
    return ci_eq(t->exposed_name, name);
}

static int resolve_tables_and_expand(HoloQueryCursor *cursor, char *error,
                                     size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    size_t nt = stmt->table_count;
    stmt->resolved_tables = (HqTable **)hq_arena_alloc(&cursor->arena,
                                                       nt * sizeof(HqTable *));
    stmt->table_offsets = (size_t *)hq_arena_alloc(&cursor->arena,
                                                   nt * sizeof(size_t));
    if (stmt->resolved_tables == NULL || stmt->table_offsets == NULL) {
        snprintf(error, error_len, "out of memory resolving tables");
        return -1;
    }
    for (size_t i = 0; i < nt; i++) {
        const char *wanted = stmt->tables[i].name;
        HqTable *found = NULL;
        int matches = 0;
        for (size_t c = 0; c < cursor->catalog->count; c++) {
            HqTable *t = cursor->catalog->tables[c];
            if (table_matches_name(t, wanted)) {
                matches++;
                found = t;
            }
        }
        if (matches == 0) {
            snprintf(error, error_len, "unknown table '%s'", wanted);
            return -1;
        }
        if (matches > 1) {
            snprintf(error, error_len, "ambiguous table '%s' (use a source alias such as alias.%s)",
                     wanted, wanted);
            return -1;
        }
        stmt->resolved_tables[i] = found;
    }
    cursor->tables = stmt->resolved_tables;
    cursor->table_count = nt;
    size_t offsets_total = 0;
    for (size_t i = 0; i < nt; i++) {
        stmt->table_offsets[i] = offsets_total;
        offsets_total += cursor->tables[i]->column_count;
    }
    stmt->flat_width = offsets_total;
    cursor->flat_width = offsets_total;
    /* Expand SELECT * / alias.* into explicit column items. */
    size_t expanded_cap = stmt->item_count + 8, expanded_count = 0;
    HqSelectItem *expanded = (HqSelectItem *)hq_arena_alloc(&cursor->arena,
                                                            expanded_cap * sizeof(HqSelectItem));
    if (expanded == NULL) {
        snprintf(error, error_len, "out of memory expanding select list");
        return -1;
    }
    for (size_t i = 0; i < stmt->item_count; i++) {
        HqSelectItem *it = &stmt->items[i];
        if (!it->is_star) {
            if (expanded_count == expanded_cap) {
                size_t next = expanded_cap * 2;
                HqSelectItem *grown = (HqSelectItem *)hq_arena_alloc(&cursor->arena,
                                                                     next * sizeof(HqSelectItem));
                if (grown == NULL) { snprintf(error, error_len, "out of memory"); return -1; }
                memcpy(grown, expanded, expanded_count * sizeof(HqSelectItem));
                expanded = grown; expanded_cap = next;
            }
            expanded[expanded_count++] = *it;
            continue;
        }
        int star_ti = -1;
        if (it->star_table != NULL) {
            star_ti = find_table_ref_index(stmt, it->star_table);
            if (star_ti < 0) {
                snprintf(error, error_len, "unknown or ambiguous table '%s' in %s.*",
                         it->star_table, it->star_table);
                return -1;
            }
        }
        for (size_t t = 0; t < nt; t++) {
            if (star_ti >= 0 && (int)t != star_ti) continue;
            for (size_t c = 0; c < cursor->tables[t]->column_count; c++) {
                if (expanded_count == expanded_cap) {
                    size_t next = expanded_cap * 2;
                    HqSelectItem *grown = (HqSelectItem *)hq_arena_alloc(&cursor->arena,
                                                                         next * sizeof(HqSelectItem));
                    if (grown == NULL) { snprintf(error, error_len, "out of memory"); return -1; }
                    memcpy(grown, expanded, expanded_count * sizeof(HqSelectItem));
                    expanded = grown; expanded_cap = next;
                }
                HqExpr *e = new_arena_expr(&cursor->arena, HQE_COLUMN);
                if (e == NULL) { snprintf(error, error_len, "out of memory"); return -1; }
                e->name = cursor->tables[t]->columns[c].name;
                e->table_index = (int)t;
                e->column_index = (int)c;
                e->flat_column = (int)(stmt->table_offsets[t] + c);
                e->affinity = cursor->tables[t]->columns[c].affinity;
                e->resolved = 1;
                expanded[expanded_count].expr = e;
                expanded[expanded_count].alias = NULL;
                expanded[expanded_count].is_star = 0;
                expanded[expanded_count].star_table = NULL;
                expanded_count++;
            }
        }
        if (star_ti < 0 && expanded_count == 0) {
            snprintf(error, error_len, "table has no columns to expand");
            return -1;
        }
    }
    stmt->items = expanded;
    stmt->item_count = expanded_count;
    return 0;
}

static int bm25_scan_expr(HoloQueryCursor *cursor, HqExpr *e, int top_select,
                          char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    if (e == NULL) return 0;
    if (e->kind == HQE_FUNC && e->name != NULL && strcasecmp(e->name, "BM25") == 0) {
        if (!top_select) {
            snprintf(error, error_len,
                     "BM25 is only supported as a single top-level projection over one TEXT column of a single table");
            return -1;
        }
        if (cursor->bm25_seen) {
            snprintf(error, error_len, "multiple BM25 projections are not supported");
            return -1;
        }
        if (cursor->table_count != 1 || stmt->join_count != 0 || stmt->aggregated ||
            stmt->distinct || stmt->group_count != 0 || stmt->having != NULL) {
            snprintf(error, error_len,
                     "BM25 requires one single table without JOIN, GROUP BY, HAVING, DISTINCT or aggregates");
            return -1;
        }
        if (!cursor->tables[0]->has_bundle_identity) {
            snprintf(error, error_len, "BM25 currently supports a single Holobundle table");
            return -1;
        }
        if (e->arg_count != 2) {
            snprintf(error, error_len, "BM25 expects (text_column, query)");
            return -1;
        }
        HqExpr *col = e->args[0];
        HqExpr *lit = e->args[1];
        if (col == NULL || col->kind != HQE_COLUMN || !col->resolved ||
            col->table_index != 0 || col->column_index < 0 ||
            (size_t)col->column_index >= cursor->tables[0]->column_count) {
            snprintf(error, error_len, "BM25 expects a table column as its first argument");
            return -1;
        }
        if (cursor->tables[0]->columns[col->column_index].affinity != HQ_AFF_TEXT) {
            snprintf(error, error_len, "BM25 requires a TEXT column");
            return -1;
        }
        if (lit == NULL || lit->kind != HQE_LITERAL || lit->literal.type != HQ_TEXT) {
            snprintf(error, error_len, "BM25 query must be a text literal");
            return -1;
        }
        if (memchr(lit->literal.p, '\0', lit->literal.n) != NULL) {
            snprintf(error, error_len, "BM25 query may not contain a NUL byte");
            return -1;
        }
        e->table_index = 0;
        e->column_index = col->column_index;
        e->flat_column = col->flat_column;
        e->affinity = col->affinity;
        e->resolved = 1;
        cursor->bm25_seen = 1;
        cursor->bm25_expr = e;
        return 0;
    }
    if (bm25_scan_expr(cursor, e->a, 0, error, error_len) != 0) return -1;
    if (bm25_scan_expr(cursor, e->b, 0, error, error_len) != 0) return -1;
    if (bm25_scan_expr(cursor, e->c, 0, error, error_len) != 0) return -1;
    for (size_t i = 0; i < e->arg_count; i++)
        if (bm25_scan_expr(cursor, e->args[i], 0, error, error_len) != 0) return -1;
    return 0;
}

static int prepare_bm25_order(HoloQueryCursor *cursor, char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqTable *t = cursor->tables[0];
    int out_idx = -1;
    for (size_t i = 0; i < stmt->item_count; i++)
        if (stmt->items[i].expr == cursor->bm25_expr) out_idx = (int)i;
    if (out_idx < 0) {
        snprintf(error, error_len, "BM25 projection is not a selected column");
        return -1;
    }
    size_t pk_count = 0;
    for (size_t c = 0; c < t->column_count; c++) if (t->columns[c].primary_key) pk_count++;
    int implicit = stmt->order_count == 0;
    size_t base = implicit ? 1 : stmt->order_count;
    size_t total = base + pk_count;
    HqOrderItem *oi = (HqOrderItem *)hq_arena_alloc(&cursor->arena,
                                                    (total ? total : 1) * sizeof(HqOrderItem));
    if (oi == NULL) {
        snprintf(error, error_len, "out of memory preparing BM25 ordering");
        return -1;
    }
    memset(oi, 0, (total ? total : 1) * sizeof(HqOrderItem));
    size_t at = 0;
    if (implicit) {
        oi[at].expr = cursor->bm25_expr;
        oi[at].desc = 1;
        oi[at].out_col = out_idx;
        at++;
    } else {
        for (size_t i = 0; i < stmt->order_count; i++) oi[at++] = stmt->order[i];
    }
    for (size_t c = 0; c < t->column_count; c++) {
        if (!t->columns[c].primary_key) continue;
        HqExpr *ke = new_arena_expr(&cursor->arena, HQE_COLUMN);
        if (ke == NULL) {
            snprintf(error, error_len, "out of memory preparing BM25 tie-break key");
            return -1;
        }
        ke->name = t->columns[c].name;
        ke->table_index = 0;
        ke->column_index = (int)c;
        ke->flat_column = (int)c;
        ke->affinity = t->columns[c].affinity;
        ke->resolved = 1;
        oi[at].expr = ke;
        oi[at].desc = 0;
        oi[at].out_col = -1;
        at++;
    }
    stmt->order = oi;
    stmt->order_count = at;
    return 0;
}

static int bm25_tok_eq(const HqTok *a, const HqTok *b) {
    if (a->value != NULL || b->value != NULL) {
        if (a->value == NULL || b->value == NULL) return 0;
        return a->value_len == b->value_len &&
               (a->value_len == 0 || memcmp(a->value, b->value, a->value_len) == 0);
    }
    return a->len == b->len && memcmp(a->bytes, b->bytes, a->len) == 0;
}

static void bm25_free_terms(HqBm25 *bm) {
    for (size_t i = 0; i < bm->term_count; i++) free(bm->terms[i].value);
    free(bm->terms); free(bm->df); free(bm->idf);
    bm->terms = NULL; bm->df = NULL; bm->idf = NULL;
    bm->term_count = 0; bm->term_cap = 0;
}

static int prepare_bm25_stats(HoloQueryCursor *cursor, char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqTable *t = cursor->tables[0];
    HqExpr *e = cursor->bm25_expr;
    HqExpr *lit = e->args[1];
    int col = e->column_index;
    HqBm25 *bm = &cursor->bm25;
    memset(bm, 0, sizeof(*bm));
    bm->active = 1;
    bm->table_index = 0;
    bm->column_index = (size_t)col;
    bm->output_index = -1;
    for (size_t i = 0; i < stmt->item_count; i++)
        if (stmt->items[i].expr == e) bm->output_index = (int)i;
    bm->k1 = 1.2;
    bm->b = 0.75;
    bm->query = lit->literal.p;
    bm->query_len = lit->literal.n;
    HqTokList q;
    memset(&q, 0, sizeof(q));
    if (hq_tokenize_env_ts(cursor->text_profile, cursor->token_provider, cursor->tradsimpl,
                        HQ_TOKEN_ROLE_QUERY, lit->literal.p, lit->literal.n,
                        &q, error, error_len) != 0)
        return -1;
    if (q.count == 0) {
        hq_tok_list_free(&q);
        snprintf(error, error_len, "full-text query has no tokens");
        return -1;
    }
    bm->terms = (HqTok *)calloc(q.count, sizeof(HqTok));
    bm->df = (size_t *)calloc(q.count, sizeof(size_t));
    bm->idf = (double *)calloc(q.count, sizeof(double));
    if (bm->terms == NULL || bm->df == NULL || bm->idf == NULL) {
        hq_tok_list_free(&q);
        bm25_free_terms(bm);
        memset(bm, 0, sizeof(*bm));
        snprintf(error, error_len, "out of memory preparing BM25 statistics");
        return -1;
    }
    bm->term_cap = q.count;
    for (size_t i = 0; i < q.count; i++) {
        int dup = 0;
        for (size_t k = 0; k < bm->term_count; k++)
            if (bm25_tok_eq(&bm->terms[k], &q.items[i])) { dup = 1; break; }
        if (!dup) {
            HqTok *dst = &bm->terms[bm->term_count];
            *dst = q.items[i];
            dst->value = NULL;
            if (q.items[i].value != NULL) {
                dst->value = (unsigned char *)malloc(q.items[i].value_len ? q.items[i].value_len : 1);
                if (dst->value == NULL) {
                    hq_tok_list_free(&q);
                    bm25_free_terms(bm);
                    memset(bm, 0, sizeof(*bm));
                    snprintf(error, error_len, "out of memory copying BM25 query terms");
                    return -1;
                }
                memcpy(dst->value, q.items[i].value, q.items[i].value_len);
            }
            bm->term_count++;
        }
    }
    hq_tok_list_free(&q);
    clock_t t0 = clock();
    size_t N = 0, total_dl = 0;
    size_t rows = t->row_count;
    for (size_t r = 0; r < rows; r++) {
        HqRowBuf rb;
        memset(&rb, 0, sizeof(rb));
        if (t->read_row(t, r, &rb, error, error_len) != 0) {
            bm25_free_terms(bm);
            memset(bm, 0, sizeof(*bm));
            return -1;
        }
        const HqVal *v = ((size_t)col < rb.count) ? &rb.vals[col] : NULL;
        if (v != NULL && v->type != HQ_NULL) {
            N++;
            if (v->type == HQ_TEXT) {
                HqTokList doc;
                if (hq_tokenize_env_ts(cursor->text_profile, cursor->token_provider, cursor->tradsimpl,
                                    HQ_TOKEN_ROLE_DOC, v->p, v->n, &doc,
                                    error, error_len) != 0) {
                    t->release_row(t, &rb);
                    bm25_free_terms(bm);
                    memset(bm, 0, sizeof(*bm));
                    if (error != NULL && error_len > 0 && error[0] == '\0')
                        snprintf(error, error_len, "failed to tokenize BM25 document");
                    return -1;
                }
                total_dl += doc.count;
                for (size_t k = 0; k < bm->term_count; k++) {
                    for (size_t d = 0; d < doc.count; d++) {
                        if (bm25_tok_eq(&doc.items[d], &bm->terms[k])) { bm->df[k]++; break; }
                    }
                }
                hq_tok_list_free(&doc);
            }
        }
        t->release_row(t, &rb);
    }
    bm->N = N;
    bm->total_doc_len = total_dl;
    bm->avgdl = N ? (double)total_dl / (double)N : 0.0;
    bm->force_empty = (N == 0 || total_dl == 0);
    if (!bm->force_empty) {
        for (size_t k = 0; k < bm->term_count; k++) {
            double df = (double)bm->df[k];
            bm->idf[k] = log(1.0 + ((double)N - df + 0.5) / (df + 0.5));
        }
    }
    bm->elapsed_ms = (size_t)(((double)(clock() - t0) * 1000.0) / (double)CLOCKS_PER_SEC);
    bm->cache_hit = 0;
    return 0;
}

static int resolve_query(HoloQueryCursor *cursor, char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    if (resolve_tables_and_expand(cursor, error, error_len) != 0) return -1;
    if (stmt->join_count > 3) {
        snprintf(error, error_len,
                 "at most three JOINs (four tables) are supported in this version");
        return -1;
    }
    for (size_t i = 0; i < stmt->item_count; i++) {
        if (stmt->items[i].expr == NULL) {
            snprintf(error, error_len, "select item is missing an expression");
            return -1;
        }
        if (resolve_expr(cursor, stmt->items[i].expr, 1, 0, error, error_len) != 0)
            return -1;
    }
    /* GROUP BY: ordinals and select aliases resolve to the selected expression. */
    for (size_t g = 0; g < stmt->group_count; g++) {
        HqExpr *e = stmt->group[g];
        if (e != NULL && e->kind == HQE_LITERAL && e->literal.type == HQ_INT) {
            long long ord = e->literal.i;
            if (ord < 1 || (size_t)ord > stmt->item_count) {
                snprintf(error, error_len, "GROUP BY ordinal %lld is out of range", ord);
                return -1;
            }
            stmt->group[g] = stmt->items[ord - 1].expr;
            e = stmt->group[g];
        } else if (e != NULL && e->kind == HQE_COLUMN &&
                   (e->table == NULL || e->table[0] == '\0')) {
            for (size_t i = 0; i < stmt->item_count; i++) {
                if (stmt->items[i].alias != NULL && ci_eq(stmt->items[i].alias, e->name)) {
                    stmt->group[g] = stmt->items[i].expr;
                    e = stmt->group[g];
                    break;
                }
            }
        }
        if (resolve_expr(cursor, e, 0, 0, error, error_len) != 0) return -1;
    }
    if (stmt->where != NULL &&
        resolve_expr(cursor, stmt->where, 0, 0, error, error_len) != 0)
        return -1;
    for (size_t j = 0; j < stmt->join_count; j++)
        if (resolve_expr(cursor, stmt->joins[j].on, 0, 0, error, error_len) != 0)
            return -1;
    if (stmt->having != NULL &&
        resolve_expr(cursor, stmt->having, 1, 0, error, error_len) != 0)
        return -1;
    for (size_t o = 0; o < stmt->order_count; o++) {
        HqExpr *e = stmt->order[o].expr;
        if (e != NULL && e->kind == HQE_LITERAL && e->literal.type == HQ_INT) {
            long long ord = e->literal.i;
            if (ord < 1 || (size_t)ord > stmt->item_count) {
                snprintf(error, error_len, "ORDER BY ordinal %lld is out of range", ord);
                return -1;
            }
            stmt->order[o].out_col = (int)(ord - 1);
            continue;
        }
        if (e != NULL && e->kind == HQE_COLUMN &&
            (e->table == NULL || e->table[0] == '\0')) {
            int alias_out = -1;
            for (size_t i = 0; i < stmt->item_count; i++) {
                if (stmt->items[i].alias != NULL && ci_eq(stmt->items[i].alias, e->name)) {
                    alias_out = (int)i;
                    break;
                }
            }
            if (alias_out >= 0) {
                stmt->order[o].out_col = alias_out;
                continue;
            }
        }
        if (resolve_expr(cursor, e, 1, 0, error, error_len) != 0) return -1;
    }
    stmt->aggregated = stmt->group_count > 0 || stmt->agg_count > 0;
    if (stmt->having != NULL && !stmt->aggregated) {
        snprintf(error, error_len, "HAVING requires GROUP BY or an aggregate function");
        return -1;
    }
    /* T01: BM25 must be exactly one top-level projection of a supported shape. */
    for (size_t i = 0; i < stmt->item_count; i++)
        if (bm25_scan_expr(cursor, stmt->items[i].expr, 1, error, error_len) != 0) return -1;
    if (bm25_scan_expr(cursor, stmt->where, 0, error, error_len) != 0) return -1;
    for (size_t i = 0; i < stmt->group_count; i++)
        if (bm25_scan_expr(cursor, stmt->group[i], 0, error, error_len) != 0) return -1;
    if (bm25_scan_expr(cursor, stmt->having, 0, error, error_len) != 0) return -1;
    for (size_t i = 0; i < stmt->join_count; i++)
        if (bm25_scan_expr(cursor, stmt->joins[i].on, 0, error, error_len) != 0) return -1;
    for (size_t i = 0; i < stmt->order_count; i++)
        if (bm25_scan_expr(cursor, stmt->order[i].expr, 0, error, error_len) != 0) return -1;
    if (cursor->bm25_seen) {
        cursor->has_bm25 = 1;
        if (prepare_bm25_order(cursor, error, error_len) != 0) return -1;
    }
    return 0;
}

static void collect_needed_walk(HqExpr *e, size_t **list, size_t *count,
                                size_t *cap) {
    if (e == NULL) return;
    if (e->kind == HQE_COLUMN) {
        for (size_t i = 0; i < *count; i++)
            if ((*list)[i] == (size_t)e->flat_column) return;
        if (*count == *cap) {
            size_t next = *cap ? *cap * 2 : 16;
            size_t *grown = (size_t *)realloc(*list, next * sizeof(size_t));
            if (grown == NULL) return;
            *list = grown; *cap = next;
        }
        (*list)[(*count)++] = (size_t)e->flat_column;
        return;
    }
    if (e->kind == HQE_AGG) {
        /* Columns inside aggregate arguments are not needed after grouping. */
        return;
    }
    collect_needed_walk(e->a, list, count, cap);
    collect_needed_walk(e->b, list, count, cap);
    collect_needed_walk(e->c, list, count, cap);
    for (size_t i = 0; i < e->arg_count; i++)
        collect_needed_walk(e->args[i], list, count, cap);
}

static void mark_virtual_needed_walk(HqExpr *e, unsigned char *mask,
                                     size_t column_count, int *all) {
    if (e == NULL || *all) return;
    if (e->kind == HQE_STAR) {
        *all = 1;
        return;
    }
    if (e->kind == HQE_COLUMN) {
        if (e->table_index == 0 && e->flat_column >= 0 &&
            (size_t)e->flat_column < column_count)
            mask[(size_t)e->flat_column] = 1;
        return;
    }
    mark_virtual_needed_walk(e->a, mask, column_count, all);
    mark_virtual_needed_walk(e->b, mask, column_count, all);
    mark_virtual_needed_walk(e->c, mask, column_count, all);
    for (size_t i = 0; i < e->arg_count; i++)
        mark_virtual_needed_walk(e->args[i], mask, column_count, all);
}

/* Single-table virtual drivers may skip columns that cannot affect the query.
 * Joins, EXPLAIN, evidence (which hashes the full exposed row) and any SELECT *
 * keep requesting every column. */
static void prepare_virtual_needed_columns(HoloQueryCursor *cursor) {
    HqStmt *stmt = cursor->stmt;
    if (cursor->table_count != 1 || stmt->join_count != 0 ||
        !cursor->tables[0]->is_virtual_table || stmt->explain ||
        cursor->evidence_enabled)
        return;
    const size_t n = cursor->tables[0]->column_count;
    if (n == 0 || n > 100000) return;
    unsigned char *mask = (unsigned char *)hq_arena_alloc(&cursor->arena, n);
    if (mask == NULL) return;
    memset(mask, 0, n);
    int all = 0;
    for (size_t i = 0; i < stmt->item_count && !all; i++) {
        if (stmt->items[i].is_star) {
            all = 1;
            break;
        }
        mark_virtual_needed_walk(stmt->items[i].expr, mask, n, &all);
    }
    mark_virtual_needed_walk(stmt->where, mask, n, &all);
    mark_virtual_needed_walk(stmt->having, mask, n, &all);
    for (size_t i = 0; i < stmt->group_count && !all; i++)
        mark_virtual_needed_walk(stmt->group[i], mask, n, &all);
    for (size_t i = 0; i < stmt->order_count && !all; i++)
        mark_virtual_needed_walk(stmt->order[i].expr, mask, n, &all);
    for (size_t i = 0; i < stmt->join_count && !all; i++)
        mark_virtual_needed_walk(stmt->joins[i].on, mask, n, &all);
    for (size_t i = 0; i < stmt->agg_count && !all; i++)
        mark_virtual_needed_walk(stmt->aggs[i], mask, n, &all);
    if (all) return;
    hq_virtual_set_needed_columns(cursor->tables[0], mask, n);
}

static int prepare_needed_columns(HoloQueryCursor *cursor, char *error,
                                  size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    if (!stmt->aggregated) {
        cursor->needed_count = 0;
        cursor->grp_map = NULL;
        return 0;
    }
    size_t *list = NULL, count = 0, cap = 0;
    for (size_t i = 0; i < stmt->item_count; i++)
        collect_needed_walk(stmt->items[i].expr, &list, &count, &cap);
    collect_needed_walk(stmt->having, &list, &count, &cap);
    for (size_t o = 0; o < stmt->order_count; o++)
        if (stmt->order[o].out_col < 0)
            collect_needed_walk(stmt->order[o].expr, &list, &count, &cap);
    if (stmt->flat_width > 4000000u) {
        free(list);
        snprintf(error, error_len, "table has too many columns");
        return -1;
    }
    cursor->grp_map = (int *)hq_arena_alloc(&cursor->arena,
                                            stmt->flat_width * sizeof(int));
    if (cursor->grp_map == NULL) {
        free(list);
        snprintf(error, error_len, "out of memory preparing group columns");
        return -1;
    }
    for (size_t i = 0; i < stmt->flat_width; i++) cursor->grp_map[i] = -1;
    for (size_t i = 0; i < count; i++) cursor->grp_map[list[i]] = (int)i;
    cursor->needed_count = count;
    free(list);
    return 0;
}

static int build_output_names(HoloQueryCursor *cursor, char *error,
                              size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    cursor->out_count = stmt->item_count;
    if (stmt->item_count > 100000) {
        snprintf(error, error_len, "too many selected columns");
        return -1;
    }
    cursor->out_names = (char **)hq_arena_alloc(&cursor->arena,
                                                (stmt->item_count ? stmt->item_count : 1) * sizeof(char *));
    if (cursor->out_names == NULL) {
        snprintf(error, error_len, "out of memory naming output columns");
        return -1;
    }
    for (size_t i = 0; i < stmt->item_count; i++) {
        HqSelectItem *it = &stmt->items[i];
        const char *name = NULL;
        char tmp[64];
        if (it->alias != NULL) name = it->alias;
        else if (it->expr->kind == HQE_COLUMN && it->expr->table_index >= 0)
            name = cursor->tables[it->expr->table_index]->columns[it->expr->column_index].name;
        else if (it->expr->kind == HQE_AGG || it->expr->kind == HQE_FUNC) {
            size_t n = strlen(it->expr->name ? it->expr->name : "expr");
            if (n >= sizeof(tmp)) n = sizeof(tmp) - 1;
            for (size_t k = 0; k < n; k++) tmp[k] = (char)tolower((unsigned char)it->expr->name[k]);
            tmp[n] = '\0';
            name = tmp;
            char *copy = hq_arena_strdup(&cursor->arena, name);
            if (copy == NULL) { snprintf(error, error_len, "out of memory"); return -1; }
            cursor->out_names[i] = copy;
            continue;
        } else if (it->expr->kind == HQE_MATCH) name = "match";
        else name = "expr";
        cursor->out_names[i] = hq_arena_strdup(&cursor->arena, name);
        if (cursor->out_names[i] == NULL) {
            snprintf(error, error_len, "out of memory naming output columns");
            return -1;
        }
    }
    return 0;
}

/* ---- output formatting ------------------------------------------------- */

static int jw_base64(HqJw *w, const unsigned char *p, size_t n) {
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    jw_raw(w, "{\"base64\":\"");
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)p[i] << 16;
        if (i + 1 < n) v |= (unsigned)p[i + 1] << 8;
        if (i + 2 < n) v |= p[i + 2];
        jw_char(w, tab[(v >> 18) & 63]);
        jw_char(w, tab[(v >> 12) & 63]);
        jw_char(w, i + 1 < n ? tab[(v >> 6) & 63] : '=');
        jw_char(w, i + 2 < n ? tab[v & 63] : '=');
    }
    jw_raw(w, "\"}");
    return w->failed ? -1 : 0;
}

static int jw_value(HqJw *w, const HqVal *v) {
    if (v->type == HQ_NULL) { jw_raw(w, "null"); return 0; }
    if (v->type == HQ_INT) {
        char tmp[32];
        snprintf(tmp, sizeof(tmp), "%lld", v->i);
        jw_raw(w, tmp);
        return 0;
    }
    if (v->type == HQ_REAL) {
        if (!isfinite(v->r)) return -1;
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "%.17g", v->r);
        jw_raw(w, tmp);
        return 0;
    }
    if (v->type == HQ_BLOB) return jw_base64(w, v->p, v->n);
    int rc = jw_json_string(w, v->p ? v->p : (const unsigned char *)"", v->n);
    return rc == 0 ? 0 : -1;
}

static int format_row_object(HqJw *w, HoloQueryCursor *cursor,
                             const HqVal *vals, size_t nvals, char *error,
                             size_t error_len) {
    jw_char(w, '{');
    for (size_t i = 0; i < nvals; i++) {
        if (i) jw_char(w, ',');
        if (jw_cstr(w, cursor->out_names[i]) != 0) {
            snprintf(error, error_len, "output column name is not valid UTF-8");
            return -1;
        }
        jw_char(w, ':');
        if (jw_value(w, &vals[i]) != 0) {
            if (vals[i].type == HQ_REAL)
                snprintf(error, error_len, "non-finite REAL value cannot be represented in JSON output");
            else
                snprintf(error, error_len, "TEXT value is not valid UTF-8 and cannot be represented losslessly in JSON");
            return -1;
        }
    }
    jw_char(w, '}');
    return 0;
}

static int format_result_row(HoloQueryCursor *cursor, const HqVal *vals,
                             size_t nvals, char *error, size_t error_len) {
    HqJw w;
    memset(&w, 0, sizeof(w));
    if (format_row_object(&w, cursor, vals, nvals, error, error_len) != 0) {
        free(w.buf);
        return -1;
    }
    if (w.failed || w.buf == NULL) {
        free(w.buf);
        snprintf(error, error_len, "out of memory formatting JSON row");
        return -1;
    }
    free(cursor->out_buf);
    cursor->out_buf = w.buf;
    cursor->out_len = w.len;
    cursor->out_cap = w.cap;
    return 0;
}

static int format_evidence_row(HoloQueryCursor *cursor, const HqVal *vals,
                               size_t nvals, const HqRowEvidence *ev,
                               char *error, size_t error_len) {
    HqTable *table = cursor->tables[0];
    int v2 = cursor->evidence_v2;
    HqJw w;
    memset(&w, 0, sizeof(w));
    jw_raw(&w, "{\"row\":");
    if (format_row_object(&w, cursor, vals, nvals, error, error_len) != 0) {
        free(w.buf);
        return -1;
    }
    char num[256];
    if (ev->is_join) {
        jw_raw(&w, ",\"evidence\":{\"kind\":\"holo.query.evidence.v1\",\"query_shape\":\"inner_join\",\"sides\":[");
        for (size_t si = 0; si < cursor->table_count; si++) {
            if (si) jw_char(&w, ',');
            if (ev->join_ev[si] == NULL || ev->join_vals[si] == NULL) {
                free(w.buf);
                snprintf(error, error_len, "join evidence side %lu is unavailable",
                         (unsigned long)si);
                return -1;
            }
            HqTable *st = cursor->tables[si];
            HqTable *side_tables[1] = { st };
            HoloQueryCursor side = *cursor;
            side.tables = side_tables;
            side.table_count = 1;
            side.out_buf = NULL; side.out_len = 0; side.out_cap = 0;
            side.out_names = (char **)calloc(st->column_count ? st->column_count : 1, sizeof(char *));
            if (side.out_names == NULL) {
                free(w.buf);
                snprintf(error, error_len, "out of memory formatting join side evidence");
                return -1;
            }
            for (size_t c = 0; c < st->column_count; c++)
                side.out_names[c] = st->columns[c].name;
            side.out_count = st->column_count;
            if (format_evidence_row(&side, ev->join_vals[si], ev->join_nvals[si],
                                    ev->join_ev[si], error, error_len) != 0) {
                free(side.out_names); free(side.out_buf); free(w.buf);
                return -1;
            }
            free(side.out_names);
            if (side.out_buf != NULL) jw_raw(&w, side.out_buf);
            free(side.out_buf);
        }
        jw_raw(&w, "],\"access\":{\"path\":\"");
        jw_raw(&w, cursor->access_name);
        jw_raw(&w, "\",\"index\":null},\"assertions\":[\"row_exists\",\"sides_from_join_inputs\",\"sides_hashed_against_their_own_source_basis\",\"projected_values_from_joined_row\"],\"limits\":[\"page_and_region_mapping_not_asserted\",\"similarity_is_not_provenance\",\"join_evidence_has_no_single_row_primary_key\",\"join_fulltext_ranges_not_reported\"]}");
    } else if (ev->generic) {
        jw_raw(&w, ",\"evidence\":{\"kind\":\"holo.query.evidence.v1\",\"source\":{\"format\":");
        jw_cstr(&w, ev->v_format != NULL ? ev->v_format : "virtual");
        jw_raw(&w, ",\"package_id\":");
        jw_cstr(&w, ev->v_package_id != NULL ? ev->v_package_id : "");
        if (ev->v_snapshot != NULL) {
            jw_raw(&w, ",\"snapshot\":");
            jw_cstr(&w, ev->v_snapshot);
        }
        if (ev->v_file_path != NULL) {
            jw_raw(&w, ",\"file_path\":");
            jw_cstr(&w, ev->v_file_path);
        }
        if (ev->v_file_size > 0) {
            snprintf(num, sizeof(num), ",\"file_size\":%llu",
                     (unsigned long long)ev->v_file_size);
            jw_raw(&w, num);
        }
        jw_raw(&w, "},\"table\":");
        jw_cstr(&w, ev->v_table != NULL ? ev->v_table : table->bare_name);
        snprintf(num, sizeof(num), ",\"row_index\":%llu,\"object_id\":",
                 (unsigned long long)ev->row_index);
        jw_raw(&w, num);
        if (ev->v_object_id != NULL) jw_cstr(&w, ev->v_object_id);
        else jw_raw(&w, "null");
        if (ev->generic_raw_hash) {
            snprintf(num, sizeof(num),
                     ",\"row_record_bytes\":%lu,\"row_sha256\":\"%s\",\"row_hash_basis\":\"raw_row_bytes\",\"primary_key\":",
                     (unsigned long)ev->row_record_bytes, ev->row_sha256);
            jw_raw(&w, num);
        } else {
            jw_raw(&w, ",\"row_sha256\":\"");
            jw_raw(&w, ev->row_sha256);
            jw_raw(&w, "\",\"row_hash_basis\":\"canonical_row_values_v1\",\"primary_key\":");
        }
        if (ev->v_pk_column != NULL && ev->v_pk_value != NULL) {
            jw_raw(&w, "{\"column\":");
            jw_cstr(&w, ev->v_pk_column);
            jw_raw(&w, ",\"value\":");
            jw_cstr(&w, ev->v_pk_value);
            jw_raw(&w, "}");
        } else {
            jw_raw(&w, "null");
        }
        jw_raw(&w, ",\"relation_type\":");
        if (ev->v_relation != NULL) jw_cstr(&w, ev->v_relation);
        else jw_raw(&w, "null");
        jw_raw(&w, ",\"matched_ranges\":[],\"access\":{\"path\":\"");
        jw_raw(&w, cursor->access_name);
        if (ev->generic_raw_hash) {
            jw_raw(&w, "\",\"index\":null},\"assertions\":[\"row_exists\",\"row_object_id_from_source\",\"row_sha256_of_raw_row_bytes\",\"projected_values_from_row\"],\"limits\":[\"page_and_region_mapping_not_asserted\",\"similarity_is_not_provenance\",\"source_content_digest_not_asserted\"]}");
        } else {
            jw_raw(&w, "\",\"index\":null},\"assertions\":[\"row_exists\",\"row_object_id_from_source\",\"row_sha256_of_canonical_row_values\",\"projected_values_from_row\"],\"limits\":[\"page_and_region_mapping_not_asserted\",\"similarity_is_not_provenance\",\"source_content_digest_not_asserted\"]}");
        }
    } else {
        jw_raw(&w, ",\"evidence\":{\"kind\":\"");
        jw_raw(&w, v2 ? "holo.query.evidence.v2" : "holo.query.evidence.v1");
        jw_raw(&w, "\",\"source\":{\"format\":\"holo.bundle.v1\",\"package_id\":");
        if (jw_cstr(&w, table->package_id != NULL ? table->package_id : "") != 0) {
            free(w.buf);
            snprintf(error, error_len, "bundle package_id is not valid UTF-8");
            return -1;
        }
        jw_raw(&w, ",\"catalog_sha256\":\"");
        jw_raw(&w, table->catalog_sha256);
        snprintf(num, sizeof(num),
                 "\",\"file_size\":%llu",
                 (unsigned long long)table->source_file_size);
        jw_raw(&w, num);
        if (v2) {
            jw_raw(&w, ",\"repo\":");
            if (jw_cstr(&w, table->package_id != NULL ? table->package_id : "") != 0) {
                free(w.buf);
                snprintf(error, error_len, "bundle package_id is not valid UTF-8");
                return -1;
            }
        }
        jw_raw(&w, "},\"table\":");
        if (jw_cstr(&w, table->bare_name) != 0) {
            free(w.buf);
            snprintf(error, error_len, "table name is not valid UTF-8");
            return -1;
        }
        snprintf(num, sizeof(num),
                 ",\"row_index\":%llu,\"row_record_bytes\":%lu,\"row_sha256\":\"%s\"",
                 (unsigned long long)ev->row_index, (unsigned long)ev->row_record_bytes,
                 ev->row_sha256);
        jw_raw(&w, num);
        if (ev->has_pk) {
            jw_raw(&w, ",\"primary_key\":{\"column\":");
            if (jw_cstr(&w, ev->pk_column) != 0) {
                free(w.buf);
                snprintf(error, error_len, "primary key column name is not valid UTF-8");
                return -1;
            }
            jw_raw(&w, ",\"value\":");
            if (jw_value(&w, &ev->pk_value) != 0) {
                free(w.buf);
                snprintf(error, error_len, "primary key value cannot be represented in evidence JSON");
                return -1;
            }
            jw_raw(&w, "}");
        } else {
            jw_raw(&w, ",\"primary_key\":null");
        }
        jw_raw(&w, ",\"matched_ranges\":[");
        for (size_t i = 0; i < ev->range_count; i++) {
            if (i) jw_char(&w, ',');
            jw_raw(&w, "{\"column\":");
            if (jw_cstr(&w, ev->ranges[i].column) != 0) {
                free(w.buf);
                snprintf(error, error_len, "matched column name is not valid UTF-8");
                return -1;
            }
            if (v2)
                snprintf(num, sizeof(num),
                         ",\"byte_start\":%lu,\"byte_end\":%lu,\"unit\":\"utf8_bytes\",\"hit_kind\":\"%s\"}",
                         (unsigned long)ev->ranges[i].start,
                         (unsigned long)ev->ranges[i].end,
                         ev->ranges[i].hit_kind[0] ? ev->ranges[i].hit_kind : "term");
            else
                snprintf(num, sizeof(num),
                         ",\"byte_start\":%lu,\"byte_end\":%lu,\"unit\":\"utf8_bytes\"}",
                         (unsigned long)ev->ranges[i].start,
                         (unsigned long)ev->ranges[i].end);
            jw_raw(&w, num);
        }
        jw_raw(&w, "],\"access\":{\"path\":\"");
        jw_raw(&w, cursor->access_name);
        int index_used = ci_eq(cursor->access_name, "hidx1") ||
                         ci_eq(cursor->access_name, "htxt1") ||
                         ci_eq(cursor->access_name, "store_index") ||
                         ci_eq(cursor->access_name, "store_text");
        if (index_used) {
            jw_raw(&w, "\",\"index\":\"");
            jw_raw(&w, cursor->access_name);
            jw_raw(&w, "\"}");
        } else {
            jw_raw(&w, "\",\"index\":null}");
        }
        jw_raw(&w, ",\"assertions\":[\"row_exists\",\"row_sha256_of_raw_record_bytes\",\"projected_values_from_row\",\"matched_ranges_from_row_value_tokens\"],\"limits\":[\"page_and_region_mapping_not_asserted\",\"similarity_is_not_provenance\",\"index_no_match_does_not_prove_row_absence_when_fallback_disabled\"]");
        if (v2) {
            char hex[65], id_buf[192], digest_buf[128];
            const char *an_name, *an_id, *an_digest;
            if (cursor->token_provider != NULL) {
                an_name = "tokens";
                snprintf(id_buf, sizeof(id_buf), "%s", cursor->token_provider->config_id);
                snprintf(digest_buf, sizeof(digest_buf), "%s", cursor->token_provider->config_digest);
                an_id = id_buf; an_digest = digest_buf;
            } else {
                an_name = holo_text_profile_name((HoloTextProfile)cursor->text_profile);
                snprintf(id_buf, sizeof(id_buf), "holo.analysis.v1:%s", an_name);
                const char *an_json = holo_text_analysis_config_json((HoloTextProfile)cursor->text_profile);
                holo_sha256_hex(an_json, strlen(an_json), hex);
                snprintf(digest_buf, sizeof(digest_buf), "sha256:%s", hex);
                if (cursor->tradsimpl != NULL) {
                    char combined[1024];
                    snprintf(combined, sizeof(combined), "%s|%s", an_json,
                             hq_tradsimpl_config_json(cursor->tradsimpl));
                    holo_sha256_hex(combined, strlen(combined), hex);
                    snprintf(digest_buf, sizeof(digest_buf), "sha256:%s", hex);
                }
                an_id = id_buf; an_digest = digest_buf;
            }
            jw_raw(&w, ",\"analysis\":{\"profile\":");
            jw_cstr(&w, an_name);
            jw_raw(&w, ",\"id\":");
            jw_cstr(&w, an_id);
            jw_raw(&w, ",\"digest\":");
            jw_cstr(&w, an_digest);
            jw_raw(&w, ",\"unicode_version\":\"16.0.0\",\"transform\":");
            jw_cstr(&w, cursor->tradsimpl != NULL ? "tradsimpl" : "none");
            jw_raw(&w, ",\"rules_digest\":");
            if (cursor->tradsimpl != NULL) jw_cstr(&w, hq_tradsimpl_digest(cursor->tradsimpl));
            else jw_raw(&w, "null");
            jw_raw(&w, "}");
            snprintf(num, sizeof(num),
                     ",\"hits\":{\"returned\":%lu,\"total\":%lu,\"truncated\":%s,\"range_cap\":%d}",
                     (unsigned long)ev->range_count,
                     (unsigned long)(ev->range_total < ev->range_count ? ev->range_count : ev->range_total),
                     ev->range_truncated || ev->range_total > ev->range_count ? "true" : "false",
                     HQ_EV_MAX_RANGES);
            jw_raw(&w, num);
            jw_raw(&w, ",\"hit_kinds\":[");
            for (size_t i = 0; i < ev->range_count; i++) {
                if (i) jw_char(&w, ',');
                jw_cstr(&w, ev->ranges[i].hit_kind[0] ? ev->ranges[i].hit_kind : "term");
            }
            jw_raw(&w, "]");
            if (cursor->has_bm25 && cursor->bm25.output_index >= 0 &&
                (size_t)cursor->bm25.output_index < nvals &&
                vals[cursor->bm25.output_index].type == HQ_REAL) {
                snprintf(num, sizeof(num),
                         ",\"score\":{\"channel\":\"bm25\",\"value\":%.17g,\"rank\":%d}",
                         vals[cursor->bm25.output_index].r,
                         cursor->current_rank > 0 ? cursor->current_rank : 1);
                jw_raw(&w, num);
            } else {
                jw_raw(&w, ",\"score\":null");
            }
            jw_raw(&w, ",\"integrity\":{\"status\":\"ok\",\"checks\":[\"bm25_stats_full_column\",\"original_byte_ranges\"]}");
        } else {
            jw_raw(&w, "}");
        }
        if (v2) jw_raw(&w, "}");
    }
    jw_char(&w, '}');
    if (w.failed || w.buf == NULL) {
        free(w.buf);
        snprintf(error, error_len, "out of memory formatting evidence JSON");
        return -1;
    }
    free(cursor->out_buf);
    cursor->out_buf = w.buf;
    cursor->out_len = w.len;
    cursor->out_cap = w.cap;
    return 0;
}

/* Format one row (optionally wrapped with evidence) and hand ownership of the
 * JSON bytes to the caller.  Used for external-sort spill rows. */
static int format_row_owned_json(HoloQueryCursor *cursor, const HqVal *vals,
                                 size_t nvals, const HqRowEvidence *ev,
                                 char **json_out, size_t *len_out,
                                 char *error, size_t error_len) {
    int rc = ev != NULL
                 ? format_evidence_row(cursor, vals, nvals, ev, error, error_len)
                 : format_result_row(cursor, vals, nvals, error, error_len);
    if (rc != 0) return -1;
    *json_out = cursor->out_buf;
    *len_out = cursor->out_len;
    cursor->out_buf = NULL;
    cursor->out_len = 0;
    cursor->out_cap = 0;
    return 0;
}

/* ---- group hash table -------------------------------------------------- */

static int group_rehash(HoloQueryCursor *cursor, size_t next) {
    size_t *buckets = (size_t *)calloc(next, sizeof(size_t));
    if (buckets == NULL) return -1;
    for (size_t i = 0; i < cursor->group_count; i++) {
        HqGroup *g = &cursor->groups[i];
        size_t pos = (size_t)(g->hash & (next - 1));
        while (buckets[pos] != 0) pos = (pos + 1) & (next - 1);
        buckets[pos] = i + 1;
    }
    free(cursor->group_buckets);
    cursor->group_buckets = buckets;
    cursor->group_nbuckets = next;
    return 0;
}

static void group_copy_rep(HoloQueryCursor *cursor, HqGroup *g,
                           const HqVal *flat) {
    if (cursor->needed_count == 0) { g->rep = NULL; return; }
    g->rep = (HqVal *)calloc(cursor->needed_count, sizeof(HqVal));
    if (g->rep == NULL) return;
    for (size_t c = 0; c < cursor->stmt->flat_width; c++) {
        int slot = cursor->grp_map[c];
        if (slot >= 0) hq_val_copy(&g->rep[slot], &flat[c]);
    }
}

static int group_new(HoloQueryCursor *cursor, const unsigned char *key,
                     size_t key_len, uint64_t hash, const HqVal *flat,
                     const HqVal *rep_direct,
                     size_t *index_out, char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    if (cursor->group_count == cursor->group_cap) {
        size_t next = cursor->group_cap ? cursor->group_cap * 2 : 32;
        HqGroup *grown = (HqGroup *)realloc(cursor->groups, next * sizeof(HqGroup));
        if (grown == NULL) {
            snprintf(error, error_len, "out of memory growing group table");
            return -1;
        }
        cursor->groups = grown;
        cursor->group_cap = next;
    }
    if (cursor->group_nbuckets == 0 ||
        (cursor->group_count + 1) * 10 >= cursor->group_nbuckets * 7) {
        size_t next = cursor->group_nbuckets ? cursor->group_nbuckets * 2 : 64;
        if (group_rehash(cursor, next) != 0) {
            snprintf(error, error_len, "out of memory growing group hash table");
            return -1;
        }
    }
    size_t idx = cursor->group_count++;
    HqGroup *g = &cursor->groups[idx];
    memset(g, 0, sizeof(*g));
    g->key = (unsigned char *)malloc(key_len == 0 ? 1 : key_len);
    if (g->key == NULL) {
        snprintf(error, error_len, "out of memory creating group");
        return -1;
    }
    if (key_len) memcpy(g->key, key, key_len);
    g->key_len = key_len;
    g->hash = hash;
    if (stmt->agg_count > 0) {
        g->aggs = (HqAggState *)calloc(stmt->agg_count, sizeof(HqAggState));
        if (g->aggs == NULL) {
            snprintf(error, error_len, "out of memory creating group aggregates");
            return -1;
        }
        size_t agg_limit = cursor->hash_memory_limit_bytes ? cursor->hash_memory_limit_bytes
                                                            : 256ULL * 1024 * 1024;
        for (size_t a = 0; a < stmt->agg_count; a++) {
            hq_agg_init(&g->aggs[a]);
            g->aggs[a].distinct_limit = agg_limit;
        }
    }
    if (rep_direct != NULL) {
        if (cursor->needed_count > 0) {
            g->rep = (HqVal *)calloc(cursor->needed_count, sizeof(HqVal));
            if (g->rep == NULL) {
                snprintf(error, error_len, "out of memory copying group row");
                return -1;
            }
            for (size_t s = 0; s < cursor->needed_count; s++) {
                if (rep_direct[s].type == HQ_NULL) continue;
                hq_val_copy(&g->rep[s], &rep_direct[s]);
                if (g->rep[s].type == HQ_NULL) {
                    snprintf(error, error_len, "out of memory copying group row");
                    return -1;
                }
            }
        }
    } else if (flat != NULL) {
        group_copy_rep(cursor, g, flat);
    }
    size_t pos = (size_t)(hash & (cursor->group_nbuckets - 1));
    while (cursor->group_buckets[pos] != 0)
        pos = (pos + 1) & (cursor->group_nbuckets - 1);
    cursor->group_buckets[pos] = idx + 1;
    *index_out = idx;
    return 0;
}

static int group_lookup_or_add(HoloQueryCursor *cursor,
                               const unsigned char *key, size_t key_len,
                               const HqVal *flat, size_t *index_out,
                               int *created, char *error, size_t error_len) {
    uint64_t hash = fnv1a(key, key_len);
    if (cursor->group_nbuckets > 0) {
        size_t pos = (size_t)(hash & (cursor->group_nbuckets - 1));
        while (cursor->group_buckets[pos] != 0) {
            size_t idx = cursor->group_buckets[pos] - 1;
            HqGroup *g = &cursor->groups[idx];
            if (g->hash == hash && g->key_len == key_len &&
                (key_len == 0 || memcmp(g->key, key, key_len) == 0)) {
                *index_out = idx;
                *created = 0;
                return 0;
            }
            pos = (pos + 1) & (cursor->group_nbuckets - 1);
        }
    }
    if (group_new(cursor, key, key_len, hash, flat, NULL, index_out, error, error_len) != 0)
        return -1;
    HqGroup *ng = &cursor->groups[*index_out];
    size_t added = sizeof(HqGroup) + ng->key_len + 64;
    added += cursor->stmt->agg_count * sizeof(HqAggState);
    if (ng->rep != NULL) {
        added += cursor->needed_count * sizeof(HqVal);
        for (size_t i = 0; i < cursor->needed_count; i++) {
            if ((ng->rep[i].type == HQ_TEXT || ng->rep[i].type == HQ_BLOB) && ng->rep[i].owned)
                added += ng->rep[i].n + 1;
        }
    }
    size_t limit = cursor->hash_memory_limit_bytes ? cursor->hash_memory_limit_bytes
                                                    : 256ULL * 1024 * 1024;
    if (cursor->hash_bytes > limit || added > limit - cursor->hash_bytes)
        return -2;
    cursor->hash_bytes += added;
    *created = 1;
    return 0;
}

/* Like group_lookup_or_add, but the representative row values have already
 * been evaluated (used when replaying spilled GROUP BY input).  Returns -2
 * when the caller must split the spill partition instead of failing. */
static int group_lookup_or_add_rep(HoloQueryCursor *cursor,
                                   const unsigned char *key, size_t key_len,
                                   const HqVal *rep, size_t *index_out,
                                   int *created, char *error, size_t error_len) {
    uint64_t hash = fnv1a(key, key_len);
    if (cursor->group_nbuckets > 0) {
        size_t pos = (size_t)(hash & (cursor->group_nbuckets - 1));
        while (cursor->group_buckets[pos] != 0) {
            size_t idx = cursor->group_buckets[pos] - 1;
            HqGroup *g = &cursor->groups[idx];
            if (g->hash == hash && g->key_len == key_len &&
                (key_len == 0 || memcmp(g->key, key, key_len) == 0)) {
                *index_out = idx;
                *created = 0;
                return 0;
            }
            pos = (pos + 1) & (cursor->group_nbuckets - 1);
        }
    }
    size_t added = sizeof(HqGroup) + key_len + 64;
    added += cursor->stmt->agg_count * sizeof(HqAggState);
    for (size_t i = 0; rep != NULL && i < cursor->needed_count; i++) {
        added += sizeof(HqVal);
        if (rep[i].type == HQ_TEXT || rep[i].type == HQ_BLOB)
            added += rep[i].n + 1;
    }
    size_t limit = cursor->hash_memory_limit_bytes ? cursor->hash_memory_limit_bytes
                                                    : 256ULL * 1024 * 1024;
    if (cursor->hash_bytes > limit || added > limit - cursor->hash_bytes)
        return -2;
    if (group_new(cursor, key, key_len, hash, NULL, rep ? rep : NULL,
                  index_out, error, error_len) != 0)
        return -1;
    cursor->hash_bytes += added;
    *created = 1;
    return 0;
}

static int feed_group(HoloQueryCursor *cursor, HqGroup *g, const HqVal *flat,
                      char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqEval ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.stmt = stmt;
    ctx.tables = (const HqTable **)cursor->tables;
    ctx.table_count = cursor->table_count;
    ctx.flat = flat;
    ctx.text_profile = cursor->text_profile;
    ctx.token_provider = cursor->token_provider;
    ctx.tradsimpl = cursor->tradsimpl;
    ctx.error = error;
    ctx.error_len = error_len;
    if (g->rep == NULL && stmt->group_count == 0 && cursor->needed_count > 0 &&
        flat != NULL) {
        group_copy_rep(cursor, g, flat);
        if (g->rep == NULL) {
            snprintf(error, error_len, "out of memory copying group row");
            return -1;
        }
    }
    for (size_t a = 0; a < stmt->agg_count; a++) {
        HqExpr *agg = stmt->aggs[a];
        HqVal arg;
        memset(&arg, 0, sizeof(arg));
        const HqVal *vp = NULL;
        if (!(agg->is_star && ci_eq(agg->name, "COUNT"))) {
            if (hq_eval_expr(&ctx, agg->args[0], &arg) != 0) return -1;
            vp = &arg;
        }
        HqVal sep; memset(&sep, 0, sizeof(sep));
        const HqVal *sepp = NULL;
        if (agg->arg_count == 2 &&
            (ci_eq(agg->name, "GROUP_CONCAT") || ci_eq(agg->name, "JSON_GROUP_OBJECT"))) {
            if (hq_eval_expr(&ctx, agg->args[1], &sep) != 0) { hq_val_clear(&arg); return -1; }
            sepp = &sep;
        }
        int rc = hq_agg_feed(agg, &g->aggs[a], vp, sepp, error, error_len);
        hq_val_clear(&sep);
        hq_val_clear(&arg);
        if (rc != 0) return -1;
    }
    g->had_rows = 1;
    return 0;
}

/* Feed one group from already evaluated aggregate arguments/separators. */
static int feed_group_values(HoloQueryCursor *cursor, HqGroup *g,
                             const HqVal *args, const HqVal *seps,
                             char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    for (size_t a = 0; a < stmt->agg_count; a++) {
        HqExpr *agg = stmt->aggs[a];
        const HqVal *vp = NULL;
        if (!(agg->is_star && ci_eq(agg->name, "COUNT"))) vp = &args[a];
        const HqVal *sepp = NULL;
        if (agg->arg_count == 2 &&
            (ci_eq(agg->name, "GROUP_CONCAT") || ci_eq(agg->name, "JSON_GROUP_OBJECT")))
            sepp = &seps[a];
        if (hq_agg_feed(agg, &g->aggs[a], vp, sepp, error, error_len) != 0)
            return -1;
    }
    g->had_rows = 1;
    return 0;
}

/* ---- spilled-group row record encoding --------------------------------- */

typedef struct HqRecBuf {
    unsigned char *p;
    size_t len, cap;
    int failed;
} HqRecBuf;

static void rec_reserve(HqRecBuf *b, size_t extra) {
    if (b->failed) return;
    if (extra > (size_t)-1 - b->len) { b->failed = 1; return; }
    size_t need = b->len + extra;
    if (need <= b->cap) return;
    size_t next = b->cap ? b->cap : 256;
    while (next < need) {
        if (next > (size_t)-1 / 2) { next = need; break; }
        next *= 2;
    }
    unsigned char *grown = (unsigned char *)realloc(b->p, next);
    if (grown == NULL) { b->failed = 1; return; }
    b->p = grown;
    b->cap = next;
}

static void rec_bytes(HqRecBuf *b, const void *p, size_t n) {
    rec_reserve(b, n);
    if (b->failed || n == 0) return;
    memcpy(b->p + b->len, p, n);
    b->len += n;
}

static void rec_u32(HqRecBuf *b, uint32_t v) {
    unsigned char x[4] = { (unsigned char)v, (unsigned char)(v >> 8),
                           (unsigned char)(v >> 16), (unsigned char)(v >> 24) };
    rec_bytes(b, x, 4);
}

static void rec_u64(HqRecBuf *b, uint64_t v) {
    unsigned char x[8];
    for (int i = 0; i < 8; i++) x[i] = (unsigned char)(v >> (8 * i));
    rec_bytes(b, x, 8);
}

static void rec_val(HqRecBuf *b, const HqVal *v) {
    if (b->failed) return;
    unsigned char tag = (unsigned char)v->type;
    if (tag > HQ_BLOB) { b->failed = 1; return; }
    rec_bytes(b, &tag, 1);
    if (tag == HQ_INT) {
        rec_u64(b, (uint64_t)v->i);
    } else if (tag == HQ_REAL) {
        uint64_t bits = 0;
        memcpy(&bits, &v->r, 8);
        rec_u64(b, bits);
    } else if (tag == HQ_TEXT || tag == HQ_BLOB) {
        if (v->n > 0 && v->p == NULL) { b->failed = 1; return; }
        rec_u64(b, (uint64_t)v->n);
        if (v->n > 0) rec_bytes(b, v->p, v->n);
    }
}

static int rec_get_bytes(const unsigned char **cur, const unsigned char *end,
                         size_t n, const unsigned char **out) {
    if ((size_t)(end - *cur) < n) return -1;
    *out = *cur;
    *cur += n;
    return 0;
}

static int rec_get_val(const unsigned char **cur, const unsigned char *end,
                       HqVal *v) {
    memset(v, 0, sizeof(*v));
    const unsigned char *tagp = NULL;
    if (rec_get_bytes(cur, end, 1, &tagp) != 0) return -1;
    unsigned char tag = *tagp;
    if (tag == HQ_NULL) { v->type = HQ_NULL; return 0; }
    if (tag == HQ_INT) {
        const unsigned char *x = NULL;
        if (rec_get_bytes(cur, end, 8, &x) != 0) return -1;
        uint64_t u = 0;
        for (int i = 7; i >= 0; i--) u = (u << 8) | x[i];
        v->type = HQ_INT;
        v->i = (long long)u;
        return 0;
    }
    if (tag == HQ_REAL) {
        const unsigned char *x = NULL;
        if (rec_get_bytes(cur, end, 8, &x) != 0) return -1;
        uint64_t bits = 0;
        for (int i = 7; i >= 0; i--) bits = (bits << 8) | x[i];
        v->type = HQ_REAL;
        memcpy(&v->r, &bits, 8);
        return 0;
    }
    if (tag == HQ_TEXT || tag == HQ_BLOB) {
        const unsigned char *x = NULL;
        if (rec_get_bytes(cur, end, 8, &x) != 0) return -1;
        uint64_t n64 = 0;
        for (int i = 7; i >= 0; i--) n64 = (n64 << 8) | x[i];
        if (n64 > (uint64_t)((size_t)-1) - 1) return -1;
        size_t n = (size_t)n64;
        const unsigned char *bytes = NULL;
        if (rec_get_bytes(cur, end, n, &bytes) != 0) return -1;
        unsigned char *copy = (unsigned char *)malloc(n == 0 ? 1 : n);
        if (copy == NULL) return -1;
        if (n > 0) memcpy(copy, bytes, n);
        if (n == 0) copy[0] = 0;
        v->type = tag;
        v->p = copy;
        v->n = n;
        v->owned = 1;
        return 0;
    }
    return -1;
}

static uint32_t rec_read_u32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ---- input iteration (single table and two-table hash join) ------------ */

static void release_current_row(HoloQueryCursor *cursor) {
    if (cursor->cur_row_valid) {
        cursor->tables[0]->release_row(cursor->tables[0], &cursor->cur_row);
        cursor->cur_row_valid = 0;
    }
}

static int eval_where_flat(HoloQueryCursor *cursor, const HqVal *flat,
                           char *error, size_t error_len, int *pass) {
    *pass = 1;
    if (cursor->stmt->where == NULL) return 0;
    HqEval ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.stmt = cursor->stmt;
    ctx.tables = (const HqTable **)cursor->tables;
    ctx.table_count = cursor->table_count;
    ctx.flat = flat;
    ctx.text_profile = cursor->text_profile;
    ctx.token_provider = cursor->token_provider;
    ctx.tradsimpl = cursor->tradsimpl;
    ctx.error = error;
    ctx.error_len = error_len;
    int truth = 0;
    if (hq_eval_truth(&ctx, cursor->stmt->where, &truth) != 0) return -1;
    *pass = truth == 1;
    return 0;
}

static int join_release_probe(HoloQueryCursor *cursor) {
    HqJoinPlan *p = &cursor->join;
    if (p->probe_row_valid) {
        HqTable *probe = cursor->tables[1 - p->build_idx];
        probe->release_row(probe, &p->probe_row);
        p->probe_row_valid = 0;
    }
    return 0;
}

static void join_entry_free(HqJoinEntry *e, HqTable *bt) {
    if (e == NULL) return;
    if (e->vals != NULL) {
        for (size_t c = 0; bt != NULL && c < bt->column_count; c++)
            hq_val_clear(&e->vals[c]);
        free(e->vals);
    }
    free(e->key);
    if (e->evidence != NULL) { evidence_reset(e->evidence); free(e->evidence); }
}

static size_t join_entry_added_bytes(const HqVal *vals, size_t nvals,
                                     size_t key_len);

/* Drop the first-pair hash entries and remove exactly their contribution from
 * the shared hash-memory counters (used when a spill partition is retried). */
static void join_clear_entries(HoloQueryCursor *cursor, HqJoinPlan *p) {
    HqTable *bt = cursor != NULL ? cursor->tables[p->build_idx] : NULL;
    size_t freed = 0;
    if (p->entries != NULL) {
        for (size_t i = 0; i < p->entry_count; i++) {
            freed += join_entry_added_bytes(p->entries[i].vals, bt != NULL ? bt->column_count : 0,
                                           p->entries[i].key_len);
            join_entry_free(&p->entries[i], bt);
        }
        free(p->entries);
    }
    p->entries = NULL; p->entry_count = 0; p->entry_cap = 0;
    free(p->buckets);
    p->buckets = NULL; p->nbuckets = 0;
    if (cursor != NULL) {
        cursor->join_hash_bytes = cursor->join_hash_bytes >= freed
                                      ? cursor->join_hash_bytes - freed : 0;
        cursor->hash_bytes = cursor->hash_bytes >= freed
                                 ? cursor->hash_bytes - freed : 0;
    }
}

static int join_rehash(HoloQueryCursor *cursor, HqJoinPlan *p, size_t next,
                       char *error, size_t error_len) {
    (void)cursor;
    size_t *buckets = (size_t *)calloc(next, sizeof(size_t));
    if (buckets == NULL) {
        snprintf(error, error_len, "out of memory growing JOIN hash table");
        return -1;
    }
    for (size_t i = 0; i < p->entry_count; i++) {
        HqJoinEntry *e = &p->entries[i];
        size_t bucket = (size_t)(fnv1a(e->key, e->key_len) & (next - 1));
        e->next = buckets[bucket];
        buckets[bucket] = i + 1;
    }
    free(p->buckets);
    p->buckets = buckets;
    p->nbuckets = next;
    return 0;
}

static size_t join_entry_added_bytes(const HqVal *vals, size_t nvals,
                                     size_t key_len) {
    size_t added = sizeof(HqJoinEntry) + key_len + 16;
    for (size_t c = 0; c < nvals; c++) {
        added += sizeof(HqVal);
        if (vals[c].type == HQ_TEXT || vals[c].type == HQ_BLOB)
            added += vals[c].n + 1;
    }
    return added;
}

static void join_spill_clear_pending(HqJoinPlan *p) {
    if (p == NULL) return;
    for (size_t i = 0; i < p->spill_pending_count; i++) {
        free(p->spill_pending_build[i]);
        free(p->spill_pending_probe[i]);
    }
    free(p->spill_pending_build);
    free(p->spill_pending_probe);
    free(p->spill_pending_depth);
    p->spill_pending_build = NULL;
    p->spill_pending_probe = NULL;
    p->spill_pending_depth = NULL;
    p->spill_pending_count = 0;
    p->spill_pending_cap = 0;
}

static void join_spill_clear_current(HoloQueryCursor *cursor, HqJoinPlan *p) {
    if (p == NULL) return;
    if (p->spill_reader != NULL) {
        hq_join_spill_reader_close(p->spill_reader);
        p->spill_reader = NULL;
    }
    if (p->spill_build_reader != NULL) {
        hq_join_spill_reader_close(p->spill_build_reader);
        p->spill_build_reader = NULL;
    }
    p->spill_chunk_mode = 0;
    p->spill_chunk_more = 0;
    p->spill_have_pending_build = 0;
    if (p->spill_build_path != NULL) {
        hq_join_spill_remove_file(cursor->join_spill, p->spill_build_path);
        free(p->spill_build_path);
        p->spill_build_path = NULL;
    }
    if (p->spill_probe_path != NULL) {
        hq_join_spill_remove_file(cursor->join_spill, p->spill_probe_path);
        free(p->spill_probe_path);
        p->spill_probe_path = NULL;
    }
}

static int join_spill_push_pair(HqJoinPlan *p, char *build_path,
                                char *probe_path, unsigned depth,
                                char *error, size_t error_len) {
    if (p->spill_pending_count == p->spill_pending_cap) {
        size_t next = p->spill_pending_cap ? p->spill_pending_cap * 2 : 16;
        char **gb = (char **)realloc(p->spill_pending_build, next * sizeof(char *));
        if (gb == NULL) {
            snprintf(error, error_len, "out of memory growing JOIN spill work list");
            return -1;
        }
        p->spill_pending_build = gb;
        char **gp = (char **)realloc(p->spill_pending_probe, next * sizeof(char *));
        if (gp == NULL) {
            snprintf(error, error_len, "out of memory growing JOIN spill work list");
            return -1;
        }
        p->spill_pending_probe = gp;
        unsigned *gd = (unsigned *)realloc(p->spill_pending_depth, next * sizeof(unsigned));
        if (gd == NULL) {
            snprintf(error, error_len, "out of memory growing JOIN spill work list");
            return -1;
        }
        p->spill_pending_depth = gd;
        p->spill_pending_cap = next;
    }
    size_t at = p->spill_pending_count++;
    p->spill_pending_build[at] = build_path;
    p->spill_pending_probe[at] = probe_path;
    p->spill_pending_depth[at] = depth;
    return 0;
}

static int single_input_next(HoloQueryCursor *cursor, char *error,
                             size_t error_len) {
    HqTable *t = cursor->tables[0];
    for (;;) {
        size_t row_idx;
        if (cursor->cand_mode) {
            if (cursor->cand_pos >= cursor->cand_count) return 0;
            if (cursor->max_scan_rows > 0 && cursor->scanned_rows >= cursor->max_scan_rows) {
                cursor->scan_budget_hit = 1;
                return 0;
            }
            row_idx = cursor->cand_rows[cursor->cand_pos++];
        } else {
            if (cursor->next_seq_row >= t->row_count) return 0;
            if (cursor->max_scan_rows > 0 && cursor->scanned_rows >= cursor->max_scan_rows) {
                cursor->scan_budget_hit = 1;
                return 0;
            }
            row_idx = cursor->next_seq_row++;
        }
        HqRowBuf rb;
        memset(&rb, 0, sizeof(rb));
        if (t->read_row(t, row_idx, &rb, error, error_len) != 0) return -1;
        cursor->scanned_rows++;
        cursor->cur_row = rb;
        cursor->cur_row_valid = 1;
        cursor->cur_row_index = row_idx;
        cursor->current_rows[0] = row_idx;
        int pass = 1;
        if (eval_where_flat(cursor, rb.vals, error, error_len, &pass) != 0) {
            release_current_row(cursor);
            return -1;
        }
        if (pass) return 1;
        release_current_row(cursor);
    }
}

static int eval_expr_flat(HoloQueryCursor *cursor, const HqVal *flat,
                          HqExpr *e, HqVal *out, char *error, size_t error_len) {
    HqEval ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.stmt = cursor->stmt;
    ctx.tables = (const HqTable **)cursor->tables;
    ctx.table_count = cursor->table_count;
    ctx.flat = flat;
    ctx.bm25 = cursor->has_bm25 ? &cursor->bm25 : NULL;
    ctx.text_profile = cursor->text_profile;
    ctx.token_provider = cursor->token_provider;
    ctx.tradsimpl = cursor->tradsimpl;
    ctx.error = error;
    ctx.error_len = error_len;
    return hq_eval_expr(&ctx, e, out);
}

static int join_probe_index_candidates(HoloQueryCursor *cursor, HqTable *table,
                                       int table_idx, HqExpr **push, size_t npush,
                                       size_t **rows_out, size_t *count_out,
                                       int *usable, const char **kind_out,
                                       char *error, size_t error_len);

static int join_build_side(HoloQueryCursor *cursor, char *error,
                           size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqJoinPlan *p = &cursor->join;
    int b = p->build_idx;
    HqTable *bt = cursor->tables[b];
    HqJoinSpill *spill = NULL;
    if (cursor->join_spill_enabled) {
        if (cursor->join_spill == NULL &&
            hq_join_spill_new(&cursor->join_spill, cursor->temp_dir,
                              error, error_len) != 0)
            return -1;
        spill = cursor->join_spill;
    }
    size_t want = 64;
    if (spill == NULL) {
        size_t estimate = bt->row_count_known && bt->row_count < 100000000u
                              ? bt->row_count : 1024;
        while (want < estimate * 2 + 1) want *= 2;
    }
    p->buckets = (size_t *)calloc(want, sizeof(size_t));
    if (p->buckets == NULL) {
        snprintf(error, error_len, "out of memory allocating join hash table");
        return -1;
    }
    p->nbuckets = want;
    size_t offset = stmt->table_offsets[b];
    HqVal *build_keys = (HqVal *)calloc(p->nkeys ? p->nkeys : 1, sizeof(HqVal));
    if (build_keys == NULL) {
        snprintf(error, error_len, "out of memory allocating join keys");
        return -1;
    }
    if (!p->build_cand_ready) {
        p->build_cand_ready = 1;
        int usable = 0;
        const char *kind = NULL;
        if (join_probe_index_candidates(cursor, bt, b, p->push[b], p->npush[b],
                                        &p->build_cand_rows, &p->build_cand_count,
                                        &usable, &kind, error, error_len) != 0) {
            free(build_keys);
            return -1;
        }
    }
    size_t total = p->build_cand_rows != NULL ? p->build_cand_count : bt->row_count;
    for (size_t ri = 0; ri < total; ri++) {
        size_t r = p->build_cand_rows != NULL ? p->build_cand_rows[ri] : ri;
        HqRowBuf rb;
        memset(&rb, 0, sizeof(rb));
        if (bt->read_row(bt, r, &rb, error, error_len) != 0) { free(build_keys); return -1; }
        for (size_t c = 0; c < bt->column_count; c++)
            cursor->flat_buf[offset + c] = rb.vals[c];
        int keep = 1;
        for (size_t f = 0; f < p->npush[b] && keep; f++) {
            HqVal tmpv;
            memset(&tmpv, 0, sizeof(tmpv));
            if (eval_expr_flat(cursor, cursor->flat_buf, p->push[b][f], &tmpv,
                               error, error_len) != 0) {
                bt->release_row(bt, &rb); free(build_keys); return -1;
            }
            int truth = hq_val_truth(&tmpv);
            hq_val_clear(&tmpv);
            if (truth != 1) keep = 0;
        }
        if (!keep) { bt->release_row(bt, &rb); continue; }
        int any_null = 0;
        for (size_t k = 0; k < p->nkeys; k++) {
            if (eval_expr_flat(cursor, cursor->flat_buf, p->build_keys[k],
                               &build_keys[k], error, error_len) != 0) {
                for (size_t q = 0; q < k; q++) hq_val_clear(&build_keys[q]);
                bt->release_row(bt, &rb); free(build_keys); return -1;
            }
            if (build_keys[k].type == HQ_NULL) any_null = 1;
        }
        if (any_null) {
            for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&build_keys[k]);
            bt->release_row(bt, &rb);
            continue;
        }
        unsigned char *key = NULL;
        size_t key_len = 0;
        int sk = serialize_values(build_keys, p->nkeys, &key, &key_len);
        for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&build_keys[k]);
        if (sk != 0) {
            bt->release_row(bt, &rb);
            snprintf(error, error_len, "out of memory serializing join key");
            free(build_keys);
            return -1;
        }
        if (spill != NULL) {
            uint64_t khash = fnv1a(key, key_len);
            if (hq_join_spill_push_build(spill, khash, (uint64_t)r,
                                         error, error_len) != 0) {
                free(key); bt->release_row(bt, &rb); free(build_keys);
                return -1;
            }
            if (p->spill_mode) {
                free(key); bt->release_row(bt, &rb);
                continue;
            }
            size_t added = join_entry_added_bytes(rb.vals, bt->column_count, key_len);
            size_t jlimit = cursor->hash_memory_limit_bytes;
            if (cursor->hash_bytes > jlimit || added > jlimit - cursor->hash_bytes) {
                p->spill_mode = 1;
                join_clear_entries(cursor, p);
                free(key); bt->release_row(bt, &rb);
                continue;
            }
            if (p->nbuckets == 0 ||
                (p->entry_count + 1) * 10 >= p->nbuckets * 7) {
                size_t next = p->nbuckets ? p->nbuckets * 2 : 64;
                if (join_rehash(cursor, p, next, error, error_len) != 0) {
                    free(key); bt->release_row(bt, &rb); free(build_keys);
                    return -1;
                }
            }
            if (p->entry_count == p->entry_cap) {
                size_t next = p->entry_cap ? p->entry_cap * 2 : 1024;
                HqJoinEntry *grown = (HqJoinEntry *)realloc(
                    p->entries, next * sizeof(HqJoinEntry));
                if (grown == NULL) {
                    free(key); bt->release_row(bt, &rb); free(build_keys);
                    snprintf(error, error_len, "out of memory growing join entries");
                    return -1;
                }
                p->entries = grown;
                p->entry_cap = next;
            }
            HqJoinEntry *e = &p->entries[p->entry_count];
            memset(e, 0, sizeof(*e));
            e->vals = (HqVal *)calloc(bt->column_count ? bt->column_count : 1,
                                      sizeof(HqVal));
            if (e->vals == NULL) {
                free(key); bt->release_row(bt, &rb); free(build_keys);
                snprintf(error, error_len, "out of memory copying join row");
                return -1;
            }
            for (size_t c = 0; c < bt->column_count; c++)
                hq_val_copy(&e->vals[c], &rb.vals[c]);
            e->row_index = r;
            cursor->hash_bytes += added;
            cursor->join_hash_bytes += added;
            e->key = key;
            e->key_len = key_len;
            size_t bucket = (size_t)(khash & (p->nbuckets - 1));
            e->next = p->buckets[bucket];
            p->buckets[bucket] = p->entry_count + 1;
            p->entry_count++;
            bt->release_row(bt, &rb);
            continue;
        }
        if (p->entry_count == p->entry_cap) {
            size_t next = p->entry_cap ? p->entry_cap * 2 : 1024;
            HqJoinEntry *grown = (HqJoinEntry *)realloc(p->entries, next * sizeof(HqJoinEntry));
            if (grown == NULL) {
                free(key); bt->release_row(bt, &rb); free(build_keys);
                snprintf(error, error_len, "out of memory growing join entries");
                return -1;
            }
            p->entries = grown; p->entry_cap = next;
        }
        HqJoinEntry *e = &p->entries[p->entry_count];
        memset(e, 0, sizeof(*e));
        e->vals = (HqVal *)calloc(bt->column_count ? bt->column_count : 1, sizeof(HqVal));
        if (e->vals == NULL) {
            free(key); bt->release_row(bt, &rb); free(build_keys);
            snprintf(error, error_len, "out of memory copying join row");
            return -1;
        }
        for (size_t c = 0; c < bt->column_count; c++) hq_val_copy(&e->vals[c], &rb.vals[c]);
        e->row_index = r;
        if (cursor->evidence_enabled) {
            HqRowEvidence *ev = (HqRowEvidence *)calloc(1, sizeof(HqRowEvidence));
            if (ev == NULL ||
                evidence_capture_for(cursor, bt, &rb, r, cursor->flat_buf + offset,
                                     ev, error, error_len) != 0) {
                if (ev != NULL) { evidence_reset(ev); free(ev); }
                for (size_t c = 0; c < bt->column_count; c++) hq_val_clear(&e->vals[c]);
                free(e->vals); free(key); bt->release_row(bt, &rb); free(build_keys);
                if (error[0] == '\0')
                    snprintf(error, error_len, "out of memory capturing join side evidence");
                return -1;
            }
            e->evidence = ev;
        }
        size_t added = sizeof(HqJoinEntry) + key_len + 16;
        for (size_t c = 0; c < bt->column_count; c++)
            added += hq_val_memory_bytes(&e->vals[c]);
        size_t jlimit = cursor->hash_memory_limit_bytes ? cursor->hash_memory_limit_bytes
                                                         : 256ULL * 1024 * 1024;
        if (cursor->hash_bytes > jlimit || added > jlimit - cursor->hash_bytes) {
            if (e->evidence != NULL) { evidence_reset(e->evidence); free(e->evidence); }
            for (size_t c = 0; c < bt->column_count; c++) hq_val_clear(&e->vals[c]);
            free(e->vals); free(key); bt->release_row(bt, &rb); free(build_keys);
            snprintf(error, error_len,
                     "JOIN hash state exceeded --hash-memory-limit (%lu bytes); "
                     "for a two-table non-aggregated JOIN without --evidence, also "
                     "supply --temp-dir to enable partitioned spill, add a tighter "
                     "filter or raise the limit",
                     (unsigned long)jlimit);
            return -1;
        }
        cursor->hash_bytes += added;
        cursor->join_hash_bytes += added;
        e->key = key;
        e->key_len = key_len;
        size_t bucket = (size_t)(fnv1a(key, key_len) & (p->nbuckets - 1));
        e->next = p->buckets[bucket];
        p->buckets[bucket] = p->entry_count + 1;
        p->entry_count++;
        bt->release_row(bt, &rb);
    }
    free(build_keys);
    if (spill != NULL && !p->spill_mode) {
        hq_join_spill_free(cursor->join_spill);
        cursor->join_spill = NULL;
    }
    return 0;
}

static int join_probe_index_candidates(HoloQueryCursor *cursor, HqTable *table,
                                       int table_idx, HqExpr **push, size_t npush,
                                       size_t **rows_out, size_t *count_out,
                                       int *usable, const char **kind_out,
                                       char *error, size_t error_len) {
    *rows_out = NULL; *count_out = 0; *usable = 0;
    if (kind_out != NULL) *kind_out = NULL;
    if (table->index_probe == NULL) return 0;
    for (size_t f = 0; f < npush; f++) {
        HqExpr *e = push[f];
        if (e == NULL || e->kind != HQE_BINARY || e->op != HQOP_EQ) continue;
        HqExpr *col = NULL, *lit = NULL;
        if (e->a != NULL && e->a->kind == HQE_COLUMN && e->b != NULL &&
            e->b->kind == HQE_LITERAL) { col = e->a; lit = e->b; }
        else if (e->b != NULL && e->b->kind == HQE_COLUMN && e->a != NULL &&
                 e->a->kind == HQE_LITERAL) { col = e->b; lit = e->a; }
        if (col == NULL || col->table_index != table_idx) continue;
        if (lit->literal.type != HQ_INT && lit->literal.type != HQ_TEXT &&
            lit->literal.type != HQ_REAL) continue;
        HqVal value = lit->literal;
        value.owned = 0;
        if (hq_apply_affinity(&value, col->affinity) != 0) continue;
        size_t rows[2] = {0, 0}, count = 0;
        int can = 0;
        int rc = table->index_probe(table, col->name, &value, rows, 1, &count, &can,
                                    error, error_len);
        size_t *expanded = NULL;
        if (rc == 0 && can && count > 1) {
            if (count > 50000000ULL) {
                can = 0;
            } else {
                expanded = (size_t *)malloc(count * sizeof(size_t));
                if (expanded == NULL) {
                    hq_val_clear(&value);
                    snprintf(error, error_len,
                             "out of memory recording JOIN index candidates");
                    return -1;
                }
                size_t count2 = 0;
                int can2 = 0;
                rc = table->index_probe(table, col->name, &value, expanded,
                                        count, &count2, &can2, error, error_len);
                if (rc == 0 && can2 && count2 == count) {
                    /* expanded holds the full candidate set */
                } else {
                    can = 0;
                    free(expanded);
                    expanded = NULL;
                }
            }
        }
        hq_val_clear(&value);
        if (rc != 0) { free(expanded); return -1; }
        if (can) {
            size_t *copy = (size_t *)malloc((count ? count : 1) * sizeof(size_t));
            if (copy == NULL) {
                free(expanded);
                snprintf(error, error_len, "out of memory recording JOIN index candidates");
                return -1;
            }
            if (count) memcpy(copy, expanded != NULL ? expanded : rows,
                              count * sizeof(size_t));
            free(expanded);
            expanded = NULL;
            *rows_out = copy; *count_out = count; *usable = 1;
            if (kind_out != NULL)
                *kind_out = table->has_store_identity
                                ? "Store index lookup"
                                : table->is_virtual_table
                                      ? "virtual table index lookup"
                                      : "hidx1 primary-key index";
            return 0;
        }
    }
    if (table->index_probe != NULL) {
        for (size_t f = 0; f < npush; f++) {
            HqExpr *e = push[f];
            if (e == NULL || e->kind != HQE_IN || e->negated || e->a == NULL ||
                e->a->kind != HQE_COLUMN || e->a->table_index != table_idx ||
                e->arg_count == 0) continue;
            int all_literals = 1;
            for (size_t k = 0; k < e->arg_count; k++) {
                HqExpr *arg = e->args[k];
                if (arg == NULL || arg->kind != HQE_LITERAL ||
                    (arg->literal.type != HQ_INT && arg->literal.type != HQ_TEXT &&
                     arg->literal.type != HQ_REAL)) { all_literals = 0; break; }
            }
            if (!all_literals) continue;
            size_t *union_rows = NULL, union_count = 0, union_cap = 0;
            int all_usable = 1;
            for (size_t k = 0; k < e->arg_count && all_usable; k++) {
                HqVal value = e->args[k]->literal;
                value.owned = 0;
                if (hq_apply_affinity(&value, e->a->affinity) != 0) {
                    all_usable = 0; break;
                }
                size_t rows[2] = {0, 0}, count = 0;
                int can = 0;
                int rc = table->index_probe(table, e->a->name, &value, rows, 1,
                                            &count, &can, error, error_len);
                size_t *expanded = NULL;
                if (rc == 0 && can && count > 1) {
                    if (count > 50000000ULL) {
                        can = 0;
                    } else {
                        expanded = (size_t *)malloc(count * sizeof(size_t));
                        if (expanded == NULL) {
                            hq_val_clear(&value);
                            free(union_rows);
                            snprintf(error, error_len,
                                     "out of memory recording JOIN IN candidates");
                            return -1;
                        }
                        size_t count2 = 0;
                        int can2 = 0;
                        rc = table->index_probe(table, e->a->name, &value,
                                                expanded, count, &count2, &can2,
                                                error, error_len);
                        if (rc == 0 && can2 && count2 == count) {
                            /* expanded holds the full candidate set */
                        } else {
                            can = 0;
                            free(expanded);
                            expanded = NULL;
                        }
                    }
                }
                hq_val_clear(&value);
                if (rc != 0) { free(expanded); free(union_rows); return -1; }
                if (!can) { free(expanded); all_usable = 0; break; }
                const size_t *candidate_rows =
                    expanded != NULL ? expanded : rows;
                for (size_t j = 0; j < count; j++) {
                    int dup = 0;
                    for (size_t q = 0; q < union_count; q++)
                        if (union_rows[q] == candidate_rows[j]) { dup = 1; break; }
                    if (dup) continue;
                    if (union_count == union_cap) {
                        size_t next = union_cap ? union_cap * 2 : 8;
                        size_t *grown = (size_t *)realloc(union_rows, next * sizeof(size_t));
                        if (grown == NULL) {
                            free(expanded);
                            free(union_rows);
                            snprintf(error, error_len, "out of memory merging JOIN IN candidates");
                            return -1;
                        }
                        union_rows = grown; union_cap = next;
                    }
                    union_rows[union_count++] = candidate_rows[j];
                }
                free(expanded);
            }
            if (!all_usable) { free(union_rows); continue; }
            if (union_rows == NULL) {
                union_rows = (size_t *)malloc(sizeof(size_t));
                if (union_rows == NULL) {
                    snprintf(error, error_len, "out of memory recording JOIN IN candidates");
                    return -1;
                }
            }
            *rows_out = union_rows; *count_out = union_count; *usable = 1;
            if (kind_out != NULL)
                *kind_out = table->has_store_identity
                                ? "Store index lookup"
                                : table->is_virtual_table
                                      ? "virtual table index lookup"
                                      : "hidx1 primary-key index";
            return 0;
        }
    }
    if (table->text_probe != NULL && cursor->text_profile == 0 && cursor->token_provider == NULL && cursor->tradsimpl == NULL) {
        for (size_t f = 0; f < npush; f++) {
            HqExpr *e = push[f];
            if (e == NULL || e->kind != HQE_MATCH || e->a == NULL ||
                e->a->kind != HQE_COLUMN || e->a->table_index != table_idx ||
                e->b == NULL || e->b->kind != HQE_LITERAL ||
                e->b->literal.type != HQ_TEXT) continue;
            if (e->match_mode == 4) continue;
            size_t gap = 0;
            if (e->match_mode == 2) {
                long long g = 0;
                if (e->c == NULL || !hq_val_to_int64(&e->c->literal, &g) || g <= 0)
                    continue;
                gap = (size_t)g;
            }
            size_t *rows = NULL, count = 0;
            int can = 0;
            int rc = table->text_probe(table, e->a->name,
                                       (const char *)e->b->literal.p,
                                       e->match_mode, gap, &rows, &count, &can,
                                       error, error_len);
            if (rc != 0) return -1;
            if (can) {
                *rows_out = rows; *count_out = count; *usable = 1;
                if (kind_out != NULL)
                    *kind_out = table->has_store_identity
                                    ? "Store text index"
                                    : "htxt1 full-text index";
                return 0;
            }
        }
    }
    return 0;
}

/* Partition the probe row indices at depth 0 once the build side overflowed,
 * then seed the work list with aligned non-empty partition pairs. */
static int join_spill_prepare_probe(HoloQueryCursor *cursor, char *error,
                                    size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqJoinPlan *p = &cursor->join;
    HqJoinSpill *spill = cursor->join_spill;
    if (spill == NULL) {
        snprintf(error, error_len, "JOIN spill state is missing");
        return -1;
    }
    if (hq_join_spill_start_probe(spill, error, error_len) != 0) return -1;
    int probe = 1 - p->build_idx;
    HqTable *pt = cursor->tables[probe];
    size_t poffset = stmt->table_offsets[probe];
    if (!p->probe_cand_ready) {
        p->probe_cand_ready = 1;
        size_t *crows = NULL, ccount = 0;
        int usable = 0;
        const char *kind = NULL;
        if (join_probe_index_candidates(cursor, pt, probe, p->push[probe],
                                        p->npush[probe], &crows, &ccount,
                                        &usable, &kind, error, error_len) != 0)
            return -1;
        if (usable) {
            p->probe_cand_rows = crows;
            p->probe_cand_count = ccount;
            size_t alen = strlen(cursor->access_detail);
            snprintf(cursor->access_detail + alen, sizeof(cursor->access_detail) - alen,
                     "; probe side filtered by %s (%lu candidate rows)",
                     kind != NULL ? kind : "index", (unsigned long)ccount);
        } else {
            free(crows);
        }
    }
    size_t total = p->probe_cand_rows != NULL ? p->probe_cand_count : pt->row_count;
    HqVal *pkeys = (HqVal *)calloc(p->nkeys ? p->nkeys : 1, sizeof(HqVal));
    if (pkeys == NULL) {
        snprintf(error, error_len, "out of memory allocating JOIN probe keys");
        return -1;
    }
    for (size_t ri = 0; ri < total; ri++) {
        size_t r = p->probe_cand_rows != NULL ? p->probe_cand_rows[ri] : ri;
        HqRowBuf rb;
        memset(&rb, 0, sizeof(rb));
        if (pt->read_row(pt, r, &rb, error, error_len) != 0) {
            free(pkeys);
            return -1;
        }
        for (size_t c = 0; c < pt->column_count; c++)
            cursor->flat_buf[poffset + c] = rb.vals[c];
        int keep = 1;
        for (size_t f = 0; f < p->npush[probe] && keep; f++) {
            HqVal v;
            memset(&v, 0, sizeof(v));
            if (eval_expr_flat(cursor, cursor->flat_buf, p->push[probe][f],
                               &v, error, error_len) != 0) {
                pt->release_row(pt, &rb);
                free(pkeys);
                return -1;
            }
            keep = hq_val_truth(&v) == 1;
            hq_val_clear(&v);
        }
        if (!keep) { pt->release_row(pt, &rb); continue; }
        int any_null = 0;
        for (size_t k = 0; k < p->nkeys; k++) {
            if (eval_expr_flat(cursor, cursor->flat_buf, p->probe_keys[k],
                               &pkeys[k], error, error_len) != 0) {
                for (size_t q = 0; q < k; q++) hq_val_clear(&pkeys[q]);
                pt->release_row(pt, &rb);
                free(pkeys);
                return -1;
            }
            if (pkeys[k].type == HQ_NULL) any_null = 1;
        }
        unsigned char *key = NULL;
        size_t key_len = 0;
        if (!any_null) {
            if (serialize_values(pkeys, p->nkeys, &key, &key_len) != 0) {
                for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&pkeys[k]);
                pt->release_row(pt, &rb);
                free(pkeys);
                snprintf(error, error_len, "out of memory serializing JOIN probe key");
                return -1;
            }
        }
        for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&pkeys[k]);
        if (any_null) {
            free(key);
            pt->release_row(pt, &rb);
            continue;
        }
        int prc = hq_join_spill_push_probe(spill, fnv1a(key, key_len),
                                           (uint64_t)r, error, error_len);
        free(key);
        pt->release_row(pt, &rb);
        if (prc != 0) { free(pkeys); return -1; }
    }
    free(pkeys);
    char **bp = NULL, **pp = NULL;
    size_t count = 0;
    if (hq_join_spill_finish_probe(spill, &bp, &pp, &count,
                                   error, error_len) != 0)
        return -1;
    for (size_t i = 0; i < count; i++) {
        if (join_spill_push_pair(p, bp[i], pp[i], 1, error, error_len) != 0) {
            for (size_t j = i; j < count; j++) { free(bp[j]); free(pp[j]); }
            free(bp); free(pp);
            return -1;
        }
        bp[i] = NULL;
        pp[i] = NULL;
    }
    free(bp);
    free(pp);
    size_t alen = strlen(cursor->access_detail);
    snprintf(cursor->access_detail + alen, sizeof(cursor->access_detail) - alen,
             "; partitioned build spill (%lu initial partition pair(s))",
             (unsigned long)count);
    p->spill_prepared = 1;
    return 0;
}

/* Try to add one build row to the current partition hash table.  On budget
 * exhaustion returns 0 with *full set and leaves the table unchanged. */
static int join_add_build_row(HoloQueryCursor *cursor, size_t r, HqVal *keys,
                              int *full, char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqJoinPlan *p = &cursor->join;
    int b = p->build_idx;
    HqTable *bt = cursor->tables[b];
    size_t offset = stmt->table_offsets[b];
    *full = 0;
    HqRowBuf rb;
    memset(&rb, 0, sizeof(rb));
    if (bt->read_row(bt, r, &rb, error, error_len) != 0) return -1;
    for (size_t c = 0; c < bt->column_count; c++)
        cursor->flat_buf[offset + c] = rb.vals[c];
    int any_null = 0;
    for (size_t k = 0; k < p->nkeys; k++) {
        if (eval_expr_flat(cursor, cursor->flat_buf, p->build_keys[k],
                           &keys[k], error, error_len) != 0) {
            for (size_t q = 0; q < k; q++) hq_val_clear(&keys[q]);
            bt->release_row(bt, &rb);
            return -1;
        }
        if (keys[k].type == HQ_NULL) any_null = 1;
    }
    if (any_null) {
        for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&keys[k]);
        bt->release_row(bt, &rb);
        return 0;
    }
    unsigned char *key = NULL;
    size_t key_len = 0;
    int sk = serialize_values(keys, p->nkeys, &key, &key_len);
    for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&keys[k]);
    if (sk != 0) {
        bt->release_row(bt, &rb);
        snprintf(error, error_len, "out of memory serializing JOIN partition key");
        return -1;
    }
    size_t added = join_entry_added_bytes(rb.vals, bt->column_count, key_len);
    size_t jlimit = cursor->hash_memory_limit_bytes
                        ? cursor->hash_memory_limit_bytes
                        : 256ULL * 1024 * 1024;
    if (cursor->hash_bytes > jlimit || added > jlimit - cursor->hash_bytes) {
        /* In a joined GROUP BY, this partition build can be the first to
         * need the shared budget.  The group path has already recorded its
         * rows, so let it fall back to its spill and reclaim the group state
         * before splitting/chunking the JOIN partition further. */
        if (cursor->group_spill_enabled && cursor->group_count > 0) {
            free_groups(cursor);
            cursor->hash_bytes = cursor->join_hash_bytes;
            cursor->group_spill_force_overflow = 1;
        }
    }
    if (cursor->hash_bytes > jlimit || added > jlimit - cursor->hash_bytes) {
        free(key);
        bt->release_row(bt, &rb);
        *full = 1;
        return 0;
    }
    if (p->entry_count == p->entry_cap) {
        size_t next = p->entry_cap ? p->entry_cap * 2 : 1024;
        HqJoinEntry *grown = (HqJoinEntry *)realloc(
            p->entries, next * sizeof(HqJoinEntry));
        if (grown == NULL) {
            free(key); bt->release_row(bt, &rb);
            snprintf(error, error_len, "out of memory growing JOIN partition entries");
            return -1;
        }
        p->entries = grown;
        p->entry_cap = next;
    }
    if (p->nbuckets == 0 ||
        (p->entry_count + 1) * 10 >= p->nbuckets * 7) {
        size_t next = p->nbuckets ? p->nbuckets * 2 : 64;
        if (join_rehash(cursor, p, next, error, error_len) != 0) {
            free(key); bt->release_row(bt, &rb);
            return -1;
        }
    }
    HqJoinEntry *e = &p->entries[p->entry_count];
    memset(e, 0, sizeof(*e));
    e->vals = (HqVal *)calloc(bt->column_count ? bt->column_count : 1,
                              sizeof(HqVal));
    if (e->vals == NULL) {
        free(key); bt->release_row(bt, &rb);
        snprintf(error, error_len, "out of memory copying JOIN partition row");
        return -1;
    }
    for (size_t c = 0; c < bt->column_count; c++)
        hq_val_copy(&e->vals[c], &rb.vals[c]);
    e->row_index = r;
    cursor->hash_bytes += added;
    cursor->join_hash_bytes += added;
    e->key = key;
    e->key_len = key_len;
    size_t bucket = (size_t)(fnv1a(key, key_len) & (p->nbuckets - 1));
    e->next = p->buckets[bucket];
    p->buckets[bucket] = p->entry_count + 1;
    p->entry_count++;
    bt->release_row(bt, &rb);
    return 0;
}

/* Build one partition's hash table from its build-side row-index file.
 * Returns 0 success, -2 partition overflow (entries kept for cleanup), -3 one
 * row alone exceeds the budget, -1 error. */
static int join_build_partition(HoloQueryCursor *cursor, const char *path,
                                char *error, size_t error_len) {
    HqJoinPlan *p = &cursor->join;
    HqTable *bt = cursor->tables[p->build_idx];
    HqJoinSpillReader *reader = NULL;
    if (hq_join_spill_reader_open(cursor->join_spill, path, &reader,
                                  error, error_len) != 0)
        return -1;
    join_clear_entries(cursor, p);
    HqVal *keys = (HqVal *)calloc(p->nkeys ? p->nkeys : 1, sizeof(HqVal));
    if (keys == NULL) {
        hq_join_spill_reader_close(reader);
        snprintf(error, error_len, "out of memory allocating JOIN partition keys");
        return -1;
    }
    for (;;) {
        uint64_t hash = 0, row = 0;
        int rc = hq_join_spill_reader_next(reader, &hash, &row, error, error_len);
        if (rc < 0) {
            hq_join_spill_reader_close(reader);
            free(keys);
            return -1;
        }
        if (rc == 0) break;
        if (row >= (uint64_t)bt->row_count) {
            hq_join_spill_reader_close(reader);
            free(keys);
            snprintf(error, error_len, "corrupt temporary JOIN build row index");
            return -1;
        }
        int full = 0;
        if (join_add_build_row(cursor, (size_t)row, keys, &full,
                               error, error_len) != 0) {
            hq_join_spill_reader_close(reader);
            free(keys);
            return -1;
        }
        if (full) {
            int empty = p->entry_count == 0;
            hq_join_spill_reader_close(reader);
            free(keys);
            return empty ? -3 : -2;
        }
    }
    hq_join_spill_reader_close(reader);
    free(keys);
    return 0;
}

static int join_enter_chunk_mode(HoloQueryCursor *cursor, char *error,
                                 size_t error_len) {
    HqJoinPlan *p = &cursor->join;
    if (p->spill_build_path == NULL || p->spill_probe_path == NULL) {
        snprintf(error, error_len, "JOIN spill chunk paths are unavailable");
        return -1;
    }
    if (p->spill_build_reader != NULL)
        hq_join_spill_reader_close(p->spill_build_reader);
    p->spill_build_reader = NULL;
    if (hq_join_spill_reader_open(cursor->join_spill, p->spill_build_path,
                                  &p->spill_build_reader, error, error_len) != 0)
        return -1;
    p->spill_chunk_mode = 1;
    p->spill_chunk_more = 0;
    p->spill_have_pending_build = 0;
    return 0;
}

/* Fill the current partition hash table with as many build rows as fit.
 * Returns 0 with *more=1 when a pending build row remains for a later chunk,
 * 0 with *more=0 at clean build-file EOF, -3 when one row alone cannot fit,
 * or -1 on error. */
static int join_build_chunk(HoloQueryCursor *cursor, int *more,
                            char *error, size_t error_len) {
    HqJoinPlan *p = &cursor->join;
    HqTable *bt = cursor->tables[p->build_idx];
    *more = 0;
    join_clear_entries(cursor, p);
    HqVal *keys = (HqVal *)calloc(p->nkeys ? p->nkeys : 1, sizeof(HqVal));
    if (keys == NULL) {
        snprintf(error, error_len, "out of memory allocating JOIN chunk keys");
        return -1;
    }
    for (;;) {
        uint64_t hash = 0, row = 0;
        int rc;
        if (p->spill_have_pending_build) {
            hash = p->spill_pending_build_hash;
            row = p->spill_pending_build_row;
            p->spill_have_pending_build = 0;
            rc = 1;
        } else {
            rc = hq_join_spill_reader_next(p->spill_build_reader, &hash, &row,
                                           error, error_len);
        }
        if (rc < 0) { free(keys); return -1; }
        if (rc == 0) break;
        if (row >= (uint64_t)bt->row_count) {
            free(keys);
            snprintf(error, error_len, "corrupt temporary JOIN build row index");
            return -1;
        }
        int full = 0;
        if (join_add_build_row(cursor, (size_t)row, keys, &full,
                               error, error_len) != 0) {
            free(keys);
            return -1;
        }
        if (full) {
            if (p->entry_count == 0) {
                free(keys);
                return -3;
            }
            p->spill_have_pending_build = 1;
            p->spill_pending_build_hash = hash;
            p->spill_pending_build_row = row;
            *more = 1;
            break;
        }
    }
    free(keys);
    return 0;
}

static int join_pair_spill_next(HoloQueryCursor *cursor, char *error,
                                size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqJoinPlan *p = &cursor->join;
    HqJoinSpill *spill = cursor->join_spill;
    if (spill == NULL) {
        snprintf(error, error_len, "JOIN spill state is missing");
        return -1;
    }
    if (!p->spill_prepared) {
        if (join_spill_prepare_probe(cursor, error, error_len) != 0) return -1;
    }
    int probe = 1 - p->build_idx;
    HqTable *pt = cursor->tables[probe];
    size_t poffset = stmt->table_offsets[probe];
    size_t boffset = stmt->table_offsets[p->build_idx];
    if (p->probe_key_vals == NULL) {
        p->probe_key_vals = (HqVal *)calloc(p->nkeys ? p->nkeys : 1, sizeof(HqVal));
        if (p->probe_key_vals == NULL) {
            snprintf(error, error_len, "out of memory allocating JOIN probe keys");
            return -1;
        }
    }
    HqVal *probe_keys = p->probe_key_vals;
    for (;;) {
        if (p->spill_reader == NULL) {
            if (p->spill_chunk_mode && p->spill_build_reader != NULL) {
                int more = 0;
                int cr = join_build_chunk(cursor, &more, error, error_len);
                if (cr == -1) {
                    join_spill_clear_current(cursor, p);
                    join_clear_entries(cursor, p);
                    return -1;
                }
                if (cr == -3) {
                    join_spill_clear_current(cursor, p);
                    join_clear_entries(cursor, p);
                    snprintf(error, error_len,
                             "JOIN hash state budget (--hash-memory-limit %lu bytes) is too small for one build row",
                             (unsigned long)cursor->hash_memory_limit_bytes);
                    return -1;
                }
                p->spill_chunk_more = more;
                if (hq_join_spill_reader_open(spill, p->spill_probe_path,
                                              &p->spill_reader, error,
                                              error_len) != 0) {
                    join_spill_clear_current(cursor, p);
                    join_clear_entries(cursor, p);
                    return -1;
                }
            } else {
            if (p->spill_pending_count == 0) return 0;
            size_t at = --p->spill_pending_count;
            char *bp = p->spill_pending_build[at];
            char *pp = p->spill_pending_probe[at];
            unsigned depth = p->spill_pending_depth[at];
            p->spill_pending_build[at] = NULL;
            p->spill_pending_probe[at] = NULL;
            join_spill_clear_current(cursor, p);
            p->spill_build_path = bp;
            p->spill_probe_path = pp;
            p->spill_depth = depth;
            int br = join_build_partition(cursor, bp, error, error_len);
            if (br == -1) { join_clear_entries(cursor, p); return -1; }
            if (br == -3) {
                join_clear_entries(cursor, p);
                snprintf(error, error_len,
                         "JOIN hash state budget (--hash-memory-limit %lu bytes) is too small for one build row",
                         (unsigned long)cursor->hash_memory_limit_bytes);
                return -1;
            }
            if (br == -2) {
                join_clear_entries(cursor, p);
                if (depth >= HQ_JOIN_SPILL_MAX_DEPTH) {
                    if (join_enter_chunk_mode(cursor, error, error_len) != 0)
                        return -1;
                    continue;
                }
                char **cb = NULL, **cp = NULL;
                size_t cn = 0;
                if (hq_join_spill_split(spill, bp, pp, depth, &cb, &cp, &cn,
                                        error, error_len) != 0)
                    return -1;
                if (cn == 1) {
                    /* All remaining build rows share one hash key (or collide
                     * at this depth).  Further splitting cannot help; process
                     * that child in bounded build chunks, re-reading its
                     * probe partition once per chunk. */
                    char *child_b = cb[0], *child_p = cp[0];
                    cb[0] = NULL;
                    cp[0] = NULL;
                    free(cb);
                    free(cp);
                    join_spill_clear_current(cursor, p);
                    p->spill_build_path = child_b;
                    p->spill_probe_path = child_p;
                    if (join_enter_chunk_mode(cursor, error, error_len) != 0)
                        return -1;
                    continue;
                }
                join_spill_clear_current(cursor, p);
                int failed = 0;
                for (size_t i = 0; i < cn; i++) {
                    if (join_spill_push_pair(p, cb[i], cp[i], depth + 1,
                                             error, error_len) != 0) {
                        for (size_t j = i; j < cn; j++) { free(cb[j]); free(cp[j]); }
                        failed = 1;
                        break;
                    }
                    cb[i] = NULL;
                    cp[i] = NULL;
                }
                free(cb);
                free(cp);
                if (failed) return -1;
                continue;
            }
            if (hq_join_spill_reader_open(spill, pp, &p->spill_reader,
                                          error, error_len) != 0) {
                join_clear_entries(cursor, p);
                return -1;
            }
            }
        }
        if (!p->probe_row_valid) {
            uint64_t hash = 0, row = 0;
            int rr = hq_join_spill_reader_next(p->spill_reader, &hash, &row,
                                               error, error_len);
            if (rr < 0) {
                join_spill_clear_current(cursor, p);
                join_clear_entries(cursor, p);
                return -1;
            }
            if (rr == 0) {
                if (p->spill_chunk_mode && p->spill_build_reader != NULL &&
                    p->spill_chunk_more) {
                    hq_join_spill_reader_close(p->spill_reader);
                    p->spill_reader = NULL;
                    join_clear_entries(cursor, p);
                    continue;
                }
                join_spill_clear_current(cursor, p);
                join_clear_entries(cursor, p);
                continue;
            }
            if (row >= (uint64_t)pt->row_count) {
                join_spill_clear_current(cursor, p);
                join_clear_entries(cursor, p);
                snprintf(error, error_len, "corrupt temporary JOIN probe row index");
                return -1;
            }
            size_t pr = (size_t)row;
            memset(&p->probe_row, 0, sizeof(p->probe_row));
            if (pt->read_row(pt, pr, &p->probe_row, error, error_len) != 0) {
                join_spill_clear_current(cursor, p);
                join_clear_entries(cursor, p);
                return -1;
            }
            p->probe_row_index = pr;
            for (size_t c = 0; c < pt->column_count; c++)
                cursor->flat_buf[poffset + c] = p->probe_row.vals[c];
            int any_null = 0;
            for (size_t k = 0; k < p->nkeys; k++) {
                if (eval_expr_flat(cursor, cursor->flat_buf, p->probe_keys[k],
                                   &probe_keys[k], error, error_len) != 0) {
                    for (size_t q = 0; q < k; q++) hq_val_clear(&probe_keys[q]);
                    pt->release_row(pt, &p->probe_row);
                    join_spill_clear_current(cursor, p);
                    join_clear_entries(cursor, p);
                    return -1;
                }
                if (probe_keys[k].type == HQ_NULL) any_null = 1;
            }
            unsigned char *key = NULL;
            size_t key_len = 0;
            if (!any_null) {
                if (serialize_values(probe_keys, p->nkeys, &key, &key_len) != 0) {
                    for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&probe_keys[k]);
                    pt->release_row(pt, &p->probe_row);
                    join_spill_clear_current(cursor, p);
                    join_clear_entries(cursor, p);
                    snprintf(error, error_len, "out of memory serializing JOIN probe key");
                    return -1;
                }
            }
            for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&probe_keys[k]);
            if (any_null) {
                free(key);
                pt->release_row(pt, &p->probe_row);
                continue;
            }
            free(p->probe_key);
            p->probe_key = key;
            p->probe_key_len = key_len;
            p->chain_next = 0;
            if (p->nbuckets > 0) {
                size_t bucket = (size_t)(fnv1a(key, key_len) & (p->nbuckets - 1));
                p->chain_next = p->buckets[bucket];
            }
            p->probe_row_valid = 1;
        }
        int found = 0;
        while (p->chain_next != 0) {
            size_t idx = p->chain_next - 1;
            HqJoinEntry *e = &p->entries[idx];
            p->chain_next = e->next;
            if (e->key_len != p->probe_key_len ||
                memcmp(e->key, p->probe_key, e->key_len) != 0)
                continue;
            for (size_t c = 0; c < cursor->tables[p->build_idx]->column_count; c++)
                cursor->flat_buf[boffset + c] = e->vals[c];
            for (size_t c = 0; c < pt->column_count; c++)
                cursor->flat_buf[poffset + c] = p->probe_row.vals[c];
            cursor->current_rows[p->build_idx] = e->row_index;
            cursor->current_rows[probe] = p->probe_row_index;
            int ok = 1;
            for (size_t f = 0; f < p->nres_on && ok; f++) {
                HqVal v; memset(&v, 0, sizeof(v));
                if (eval_expr_flat(cursor, cursor->flat_buf, p->res_on[f],
                                   &v, error, error_len) != 0)
                    return -1;
                ok = hq_val_truth(&v) == 1;
                hq_val_clear(&v);
            }
            for (size_t f = 0; f < p->nres_where && ok; f++) {
                HqVal v; memset(&v, 0, sizeof(v));
                if (eval_expr_flat(cursor, cursor->flat_buf, p->res_where[f],
                                   &v, error, error_len) != 0)
                    return -1;
                ok = hq_val_truth(&v) == 1;
                hq_val_clear(&v);
            }
            if (ok) { found = 1; break; }
        }
        if (found) return 1;
        pt->release_row(pt, &p->probe_row);
        p->probe_row_valid = 0;
    }
}

static int join_pair_input_next(HoloQueryCursor *cursor, char *error,
                                size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqJoinPlan *p = &cursor->join;
    if (!p->opened) {
        if (join_build_side(cursor, error, error_len) != 0) return -1;
        p->opened = 1;
    }
    if (p->spill_mode) return join_pair_spill_next(cursor, error, error_len);
    int probe = 1 - p->build_idx;
    HqTable *pt = cursor->tables[probe];
    size_t poffset = stmt->table_offsets[probe];
    size_t boffset = stmt->table_offsets[p->build_idx];
    HqTable *bt = cursor->tables[p->build_idx];
    if (p->probe_key_vals == NULL) {
        p->probe_key_vals = (HqVal *)calloc(p->nkeys ? p->nkeys : 1, sizeof(HqVal));
        if (p->probe_key_vals == NULL) { snprintf(error, error_len, "out of memory"); return -1; }
    }
    HqVal *probe_keys = p->probe_key_vals;
    for (;;) {
        if (!p->probe_row_valid) {
            if (p->probe_done) { return 0; }
            if (!p->probe_cand_ready) {
                p->probe_cand_ready = 1;
                size_t *crows = NULL, ccount = 0;
                int usable = 0;
                const char *kind = NULL;
                if (join_probe_index_candidates(cursor, pt, probe, p->push[probe],
                                                p->npush[probe], &crows, &ccount,
                                                &usable, &kind, error, error_len) != 0)
                    return -1;
                if (usable) {
                    p->probe_cand_rows = crows;
                    p->probe_cand_count = ccount;
                    p->probe_cand_pos = 0;
                    size_t alen = strlen(cursor->access_detail);
                    snprintf(cursor->access_detail + alen, sizeof(cursor->access_detail) - alen,
                             "; probe side filtered by %s (%lu candidate rows)",
                             kind != NULL ? kind : "index", (unsigned long)ccount);
                }
            }
            size_t row;
            if (p->probe_cand_rows != NULL) {
                if (p->probe_cand_pos >= p->probe_cand_count) {
                    p->probe_done = 1;
                    return 0;
                }
                row = p->probe_cand_rows[p->probe_cand_pos++];
            } else {
                if (p->probe_next_row >= pt->row_count) {
                    p->probe_done = 1;
                    return 0;
                }
                row = p->probe_next_row++;
            }
            memset(&p->probe_row, 0, sizeof(p->probe_row));
            if (pt->read_row(pt, row, &p->probe_row, error, error_len) != 0) {
                return -1;
            }
            p->probe_row_index = row;
            for (size_t c = 0; c < pt->column_count; c++)
                cursor->flat_buf[poffset + c] = p->probe_row.vals[c];
            int keep = 1;
            for (size_t f = 0; f < p->npush[probe] && keep; f++) {
                HqVal v; memset(&v, 0, sizeof(v));
                if (eval_expr_flat(cursor, cursor->flat_buf, p->push[probe][f], &v,
                                   error, error_len) != 0) {
                    pt->release_row(pt, &p->probe_row); return -1;
                }
                keep = hq_val_truth(&v) == 1;
                hq_val_clear(&v);
            }
            if (!keep) { pt->release_row(pt, &p->probe_row); continue; }
            int any_null = 0;
            for (size_t k = 0; k < p->nkeys; k++) {
                if (eval_expr_flat(cursor, cursor->flat_buf, p->probe_keys[k],
                                   &probe_keys[k], error, error_len) != 0) {
                    for (size_t q = 0; q < k; q++) hq_val_clear(&probe_keys[q]);
                    pt->release_row(pt, &p->probe_row); return -1;
                }
                if (probe_keys[k].type == HQ_NULL) any_null = 1;
            }
            unsigned char *key = NULL; size_t key_len = 0;
            if (!any_null) {
                if (serialize_values(probe_keys, p->nkeys, &key, &key_len) != 0) {
                    for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&probe_keys[k]);
                    pt->release_row(pt, &p->probe_row);
                    snprintf(error, error_len, "out of memory serializing join key");
                    return -1;
                }
            }
            for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&probe_keys[k]);
            if (any_null) { free(key); pt->release_row(pt, &p->probe_row); continue; }
            free(p->probe_key);
            p->probe_key = key;
            p->probe_key_len = key_len;
            size_t bucket = (size_t)(fnv1a(key, key_len) & (p->nbuckets - 1));
            p->chain_next = p->buckets[bucket];
            if (p->chain_next == 0) { pt->release_row(pt, &p->probe_row); continue; }
            p->probe_row_valid = 1;
            if (cursor->evidence_enabled &&
                evidence_capture_for(cursor, pt, &p->probe_row, p->probe_row_index,
                                     cursor->flat_buf + poffset, &p->probe_ev,
                                     error, error_len) != 0) {
                pt->release_row(pt, &p->probe_row);
                p->probe_row_valid = 0;
                return -1;
            }
        }
        int found = 0;
        while (p->chain_next != 0) {
            size_t idx = p->chain_next - 1;
            HqJoinEntry *e = &p->entries[idx];
            p->chain_next = e->next;
            if (e->key_len != p->probe_key_len ||
                memcmp(e->key, p->probe_key, e->key_len) != 0)
                continue;
            /* Assemble the full flat row for residual evaluation/output. */
            for (size_t c = 0; c < bt->column_count; c++)
                cursor->flat_buf[boffset + c] = e->vals[c];
            for (size_t c = 0; c < pt->column_count; c++)
                cursor->flat_buf[poffset + c] = p->probe_row.vals[c];
            cursor->current_rows[p->build_idx] = e->row_index;
            cursor->current_rows[probe] = p->probe_row_index;
            int ok = 1;
            for (size_t f = 0; f < p->nres_on && ok; f++) {
                HqVal v; memset(&v, 0, sizeof(v));
                if (eval_expr_flat(cursor, cursor->flat_buf, p->res_on[f], &v,
                                   error, error_len) != 0) {
                    return -1;
                }
                ok = hq_val_truth(&v) == 1;
                hq_val_clear(&v);
            }
            for (size_t f = 0; f < p->nres_where && ok; f++) {
                HqVal v; memset(&v, 0, sizeof(v));
                if (eval_expr_flat(cursor, cursor->flat_buf, p->res_where[f], &v,
                                   error, error_len) != 0) {
                    return -1;
                }
                ok = hq_val_truth(&v) == 1;
                hq_val_clear(&v);
            }
            if (ok) {
                if (cursor->evidence_enabled) {
                    cursor->join_side_ev[p->build_idx] = e->evidence;
                    cursor->join_side_ev[probe] = &p->probe_ev;
                }
                found = 1; break;
            }
        }
        if (found) { return 1; }
        /* Chain exhausted: release the probe row and advance. */
        pt->release_row(pt, &p->probe_row);
        p->probe_row_valid = 0;
    }
}

static int join3_build(HoloQueryCursor *cursor, size_t si, char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqJoin3Plan *j = &cursor->tail[si];
    j->chunk_more = 0;
    int ti = j->table_index;
    HqTable *bt = cursor->tables[ti];
    size_t offset = stmt->table_offsets[ti];
    size_t want = 64;
    size_t estimate = bt->row_count_known && bt->row_count < 100000000u ? bt->row_count : 1024;
    while (want < estimate * 2 + 1) want *= 2;
    j->buckets = (size_t *)calloc(want, sizeof(size_t));
    if (j->buckets == NULL) {
        snprintf(error, error_len, "out of memory allocating third JOIN hash table");
        return -1;
    }
    j->nbuckets = want;
    HqVal *keys = (HqVal *)calloc(j->nkeys ? j->nkeys : 1, sizeof(HqVal));
    if (keys == NULL) { snprintf(error, error_len, "out of memory allocating JOIN keys"); return -1; }
    if (!j->build_cand_ready) {
        j->build_cand_ready = 1;
        int usable = 0;
        const char *kind = NULL;
        if (join_probe_index_candidates(cursor, bt, ti, j->push2, j->npush2,
                                        &j->build_cand_rows, &j->build_cand_count,
                                        &usable, &kind, error, error_len) != 0) {
            free(keys);
            return -1;
        }
    }
    size_t total = j->build_cand_rows != NULL ? j->build_cand_count : bt->row_count;
    while (j->build_pos < total) {
        size_t ri = j->build_pos;
        size_t r = j->build_cand_rows != NULL ? j->build_cand_rows[ri] : ri;
        HqRowBuf rb;
        memset(&rb, 0, sizeof(rb));
        if (bt->read_row(bt, r, &rb, error, error_len) != 0) { free(keys); return -1; }
        for (size_t c = 0; c < bt->column_count; c++)
            cursor->flat_buf[offset + c] = rb.vals[c];
        int keep = 1;
        for (size_t f = 0; f < j->npush2 && keep; f++) {
            HqVal tv; memset(&tv, 0, sizeof(tv));
            if (eval_expr_flat(cursor, cursor->flat_buf, j->push2[f], &tv, error, error_len) != 0) {
                bt->release_row(bt, &rb); free(keys); return -1;
            }
            keep = hq_val_truth(&tv) == 1;
            hq_val_clear(&tv);
        }
        if (!keep) {
            j->build_pos++;
            bt->release_row(bt, &rb);
            continue;
        }
        int any_null = 0;
        for (size_t k = 0; k < j->nkeys; k++) {
            if (eval_expr_flat(cursor, cursor->flat_buf, j->build_keys[k], &keys[k],
                               error, error_len) != 0) {
                for (size_t q = 0; q < k; q++) hq_val_clear(&keys[q]);
                bt->release_row(bt, &rb); free(keys); return -1;
            }
            if (keys[k].type == HQ_NULL) any_null = 1;
        }
        if (any_null) {
            for (size_t k = 0; k < j->nkeys; k++) hq_val_clear(&keys[k]);
            j->build_pos++;
            bt->release_row(bt, &rb);
            continue;
        }
        unsigned char *key = NULL; size_t key_len = 0;
        int sk = serialize_values(keys, j->nkeys, &key, &key_len);
        for (size_t k = 0; k < j->nkeys; k++) hq_val_clear(&keys[k]);
        if (sk != 0) {
            bt->release_row(bt, &rb); free(keys);
            snprintf(error, error_len, "out of memory serializing third JOIN key");
            return -1;
        }
        if (j->entry_count == j->entry_cap) {
            size_t next = j->entry_cap ? j->entry_cap * 2 : 256;
            HqJoinEntry *grown = (HqJoinEntry *)realloc(j->entries, next * sizeof(HqJoinEntry));
            if (grown == NULL) {
                free(key); bt->release_row(bt, &rb); free(keys);
                snprintf(error, error_len, "out of memory growing third JOIN entries");
                return -1;
            }
            j->entries = grown; j->entry_cap = next;
        }
        HqJoinEntry *e = &j->entries[j->entry_count];
        memset(e, 0, sizeof(*e));
        e->vals = (HqVal *)calloc(bt->column_count ? bt->column_count : 1, sizeof(HqVal));
        if (e->vals == NULL) {
            free(key); bt->release_row(bt, &rb); free(keys);
            snprintf(error, error_len, "out of memory copying third JOIN row");
            return -1;
        }
        for (size_t c = 0; c < bt->column_count; c++) hq_val_copy(&e->vals[c], &rb.vals[c]);
        e->row_index = r;
        if (cursor->evidence_enabled) {
            HqRowEvidence *ev = (HqRowEvidence *)calloc(1, sizeof(HqRowEvidence));
            if (ev == NULL ||
                evidence_capture_for(cursor, bt, &rb, r, cursor->flat_buf + offset,
                                     ev, error, error_len) != 0) {
                if (ev != NULL) { evidence_reset(ev); free(ev); }
                for (size_t c = 0; c < bt->column_count; c++) hq_val_clear(&e->vals[c]);
                free(e->vals); free(key); bt->release_row(bt, &rb); free(keys);
                if (error[0] == '\0')
                    snprintf(error, error_len, "out of memory capturing third join side evidence");
                return -1;
            }
            e->evidence = ev;
        }
        size_t added = sizeof(HqJoinEntry) + key_len + 16;
        for (size_t c = 0; c < bt->column_count; c++)
            added += hq_val_memory_bytes(&e->vals[c]);
        size_t jlimit = cursor->hash_memory_limit_bytes ? cursor->hash_memory_limit_bytes
                                                         : 256ULL * 1024 * 1024;
        size_t chunk_limit = jlimit;
        if (j->chunk_budget_limit > 0 && j->chunk_budget_limit < chunk_limit)
            chunk_limit = j->chunk_budget_limit;
        if (cursor->hash_bytes > chunk_limit || added > chunk_limit - cursor->hash_bytes) {
            if (e->evidence != NULL) { evidence_reset(e->evidence); free(e->evidence); }
            for (size_t c = 0; c < bt->column_count; c++) hq_val_clear(&e->vals[c]);
            free(e->vals); free(key); bt->release_row(bt, &rb); free(keys);
            if (j->chunk_enabled && j->entry_count > 0) {
                j->chunk_more = 1;
                return 0;
            }
            if (si == 0 && cursor->join.spill_mode) {
                snprintf(error, error_len,
                         "third-JOIN chunk replay cannot be combined with a spilled "
                         "first JOIN; raise --hash-memory-limit so the first JOIN fits");
            } else if (j->chunk_enabled) {
                snprintf(error, error_len,
                         "JOIN hash state exceeded --hash-memory-limit (%lu bytes); "
                         "third-JOIN chunking needs room for at least one build row, "
                         "add a tighter filter or raise the limit",
                         (unsigned long)jlimit);
            } else {
                snprintf(error, error_len,
                         "JOIN hash state exceeded --hash-memory-limit (%lu bytes); "
                         "a third/fourth-table hash build requires room for at least "
                         "one build row, add a tighter filter or raise the limit",
                         (unsigned long)jlimit);
            }
            return -1;
        }
        cursor->hash_bytes += added;
        cursor->join_hash_bytes += added;
        j->chunk_entry_bytes += added;
        j->build_pos++;
        e->key = key; e->key_len = key_len;
        size_t bucket = (size_t)(fnv1a(key, key_len) & (j->nbuckets - 1));
        e->next = j->buckets[bucket];
        j->buckets[bucket] = j->entry_count + 1;
        j->entry_count++;
        bt->release_row(bt, &rb);
    }
    free(keys);
    return 0;
}

static void join3_clear_chunk(HoloQueryCursor *cursor, HqJoin3Plan *j) {
    HqTable *bt = cursor->tables[j->table_index];
    for (size_t i = 0; i < j->entry_count; i++)
        join_entry_free(&j->entries[i], bt);
    j->entry_count = 0;
    free(j->buckets);
    j->buckets = NULL;
    j->nbuckets = 0;
    size_t used = j->chunk_entry_bytes;
    j->chunk_entry_bytes = 0;
    cursor->join_hash_bytes = cursor->join_hash_bytes >= used
                                  ? cursor->join_hash_bytes - used : 0;
    cursor->hash_bytes = cursor->hash_bytes >= used
                             ? cursor->hash_bytes - used : 0;
}

/* Restart an in-memory first JOIN so a third-table chunk can be probed again.
 * Spilled first-JOIN state is intentionally not reset here: that requires
 * rebuilding all partition files and is rejected with a clear error. */
static int join_pair_restart_for_tail(HoloQueryCursor *cursor, char *error,
                                      size_t error_len) {
    HqJoinPlan *p = &cursor->join;
    int spilled = p->spill_mode || p->spill_reader != NULL ||
                  p->spill_build_reader != NULL || p->spill_build_path != NULL ||
                  p->spill_probe_path != NULL || p->spill_pending_count > 0 ||
                  cursor->join_spill != NULL;
    if (spilled) {
        /* A tail chunk needs the first-pair stream from the beginning.  For a
         * spilled first JOIN that means discarding every partition/journal and
         * rebuilding it from the source tables. */
        join_release_probe(cursor);
        evidence_reset(&p->probe_ev);
        join_clear_entries(cursor, p);
        free(p->probe_key);
        p->probe_key = NULL;
        p->probe_key_len = 0;
        if (p->probe_key_vals != NULL) {
            for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&p->probe_key_vals[k]);
            free(p->probe_key_vals);
            p->probe_key_vals = NULL;
        }
        join_spill_clear_pending(p);
        join_spill_clear_current(cursor, p);
        if (cursor->join_spill != NULL) {
            hq_join_spill_free(cursor->join_spill);
            cursor->join_spill = NULL;
        }
        p->spill_mode = 0;
        p->spill_prepared = 0;
        p->spill_depth = 0;
        p->spill_chunk_mode = 0;
        p->spill_chunk_more = 0;
        p->spill_have_pending_build = 0;
        p->opened = 0;
        p->probe_done = 0;
        p->probe_row_valid = 0;
        p->probe_next_row = 0;
        p->probe_cand_pos = 0;
        p->chain_next = 0;
        cursor->join_side_ev[0] = NULL;
        cursor->join_side_ev[1] = NULL;
        cursor->join_side_ev[2] = NULL;
        (void)error;
        (void)error_len;
        return 0;
    }
    join_release_probe(cursor);
    evidence_reset(&p->probe_ev);
    HqTable *bt = cursor->tables[p->build_idx];
    size_t freed = 0;
    for (size_t i = 0; i < p->entry_count; i++) {
        freed += join_entry_added_bytes(p->entries[i].vals, bt->column_count,
                                       p->entries[i].key_len);
        join_entry_free(&p->entries[i], bt);
    }
    p->entry_count = 0;
    cursor->join_hash_bytes = cursor->join_hash_bytes >= freed
                                  ? cursor->join_hash_bytes - freed : 0;
    cursor->hash_bytes = cursor->hash_bytes >= freed
                             ? cursor->hash_bytes - freed : 0;
    free(p->buckets);
    p->buckets = NULL;
    p->nbuckets = 0;
    free(p->probe_key);
    p->probe_key = NULL;
    p->probe_key_len = 0;
    if (p->probe_key_vals != NULL) {
        for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&p->probe_key_vals[k]);
        free(p->probe_key_vals);
        p->probe_key_vals = NULL;
    }
    if (cursor->join_spill != NULL) {
        hq_join_spill_free(cursor->join_spill);
        cursor->join_spill = NULL;
    }
    p->opened = 0;
    p->probe_done = 0;
    p->probe_row_valid = 0;
    p->probe_next_row = 0;
    p->probe_cand_pos = 0;
    p->chain_next = 0;
    cursor->join_side_ev[0] = NULL;
    cursor->join_side_ev[1] = NULL;
    cursor->join_side_ev[2] = NULL;
    return 0;
}

static void join3_reset_runtime(HqJoin3Plan *j, int reset_build) {
    j->opened = 0;
    j->chain_next = 0;
    j->chunk_more = 0;
    free(j->probe_key);
    j->probe_key = NULL;
    j->probe_key_len = 0;
    j->chunk_budget_limit = 0;
    if (reset_build) j->build_pos = 0;
}

/* Build the chunk for tail stage si, first ensuring that its upstream chunk(s)
 * are already resident so this stage cannot consume the budget they need. */
static int join_tail_prepare_build(HoloQueryCursor *cursor, size_t si,
                                   char *error, size_t error_len) {
    HqJoin3Plan *j = &cursor->tail[si];
    if (si > 0) {
        if (!cursor->join.opened) {
            if (join_build_side(cursor, error, error_len) != 0) return -1;
            cursor->join.opened = 1;
        }
        if (j->chunk_enabled) {
            size_t jlimit = cursor->hash_memory_limit_bytes;
            size_t avail = cursor->hash_bytes < jlimit
                               ? jlimit - cursor->hash_bytes : 0;
            j->chunk_budget_limit = cursor->hash_bytes + avail / 2;
        }
        if (join3_build(cursor, si, error, error_len) != 0) {
            j->chunk_budget_limit = 0;
            return -1;
        }
        j->chunk_budget_limit = 0;
        j->opened = 1;
        HqJoin3Plan *up = &cursor->tail[si - 1];
        if (up->chunk_enabled) {
            if (join_tail_prepare_build(cursor, si - 1, error, error_len) != 0)
                return -1;
        } else {
            if (join3_build(cursor, si - 1, error, error_len) != 0) return -1;
            up->opened = 1;
        }
        return 0;
    }
    if (!cursor->join.opened) {
        if (join_build_side(cursor, error, error_len) != 0) return -1;
        cursor->join.opened = 1;
    }
    if (j->chunk_enabled && cursor->join.spill_mode) {
        size_t jlimit = cursor->hash_memory_limit_bytes;
        size_t avail = cursor->hash_bytes < jlimit
                           ? jlimit - cursor->hash_bytes : 0;
        j->chunk_budget_limit = cursor->hash_bytes + avail / 2;
    }
    if (join3_build(cursor, si, error, error_len) != 0) {
        j->chunk_budget_limit = 0;
        return -1;
    }
    j->chunk_budget_limit = 0;
    j->opened = 1;
    return 0;
}

static int join_tail_input(HoloQueryCursor *cursor, size_t si,
                           char *error, size_t error_len) {
    HqJoin3Plan *j = &cursor->tail[si];
    int ti = j->table_index;
    HqStmt *stmt = cursor->stmt;
    HqTable *bt = cursor->tables[ti];
    size_t offset = stmt->table_offsets[ti];
    HqVal *pkeys = (HqVal *)calloc(j->nkeys ? j->nkeys : 1, sizeof(HqVal));
    if (pkeys == NULL) { snprintf(error, error_len, "out of memory"); return -1; }
    for (;;) {
        if (!j->opened) {
            if (j->chunk_enabled) {
                if (join_tail_prepare_build(cursor, si, error, error_len) != 0) {
                    free(pkeys);
                    return -1;
                }
            } else {
                if (join3_build(cursor, si, error, error_len) != 0) {
                    free(pkeys);
                    return -1;
                }
                j->opened = 1;
            }
        }
        while (j->chain_next != 0) {
            HqJoinEntry *e = &j->entries[j->chain_next - 1];
            j->chain_next = e->next;
            if (e->key_len != j->probe_key_len ||
                memcmp(e->key, j->probe_key, e->key_len) != 0)
                continue;
            for (size_t c = 0; c < bt->column_count; c++)
                cursor->flat_buf[offset + c] = e->vals[c];
            int ok = 1;
            for (size_t f = 0; f < j->nres_on && ok; f++) {
                HqVal v; memset(&v, 0, sizeof(v));
                if (eval_expr_flat(cursor, cursor->flat_buf, j->res_on[f], &v, error, error_len) != 0) {
                    free(pkeys); return -1;
                }
                ok = hq_val_truth(&v) == 1;
                hq_val_clear(&v);
            }
            for (size_t f = 0; f < j->nres_where && ok; f++) {
                HqVal v; memset(&v, 0, sizeof(v));
                if (eval_expr_flat(cursor, cursor->flat_buf, j->res_where[f], &v, error, error_len) != 0) {
                    free(pkeys); return -1;
                }
                ok = hq_val_truth(&v) == 1;
                hq_val_clear(&v);
            }
            if (ok) {
                if (cursor->evidence_enabled) cursor->join_side_ev[ti] = e->evidence;
                free(pkeys); return 1;
            }
        }
        int rc = si == 0 ? join_pair_input_next(cursor, error, error_len)
                         : join_tail_input(cursor, si - 1, error, error_len);
        if (rc < 0) { free(pkeys); return -1; }
        if (rc == 0) {
            if (j->chunk_more) {
                if (!j->chunk_enabled) {
                    snprintf(error, error_len,
                             "tail JOIN chunk replay was disabled after a spilled first JOIN");
                    free(pkeys);
                    return -1;
                }
                if (join_pair_restart_for_tail(cursor, error, error_len) != 0) {
                    free(pkeys);
                    return -1;
                }
                join3_clear_chunk(cursor, j);
                /* The fourth-table stage replays its entire third-table upstream
                 * from the beginning for each D chunk. */
                for (size_t t = 0; t < si; t++) {
                    join3_clear_chunk(cursor, &cursor->tail[t]);
                    join3_reset_runtime(&cursor->tail[t], 1);
                }
                join3_reset_runtime(j, 0);
                continue;
            }
            free(pkeys);
            return 0;
        }
        int any_null = 0;
        for (size_t k = 0; k < j->nkeys; k++) {
            if (eval_expr_flat(cursor, cursor->flat_buf, j->probe_keys[k], &pkeys[k],
                               error, error_len) != 0) {
                for (size_t q = 0; q < k; q++) hq_val_clear(&pkeys[q]);
                free(pkeys); return -1;
            }
            if (pkeys[k].type == HQ_NULL) any_null = 1;
        }
        unsigned char *key = NULL; size_t key_len = 0;
        if (!any_null) {
            if (serialize_values(pkeys, j->nkeys, &key, &key_len) != 0) {
                for (size_t k = 0; k < j->nkeys; k++) hq_val_clear(&pkeys[k]);
                free(pkeys); snprintf(error, error_len, "out of memory serializing third JOIN key"); return -1;
            }
        }
        for (size_t k = 0; k < j->nkeys; k++) hq_val_clear(&pkeys[k]);
        if (any_null) { free(pkeys); continue; }
        free(j->probe_key);
        j->probe_key = key;
        j->probe_key_len = key_len;
        size_t bucket = (size_t)(fnv1a(key, key_len) & (j->nbuckets - 1));
        j->chain_next = j->buckets[bucket];
    }
}

static int join_input_next(HoloQueryCursor *cursor, char *error, size_t error_len) {
    if (cursor->tail_count == 0)
        return cursor->table_count == 1 ? single_input_next(cursor, error, error_len)
                                        : join_pair_input_next(cursor, error, error_len);
    return join_tail_input(cursor, cursor->tail_count - 1, error, error_len);
}

static int input_next(HoloQueryCursor *cursor, char *error, size_t error_len) {
    if (cursor->table_count == 1) return single_input_next(cursor, error, error_len);
    return join_input_next(cursor, error, error_len);
}

static const HqVal *current_flat(HoloQueryCursor *cursor) {
    return cursor->table_count == 1 ? cursor->cur_row.vals : cursor->flat_buf;
}

/* ---- access planning and index pushdown -------------------------------- */

static void flatten_and(HqExpr *e, HqExpr ***list, size_t *count, size_t *cap) {
    if (e == NULL) return;
    if (e->kind == HQE_BINARY && e->op == HQOP_AND) {
        flatten_and(e->a, list, count, cap);
        flatten_and(e->b, list, count, cap);
        return;
    }
    if (*count == *cap) {
        size_t next = *cap ? *cap * 2 : 16;
        HqExpr **grown = (HqExpr **)realloc(*list, next * sizeof(HqExpr *));
        if (grown == NULL) return;
        *list = grown; *cap = next;
    }
    (*list)[(*count)++] = e;
}

static int compare_candidate_rows(const void *a, const void *b) {
    size_t x = *(const size_t *)a;
    size_t y = *(const size_t *)b;
    return (x > y) - (x < y);
}

static int plan_single_candidates(HoloQueryCursor *cursor, char *error,
                                  size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    snprintf(cursor->access_name, sizeof(cursor->access_name), "full_scan");
    snprintf(cursor->access_detail, sizeof(cursor->access_detail),
             "sequential table scan");
    if (cursor->table_count != 1) return 0;
    HqTable *t0 = cursor->tables[0];
    if (t0->text_probe != NULL && (cursor->text_profile != 0 || cursor->token_provider != NULL || cursor->tradsimpl != NULL)) {
        size_t alen = strlen(cursor->access_detail);
        snprintf(cursor->access_detail + alen, sizeof(cursor->access_detail) - alen,
                 "; htxt1 index skipped: analysis profile mismatch");
    }
    if (stmt->where == NULL) return 0;
    HqExpr **conj = NULL;
    size_t nconj = 0, conj_cap = 0;
    flatten_and(stmt->where, &conj, &nconj, &conj_cap);
    if (nconj > 0 && conj == NULL) {
        snprintf(error, error_len, "out of memory flattening predicates");
        return -1;
    }
    int found = 0;
    /* 1. primary-key equality (hidx1) */
    if (t0->index_probe != NULL) {
        for (size_t i = 0; i < nconj && !found; i++) {
            HqExpr *e = conj[i];
            if (e->kind != HQE_BINARY || e->op != HQOP_EQ) continue;
            HqExpr *col = NULL, *lit = NULL;
            if (e->a != NULL && e->a->kind == HQE_COLUMN && e->b != NULL &&
                e->b->kind == HQE_LITERAL) { col = e->a; lit = e->b; }
            else if (e->b != NULL && e->b->kind == HQE_COLUMN && e->a != NULL &&
                     e->a->kind == HQE_LITERAL) { col = e->b; lit = e->a; }
            if (col == NULL || col->table_index != 0) continue;
            if (lit->literal.type != HQ_INT && lit->literal.type != HQ_TEXT &&
                lit->literal.type != HQ_REAL) continue;
            HqVal value = lit->literal;
            value.owned = 0;
            if (hq_apply_affinity(&value, col->affinity) != 0) {
                hq_val_clear(&value);
                continue;
            }
            size_t small_rows[2] = {0, 0}, count = 0;
            int usable = 0;
            int rc = t0->index_probe(t0, col->name, &value, small_rows, 1,
                                     &count, &usable, error, error_len);
            size_t *expanded_rows = NULL;
            if (rc == 0 && usable && count > 1) {
                /* Probes may report a large exact candidate set (for example a
                 * ZIM namespace). Ask again with a buffer sized for the count.
                 * Refuse unbounded allocation; fall back to a normal scan. */
                if (count > 50000000ULL) {
                    usable = 0;
                } else {
                    expanded_rows = (size_t *)malloc(count * sizeof(size_t));
                    if (expanded_rows == NULL) {
                        hq_val_clear(&value);
                        free(conj);
                        snprintf(error, error_len,
                                 "out of memory recording index candidates");
                        return -1;
                    }
                    size_t count2 = 0;
                    int usable2 = 0;
                    rc = t0->index_probe(t0, col->name, &value, expanded_rows,
                                         count, &count2, &usable2, error,
                                         error_len);
                    if (rc == 0 && usable2 && count2 == count) {
                        /* use expanded_rows as the candidate list */
                    } else {
                        usable = 0;
                        free(expanded_rows);
                        expanded_rows = NULL;
                    }
                }
            }
            hq_val_clear(&value);
            if (rc != 0) { free(expanded_rows); free(conj); return -1; }
            if (usable) {
                cursor->cand_rows = (size_t *)malloc((count ? count : 1) * sizeof(size_t));
                if (cursor->cand_rows == NULL) {
                    free(expanded_rows);
                    free(conj);
                    snprintf(error, error_len, "out of memory recording index candidate");
                    return -1;
                }
                if (count > 0) {
                    memcpy(cursor->cand_rows,
                           expanded_rows != NULL ? expanded_rows : small_rows,
                           count * sizeof(size_t));
                }
                cursor->cand_count = count;
                cursor->cand_mode = 1;
                free(expanded_rows);
                expanded_rows = NULL;
                if (t0->has_store_identity) {
                    snprintf(cursor->access_name, sizeof(cursor->access_name), "store_index");
                    snprintf(cursor->access_detail, sizeof(cursor->access_detail),
                             "Store index lookup on %s.%s", t0->bare_name, col->name);
                } else if (t0->is_virtual_table) {
                    snprintf(cursor->access_name, sizeof(cursor->access_name),
                             "virtual_index");
                    snprintf(cursor->access_detail, sizeof(cursor->access_detail),
                             "virtual table index lookup on %s.%s",
                             t0->bare_name, col->name);
                } else {
                    snprintf(cursor->access_name, sizeof(cursor->access_name), "hidx1");
                    snprintf(cursor->access_detail, sizeof(cursor->access_detail),
                             "native primary-key index lookup on %s.%s", t0->bare_name,
                             col->name);
                }
                found = 1;
            }
        }
    }
    /* 1b. exact IN lists through the same index probe */
    if (!found && t0->index_probe != NULL) {
        for (size_t i = 0; i < nconj && !found; i++) {
            HqExpr *e = conj[i];
            if (e->kind != HQE_IN || e->negated || e->a == NULL ||
                e->a->kind != HQE_COLUMN || e->a->table_index != 0 ||
                e->arg_count == 0)
                continue;
            int all_usable = 1;
            size_t *union_rows = NULL;
            size_t union_count = 0, union_cap = 0;
            for (size_t k = 0; k < e->arg_count && all_usable; k++) {
                HqExpr *arg = e->args[k];
                if (arg == NULL || arg->kind != HQE_LITERAL ||
                    (arg->literal.type != HQ_INT &&
                     arg->literal.type != HQ_TEXT &&
                     arg->literal.type != HQ_REAL)) {
                    all_usable = 0;
                    break;
                }
                HqVal value = arg->literal;
                value.owned = 0;
                if (hq_apply_affinity(&value, e->a->affinity) != 0) {
                    all_usable = 0;
                    break;
                }
                size_t small_rows[2] = {0, 0}, count = 0;
                int usable = 0;
                int rc = t0->index_probe(t0, e->a->name, &value, small_rows,
                                         1, &count, &usable, error, error_len);
                size_t *expanded = NULL;
                if (rc == 0 && usable && count > 1) {
                    if (count > 50000000ULL) {
                        usable = 0;
                    } else {
                        expanded = (size_t *)malloc(count * sizeof(size_t));
                        if (expanded == NULL) {
                            hq_val_clear(&value);
                            free(union_rows);
                            free(conj);
                            snprintf(error, error_len,
                                     "out of memory recording index candidates");
                            return -1;
                        }
                        size_t count2 = 0;
                        int usable2 = 0;
                        rc = t0->index_probe(t0, e->a->name, &value, expanded,
                                             count, &count2, &usable2, error,
                                             error_len);
                        if (rc == 0 && usable2 && count2 == count) {
                            /* expanded holds the full candidate set */
                        } else {
                            usable = 0;
                            free(expanded);
                            expanded = NULL;
                        }
                    }
                }
                hq_val_clear(&value);
                if (rc != 0) {
                    free(expanded);
                    free(union_rows);
                    free(conj);
                    return -1;
                }
                if (!usable) {
                    free(expanded);
                    all_usable = 0;
                    break;
                }
                const size_t *candidate_rows =
                    expanded != NULL ? expanded : small_rows;
                if (count > 50000000ULL - union_count) {
                    free(expanded);
                    all_usable = 0;
                    break;
                }
                if (union_count + count > union_cap) {
                    size_t next = union_cap ? union_cap : 8;
                    while (next < union_count + count) {
                        if (next > 50000000ULL / 2) { next = 50000000ULL; break; }
                        next *= 2;
                    }
                    size_t *grown =
                        (size_t *)realloc(union_rows, next * sizeof(size_t));
                    if (grown == NULL) {
                        free(expanded);
                        free(union_rows);
                        free(conj);
                        snprintf(error, error_len,
                                 "out of memory recording index candidates");
                        return -1;
                    }
                    union_rows = grown;
                    union_cap = next;
                }
                if (count) memcpy(union_rows + union_count, candidate_rows,
                                  count * sizeof(size_t));
                union_count += count;
                free(expanded);
            }
            if (!all_usable) {
                free(union_rows);
                continue;
            }
            if (union_count > 1) {
                qsort(union_rows, union_count, sizeof(size_t),
                      compare_candidate_rows);
                size_t unique = 1;
                for (size_t j = 1; j < union_count; j++)
                    if (union_rows[j] != union_rows[unique - 1])
                        union_rows[unique++] = union_rows[j];
                union_count = unique;
            }
            if (union_rows == NULL) {
                union_rows = (size_t *)malloc(sizeof(size_t));
                if (union_rows == NULL) {
                    free(conj);
                    snprintf(error, error_len,
                             "out of memory recording index candidates");
                    return -1;
                }
            }
            cursor->cand_rows = union_rows;
            cursor->cand_count = union_count;
            cursor->cand_mode = 1;
            if (t0->has_store_identity) {
                snprintf(cursor->access_name, sizeof(cursor->access_name),
                         "store_index");
                snprintf(cursor->access_detail, sizeof(cursor->access_detail),
                         "Store index lookup on %s.%s", t0->bare_name,
                         e->a->name);
            } else if (t0->is_virtual_table) {
                snprintf(cursor->access_name, sizeof(cursor->access_name),
                         "virtual_index");
                snprintf(cursor->access_detail, sizeof(cursor->access_detail),
                         "virtual table index lookup on %s.%s", t0->bare_name,
                         e->a->name);
            } else {
                snprintf(cursor->access_name, sizeof(cursor->access_name),
                         "hidx1");
                snprintf(cursor->access_detail, sizeof(cursor->access_detail),
                         "native primary-key index lookup on %s.%s",
                         t0->bare_name, e->a->name);
            }
            found = 1;
        }
    }
    /* 1c. ordered range predicates through an optional virtual range probe */
    if (!found && t0->range_probe != NULL) {
        for (size_t i = 0; i < nconj && !found; i++) {
            HqExpr *start = conj[i];
            int start_is_between = start->kind == HQE_BETWEEN &&
                                   !start->negated;
            if (!start_is_between &&
                (start->kind != HQE_BINARY ||
                 (start->op != HQOP_LT && start->op != HQOP_LE &&
                  start->op != HQOP_GT && start->op != HQOP_GE)))
                continue;
            HqExpr *col = NULL;
            if (start_is_between && start->a != NULL &&
                start->a->kind == HQE_COLUMN)
                col = start->a;
            else if (start->a != NULL && start->a->kind == HQE_COLUMN &&
                start->b != NULL && start->b->kind == HQE_LITERAL)
                col = start->a;
            else if (start->b != NULL && start->b->kind == HQE_COLUMN &&
                     start->a != NULL && start->a->kind == HQE_LITERAL)
                col = start->b;
            if (col == NULL || col->table_index != 0) continue;
            int have_low = 0, have_high = 0;
            long long low = 0, high = 0;
            int low_inclusive = 1, high_inclusive = 1;
            int column_eligible = 1;
            for (size_t j = 0; j < nconj; j++) {
                HqExpr *e = conj[j];
                if (e->kind == HQE_BETWEEN && !e->negated &&
                    e->a != NULL && e->a->kind == HQE_COLUMN &&
                    e->a->table_index == 0 &&
                    strcmp(e->a->name, col->name) == 0 &&
                    e->b != NULL && e->b->kind == HQE_LITERAL &&
                    e->c != NULL && e->c->kind == HQE_LITERAL) {
                    HqVal lo_v = e->b->literal;
                    HqVal hi_v = e->c->literal;
                    lo_v.owned = 0;
                    hi_v.owned = 0;
                    int lo_ok = hq_apply_affinity(&lo_v, col->affinity) == 0;
                    int hi_ok = lo_ok &&
                                hq_apply_affinity(&hi_v, col->affinity) == 0;
                    int both_int = lo_ok && hi_ok &&
                                   lo_v.type == HQ_INT &&
                                   hi_v.type == HQ_INT;
                    if (!both_int) {
                        hq_val_clear(&lo_v);
                        if (lo_ok) hq_val_clear(&hi_v);
                        column_eligible = 0;
                        break;
                    }
                    long long lo = lo_v.i;
                    long long hi = hi_v.i;
                    hq_val_clear(&lo_v);
                    hq_val_clear(&hi_v);
                    if (!have_low || lo > low ||
                        (lo == low && !low_inclusive)) {
                        low = lo;
                        low_inclusive = 1;
                        have_low = 1;
                    }
                    if (!have_high || hi < high ||
                        (hi == high && !high_inclusive)) {
                        high = hi;
                        high_inclusive = 1;
                        have_high = 1;
                    }
                    continue;
                }
                if (e->kind != HQE_BINARY) continue;
                int op = e->op;
                if (op != HQOP_LT && op != HQOP_LE &&
                    op != HQOP_GT && op != HQOP_GE)
                    continue;
                HqExpr *lhs = e->a, *rhs = e->b;
                if (lhs == NULL || rhs == NULL) continue;
                int reversed = 0;
                if (lhs->kind == HQE_LITERAL && rhs->kind == HQE_COLUMN) {
                    HqExpr *tmp = lhs; lhs = rhs; rhs = tmp; reversed = 1;
                }
                if (lhs->kind != HQE_COLUMN || rhs->kind != HQE_LITERAL ||
                    lhs->table_index != 0 ||
                    strcmp(lhs->name, col->name) != 0)
                    continue;
                if (reversed) {
                    if (op == HQOP_LT) op = HQOP_GT;
                    else if (op == HQOP_LE) op = HQOP_GE;
                    else if (op == HQOP_GT) op = HQOP_LT;
                    else if (op == HQOP_GE) op = HQOP_LE;
                }
                HqVal value = rhs->literal;
                value.owned = 0;
                if (hq_apply_affinity(&value, col->affinity) != 0) {
                    column_eligible = 0;
                    break;
                }
                if (value.type != HQ_INT) {
                    hq_val_clear(&value);
                    column_eligible = 0;
                    break;
                }
                long long bound = value.i;
                hq_val_clear(&value);
                if (op == HQOP_GT || op == HQOP_GE) {
                    int inclusive = op == HQOP_GE;
                    if (!have_low || bound > low ||
                        (bound == low && inclusive && !low_inclusive)) {
                        low = bound;
                        low_inclusive = inclusive;
                        have_low = 1;
                    }
                } else {
                    int inclusive = op == HQOP_LE;
                    if (!have_high || bound < high ||
                        (bound == high && inclusive && !high_inclusive)) {
                        high = bound;
                        high_inclusive = inclusive;
                        have_high = 1;
                    }
                }
            }
            if (!column_eligible || (!have_low && !have_high)) continue;
            if (have_low && have_high &&
                (low > high || (low == high && !(low_inclusive && high_inclusive))))
                continue; /* an unsatisfiable residual range: let the scan decide */
            HqVal lowv, highv;
            memset(&lowv, 0, sizeof(lowv));
            memset(&highv, 0, sizeof(highv));
            lowv.type = HQ_INT;
            highv.type = HQ_INT;
            lowv.i = low;
            highv.i = high;
            size_t small_rows[2] = {0, 0}, count = 0;
            int usable = 0;
            int rc = t0->range_probe(t0, col->name,
                                     have_low ? &lowv : NULL, low_inclusive,
                                     have_high ? &highv : NULL, high_inclusive,
                                     small_rows, 1, &count, &usable, error,
                                     error_len);
            size_t *expanded_rows = NULL;
            if (rc == 0 && usable && count > 1) {
                if (count > 50000000ULL) {
                    usable = 0;
                } else {
                    expanded_rows = (size_t *)malloc(count * sizeof(size_t));
                    if (expanded_rows == NULL) {
                        free(conj);
                        snprintf(error, error_len,
                                 "out of memory recording range candidates");
                        return -1;
                    }
                    size_t count2 = 0;
                    int usable2 = 0;
                    rc = t0->range_probe(t0, col->name,
                                         have_low ? &lowv : NULL,
                                         low_inclusive,
                                         have_high ? &highv : NULL,
                                         high_inclusive, expanded_rows, count,
                                         &count2, &usable2, error, error_len);
                    if (rc == 0 && usable2 && count2 == count) {
                        qsort(expanded_rows, count, sizeof(size_t),
                              compare_candidate_rows);
                    } else {
                        usable = 0;
                        free(expanded_rows);
                        expanded_rows = NULL;
                    }
                }
            }
            if (rc != 0) { free(expanded_rows); free(conj); return -1; }
            if (!usable) { free(expanded_rows); continue; }
            cursor->cand_rows = expanded_rows != NULL
                                    ? expanded_rows
                                    : (size_t *)malloc((count ? count : 1) * sizeof(size_t));
            if (cursor->cand_rows == NULL) {
                free(expanded_rows);
                free(conj);
                snprintf(error, error_len,
                         "out of memory recording range candidates");
                return -1;
            }
            if (expanded_rows == NULL && count > 0)
                memcpy(cursor->cand_rows, small_rows, count * sizeof(size_t));
            cursor->cand_count = count;
            cursor->cand_mode = 1;
            snprintf(cursor->access_name, sizeof(cursor->access_name),
                     t0->is_virtual_table ? "virtual_index" : "range_index");
            snprintf(cursor->access_detail, sizeof(cursor->access_detail),
                     "virtual table range lookup on %s.%s", t0->bare_name,
                     col->name);
            found = 1;
        }
    }
    /* 2. native full-text predicate (htxt1) */
    if (!found && t0->text_probe != NULL && cursor->text_profile == 0 && cursor->token_provider == NULL && cursor->tradsimpl == NULL) {
        for (size_t i = 0; i < nconj && !found; i++) {
            HqExpr *e = conj[i];
            if (e->kind != HQE_MATCH || e->a == NULL || e->a->kind != HQE_COLUMN ||
                e->a->table_index != 0 || e->b == NULL ||
                e->b->kind != HQE_LITERAL || e->b->literal.type != HQ_TEXT)
                continue;
            if (e->match_mode == 4) continue;
            size_t gap = 0;
            if (e->match_mode == 2) {
                long long g = 0;
                if (e->c == NULL || !hq_val_to_int64(&e->c->literal, &g) || g <= 0)
                    continue;
                gap = (size_t)g;
            }
            size_t *rows = NULL, count = 0;
            int used = 0;
            int rc = t0->text_probe(t0, e->a->name, (const char *)e->b->literal.p,
                                    e->match_mode, gap, &rows, &count, &used,
                                    error, error_len);
            if (rc != 0) { free(conj); return -1; }
            if (used) {
                cursor->cand_rows = rows;
                cursor->cand_count = count;
                cursor->cand_mode = 1;
                if (t0->has_store_identity) {
                    snprintf(cursor->access_name, sizeof(cursor->access_name), "store_text");
                    snprintf(cursor->access_detail, sizeof(cursor->access_detail),
                             "Store text index %s predicate on %s.%s",
                             e->match_mode == 0 ? "MATCH" :
                             e->match_mode == 1 ? "PHRASE" : "NEAR",
                             t0->bare_name, e->a->name);
                } else {
                    snprintf(cursor->access_name, sizeof(cursor->access_name), "htxt1");
                    snprintf(cursor->access_detail, sizeof(cursor->access_detail),
                             "native fulltext %s predicate on %s.%s",
                             e->match_mode == 0 ? "MATCH" :
                             e->match_mode == 1 ? "PHRASE" : "NEAR",
                             t0->bare_name, e->a->name);
                }
                found = 1;
            }
        }
    }
    free(conj);
    return 0;
}

static int prepare_join_plan(HoloQueryCursor *cursor, char *error,
                             size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqJoinPlan *p = &cursor->join;
    memset(p, 0, sizeof(*p));
    if (!(cursor->table_count >= 2 && cursor->table_count <= 4 &&
          stmt->join_count == cursor->table_count - 1)) {
        snprintf(error, error_len, "hash join planning expects two to four tables");
        return -1;
    }
    HqTable *t0 = cursor->tables[0], *t1 = cursor->tables[1];
    p->build_idx = t1->row_count_known && t0->row_count_known &&
                           t1->row_count <= t0->row_count
                       ? 1 : 0;
    HqExpr **tmp = NULL; size_t ntmp = 0, cap = 0;
    /* WHERE conjuncts split by referenced tables. */
    flatten_and(stmt->where, &tmp, &ntmp, &cap);
    for (size_t i = 0; i < ntmp; i++) {
        int mask = expr_table_mask(tmp[i]);
        int slot = mask == 1 ? 0 : mask == 2 ? 1 : -1;
        if (slot >= 0) {
            size_t n = p->npush[slot];
            HqExpr **grown = (HqExpr **)hq_arena_alloc(&cursor->arena,
                                                       (n + 1) * sizeof(HqExpr *));
            if (grown == NULL) { free(tmp); snprintf(error, error_len, "out of memory"); return -1; }
            if (n) memcpy(grown, p->push[slot], n * sizeof(HqExpr *));
            grown[n] = tmp[i];
            p->push[slot] = grown;
            p->npush[slot] = n + 1;
        } else if (!(mask >= 4)) {
            size_t n = p->nres_where;
            HqExpr **grown = (HqExpr **)hq_arena_alloc(&cursor->arena,
                                                       (n + 1) * sizeof(HqExpr *));
            if (grown == NULL) { free(tmp); snprintf(error, error_len, "out of memory"); return -1; }
            if (n) memcpy(grown, p->res_where, n * sizeof(HqExpr *));
            grown[n] = tmp[i];
            p->res_where = grown;
            p->nres_where = n + 1;
        }
    }
    free(tmp); tmp = NULL; ntmp = 0; cap = 0;
    /* ON conjuncts: equality between the two sides forms hash keys. */
    flatten_and(stmt->joins[0].on, &tmp, &ntmp, &cap);
    HqExpr **left = NULL, **right = NULL;
    size_t nkeys = 0, key_cap = 0;
    for (size_t i = 0; i < ntmp; i++) {
        HqExpr *e = tmp[i];
        if (expr_table_mask(e) >= 4) {
            free(tmp);
            snprintf(error, error_len,
                     "first JOIN ON cannot reference later tables; put that predicate in the matching later JOIN");
            return -1;
        }
        int paired = 0;
        if (e->kind == HQE_BINARY && e->op == HQOP_EQ) {
            int ma = expr_table_mask(e->a), mb = expr_table_mask(e->b);
            HqExpr *l = NULL, *r = NULL;
            if (ma == 1 && mb == 2) { l = e->a; r = e->b; }
            else if (ma == 2 && mb == 1) { l = e->b; r = e->a; }
            if (l != NULL) {
                if (nkeys == key_cap) {
                    size_t next = key_cap ? key_cap * 2 : 4;
                    HqExpr **gl = (HqExpr **)hq_arena_alloc(&cursor->arena, next * sizeof(HqExpr *));
                    HqExpr **gr = (HqExpr **)hq_arena_alloc(&cursor->arena, next * sizeof(HqExpr *));
                    if (gl == NULL || gr == NULL) { free(tmp); snprintf(error, error_len, "out of memory"); return -1; }
                    if (nkeys) {
                        memcpy(gl, left, nkeys * sizeof(HqExpr *));
                        memcpy(gr, right, nkeys * sizeof(HqExpr *));
                    }
                    left = gl; right = gr; key_cap = next;
                }
                left[nkeys] = l; right[nkeys] = r; nkeys++;
                paired = 1;
            }
        }
        if (!paired) {
            size_t n = p->nres_on;
            HqExpr **grown = (HqExpr **)hq_arena_alloc(&cursor->arena, (n + 1) * sizeof(HqExpr *));
            if (grown == NULL) { free(tmp); snprintf(error, error_len, "out of memory"); return -1; }
            if (n) memcpy(grown, p->res_on, n * sizeof(HqExpr *));
            grown[n] = e;
            p->res_on = grown;
            p->nres_on = n + 1;
        }
    }
    free(tmp);
    if (nkeys == 0) {
        snprintf(error, error_len,
                 "JOIN requires at least one equality between the two tables in ON");
        return -1;
    }
    p->nkeys = nkeys;
    p->build_keys = (HqExpr **)hq_arena_alloc(&cursor->arena, nkeys * sizeof(HqExpr *));
    p->probe_keys = (HqExpr **)hq_arena_alloc(&cursor->arena, nkeys * sizeof(HqExpr *));
    if (p->build_keys == NULL || p->probe_keys == NULL) {
        snprintf(error, error_len, "out of memory allocating join keys");
        return -1;
    }
    for (size_t k = 0; k < nkeys; k++) {
        if (p->build_idx == 1) { p->build_keys[k] = right[k]; p->probe_keys[k] = left[k]; }
        else { p->build_keys[k] = left[k]; p->probe_keys[k] = right[k]; }
    }
    snprintf(cursor->access_name, sizeof(cursor->access_name), "hash_join");
    snprintf(cursor->access_detail, sizeof(cursor->access_detail),
             "equi hash join: build %s, probe %s, %lu key(s)",
             cursor->tables[p->build_idx]->bare_name,
             cursor->tables[1 - p->build_idx]->bare_name, (unsigned long)nkeys);
    size_t *bcrows = NULL, bccount = 0;
    int busable = 0;
    const char *bkind = NULL;
    if (join_probe_index_candidates(cursor, cursor->tables[p->build_idx], p->build_idx,
                                    p->push[p->build_idx], p->npush[p->build_idx],
                                    &bcrows, &bccount, &busable, &bkind, error, error_len) != 0)
        return -1;
    if (busable) {
        p->build_cand_rows = bcrows;
        p->build_cand_count = bccount;
        p->build_cand_ready = 1;
        size_t blen = strlen(cursor->access_detail);
        snprintf(cursor->access_detail + blen, sizeof(cursor->access_detail) - blen,
                 "; build side of %s filtered by %s (%lu candidate rows)",
                 cursor->tables[p->build_idx]->bare_name,
                 bkind != NULL ? bkind : "index", (unsigned long)bccount);
    }
    int probe_idx = 1 - p->build_idx;
    size_t *crows = NULL, ccount = 0;
    int usable = 0;
    const char *pkind = NULL;
    if (join_probe_index_candidates(cursor, cursor->tables[probe_idx], probe_idx,
                                    p->push[probe_idx], p->npush[probe_idx],
                                    &crows, &ccount, &usable, &pkind, error, error_len) != 0)
        return -1;
    if (usable) {
        p->probe_cand_rows = crows;
        p->probe_cand_count = ccount;
        p->probe_cand_pos = 0;
        p->probe_cand_ready = 1;
        size_t alen = strlen(cursor->access_detail);
        snprintf(cursor->access_detail + alen, sizeof(cursor->access_detail) - alen,
                 "; probe side filtered by %s (%lu candidate rows)",
                 pkind != NULL ? pkind : "index", (unsigned long)ccount);
    }
    return 0;
}

static int hq_arena_append_expr(HqArena *arena, HqExpr ***arr, size_t *count,
                                HqExpr *e) {
    size_t n = *count;
    HqExpr **grown = (HqExpr **)hq_arena_alloc(arena, (n + 1) * sizeof(HqExpr *));
    if (grown == NULL) return -1;
    if (n) memcpy(grown, *arr, n * sizeof(HqExpr *));
    grown[n] = e;
    *arr = grown; *count = n + 1;
    return 0;
}

static int prepare_join3_plan(HoloQueryCursor *cursor, size_t si,
                              char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqJoin3Plan *j = &cursor->tail[si];
    memset(j, 0, sizeof(*j));
    int ti = (int)si + 2;
    int bit = 1 << ti;
    j->enabled = 1;
    j->table_index = ti;
    HqExpr **tmp = NULL; size_t ntmp = 0, cap = 0;
    flatten_and(stmt->where, &tmp, &ntmp, &cap);
    for (size_t i = 0; i < ntmp; i++) {
        int mask = expr_table_mask(tmp[i]);
        if (mask == bit) {
            if (hq_arena_append_expr(&cursor->arena, &j->push2, &j->npush2, tmp[i]) != 0) {
                free(tmp); snprintf(error, error_len, "out of memory planning JOIN"); return -1;
            }
        } else if ((mask & bit) && mask < (bit << 1)) {
            if (hq_arena_append_expr(&cursor->arena, &j->res_where, &j->nres_where, tmp[i]) != 0) {
                free(tmp); snprintf(error, error_len, "out of memory planning JOIN"); return -1;
            }
        }
    }
    free(tmp); tmp = NULL; ntmp = 0; cap = 0;
    flatten_and(stmt->joins[ti - 1].on, &tmp, &ntmp, &cap);
    size_t nkeys = 0, key_cap = 0;
    for (size_t i = 0; i < ntmp; i++) {
        HqExpr *e = tmp[i];
        int paired = 0;
        if (e->kind == HQE_BINARY && e->op == HQOP_EQ) {
            int ma = expr_table_mask(e->a), mb = expr_table_mask(e->b);
            HqExpr *b = NULL, *pr = NULL;
            if (ma == bit && mb > 0 && mb < bit) { b = e->a; pr = e->b; }
            else if (mb == bit && ma > 0 && ma < bit) { b = e->b; pr = e->a; }
            if (b != NULL) {
                if (nkeys == key_cap) {
                    size_t next = key_cap ? key_cap * 2 : 4;
                    HqExpr **gb = (HqExpr **)hq_arena_alloc(&cursor->arena, next * sizeof(HqExpr *));
                    HqExpr **gp = (HqExpr **)hq_arena_alloc(&cursor->arena, next * sizeof(HqExpr *));
                    if (gb == NULL || gp == NULL) {
                        free(tmp); snprintf(error, error_len, "out of memory planning JOIN"); return -1;
                    }
                    if (nkeys) {
                        memcpy(gb, j->build_keys, nkeys * sizeof(HqExpr *));
                        memcpy(gp, j->probe_keys, nkeys * sizeof(HqExpr *));
                    }
                    j->build_keys = gb; j->probe_keys = gp; key_cap = next;
                }
                j->build_keys[nkeys] = b; j->probe_keys[nkeys] = pr; nkeys++;
                paired = 1;
            }
        }
        if (!paired &&
            hq_arena_append_expr(&cursor->arena, &j->res_on, &j->nres_on, e) != 0) {
            free(tmp); snprintf(error, error_len, "out of memory planning JOIN"); return -1;
        }
    }
    free(tmp);
    if (nkeys == 0) {
        snprintf(error, error_len,
                 "JOIN requires at least one equality between each joined table and preceding tables in ON");
        return -1;
    }
    j->nkeys = nkeys;
    size_t alen = strlen(cursor->access_detail);
    snprintf(cursor->access_detail + alen, sizeof(cursor->access_detail) - alen,
             "; then hash join %s with the prior stream, %lu key(s)",
             cursor->tables[ti]->bare_name, (unsigned long)nkeys);
    size_t *crows = NULL, ccount = 0;
    int usable = 0;
    const char *ckind = NULL;
    if (join_probe_index_candidates(cursor, cursor->tables[ti], ti,
                                    j->push2, j->npush2, &crows, &ccount,
                                    &usable, &ckind, error, error_len) != 0)
        return -1;
    if (usable) {
        j->build_cand_rows = crows;
        j->build_cand_count = ccount;
        j->build_cand_ready = 1;
        size_t blen = strlen(cursor->access_detail);
        snprintf(cursor->access_detail + blen, sizeof(cursor->access_detail) - blen,
                 "; build side of %s filtered by %s (%lu candidate rows)",
                 cursor->tables[ti]->bare_name, ckind != NULL ? ckind : "index",
                 (unsigned long)ccount);
    }
    j->chunk_enabled = cursor->table_count >= 3 &&
                       cursor->table_count <= 4 && !stmt->explain &&
                       !cursor->evidence_enabled &&
                       cursor->hash_memory_limit_bytes > 0;
    return 0;
}

static void free_groups(HoloQueryCursor *cursor) {
    for (size_t i = 0; i < cursor->group_count; i++) {
        HqGroup *g = &cursor->groups[i];
        free(g->key);
        if (g->aggs != NULL) {
            for (size_t a = 0; a < cursor->stmt->agg_count; a++)
                hq_agg_clear(&g->aggs[a]);
            free(g->aggs);
        }
        if (g->rep != NULL) {
            for (size_t s = 0; s < cursor->needed_count; s++)
                hq_val_clear(&g->rep[s]);
            free(g->rep);
        }
    }
    free(cursor->groups);
    cursor->groups = NULL; cursor->group_count = 0; cursor->group_cap = 0;
    free(cursor->group_buckets);
    cursor->group_buckets = NULL; cursor->group_nbuckets = 0;
}

static int push_result(HoloQueryCursor *cursor, HqResultRow row, char *error,
                       size_t error_len) {
    if (cursor->result_count == cursor->result_cap) {
        size_t next = cursor->result_cap ? cursor->result_cap * 2 : 64;
        HqResultRow *grown = (HqResultRow *)realloc(cursor->results, next * sizeof(HqResultRow));
        if (grown == NULL) {
            snprintf(error, error_len, "out of memory storing result rows");
            return -1;
        }
        cursor->results = grown; cursor->result_cap = next;
    }
    cursor->results[cursor->result_count++] = row;
    return 0;
}

static void free_result_row(HqResultRow *row) {
    if (row->vals != NULL) {
        for (size_t i = 0; i < row->nvals; i++) hq_val_clear(&row->vals[i]);
        free(row->vals);
    }
    if (row->keys != NULL) {
        for (size_t i = 0; i < row->nkeys; i++) hq_val_clear(&row->keys[i]);
        free(row->keys);
    }
    if (row->evidence != NULL) {
        evidence_reset(row->evidence);
        free(row->evidence);
    }
    memset(row, 0, sizeof(*row));
}

static void free_results(HoloQueryCursor *cursor) {
    for (size_t i = 0; i < cursor->result_count; i++) free_result_row(&cursor->results[i]);
    free(cursor->results);
    cursor->results = NULL; cursor->result_count = 0; cursor->result_cap = 0;
}

/* Copy evaluated selected expressions into a stored row; grouped_ctx selects
 * whether aggregates / representative columns are available. */
static int eval_select_row(HoloQueryCursor *cursor, const HqVal *flat,
                           const HqGroup *g, HqVal **out_vals, char *error,
                           size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    size_t n = stmt->item_count;
    HqVal *vals = (HqVal *)calloc(n ? n : 1, sizeof(HqVal));
    if (vals == NULL) { snprintf(error, error_len, "out of memory storing projected values"); return -1; }
    HqEval ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.stmt = stmt;
    ctx.tables = (const HqTable **)cursor->tables;
    ctx.table_count = cursor->table_count;
    ctx.flat = flat;
    if (g != NULL) {
        ctx.grp_rep = g->rep;
        ctx.grp_map = cursor->grp_map;
        ctx.grp_aggs = g->aggs;
    }
    ctx.bm25 = cursor->has_bm25 ? &cursor->bm25 : NULL;
    ctx.text_profile = cursor->text_profile;
    ctx.token_provider = cursor->token_provider;
    ctx.tradsimpl = cursor->tradsimpl;
    ctx.error = error;
    ctx.error_len = error_len;
    for (size_t i = 0; i < n; i++) {
        HqVal tmp;
        memset(&tmp, 0, sizeof(tmp));
        if (hq_eval_expr(&ctx, stmt->items[i].expr, &tmp) != 0) {
            for (size_t k = 0; k < i; k++) hq_val_clear(&vals[k]);
            free(vals);
            return -1;
        }
        int tmp_type = tmp.type;
        hq_val_copy(&vals[i], &tmp);
        hq_val_clear(&tmp);
        if (tmp_type != HQ_NULL && vals[i].type == HQ_NULL) {
            /* Allocation failure is reported as a NULL copy; distinguish
               only to avoid silently emitting a wrong row. */
            for (size_t k = 0; k <= i; k++) hq_val_clear(&vals[k]);
            free(vals);
            snprintf(error, error_len, "out of memory copying projected value");
            return -1;
        }
    }
    *out_vals = vals;
    return 0;
}

static int eval_order_keys(HoloQueryCursor *cursor, const HqVal *flat,
                           const HqGroup *g, const HqVal *projected,
                           HqVal **out_keys, char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    size_t n = stmt->order_count;
    HqVal *keys = (HqVal *)calloc(n ? n : 1, sizeof(HqVal));
    if (keys == NULL) { snprintf(error, error_len, "out of memory storing sort keys"); return -1; }
    HqEval ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.stmt = stmt;
    ctx.tables = (const HqTable **)cursor->tables;
    ctx.table_count = cursor->table_count;
    ctx.flat = flat;
    if (g != NULL) {
        ctx.grp_rep = g->rep;
        ctx.grp_map = cursor->grp_map;
        ctx.grp_aggs = g->aggs;
    }
    ctx.bm25 = cursor->has_bm25 ? &cursor->bm25 : NULL;
    ctx.text_profile = cursor->text_profile;
    ctx.token_provider = cursor->token_provider;
    ctx.tradsimpl = cursor->tradsimpl;
    ctx.error = error;
    ctx.error_len = error_len;
    for (size_t i = 0; i < n; i++) {
        if (stmt->order[i].out_col >= 0) {
            hq_val_copy(&keys[i], &projected[stmt->order[i].out_col]);
        } else {
            HqVal tmp;
            memset(&tmp, 0, sizeof(tmp));
            if (hq_eval_expr(&ctx, stmt->order[i].expr, &tmp) != 0) {
                for (size_t k = 0; k < i; k++) hq_val_clear(&keys[k]);
                free(keys);
                return -1;
            }
            hq_val_copy(&keys[i], &tmp);
            hq_val_clear(&tmp);
        }
    }
    *out_keys = keys;
    return 0;
}

static int compare_result_keys(const HqStmt *stmt, const HqVal *ka,
                               size_t ordinal_a, const HqVal *kb,
                               size_t ordinal_b) {
    for (size_t i = 0; i < stmt->order_count; i++) {
        int an = ka[i].type == HQ_NULL;
        int bn = kb[i].type == HQ_NULL;
        if (an || bn) {
            if (an && bn) continue;
            int nulls_first = stmt->order[i].nulls_set
                                  ? stmt->order[i].nulls_first
                                  : !stmt->order[i].desc;
            return an ? (nulls_first ? -1 : 1) : (nulls_first ? 1 : -1);
        }
        int c = hq_val_compare(&ka[i], &kb[i]);
        if (stmt->order[i].desc) c = -c;
        if (c != 0) return c < 0 ? -1 : 1;
    }
    if (ordinal_a < ordinal_b) return -1;
    if (ordinal_a > ordinal_b) return 1;
    return 0;
}

static int cmp_result_rows(const HqStmt *stmt, const HqResultRow *a,
                           const HqResultRow *b) {
    return compare_result_keys(stmt, a->keys, a->ordinal, b->keys, b->ordinal);
}

static int sort_results(HoloQueryCursor *cursor, char *error, size_t error_len) {
    size_t n = cursor->result_count;
    if (cursor->stmt->order_count == 0 || n < 2) return 0;
    HqResultRow *tmp = (HqResultRow *)malloc(n * sizeof(HqResultRow));
    if (tmp == NULL) {
        snprintf(error, error_len, "out of memory sorting results");
        return -1;
    }
    HqResultRow *src = cursor->results, *dst = tmp;
    for (size_t width = 1; width < n; width *= 2) {
        for (size_t left = 0; left < n; left += width * 2) {
            size_t mid = left + width < n ? left + width : n;
            size_t right = left + width * 2 < n ? left + width * 2 : n;
            size_t i = left, j = mid, k = left;
            while (i < mid && j < right)
                dst[k++] = cmp_result_rows(cursor->stmt, &src[i], &src[j]) <= 0 ? src[i++] : src[j++];
            while (i < mid) dst[k++] = src[i++];
            while (j < right) dst[k++] = src[j++];
        }
        HqResultRow *swap = src; src = dst; dst = swap;
    }
    if (src != cursor->results) {
        memcpy(cursor->results, src, n * sizeof(HqResultRow));
    }
    free(tmp);
    return 0;
}

/* Capture verifiable facts about the currently active single-table row.
 * Must be called before release_current_row(). */
static int ev_dup_field(const char *src, char **dst) {
    *dst = NULL;
    if (src == NULL) return 0;
    size_t n = strlen(src);
    char *copy = (char *)malloc(n + 1);
    if (copy == NULL) return -1;
    memcpy(copy, src, n + 1);
    *dst = copy;
    return 0;
}

static int evidence_capture_for(HoloQueryCursor *cursor, HqTable *table,
                                const HqRowBuf *rb, size_t row_index,
                                const HqVal *flat, HqRowEvidence *ev,
                                char *error, size_t error_len) {
    evidence_reset(ev);
    if (table->has_csv_identity) {
        ev->generic = 1;
        ev->generic_raw_hash = 1;
        ev->row_index = (uint64_t)row_index;
        ev->row_record_bytes = rb->raw_len;
        if (rb->raw == NULL && rb->raw_len != 0) {
            snprintf(error, error_len, "raw row bytes are unavailable for CSV evidence");
            return -1;
        }
        holo_sha256_hex(rb->raw != NULL ? (const void *)rb->raw : "", rb->raw_len,
                        ev->row_sha256);
        char oid[256];
        snprintf(oid, sizeof(oid), "holo:delimited:%s#row/%llu",
                 table->catalog_sha256, (unsigned long long)ev->row_index);
        ev->v_file_size = table->source_file_size;
        if (ev_dup_field(table->source_format, &ev->v_format) != 0 ||
            ev_dup_field(table->package_id, &ev->v_package_id) != 0 ||
            ev_dup_field(table->catalog_sha256, &ev->v_snapshot) != 0 ||
            ev_dup_field(table->source_file_path, &ev->v_file_path) != 0 ||
            ev_dup_field(table->bare_name, &ev->v_table) != 0 ||
            ev_dup_field(oid, &ev->v_object_id) != 0) {
            evidence_reset(ev);
            snprintf(error, error_len, "out of memory copying delimited-source evidence");
            return -1;
        }
        return 0;
    }
    if (table->has_json_identity) {
        ev->generic = 1;
        ev->generic_raw_hash = 0;
        ev->row_index = (uint64_t)row_index;
        char oid[256];
        snprintf(oid, sizeof(oid), "holo:json:%s#row/%llu",
                 table->catalog_sha256, (unsigned long long)ev->row_index);
        ev->v_file_size = table->source_file_size;
        if (ev_dup_field(table->source_format, &ev->v_format) != 0 ||
            ev_dup_field(table->package_id, &ev->v_package_id) != 0 ||
            ev_dup_field(table->catalog_sha256, &ev->v_snapshot) != 0 ||
            ev_dup_field(table->source_file_path, &ev->v_file_path) != 0 ||
            ev_dup_field(table->bare_name, &ev->v_table) != 0 ||
            ev_dup_field(oid, &ev->v_object_id) != 0) {
            evidence_reset(ev);
            snprintf(error, error_len, "out of memory copying JSON-source evidence");
            return -1;
        }
        unsigned char *canon = NULL;
        size_t canon_len = 0;
        if (serialize_values(flat, table->column_count, &canon, &canon_len) != 0) {
            evidence_reset(ev);
            snprintf(error, error_len, "out of memory hashing JSON row values");
            return -1;
        }
        holo_sha256_hex(canon != NULL ? canon : (const unsigned char *)"", canon_len,
                        ev->row_sha256);
        free(canon);
        return 0;
    }
    if (table->has_store_identity) {
        ev->generic = 1;
        ev->generic_raw_hash = 0;
        ev->row_index = (uint64_t)row_index;
        char row_oid[256];
        char pk_value[256];
        const char *pk_column = NULL;
        const char *pk_text = NULL;
        if (table->column_count > 0 && strcmp(table->bare_name, "nodes") == 0 &&
            flat[0].type == HQ_TEXT && flat[0].n > 0) {
            size_t id_len = flat[0].n < sizeof(pk_value) - 1 ? flat[0].n : sizeof(pk_value) - 1;
            memcpy(pk_value, flat[0].p, id_len);
            pk_value[id_len] = '\0';
            pk_column = "id";
            pk_text = pk_value;
            snprintf(row_oid, sizeof(row_oid), "holo:store:%s/nodes/%s",
                     table->catalog_sha256, pk_value);
        } else {
            snprintf(row_oid, sizeof(row_oid), "holo:store:%s/%s/%llu",
                     table->catalog_sha256,
                     strcmp(table->bare_name, "nodes") == 0 ? "nodes" : "edges",
                     (unsigned long long)ev->row_index);
        }
        if (ev_dup_field(table->source_format, &ev->v_format) != 0 ||
            ev_dup_field(table->package_id, &ev->v_package_id) != 0 ||
            ev_dup_field(table->catalog_sha256, &ev->v_snapshot) != 0 ||
            ev_dup_field(table->source_file_path, &ev->v_file_path) != 0 ||
            ev_dup_field(table->bare_name, &ev->v_table) != 0 ||
            ev_dup_field(row_oid, &ev->v_object_id) != 0 ||
            (pk_column != NULL && ev_dup_field(pk_column, &ev->v_pk_column) != 0) ||
            (pk_text != NULL && ev_dup_field(pk_text, &ev->v_pk_value) != 0)) {
            evidence_reset(ev);
            snprintf(error, error_len, "out of memory copying Store-source evidence");
            return -1;
        }
        unsigned char *canon = NULL;
        size_t canon_len = 0;
        if (serialize_values(flat, table->column_count, &canon, &canon_len) != 0) {
            evidence_reset(ev);
            snprintf(error, error_len, "out of memory hashing Store row values");
            return -1;
        }
        holo_sha256_hex(canon != NULL ? canon : (const unsigned char *)"", canon_len,
                        ev->row_sha256);
        free(canon);
        return 0;
    }
    if (!table->has_bundle_identity) {
        if (table->virtual_evidence == NULL) {
            snprintf(error, error_len, "virtual table does not provide evidence metadata");
            return -1;
        }
        HoloQueryVirtualEvidence ve;
        memset(&ve, 0, sizeof(ve));
        if (table->virtual_evidence(table->evidence_impl, &ve, error, error_len) != 0) {
            evidence_reset(ev);
            return -1;
        }
        ev->generic = 1;
        ev->row_index = (uint64_t)row_index;
        ev->v_file_size = ve.file_size;
        if (ev_dup_field(ve.format, &ev->v_format) != 0 ||
            ev_dup_field(ve.package_id, &ev->v_package_id) != 0 ||
            ev_dup_field(ve.snapshot, &ev->v_snapshot) != 0 ||
            ev_dup_field(ve.file_path, &ev->v_file_path) != 0 ||
            ev_dup_field(ve.table, &ev->v_table) != 0 ||
            ev_dup_field(ve.object_id, &ev->v_object_id) != 0 ||
            ev_dup_field(ve.primary_key_column, &ev->v_pk_column) != 0 ||
            ev_dup_field(ve.primary_key_value, &ev->v_pk_value) != 0 ||
            ev_dup_field(ve.relation_type, &ev->v_relation) != 0) {
            evidence_reset(ev);
            snprintf(error, error_len, "out of memory copying virtual-table evidence");
            return -1;
        }
        unsigned char *canon = NULL;
        size_t canon_len = 0;
        if (serialize_values(flat, table->column_count, &canon, &canon_len) != 0) {
            evidence_reset(ev);
            snprintf(error, error_len, "out of memory hashing virtual-table row values");
            return -1;
        }
        holo_sha256_hex(canon != NULL ? canon : (const unsigned char *)"", canon_len,
                        ev->row_sha256);
        free(canon);
        return 0;
    }
    if (rb->raw == NULL && rb->raw_len != 0) {
        snprintf(error, error_len, "raw row record is unavailable for evidence");
        return -1;
    }
    ev->row_index = (uint64_t)row_index;
    ev->row_record_bytes = rb->raw_len;
    holo_sha256_hex(rb->raw != NULL ? (const void *)rb->raw : "", rb->raw_len,
                    ev->row_sha256);
    for (size_t c = 0; c < table->column_count; c++) {
        if (!table->columns[c].primary_key) continue;
        ev->has_pk = 1;
        snprintf(ev->pk_column, sizeof(ev->pk_column), "%s", table->columns[c].name);
        hq_val_copy(&ev->pk_value, &flat[c]);
        if (ev->pk_value.type == HQ_NULL && flat[c].type != HQ_NULL) {
            snprintf(error, error_len, "out of memory copying primary key value for evidence");
            evidence_reset(ev);
            return -1;
        }
        break; /* composite keys expose their first component in this draft */
    }
    for (size_t m = 0; m < cursor->evidence_match_count; m++) {
        HqExpr *e = cursor->evidence_matches[m];
        if (e->a == NULL || e->a->kind != HQE_COLUMN || e->a->flat_column < 0 ||
            e->b == NULL || (e->c == NULL && (e->match_mode == 2 || e->match_mode == 4))) {
            snprintf(error, error_len, "unsupported full-text evidence expression");
            evidence_reset(ev);
            return -1;
        }
        HqVal truth;
        memset(&truth, 0, sizeof(truth));
        if (eval_expr_flat(cursor, flat, e, &truth, error, error_len) != 0) {
            hq_val_clear(&truth);
            evidence_reset(ev);
            return -1;
        }
        int matched = truth.type == HQ_INT ? (int)truth.i : 0;
        hq_val_clear(&truth);
        if (!matched) continue;
        HqVal qv;
        memset(&qv, 0, sizeof(qv));
        if (eval_expr_flat(cursor, flat, e->b, &qv, error, error_len) != 0) {
            hq_val_clear(&qv);
            evidence_reset(ev);
            return -1;
        }
        if (qv.type != HQ_TEXT) {
            hq_val_clear(&qv);
            snprintf(error, error_len, "full-text evidence query is not TEXT");
            evidence_reset(ev);
            return -1;
        }
        size_t gap = 0;
        if (e->match_mode == 2 || e->match_mode == 4) {
            HqVal gv;
            memset(&gv, 0, sizeof(gv));
            if (eval_expr_flat(cursor, flat, e->c, &gv, error, error_len) != 0) {
                hq_val_clear(&gv); hq_val_clear(&qv);
                evidence_reset(ev);
                return -1;
            }
            long long g = 0;
            int ok = hq_val_to_int64(&gv, &g);
            int bad = !ok || (e->match_mode == 2 ? (g <= 0) : (g < 0 || g > 2));
            if (bad) {
                hq_val_clear(&gv); hq_val_clear(&qv);
                snprintf(error, error_len, e->match_mode == 2
                         ? "NEAR evidence window is not a positive integer"
                         : "fuzzy evidence threshold must be 0, 1 or 2");
                evidence_reset(ev);
                return -1;
            }
            gap = (size_t)g;
            hq_val_clear(&gv);
        }
        HqRange found[HQ_EV_MAX_RANGES];
        size_t have = 0;
        size_t total = 0;
        if (hq_match_range_total(&flat[e->a->flat_column], qv.p, qv.n,
                                 e->match_mode, gap, cursor->text_profile,
                                 cursor->token_provider, cursor->tradsimpl, &total) != 0) {
            hq_val_clear(&qv);
            snprintf(error, error_len, "out of memory counting full-text evidence ranges");
            evidence_reset(ev);
            return -1;
        }
        ev->range_total += total;
        size_t room = HQ_EV_MAX_RANGES - ev->range_count;
        if (room > HQ_EV_MAX_RANGES) room = HQ_EV_MAX_RANGES;
        int rc = hq_match_ranges(&flat[e->a->flat_column], qv.p, qv.n,
                                 e->match_mode, gap, cursor->text_profile,
                                 cursor->token_provider, cursor->tradsimpl, found, room, &have);
        hq_val_clear(&qv);
        if (rc != 0) {
            snprintf(error, error_len, "out of memory locating full-text evidence ranges");
            evidence_reset(ev);
            return -1;
        }
        for (size_t r = 0; r < have && ev->range_count < HQ_EV_MAX_RANGES; r++) {
            HqEvidenceRange *dst = &ev->ranges[ev->range_count++];
            memset(dst, 0, sizeof(*dst));
            snprintf(dst->column, sizeof(dst->column), "%s",
                     e->a->name != NULL ? e->a->name : "");
            snprintf(dst->hit_kind, sizeof(dst->hit_kind), "%s",
                     e->match_mode == 0 ? "term" :
                     e->match_mode == 1 ? "phrase" :
                     e->match_mode == 2 ? "near" :
                     e->match_mode == 4 ? "fuzzy" : "term_any");
            dst->start = found[r].start;
            dst->end = found[r].end;
        }
    }
    ev->range_truncated = ev->range_total > ev->range_count;
    return 0;
}

static int evidence_clone(HqRowEvidence *dst, const HqRowEvidence *src,
                          char *error, size_t error_len) {
    memset(dst, 0, sizeof(*dst));
    dst->row_index = src->row_index;
    dst->row_record_bytes = src->row_record_bytes;
    memcpy(dst->row_sha256, src->row_sha256, sizeof(dst->row_sha256));
    memcpy(dst->pk_column, src->pk_column, sizeof(dst->pk_column));
    dst->has_pk = src->has_pk;
    dst->generic = src->generic;
    dst->generic_raw_hash = src->generic_raw_hash;
    dst->v_file_size = src->v_file_size;
    dst->range_count = src->range_count;
    dst->range_total = src->range_total;
    dst->range_truncated = src->range_truncated;
    memcpy(dst->ranges, src->ranges, sizeof(dst->ranges));
    if (src->has_pk) {
        hq_val_copy(&dst->pk_value, &src->pk_value);
        if (dst->pk_value.type == HQ_NULL && src->pk_value.type != HQ_NULL) {
            snprintf(error, error_len, "out of memory cloning evidence primary key");
            evidence_reset(dst); return -1;
        }
    }
#define EV_CLONE_FIELD(field) do { \
        if (src->field != NULL && ev_dup_field(src->field, &dst->field) != 0) { \
            evidence_reset(dst); \
            snprintf(error, error_len, "out of memory cloning row evidence"); \
            return -1; \
        } \
    } while (0)
    EV_CLONE_FIELD(v_format); EV_CLONE_FIELD(v_package_id); EV_CLONE_FIELD(v_snapshot);
    EV_CLONE_FIELD(v_file_path); EV_CLONE_FIELD(v_table); EV_CLONE_FIELD(v_object_id);
    EV_CLONE_FIELD(v_pk_column); EV_CLONE_FIELD(v_pk_value); EV_CLONE_FIELD(v_relation);
#undef EV_CLONE_FIELD
    if (src->is_join) {
        dst->is_join = 1;
        for (int i = 0; i < 4; i++) {
            if (src->join_ev[i] == NULL) continue;
            dst->join_ev[i] = (HqRowEvidence *)calloc(1, sizeof(HqRowEvidence));
            if (dst->join_ev[i] == NULL ||
                evidence_clone(dst->join_ev[i], src->join_ev[i], error, error_len) != 0) {
                evidence_reset(dst);
                return -1;
            }
        }
    }
    return 0;
}

static int evidence_capture(HoloQueryCursor *cursor, const HqVal *flat,
                            HqRowEvidence *ev, char *error, size_t error_len) {
    if (cursor->table_count >= 2 && cursor->table_count <= 4) {
        evidence_reset(ev);
        ev->is_join = 1;
        for (int i = 0; i < (int)cursor->table_count; i++) {
            HqRowEvidence *src = cursor->join_side_ev[i];
            if (src == NULL) {
                evidence_reset(ev);
                snprintf(error, error_len, "join side evidence is unavailable for this row");
                return -1;
            }
            ev->join_ev[i] = (HqRowEvidence *)calloc(1, sizeof(HqRowEvidence));
            if (ev->join_ev[i] == NULL ||
                evidence_clone(ev->join_ev[i], src, error, error_len) != 0) {
                evidence_reset(ev);
                snprintf(error, error_len, "out of memory cloning join side evidence");
                return -1;
            }
            size_t off = cursor->stmt->table_offsets[i];
            size_t cnt = cursor->tables[i]->column_count;
            ev->join_vals[i] = (HqVal *)calloc(cnt ? cnt : 1, sizeof(HqVal));
            if (ev->join_vals[i] == NULL) {
                evidence_reset(ev);
                snprintf(error, error_len, "out of memory cloning join side values");
                return -1;
            }
            ev->join_nvals[i] = cnt;
            for (size_t c = 0; c < cnt; c++) {
                hq_val_copy(&ev->join_vals[i][c], &flat[off + c]);
                if (ev->join_vals[i][c].type == HQ_NULL && flat[off + c].type != HQ_NULL) {
                    evidence_reset(ev);
                    snprintf(error, error_len, "out of memory cloning join side values");
                    return -1;
                }
            }
        }
        return 0;
    }
    return evidence_capture_for(cursor, cursor->tables[0], &cursor->cur_row,
                                cursor->cur_row_index, flat, ev, error, error_len);
}

static int evidence_allocate_capture(HoloQueryCursor *cursor, const HqVal *flat,
                                     HqRowEvidence **out, char *error,
                                     size_t error_len) {
    *out = NULL;
    if (!cursor->evidence_enabled) return 0;
    HqRowEvidence *ev = (HqRowEvidence *)calloc(1, sizeof(HqRowEvidence));
    if (ev == NULL) {
        snprintf(error, error_len, "out of memory allocating row evidence");
        return -1;
    }
    if (evidence_capture(cursor, flat, ev, error, error_len) != 0) {
        free(ev);
        return -1;
    }
    *out = ev;
    return 0;
}

/* Evaluate HAVING/projection/ORDER BY for the groups currently held in memory
 * and emit them into the result buffer or the bounded external sorter.  The
 * caller owns the groups and frees them afterwards. */
static int emit_group_results(HoloQueryCursor *cursor, size_t *ordinal,
                              char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqKeySet seen;
    memset(&seen, 0, sizeof(seen));
    seen.limit = cursor->hash_memory_limit_bytes ? cursor->hash_memory_limit_bytes
                                                 : 256ULL * 1024 * 1024;
    for (size_t gi = 0; gi < cursor->group_count; gi++) {
        HqGroup *g = &cursor->groups[gi];
        if (stmt->having != NULL) {
            HqEval hctx;
            memset(&hctx, 0, sizeof(hctx));
            hctx.stmt = stmt;
            hctx.tables = (const HqTable **)cursor->tables;
            hctx.table_count = cursor->table_count;
            hctx.grp_rep = g->rep;
            hctx.grp_map = cursor->grp_map;
            hctx.grp_aggs = g->aggs;
            hctx.text_profile = cursor->text_profile;
            hctx.token_provider = cursor->token_provider;
            hctx.tradsimpl = cursor->tradsimpl;
            hctx.error = error;
            hctx.error_len = error_len;
            int truth = 0;
            if (hq_eval_truth(&hctx, stmt->having, &truth) != 0) {
                keyset_free(&seen);
                return -1;
            }
            if (truth != 1) continue;
        }
        HqVal *vals = NULL, *keys = NULL;
        if (eval_select_row(cursor, NULL, g, &vals, error, error_len) != 0) {
            keyset_free(&seen);
            return -1;
        }
        if (eval_order_keys(cursor, NULL, g, vals, &keys, error, error_len) != 0) {
            for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
            free(vals); keyset_free(&seen);
            return -1;
        }
        size_t key_count = stmt->order_count;
        if (cursor->ext_distinct) {
            /* The external DISTINCT sorter needs all projected values as
             * trailing keys so equal output rows become adjacent. */
            size_t total = stmt->order_count + stmt->item_count;
            HqVal *grown = (HqVal *)realloc(keys, (total ? total : 1) * sizeof(HqVal));
            if (grown == NULL) {
                for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                for (size_t i = 0; i < key_count; i++) hq_val_clear(&keys[i]);
                free(vals); free(keys); keyset_free(&seen);
                snprintf(error, error_len, "out of memory copying DISTINCT sort keys");
                return -1;
            }
            keys = grown;
            memset(keys + stmt->order_count, 0,
                   stmt->item_count * sizeof(HqVal));
            key_count = total;
            for (size_t i = 0; i < stmt->item_count; i++) {
                hq_val_copy(&keys[stmt->order_count + i], &vals[i]);
                if (vals[i].type != HQ_NULL &&
                    keys[stmt->order_count + i].type == HQ_NULL) {
                    for (size_t k = 0; k < stmt->item_count; k++) hq_val_clear(&vals[k]);
                    for (size_t k = 0; k < key_count; k++) hq_val_clear(&keys[k]);
                    free(vals); free(keys); keyset_free(&seen);
                    snprintf(error, error_len, "out of memory copying DISTINCT sort keys");
                    return -1;
                }
            }
        }
        if (stmt->distinct && !cursor->ext_distinct) {
            unsigned char *key = NULL; size_t key_len = 0;
            if (serialize_values(vals, stmt->item_count, &key, &key_len) != 0) {
                for (size_t i = 0; i < key_count; i++) hq_val_clear(&keys[i]);
                free(keys); free(vals); keyset_free(&seen);
                snprintf(error, error_len, "out of memory deduplicating results");
                return -1;
            }
            int added = 0;
            int dkr = keyset_add(&seen, key, key_len, &added);
            if (dkr != 0) {
                size_t dlimit = seen.limit;
                free(key);
                for (size_t i = 0; i < key_count; i++) hq_val_clear(&keys[i]);
                free(keys); free(vals); keyset_free(&seen);
                if (dkr == -2)
                    snprintf(error, error_len,
                             "DISTINCT result exceeded --hash-memory-limit (%lu bytes); add a tighter filter or raise the limit",
                             (unsigned long)dlimit);
                else
                    snprintf(error, error_len, "out of memory deduplicating results");
                return -1;
            }
            free(key);
            if (!added) {
                for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                for (size_t i = 0; i < key_count; i++) hq_val_clear(&keys[i]);
                free(vals); free(keys);
                continue;
            }
        }
        if (cursor->ext_sort != NULL) {
            char *json = NULL;
            size_t jlen = 0;
            if (format_row_owned_json(cursor, vals, stmt->item_count, NULL,
                                      &json, &jlen, error, error_len) != 0) {
                for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                for (size_t i = 0; i < key_count; i++) hq_val_clear(&keys[i]);
                free(vals); free(keys); keyset_free(&seen);
                return -1;
            }
            for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
            free(vals);
            HqExtRow ext;
            memset(&ext, 0, sizeof(ext));
            ext.keys = keys;
            ext.nkeys = key_count;
            ext.ordinal = (*ordinal)++;
            ext.json = json;
            ext.json_len = jlen;
            int prc = hq_ext_sort_push(cursor->ext_sort, &ext, error, error_len);
            if (prc != 0) { keyset_free(&seen); return -1; }
            continue;
        }
        HqResultRow row;
        memset(&row, 0, sizeof(row));
        row.vals = vals; row.nvals = stmt->item_count;
        row.keys = keys; row.nkeys = key_count;
        row.ordinal = (*ordinal)++;
        if (push_result(cursor, row, error, error_len) != 0) {
            free_result_row(&row); keyset_free(&seen);
            return -1;
        }
    }
    keyset_free(&seen);
    return 0;
}

typedef struct HqGroupReplayCtx {
    HoloQueryCursor *cursor;
    size_t ordinal;
    int overflow;
} HqGroupReplayCtx;

static int group_replay_begin(void *vctx, char *error, size_t error_len) {
    (void)error; (void)error_len;
    HqGroupReplayCtx *rc = (HqGroupReplayCtx *)vctx;
    free_groups(rc->cursor);
    rc->cursor->hash_bytes = rc->cursor->join_hash_bytes;
    rc->overflow = 0;
    return 0;
}

static int group_replay_record(void *vctx, const unsigned char *record,
                               size_t len, char *error, size_t error_len) {
    HqGroupReplayCtx *rc = (HqGroupReplayCtx *)vctx;
    HoloQueryCursor *cursor = rc->cursor;
    HqStmt *stmt = cursor->stmt;
    if (rc->overflow) return 0;
    if (len < 4) {
        snprintf(error, error_len, "corrupt temporary GROUP BY spill record");
        return -1;
    }
    uint32_t klen = rec_read_u32(record);
    if ((size_t)klen > len - 4) {
        snprintf(error, error_len, "corrupt temporary GROUP BY spill record");
        return -1;
    }
    const unsigned char *key = record + 4;
    const unsigned char *cur = record + 4 + (size_t)klen;
    const unsigned char *end = record + len;
    HqVal *rep = (HqVal *)calloc(cursor->needed_count ? cursor->needed_count : 1,
                                 sizeof(HqVal));
    HqVal *args = (HqVal *)calloc(stmt->agg_count ? stmt->agg_count : 1,
                                  sizeof(HqVal));
    HqVal *seps = (HqVal *)calloc(stmt->agg_count ? stmt->agg_count : 1,
                                  sizeof(HqVal));
    int failed = (rep == NULL || args == NULL || seps == NULL);
    if (failed) {
        snprintf(error, error_len, "out of memory decoding GROUP BY spill record");
    } else {
        for (size_t i = 0; i < cursor->needed_count; i++) {
            if (rec_get_val(&cur, end, &rep[i]) != 0) { failed = 1; break; }
        }
        for (size_t i = 0; !failed && i < stmt->agg_count; i++) {
            HqExpr *agg = stmt->aggs[i];
            if (rec_get_val(&cur, end, &args[i]) != 0) { failed = 1; break; }
            if (agg->arg_count == 2 &&
                (ci_eq(agg->name, "GROUP_CONCAT") || ci_eq(agg->name, "JSON_GROUP_OBJECT"))) {
                if (rec_get_val(&cur, end, &seps[i]) != 0) { failed = 1; break; }
            }
        }
        if (!failed && cur != end) failed = 1;
        if (failed)
            snprintf(error, error_len, "corrupt or truncated temporary GROUP BY spill record");
    }
    if (!failed) {
        size_t idx = 0;
        int created = 0;
        int grc = group_lookup_or_add_rep(cursor, key, klen, rep, &idx, &created,
                                          error, error_len);
        if (grc == -2) {
            rc->overflow = 1;
            free_groups(cursor);
            cursor->hash_bytes = cursor->join_hash_bytes;
            failed = -1;
        } else if (grc != 0) {
            failed = 1;
        } else if (feed_group_values(cursor, &cursor->groups[idx], args, seps,
                                     error, error_len) != 0) {
            failed = 1;
        }
    }
    for (size_t i = 0; rep != NULL && i < cursor->needed_count; i++)
        hq_val_clear(&rep[i]);
    for (size_t i = 0; i < stmt->agg_count; i++) {
        if (args != NULL) hq_val_clear(&args[i]);
        if (seps != NULL) hq_val_clear(&seps[i]);
    }
    free(rep); free(args); free(seps);
    return failed == -1 ? -2 : (failed ? -1 : 0);
}

static int group_replay_end(void *vctx, char *error, size_t error_len) {
    HqGroupReplayCtx *rc = (HqGroupReplayCtx *)vctx;
    int emit = emit_group_results(rc->cursor, &rc->ordinal, error, error_len);
    free_groups(rc->cursor);
    rc->cursor->hash_bytes = rc->cursor->join_hash_bytes;
    return emit;
}

/* Input is fully consumed here.  Reclaim JOIN hash state (including a still
 * in-memory join) before spilling/replaying GROUP BY partitions, so the group
 * budget is not artificially reduced by state that can no longer be read. */
static void join_release_after_scan(HoloQueryCursor *cursor) {
    if (cursor == NULL || cursor->table_count < 2) return;
    size_t used = cursor->join_hash_bytes;
    cursor->join_hash_bytes = 0;
    cursor->hash_bytes = cursor->hash_bytes >= used ? cursor->hash_bytes - used : 0;
    free_join_plan(cursor);
    if (cursor->join_spill != NULL) {
        hq_join_spill_free(cursor->join_spill);
        cursor->join_spill = NULL;
    }
}

/* Bounded GROUP BY when both a hash-memory budget and an explicit spill
 * directory are supplied.  Input rows are evaluated once into typed records;
 * the first pass still tries the in-memory hash table.  On overflow, groups
 * are discarded and the recorded rows are replayed one hash partition at a
 * time, recursively splitting a partition that does not fit. */
static int build_grouped_spilled(HoloQueryCursor *cursor, char *error,
                                 size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    HqGroupSpool *spool = NULL;
    if (hq_group_spool_new(&spool, cursor->temp_dir, cursor->hash_memory_limit_bytes,
                           error, error_len) != 0)
        return -1;
    cursor->group_spool = spool;
    HqVal *rep = (HqVal *)calloc(cursor->needed_count ? cursor->needed_count : 1,
                                 sizeof(HqVal));
    HqVal *args = (HqVal *)calloc(stmt->agg_count ? stmt->agg_count : 1,
                                  sizeof(HqVal));
    HqVal *seps = (HqVal *)calloc(stmt->agg_count ? stmt->agg_count : 1,
                                  sizeof(HqVal));
    unsigned char *key = NULL;
    size_t key_len = 0, key_cap = 0;
    HqRecBuf rec;
    memset(&rec, 0, sizeof(rec));
    int failed = 0, overflow = 0;
    if (rep == NULL || args == NULL || seps == NULL) {
        snprintf(error, error_len, "out of memory preparing GROUP BY spill row");
        failed = 1;
    }
    for (; !failed;) {
        int rc = input_next(cursor, error, error_len);
        if (rc < 0) { failed = 1; break; }
        if (cursor->group_spill_force_overflow) {
            cursor->group_spill_force_overflow = 0;
            overflow = 1;
            free_groups(cursor);
            cursor->hash_bytes = cursor->join_hash_bytes;
        }
        if (rc == 0) break;
        const HqVal *flat = current_flat(cursor);
        key_len = 0;
        for (size_t g = 0; g < stmt->group_count && !failed; g++) {
            HqVal v;
            memset(&v, 0, sizeof(v));
            if (eval_expr_flat(cursor, flat, stmt->group[g], &v, error, error_len) != 0) {
                failed = 1;
                break;
            }
            int sr = serialize_part_append(&key, &key_len, &key_cap, &v);
            hq_val_clear(&v);
            if (sr != 0) {
                snprintf(error, error_len, "out of memory building group key");
                failed = 1;
            }
        }
        for (size_t c = 0; !failed && c < stmt->flat_width; c++) {
            int slot = cursor->grp_map[c];
            if (slot < 0) continue;
            if (flat[c].type != HQ_NULL) {
                hq_val_copy(&rep[slot], &flat[c]);
                if (rep[slot].type == HQ_NULL) {
                    snprintf(error, error_len, "out of memory copying group row");
                    failed = 1;
                    break;
                }
            }
        }
        for (size_t a = 0; !failed && a < stmt->agg_count; a++) {
            HqExpr *agg = stmt->aggs[a];
            if (agg->is_star && ci_eq(agg->name, "COUNT")) {
                hq_val_set_null(&args[a]);
            } else if (eval_expr_flat(cursor, flat, agg->args[0], &args[a],
                                      error, error_len) != 0) {
                failed = 1;
                break;
            }
            if (agg->arg_count == 2 &&
                (ci_eq(agg->name, "GROUP_CONCAT") || ci_eq(agg->name, "JSON_GROUP_OBJECT")) &&
                eval_expr_flat(cursor, flat, agg->args[1], &seps[a],
                               error, error_len) != 0) {
                failed = 1;
                break;
            }
        }
        if (!failed && key_len > 0xffffffffu) {
            snprintf(error, error_len, "GROUP BY spill key is too large");
            failed = 1;
        }
        if (!failed) {
            rec.len = 0;
            rec.failed = 0;
            rec_u32(&rec, (uint32_t)key_len);
            if (key_len > 0) rec_bytes(&rec, key, key_len);
            for (size_t s = 0; s < cursor->needed_count; s++) rec_val(&rec, &rep[s]);
            for (size_t a = 0; a < stmt->agg_count; a++) {
                rec_val(&rec, &args[a]);
                HqExpr *agg = stmt->aggs[a];
                if (agg->arg_count == 2 &&
                    (ci_eq(agg->name, "GROUP_CONCAT") || ci_eq(agg->name, "JSON_GROUP_OBJECT")))
                    rec_val(&rec, &seps[a]);
            }
            if (rec.failed) {
                snprintf(error, error_len, "out of memory encoding GROUP BY spill row");
                failed = 1;
            }
        }
        if (!failed && hq_group_spool_push(spool, fnv1a(key, key_len),
                                           rec.p, rec.len, error, error_len) != 0)
            failed = 1;
        if (!failed && !overflow) {
            size_t idx = 0;
            int created = 0;
            int grc = group_lookup_or_add_rep(cursor, key, key_len, rep, &idx,
                                              &created, error, error_len);
            if (grc == -2) {
                overflow = 1;
                free_groups(cursor);
                cursor->hash_bytes = cursor->join_hash_bytes;
            } else if (grc != 0) {
                failed = 1;
            } else if (feed_group_values(cursor, &cursor->groups[idx], args, seps,
                                         error, error_len) != 0) {
                failed = 1;
            }
        }
        for (size_t s = 0; s < cursor->needed_count; s++) hq_val_clear(&rep[s]);
        for (size_t a = 0; a < stmt->agg_count; a++) {
            hq_val_clear(&args[a]);
            hq_val_clear(&seps[a]);
        }
        release_current_row(cursor);
    }
    free(key);
    free(rec.p);
    free(rep); free(args); free(seps);
    if (failed) return -1;
    if (cursor->table_count > 1) join_release_after_scan(cursor);
    if (!overflow) {
        size_t ordinal = 0;
        int emit = emit_group_results(cursor, &ordinal, error, error_len);
        free_groups(cursor);
        cursor->hash_bytes = cursor->join_hash_bytes;
        hq_group_spool_free(cursor->group_spool);
        cursor->group_spool = NULL;
        return emit;
    }
    HqGroupReplayCtx rc;
    memset(&rc, 0, sizeof(rc));
    rc.cursor = cursor;
    HqGroupSpoolCallbacks cb;
    cb.ctx = &rc;
    cb.begin_partition = group_replay_begin;
    cb.record = group_replay_record;
    cb.end_partition = group_replay_end;
    int rr = hq_group_spool_replay(cursor->group_spool, &cb, error, error_len);
    hq_group_spool_free(cursor->group_spool);
    cursor->group_spool = NULL;
    return rr;
}

static int build_materialized(HoloQueryCursor *cursor, char *error,
                              size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    if (stmt->aggregated) {
        if (cursor->group_spill_enabled) {
            if (build_grouped_spilled(cursor, error, error_len) != 0) return -1;
        } else {
        if (stmt->group_count == 0) {
            size_t idx = 0;
            if (group_new(cursor, (const unsigned char *)"", 0, fnv1a((const unsigned char *)"", 0),
                          NULL, NULL, &idx, error, error_len) != 0)
                return -1;
        }
        if (cursor->metadata_count_used) {
            HqGroup *g = &cursor->groups[0];
            for (size_t a = 0; a < stmt->agg_count; a++)
                g->aggs[a].count = (long long)cursor->tables[0]->row_count;
        } else {
            unsigned char *key = NULL; size_t key_len = 0, key_cap = 0;
            for (;;) {
                int rc = input_next(cursor, error, error_len);
                if (rc < 0) { free(key); return -1; }
                if (rc == 0) break;
                const HqVal *flat = current_flat(cursor);
                key_len = 0;
                for (size_t g = 0; g < stmt->group_count; g++) {
                    HqVal v; memset(&v, 0, sizeof(v));
                    if (eval_expr_flat(cursor, flat, stmt->group[g], &v, error, error_len) != 0) {
                        free(key); release_current_row(cursor); return -1;
                    }
                    int sr = serialize_part_append(&key, &key_len, &key_cap, &v);
                    hq_val_clear(&v);
                    if (sr != 0) {
                        free(key); release_current_row(cursor);
                        snprintf(error, error_len, "out of memory building group key");
                        return -1;
                    }
                }
                size_t idx = 0; int created = 0;
                int grc = group_lookup_or_add(cursor, key, key_len, flat, &idx, &created,
                                              error, error_len);
                if (grc != 0) {
                    if (grc == -2) {
                        size_t limit = cursor->hash_memory_limit_bytes ? cursor->hash_memory_limit_bytes
                                                                       : 256ULL * 1024 * 1024;
                        snprintf(error, error_len,
                                 "GROUP BY hash state exceeded --hash-memory-limit (%lu bytes); "
                                 "supply --temp-dir for partitioned GROUP BY spill, add a tighter "
                                 "filter or raise the limit",
                                 (unsigned long)limit);
                    }
                    free(key); release_current_row(cursor); return -1;
                }
                if (feed_group(cursor, &cursor->groups[idx], flat, error, error_len) != 0) {
                    free(key); release_current_row(cursor); return -1;
                }
                release_current_row(cursor);
            }
            free(key);
        }
        size_t ordinal = 0;
        if (emit_group_results(cursor, &ordinal, error, error_len) != 0)
            return -1;
        free_groups(cursor);
        }
    } else {
        HqKeySet seen;
        memset(&seen, 0, sizeof(seen));
        seen.limit = cursor->hash_memory_limit_bytes ? cursor->hash_memory_limit_bytes
                                                     : 256ULL * 1024 * 1024;
        size_t ordinal = 0;
        int topn = stmt->order_count > 0 && stmt->has_limit && !stmt->distinct;
        size_t keep_n = 0;
        if (topn) {
            unsigned long long kn = (unsigned long long)(stmt->offset > 0 ? stmt->offset : 0) +
                                    (unsigned long long)stmt->limit;
            keep_n = kn > (unsigned long long)((size_t)-1) ? (size_t)-1 : (size_t)kn;
        }
        for (;;) {
            int rc = input_next(cursor, error, error_len);
            if (rc < 0) { keyset_free(&seen); return -1; }
            if (rc == 0) break;
            const HqVal *flat = current_flat(cursor);
            if (cursor->ext_sort != NULL) {
                HqVal *vals = NULL;
                if (eval_select_row(cursor, flat, NULL, &vals, error, error_len) != 0) {
                    release_current_row(cursor);
                    return -1;
                }
                HqVal *keys = NULL;
                size_t nkeys = cursor->ext_distinct ? cursor->ext_distinct_stmt.order_count
                                                    : stmt->order_count;
                if (cursor->ext_distinct) {
                    keys = (HqVal *)calloc(nkeys ? nkeys : 1, sizeof(HqVal));
                    if (keys == NULL) {
                        for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                        free(vals); release_current_row(cursor);
                        snprintf(error, error_len, "out of memory copying DISTINCT sort keys");
                        return -1;
                    }
                    if (stmt->order_count > 0) {
                        HqVal *okeys = NULL;
                        if (eval_order_keys(cursor, flat, NULL, vals, &okeys,
                                            error, error_len) != 0) {
                            for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                            free(vals); free(keys); release_current_row(cursor);
                            return -1;
                        }
                        for (size_t i = 0; i < stmt->order_count; i++) {
                            keys[i] = okeys[i];
                            okeys[i].type = HQ_NULL; okeys[i].p = NULL; okeys[i].owned = 0;
                        }
                        free(okeys);
                    }
                    for (size_t i = 0; i < stmt->item_count; i++)
                        hq_val_copy(&keys[stmt->order_count + i], &vals[i]);
                } else if (eval_order_keys(cursor, flat, NULL, vals, &keys, error, error_len) != 0) {
                    for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                    free(vals); release_current_row(cursor);
                    return -1;
                }
                const HqRowEvidence *ev = NULL;
                if (cursor->evidence_enabled) {
                    if (evidence_capture(cursor, flat, &cursor->cur_ev, error, error_len) != 0) {
                        for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                        for (size_t i = 0; i < nkeys; i++) hq_val_clear(&keys[i]);
                        free(vals); free(keys); release_current_row(cursor);
                        return -1;
                    }
                    ev = &cursor->cur_ev;
                }
                char *json = NULL;
                size_t jlen = 0;
                if (format_row_owned_json(cursor, vals, stmt->item_count, ev,
                                          &json, &jlen, error, error_len) != 0) {
                    for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                    for (size_t i = 0; i < nkeys; i++) hq_val_clear(&keys[i]);
                    free(vals); free(keys); evidence_reset(&cursor->cur_ev);
                    release_current_row(cursor);
                    return -1;
                }
                for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                free(vals);
                HqExtRow ext;
                memset(&ext, 0, sizeof(ext));
                ext.keys = keys;
                ext.nkeys = nkeys;
                ext.ordinal = ordinal++;
                ext.json = json;
                ext.json_len = jlen;
                int prc = hq_ext_sort_push(cursor->ext_sort, &ext, error, error_len);
                evidence_reset(&cursor->cur_ev);
                release_current_row(cursor);
                if (prc != 0) return -1;
                continue;
            }
            if (topn) {
                if (keep_n == 0) {
                    release_current_row(cursor);
                    ordinal++;
                    continue;
                }
                HqVal *keys = (HqVal *)calloc(stmt->order_count, sizeof(HqVal));
                if (keys == NULL) {
                    release_current_row(cursor);
                    snprintf(error, error_len, "out of memory storing sort keys");
                    return -1;
                }
                int kerr = 0;
                for (size_t k = 0; k < stmt->order_count; k++) {
                    HqExpr *ke = stmt->order[k].out_col >= 0
                                     ? stmt->items[stmt->order[k].out_col].expr
                                     : stmt->order[k].expr;
                    HqVal tmp; memset(&tmp, 0, sizeof(tmp));
                    if (eval_expr_flat(cursor, flat, ke, &tmp, error, error_len) != 0) {
                        kerr = 1;
                    } else {
                        hq_val_copy(&keys[k], &tmp);
                        hq_val_clear(&tmp);
                    }
                    if (kerr) {
                        for (size_t q = 0; q <= k; q++) hq_val_clear(&keys[q]);
                        break;
                    }
                }
                if (kerr) {
                    free(keys); release_current_row(cursor);
                    return -1;
                }
                if (cursor->result_count >= keep_n) {
                    size_t worst = 0;
                    for (size_t r = 1; r < cursor->result_count; r++) {
                        if (cmp_result_rows(stmt, &cursor->results[r],
                                            &cursor->results[worst]) > 0)
                            worst = r;
                    }
                    if (compare_result_keys(stmt, cursor->results[worst].keys,
                                            cursor->results[worst].ordinal,
                                            keys, ordinal) <= 0) {
                        for (size_t k = 0; k < stmt->order_count; k++) hq_val_clear(&keys[k]);
                        free(keys);
                        release_current_row(cursor);
                        ordinal++;
                        continue;
                    }
                }
                HqVal *vals = NULL;
                if (eval_select_row(cursor, flat, NULL, &vals, error, error_len) != 0) {
                    for (size_t k = 0; k < stmt->order_count; k++) hq_val_clear(&keys[k]);
                    free(keys); release_current_row(cursor);
                    return -1;
                }
                HqRowEvidence *ev = NULL;
                if (evidence_allocate_capture(cursor, flat, &ev, error, error_len) != 0) {
                    for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                    free(vals);
                    for (size_t k = 0; k < stmt->order_count; k++) hq_val_clear(&keys[k]);
                    free(keys); release_current_row(cursor);
                    return -1;
                }
                HqResultRow row;
                memset(&row, 0, sizeof(row));
                row.vals = vals; row.nvals = stmt->item_count;
                row.keys = keys; row.nkeys = stmt->order_count;
                row.ordinal = ordinal++;
                row.evidence = ev;
                if (cursor->result_count < keep_n) {
                    if (cursor->result_count == cursor->result_cap) {
                        size_t next = cursor->result_cap ? cursor->result_cap * 2 : 16;
                        if (next > keep_n) next = keep_n;
                        HqResultRow *grown = (HqResultRow *)realloc(cursor->results,
                                                                    next * sizeof(HqResultRow));
                        if (grown == NULL) {
                            free_result_row(&row); release_current_row(cursor);
                            snprintf(error, error_len, "out of memory storing top rows");
                            return -1;
                        }
                        cursor->results = grown; cursor->result_cap = next;
                    }
                    cursor->results[cursor->result_count++] = row;
                } else {
                    /* Find the current worst again (it may have shifted) and replace it. */
                    size_t worst = 0;
                    for (size_t r = 1; r < cursor->result_count; r++) {
                        if (cmp_result_rows(stmt, &cursor->results[r],
                                            &cursor->results[worst]) > 0)
                            worst = r;
                    }
                    free_result_row(&cursor->results[worst]);
                    cursor->results[worst] = row;
                }
                release_current_row(cursor);
                continue;
            }
            HqVal *vals = NULL, *keys = NULL;
            if (eval_select_row(cursor, flat, NULL, &vals, error, error_len) != 0) {
                keyset_free(&seen); return -1;
            }
            if (eval_order_keys(cursor, flat, NULL, vals, &keys, error, error_len) != 0) {
                for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                free(vals); keyset_free(&seen); return -1;
            }
            if (stmt->distinct) {
                unsigned char *key = NULL; size_t key_len = 0;
                if (serialize_values(vals, stmt->item_count, &key, &key_len) != 0) {
                    free(keys); free(vals); keyset_free(&seen);
                    snprintf(error, error_len, "out of memory deduplicating results");
                    return -1;
                }
                int added = 0;
                int kr = keyset_add(&seen, key, key_len, &added);
                free(key);
                if (kr != 0) {
                    size_t dlimit = seen.limit;
                    free(keys); free(vals); keyset_free(&seen);
                    if (kr == -2)
                        snprintf(error, error_len,
                                 "DISTINCT result exceeded --hash-memory-limit (%lu bytes); add a tighter filter or raise the limit",
                                 (unsigned long)dlimit);
                    else
                        snprintf(error, error_len, "out of memory deduplicating results");
                    return -1;
                }
                if (!added) {
                    for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                    for (size_t i = 0; i < stmt->order_count; i++) hq_val_clear(&keys[i]);
                    free(vals); free(keys);
                    release_current_row(cursor);
                    continue;
                }
            }
            HqRowEvidence *ev = NULL;
            if (evidence_allocate_capture(cursor, flat, &ev, error, error_len) != 0) {
                for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                for (size_t i = 0; i < stmt->order_count; i++) hq_val_clear(&keys[i]);
                free(vals); free(keys); keyset_free(&seen);
                release_current_row(cursor);
                return -1;
            }
            HqResultRow row;
            memset(&row, 0, sizeof(row));
            row.vals = vals; row.nvals = stmt->item_count;
            row.keys = keys; row.nkeys = stmt->order_count;
            row.ordinal = ordinal++;
            row.evidence = ev;
            if (push_result(cursor, row, error, error_len) != 0) {
                free_result_row(&row); keyset_free(&seen); release_current_row(cursor);
                return -1;
            }
            release_current_row(cursor);
        }
        keyset_free(&seen);
    }
    if (cursor->ext_sort != NULL) {
        if (hq_ext_sort_finish(cursor->ext_sort, error, error_len) != 0) return -1;
    } else if (sort_results(cursor, error, error_len) != 0) {
        return -1;
    }
    cursor->results_ready = 1;
    return 0;
}

/* ---- explain plan document --------------------------------------------- */

static char *build_explain_text(HoloQueryCursor *cursor, HqArena *arena) {
    HqStmt *stmt = cursor->stmt;
    HqJw w;
    memset(&w, 0, sizeof(w));
    jw_raw(&w, "{\"statement\":\"SELECT\",\"tables\":[");
    for (size_t i = 0; i < cursor->table_count; i++) {
        if (i) jw_char(&w, ',');
        jw_cstr(&w, cursor->tables[i]->bare_name);
    }
    jw_raw(&w, "],\"access\":\"");
    jw_raw(&w, cursor->access_name);
    jw_raw(&w, "\",\"plan\":\"");
    jw_raw(&w, cursor->access_detail);
    jw_raw(&w, "\",\"where\":");
    jw_raw(&w, stmt->where != NULL ? "true" : "false");
    jw_raw(&w, ",\"projection\":[");
    for (size_t i = 0; i < stmt->item_count; i++) {
        if (i) jw_char(&w, ',');
        jw_cstr(&w, cursor->out_names[i]);
    }
    jw_raw(&w, "],\"aggregates\":[");
    for (size_t i = 0; i < stmt->agg_count; i++) {
        if (i) jw_char(&w, ',');
        jw_cstr(&w, stmt->aggs[i]->name ? stmt->aggs[i]->name : "");
    }
    char num[128];
    snprintf(num, sizeof(num), "],\"group_by\":%lu,\"having\":%s,\"distinct\":%s,\"order_by\":%lu,",
             (unsigned long)stmt->group_count, stmt->having != NULL ? "true" : "false",
             stmt->distinct ? "true" : "false", (unsigned long)stmt->order_count);
    jw_raw(&w, num);
    if (stmt->has_limit) snprintf(num, sizeof(num), "\"limit\":%lld,", stmt->limit);
    else snprintf(num, sizeof(num), "\"limit\":null,");
    jw_raw(&w, num);
    snprintf(num, sizeof(num), "\"offset\":%lld,\"materialized\":%s,\"metadata_only\":%s",
             stmt->offset,
             (stmt->order_count > 0 || stmt->distinct || stmt->aggregated) ? "true" : "false",
             cursor->metadata_count_used ? "true" : "false");
    jw_raw(&w, num);
    if (cursor->table_count > 0 && cursor->tables[0]->row_count_known) {
        snprintf(num, sizeof(num), ",\"catalog_rows\":%llu",
                 (unsigned long long)cursor->tables[0]->row_count);
        jw_raw(&w, num);
    }
    if (cursor->table_count == 2) {
        HqJoinPlan *p = &cursor->join;
        jw_raw(&w, ",\"join\":{\"type\":\"hash_equi\",\"build\":");
        jw_cstr(&w, cursor->tables[p->build_idx]->bare_name);
        jw_raw(&w, ",\"probe\":");
        jw_cstr(&w, cursor->tables[1 - p->build_idx]->bare_name);
        snprintf(num, sizeof(num), ",\"keys\":%lu}", (unsigned long)p->nkeys);
        jw_raw(&w, num);
    }
    if (cursor->has_bm25) {
        HqBm25 *bm = &cursor->bm25;
        HqTable *t = cursor->tables[0];
        const char *colname = bm->column_index < t->column_count
                                  ? t->columns[bm->column_index].name : "";
        char scope[320];
        snprintf(scope, sizeof(scope), "%s.%s", t->bare_name, colname);
        jw_raw(&w, ",\"rank_access\":\"bm25_scan\",\"stats_scope\":");
        jw_cstr(&w, scope);
        char hex[65];
        const char *an_name = holo_text_profile_name((HoloTextProfile)cursor->text_profile);
        char id_buf[192], digest_buf[128];
        if (cursor->token_provider != NULL) {
            an_name = "tokens";
            snprintf(id_buf, sizeof(id_buf), "%s", cursor->token_provider->config_id);
            snprintf(digest_buf, sizeof(digest_buf), "%s", cursor->token_provider->config_digest);
        } else {
            snprintf(id_buf, sizeof(id_buf), "holo.analysis.v1:%s", an_name);
            const char *an_json = holo_text_analysis_config_json((HoloTextProfile)cursor->text_profile);
            holo_sha256_hex(an_json, strlen(an_json), hex);
            snprintf(digest_buf, sizeof(digest_buf), "sha256:%s", hex);
            if (cursor->tradsimpl != NULL) {
                char combined[1024];
                snprintf(combined, sizeof(combined), "%s|%s", an_json,
                         hq_tradsimpl_config_json(cursor->tradsimpl));
                holo_sha256_hex(combined, strlen(combined), hex);
                snprintf(digest_buf, sizeof(digest_buf), "sha256:%s", hex);
            }
        }
        const char *ts_name = cursor->tradsimpl != NULL ? "tradsimpl" : "none";
        const char *ts_digest = cursor->tradsimpl != NULL ? hq_tradsimpl_digest(cursor->tradsimpl) : "";
        char big[1024];
        snprintf(big, sizeof(big),
                 ",\"analysis_id\":\"%s\",\"analysis_digest\":\"%s\",\"transform\":\"%s\",\"rules_digest\":\"%s\","
                 "\"elapsed_ms\":%lu,\"cache_hit\":false,\"candidate_count\":null,"
                 "\"k1\":%.17g,\"b\":%.17g,\"bm25\":{\"N\":%lu,\"dl_sum\":%lu,"
                 "\"avg_docs_len\":%.17g,\"k1\":%.17g,\"b\":%.17g,\"log\":\"natural\",\"df\":{",
                 id_buf, digest_buf, ts_name, ts_digest, (unsigned long)bm->elapsed_ms, bm->k1, bm->b,
                 (unsigned long)bm->N, (unsigned long)bm->total_doc_len,
                 bm->avgdl, bm->k1, bm->b);
        jw_raw(&w, big);
        for (size_t k = 0; k < bm->term_count; k++) {
            if (k) jw_char(&w, ',');
            if (bm->terms[k].value != NULL)
                jw_json_string(&w, bm->terms[k].value, bm->terms[k].value_len);
            else
                jw_json_string(&w, bm->terms[k].bytes, bm->terms[k].len);
            snprintf(num, sizeof(num), ":%lu", (unsigned long)bm->df[k]);
            jw_raw(&w, num);
        }
        jw_raw(&w, "}}");
    }
    jw_raw(&w, "}");
    if (w.failed || w.buf == NULL) { free(w.buf); return NULL; }
    char *copy = hq_arena_strdup(arena, w.buf);
    free(w.buf);
    return copy;
}

/* ---- streaming output and public lifecycle ----------------------------- */

void holo_query_close(HoloQueryCursor *cursor);

static void free_join_plan(HoloQueryCursor *cursor) {
    HqJoinPlan *p = &cursor->join;
    if (p->probe_row_valid) {
        HqTable *probe = cursor->tables[1 - p->build_idx];
        probe->release_row(probe, &p->probe_row);
        p->probe_row_valid = 0;
    }
    if (p->entries != NULL) {
        for (size_t i = 0; i < p->entry_count; i++) {
            HqJoinEntry *e = &p->entries[i];
            if (e->vals != NULL) {
                HqTable *bt = cursor->tables[p->build_idx];
                for (size_t c = 0; c < bt->column_count; c++) hq_val_clear(&e->vals[c]);
                free(e->vals);
            }
            free(e->key);
            if (e->evidence != NULL) { evidence_reset(e->evidence); free(e->evidence); }
        }
        free(p->entries);
    }
    evidence_reset(&p->probe_ev);
    cursor->join_side_ev[0] = NULL;
    cursor->join_side_ev[1] = NULL;
    cursor->join_side_ev[2] = NULL;
    free(p->buckets);
    free(p->probe_key);
    free(p->probe_cand_rows);
    free(p->build_cand_rows);
    if (p->probe_key_vals != NULL) {
        for (size_t k = 0; k < p->nkeys; k++) hq_val_clear(&p->probe_key_vals[k]);
        free(p->probe_key_vals);
    }
    for (size_t si = 0; si < cursor->tail_count && si < 2; si++) {
        HqJoin3Plan *j3 = &cursor->tail[si];
        if (j3->entries != NULL) {
            for (size_t i = 0; i < j3->entry_count; i++) {
                HqJoinEntry *e = &j3->entries[i];
                if (e->vals != NULL) {
                    for (size_t c = 0; c < cursor->tables[j3->table_index]->column_count; c++)
                        hq_val_clear(&e->vals[c]);
                    free(e->vals);
                }
                free(e->key);
                if (e->evidence != NULL) { evidence_reset(e->evidence); free(e->evidence); }
            }
            free(j3->entries);
        }
        free(j3->buckets);
        free(j3->probe_key);
        free(j3->build_cand_rows);
        memset(j3, 0, sizeof(*j3));
    }
    join_spill_clear_pending(p);
    join_spill_clear_current(cursor, p);
    cursor->tail_count = 0;
    memset(p, 0, sizeof(*p));
}

void holo_query_close(HoloQueryCursor *cursor) {
    if (cursor == NULL) return;
    release_current_row(cursor);
    bm25_free_terms(&cursor->bm25);
    memset(&cursor->bm25, 0, sizeof(cursor->bm25));
    hq_tradsimpl_free((HqTradSimp *)cursor->tradsimpl);
    cursor->tradsimpl = NULL;
    int tail_open = 0;
    for (size_t si = 0; si < cursor->tail_count && si < 2; si++)
        if (cursor->tail[si].entries != NULL || cursor->tail[si].buckets != NULL) tail_open = 1;
    if (cursor->join_is_open || cursor->join.entries != NULL ||
        cursor->join.buckets != NULL || cursor->join.probe_row_valid || tail_open ||
        cursor->join.spill_reader != NULL || cursor->join.spill_build_path != NULL ||
        cursor->join.spill_probe_path != NULL || cursor->join.spill_pending_count > 0 ||
        cursor->join_spill != NULL)
        free_join_plan(cursor);
    free_results(cursor);
    free_groups(cursor);
    free(cursor->cand_rows);
    free(cursor->out_buf);
    free(cursor->flat_buf);
    evidence_reset(&cursor->cur_ev);
    if (cursor->ext_sort != NULL) hq_ext_sort_free(cursor->ext_sort);
    if (cursor->group_spool != NULL) hq_group_spool_free(cursor->group_spool);
    if (cursor->join_spill != NULL) hq_join_spill_free(cursor->join_spill);
    free(cursor->ext_prev_json);
    free(cursor->temp_dir);
    if (cursor->stream_vals != NULL) {
        for (size_t i = 0; i < cursor->stream_count; i++)
            hq_val_clear(&cursor->stream_vals[i]);
        free(cursor->stream_vals);
    }
    hq_arena_free(&cursor->arena);
    free(cursor);
}

static int produce_values(HoloQueryCursor *cursor, const HqVal **vals_out,
                          size_t *n_out, char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    if (cursor->results_ready) {
        for (;;) {
            if (cursor->result_pos >= cursor->result_count) return 0;
            if (cursor->offset_left > 0) {
                cursor->offset_left--;
                cursor->result_pos++;
                continue;
            }
            if (cursor->limit_left == 0) return 0;
            HqResultRow *row = &cursor->results[cursor->result_pos++];
            if (cursor->limit_left > 0) cursor->limit_left--;
            cursor->current_ev = row->evidence;
            cursor->current_rank = (int)cursor->result_pos;
            *vals_out = row->vals;
            *n_out = row->nvals;
            return 1;
        }
    }
    for (;;) {
        if (cursor->limit_left == 0) return 0;
        int rc = input_next(cursor, error, error_len);
        if (rc < 0) return -1;
        if (rc == 0) return 0;
        if (cursor->offset_left > 0) {
            cursor->offset_left--;
            release_current_row(cursor);
            continue;
        }
        if (cursor->stream_vals != NULL) {
            for (size_t i = 0; i < cursor->stream_count; i++)
                hq_val_clear(&cursor->stream_vals[i]);
            free(cursor->stream_vals);
            cursor->stream_vals = NULL;
            cursor->stream_count = 0;
        }
        const HqVal *flat = current_flat(cursor);
        HqVal *vals = NULL;
        if (eval_select_row(cursor, flat, NULL, &vals, error, error_len) != 0) {
            release_current_row(cursor);
            return -1;
        }
        if (cursor->evidence_enabled) {
            if (evidence_capture(cursor, flat, &cursor->cur_ev, error, error_len) != 0) {
                for (size_t i = 0; i < stmt->item_count; i++) hq_val_clear(&vals[i]);
                free(vals);
                release_current_row(cursor);
                return -1;
            }
            cursor->current_ev = &cursor->cur_ev;
        } else {
            cursor->current_ev = NULL;
        }
        cursor->stream_vals = vals;
        cursor->stream_count = stmt->item_count;
        release_current_row(cursor);
        if (cursor->limit_left > 0) cursor->limit_left--;
        *vals_out = vals;
        *n_out = stmt->item_count;
        return 1;
    }
}

static int produce_next(HoloQueryCursor *cursor, char *error, size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    if (stmt->explain) {
        if (cursor->explain_emitted) return 0;
        cursor->explain_emitted = 1;
        free(cursor->out_buf);
        size_t n = cursor->explain_text ? strlen(cursor->explain_text) : 0;
        cursor->out_buf = (char *)malloc(n + 1);
        if (cursor->out_buf == NULL) {
            snprintf(error, error_len, "out of memory formatting plan");
            return -1;
        }
        if (n) memcpy(cursor->out_buf, cursor->explain_text, n);
        cursor->out_buf[n] = '\0';
        cursor->out_len = n;
        cursor->out_cap = n + 1;
        return 1;
    }
    if (cursor->ext_sort != NULL) {
        const char *json = NULL;
        size_t len = 0;
        for (;;) {
            if (cursor->limit_left == 0) return 0;
            int rc = hq_ext_sort_next(cursor->ext_sort, &json, &len, error, error_len);
            if (rc <= 0) return rc;
            if (cursor->ext_distinct) {
                if (cursor->ext_prev_json != NULL && cursor->ext_prev_len == len &&
                    (len == 0 || memcmp(cursor->ext_prev_json, json, len) == 0))
                    continue;
                char *copy = (char *)malloc(len + 1);
                if (copy == NULL) {
                    snprintf(error, error_len, "out of memory tracking DISTINCT row");
                    return -1;
                }
                if (len) memcpy(copy, json, len);
                copy[len] = '\0';
                free(cursor->ext_prev_json);
                cursor->ext_prev_json = copy;
                cursor->ext_prev_len = len;
            }
            if (cursor->offset_left > 0) {
                cursor->offset_left--;
                continue;
            }
            break;
        }
        free(cursor->out_buf);
        cursor->out_buf = (char *)malloc(len + 1);
        if (cursor->out_buf == NULL) {
            snprintf(error, error_len, "out of memory formatting externally sorted row");
            return -1;
        }
        if (len) memcpy(cursor->out_buf, json, len);
        cursor->out_buf[len] = '\0';
        cursor->out_len = len;
        cursor->out_cap = len + 1;
        if (cursor->limit_left > 0) cursor->limit_left--;
        return 1;
    }
    const HqVal *vals = NULL;
    size_t n = 0;
    int rc = produce_values(cursor, &vals, &n, error, error_len);
    if (rc <= 0) return rc;
    if (cursor->evidence_enabled) {
        if (cursor->current_ev == NULL) {
            snprintf(error, error_len, "evidence is unavailable for this result row");
            return -1;
        }
        if (format_evidence_row(cursor, vals, n, cursor->current_ev, error, error_len) != 0)
            return -1;
    } else if (format_result_row(cursor, vals, n, error, error_len) != 0) {
        return -1;
    }
    return 1;
}

static int prepare_cursor(HoloQueryCursor *cursor, char *error,
                          size_t error_len) {
    HqStmt *stmt = cursor->stmt;
    if (resolve_query(cursor, error, error_len) != 0) return -1;
    if (cursor->has_bm25 && prepare_bm25_stats(cursor, error, error_len) != 0) return -1;
    for (size_t ti = 0; ti < cursor->table_count; ti++)
        if (hq_virtual_prepare(cursor->tables[ti], error, error_len) != 0)
            return -1;
    prepare_virtual_needed_columns(cursor);
    if (prepare_needed_columns(cursor, error, error_len) != 0) return -1;
    if (build_output_names(cursor, error, error_len) != 0) return -1;
    if (cursor->evidence_enabled) {
        if (stmt->explain) {
            snprintf(error, error_len, "--evidence cannot be combined with EXPLAIN");
            return -1;
        }
        if (cursor->evidence_v2 &&
            (cursor->table_count != 1 || stmt->join_count != 0 ||
             !cursor->tables[0]->has_bundle_identity)) {
            snprintf(error, error_len,
                     "evidence v2 currently supports a single Holobundle table without JOIN");
            return -1;
        }
        int is_join = (cursor->table_count == 2 && stmt->join_count == 1) ||
                      (cursor->table_count == 3 && stmt->join_count == 2) ||
                      (cursor->table_count == 4 && stmt->join_count == 3);
        if ((cursor->table_count != 1 && !is_join) || stmt->join_count > 3 ||
            (stmt->join_count != 0 && !is_join) || stmt->aggregated ||
            stmt->group_count != 0 || stmt->agg_count != 0 ||
            (is_join && stmt->distinct)) {
            snprintf(error, error_len,
                     "--evidence supports single-table non-aggregated queries or one/two/three JOINs over two/three/four tables "
                     "(no DISTINCT on JOIN, GROUP BY, HAVING or aggregate functions)");
            return -1;
        }
        for (size_t ti = 0; ti < cursor->table_count; ti++) {
            HqTable *et = cursor->tables[ti];
            if (!et->has_bundle_identity && !et->has_csv_identity &&
                !et->has_json_identity && !et->has_store_identity &&
                !et->has_virtual_evidence) {
                snprintf(error, error_len,
                         "--evidence currently requires a Holobundle, CSV/TSV, JSON/JSONL, Store or evidence-capable virtual-table source");
                return -1;
            }
        }
        if (!is_join) {
        HqExpr **conj = NULL;
        size_t nconj = 0, ccap = 0;
        flatten_and(stmt->where, &conj, &nconj, &ccap);
        size_t nmatch = 0;
        for (size_t i = 0; i < nconj; i++) {
            if (conj[i] != NULL && conj[i]->kind == HQE_MATCH) nmatch++;
        }
        if (nmatch > 0) {
            HqExpr **matches = (HqExpr **)hq_arena_alloc(&cursor->arena,
                                                         nmatch * sizeof(HqExpr *));
            if (matches == NULL) {
                free(conj);
                snprintf(error, error_len, "out of memory preparing evidence predicates");
                return -1;
            }
            size_t at = 0;
            for (size_t i = 0; i < nconj; i++) {
                if (conj[i] != NULL && conj[i]->kind == HQE_MATCH) matches[at++] = conj[i];
            }
            cursor->evidence_matches = matches;
            cursor->evidence_match_count = at;
        }
        free(conj);
        }
    }
    cursor->flat_buf = (HqVal *)calloc(stmt->flat_width ? stmt->flat_width : 1,
                                       sizeof(HqVal));
    if (cursor->flat_buf == NULL) {
        snprintf(error, error_len, "out of memory allocating row buffer");
        return -1;
    }
    int all_star_count = stmt->agg_count > 0;
    for (size_t a = 0; a < stmt->agg_count; a++) {
        if (!(stmt->aggs[a]->is_star && ci_eq(stmt->aggs[a]->name, "COUNT")))
            all_star_count = 0;
    }
    int metadata = cursor->table_count == 1 && stmt->join_count == 0 &&
                   stmt->where == NULL && stmt->group_count == 0 &&
                   stmt->having == NULL && all_star_count;
    cursor->group_spill_enabled =
        !stmt->explain && stmt->aggregated && stmt->group_count > 0 &&
        !stmt->distinct && !metadata && cursor->temp_dir != NULL &&
        cursor->temp_dir[0] != '\0' && cursor->hash_memory_limit_bytes > 0;
    cursor->join_spill_enabled =
        !stmt->explain && !cursor->evidence_enabled &&
        cursor->table_count >= 2 && cursor->table_count <= 4 &&
        stmt->join_count == cursor->table_count - 1 &&
        cursor->temp_dir != NULL && cursor->temp_dir[0] != '\0' &&
        cursor->hash_memory_limit_bytes > 0;
    if (cursor->join_spill_enabled) {
        size_t alen = strlen(cursor->access_detail);
        snprintf(cursor->access_detail + alen, sizeof(cursor->access_detail) - alen,
                 "; partitioned build spill is available on budget overflow");
    }
    if (metadata) {
        cursor->metadata_count_used = 1;
        snprintf(cursor->access_name, sizeof(cursor->access_name), "catalog_row_count");
        snprintf(cursor->access_detail, sizeof(cursor->access_detail),
                 "COUNT(*) answered from the bundle catalog row_count without scanning rows");
    } else if (stmt->join_count >= 1) {
        if (prepare_join_plan(cursor, error, error_len) != 0) return -1;
        cursor->tail_count = cursor->table_count > 2 ? cursor->table_count - 2 : 0;
        for (size_t si = 0; si < cursor->tail_count; si++) {
            if (prepare_join3_plan(cursor, si, error, error_len) != 0) return -1;
        }
    } else {
        if (plan_single_candidates(cursor, error, error_len) != 0) return -1;
    }
    cursor->offset_left = stmt->offset;
    cursor->limit_left = stmt->has_limit ? stmt->limit : -1;
    cursor->materialized = stmt->aggregated || stmt->order_count > 0 || stmt->distinct;
    int ext_needed = 0;
    if (!stmt->explain && stmt->order_count > 0 && !stmt->distinct) {
        if (stmt->aggregated) {
            /* Aggregated output ordering always goes through the bounded sorter;
             * small results simply stay in its in-memory buffer. */
            ext_needed = 1;
        } else if (!stmt->has_limit) {
            ext_needed = 1;
        } else {
            /* Large top-N windows fall back to the bounded external sorter;
             * small LIMIT/OFFSET stays in the specialized top-N buffer. */
            size_t budget = cursor->memory_limit_bytes ? cursor->memory_limit_bytes
                                                       : HQ_DEFAULT_SORT_MEMORY_BYTES;
            size_t threshold = budget / 128;
            if (threshold < 4096) threshold = 4096;
            unsigned long long keep = (unsigned long long)(stmt->offset > 0 ? stmt->offset : 0) +
                                      (unsigned long long)stmt->limit;
            if (keep > (unsigned long long)threshold) ext_needed = 1;
        }
    }
    if (!stmt->explain && stmt->distinct &&
        !cursor->evidence_enabled && cursor->temp_dir != NULL) {
        int ok = 1;
        for (size_t i = 0; i < stmt->order_count; i++)
            if (stmt->order[i].out_col < 0) ok = 0;
        if (ok) {
            ext_needed = 1;
            cursor->ext_distinct = 1;
        }
    }
    /* A spilled GROUP BY emits its per-partition groups through the bounded
     * sorter even without ORDER BY, so high-cardinality output is not kept in
     * the in-memory result list.  Ordinals preserve partition/group order. */
    if (cursor->group_spill_enabled) ext_needed = 1;
    if (cursor->has_bm25 && cursor->bm25.force_empty) {
        /* No rows can be produced; do not create an un-finished external sort. */
        ext_needed = 0;
        cursor->ext_distinct = 0;
        cursor->group_spill_enabled = 0;
    }
    if (ext_needed) {
        HqStmt *sort_stmt = stmt;
        if (cursor->ext_distinct) {
            cursor->ext_distinct_stmt = *stmt;
            size_t nkeys = stmt->order_count + stmt->item_count;
            cursor->ext_distinct_stmt.order_count = nkeys;
            HqOrderItem *oi = (HqOrderItem *)hq_arena_alloc(
                &cursor->arena, (nkeys ? nkeys : 1) * sizeof(HqOrderItem));
            if (oi == NULL) {
                snprintf(error, error_len, "out of memory preparing DISTINCT sort keys");
                return -1;
            }
            memset(oi, 0, (nkeys ? nkeys : 1) * sizeof(HqOrderItem));
            for (size_t i = 0; i < stmt->order_count; i++) oi[i] = stmt->order[i];
            for (size_t i = 0; i < stmt->item_count; i++) {
                HqOrderItem *k = &oi[stmt->order_count + i];
                k->expr = stmt->items[i].expr;
                k->out_col = -1;
                k->nulls_set = 1;
                k->nulls_first = 1;
            }
            cursor->ext_distinct_stmt.order = oi;
            sort_stmt = &cursor->ext_distinct_stmt;
        }
        if (hq_ext_sort_new(&cursor->ext_sort, sort_stmt, cursor->memory_limit_bytes,
                            cursor->temp_dir, error, error_len) != 0)
            return -1;
    }
    if (!stmt->explain && cursor->materialized) {
        if (cursor->has_bm25 && cursor->bm25.force_empty) {
            /* Empty when N == 0 or the whole column has zero analyzed tokens
             * (avoids division by zero and matches the frozen contract). */
            cursor->results_ready = 1;
        } else if (build_materialized(cursor, error, error_len) != 0) {
            return -1;
        }
    }
    if (stmt->explain) {
        cursor->explain_text = build_explain_text(cursor, &cursor->arena);
        if (cursor->explain_text == NULL) {
            snprintf(error, error_len, "out of memory formatting EXPLAIN");
            return -1;
        }
    }
    return 0;
}

static HoloQueryCursor *hq_open_internal(HoloQueryCatalog *catalog,
                                         const char *sql,
                                         const HoloQueryOptions *options,
                                         const HqTokenProvider *provider,
                                         int require_word_tokens,
                                         size_t max_scan_rows,
                                         char *error, size_t error_len) {
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (catalog == NULL || sql == NULL) {
        snprintf(error, error_len, "invalid query arguments");
        return NULL;
    }
    unsigned flags = options != NULL ? options->flags : 0;
    if ((flags & ~(HOLO_QUERY_OPEN_EVIDENCE | HOLO_QUERY_OPEN_EVIDENCE_V2)) != 0) {
        snprintf(error, error_len, "unknown query open flags");
        return NULL;
    }
    int text_profile = options != NULL ? options->text_profile : 0;
    if (text_profile < 0 || text_profile > 2) {
        snprintf(error, error_len, "unknown text analysis profile");
        return NULL;
    }
    if (provider != NULL) {
        if (provider->tokenize == NULL || provider->release_tokens == NULL ||
            provider->config_id == NULL || provider->config_digest == NULL) {
            snprintf(error, error_len, "invalid token provider");
            return NULL;
        }
    } else if (require_word_tokens) {
        snprintf(error, error_len,
                 "token provider unavailable: explicit word-level query has no provider");
        return NULL;
    }
    const HqTradSimp *ts_loaded = NULL;
    if (options != NULL && options->tradsimpl_dict != NULL && options->tradsimpl_dict[0] != '\0') {
        if (provider != NULL) {
            snprintf(error, error_len, "tradsimpl transform cannot be combined with injected tokens");
            return NULL;
        }
        HqTradSimp *loaded = hq_tradsimpl_load(options->tradsimpl_dict, error, error_len);
        if (loaded == NULL) return NULL;
        ts_loaded = loaded;
    }
    HoloQueryCursor *cursor = (HoloQueryCursor *)calloc(1, sizeof(HoloQueryCursor));
    if (cursor == NULL) {
        snprintf(error, error_len, "out of memory creating query cursor");
        return NULL;
    }
    hq_arena_init(&cursor->arena, 256ULL * 1024 * 1024);
    cursor->catalog = catalog;
    cursor->evidence_enabled = (flags & (HOLO_QUERY_OPEN_EVIDENCE | HOLO_QUERY_OPEN_EVIDENCE_V2)) != 0;
    cursor->evidence_v2 = (flags & HOLO_QUERY_OPEN_EVIDENCE_V2) != 0;
    cursor->text_profile = text_profile;
    cursor->token_provider = provider;
    cursor->tradsimpl = ts_loaded;
    cursor->memory_limit_bytes = options != NULL ? options->memory_limit_bytes : 0;
    cursor->hash_memory_limit_bytes = options != NULL ? options->hash_memory_limit_bytes : 0;
    cursor->max_scan_rows = max_scan_rows;
    if (options != NULL && options->temp_dir != NULL && options->temp_dir[0] != '\0') {
        cursor->temp_dir = (char *)malloc(strlen(options->temp_dir) + 1);
        if (cursor->temp_dir == NULL) {
            holo_query_close(cursor);
            snprintf(error, error_len, "out of memory copying temp directory");
            return NULL;
        }
        strcpy(cursor->temp_dir, options->temp_dir);
    }
    if (hq_parse_select(&cursor->arena, sql, &cursor->stmt, error, error_len) != 0) {
        holo_query_close(cursor);
        return NULL;
    }
    cursor->is_explain = cursor->stmt->explain;
    if (prepare_cursor(cursor, error, error_len) != 0) {
        holo_query_close(cursor);
        return NULL;
    }
    return cursor;
}

HoloQueryCursor *hq_query_open_with_tokens(HoloQueryCatalog *catalog,
                                           const char *sql,
                                           const HoloQueryOptions *options,
                                           const HqTokenProvider *provider,
                                           int require_word_tokens,
                                           char *error, size_t error_len) {
    return hq_open_internal(catalog, sql, options, provider, require_word_tokens, 0,
                            error, error_len);
}

HoloQueryCursor *holo_query_open_options(HoloQueryCatalog *catalog,
                                         const char *sql,
                                         const HoloQueryOptions *options,
                                         char *error, size_t error_len) {
    return hq_open_internal(catalog, sql, options, NULL, 0, 0, error, error_len);
}

HoloQueryCursor *holo_query_open_options_v2(HoloQueryCatalog *catalog,
                                            const char *sql,
                                            const HoloQueryOptionsV2 *options,
                                            char *error, size_t error_len) {
    if (options == NULL || options->struct_size < sizeof(HoloQueryOptionsV2)) {
        if (error != NULL && error_len > 0)
            snprintf(error, error_len, "invalid HoloQueryOptionsV2 size/version");
        return NULL;
    }
    return hq_open_internal(catalog, sql, &options->base, NULL, 0,
                            options->max_scan_rows, error, error_len);
}

HoloQueryCursor *holo_query_open_ex(HoloQueryCatalog *catalog, const char *sql,
                                    unsigned flags, char *error, size_t error_len) {
    HoloQueryOptions options;
    memset(&options, 0, sizeof(options));
    options.flags = flags;
    return holo_query_open_options(catalog, sql, &options, error, error_len);
}

HoloQueryCursor *holo_query_open(HoloQueryCatalog *catalog, const char *sql,
                                 char *error, size_t error_len) {
    return holo_query_open_ex(catalog, sql, 0, error, error_len);
}

int holo_query_next(HoloQueryCursor *cursor, char *out, size_t out_cap,
                    char *error, size_t error_len) {
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (cursor == NULL || out == NULL || out_cap == 0) {
        snprintf(error, error_len, "invalid cursor arguments");
        return -1;
    }
    int rc = produce_next(cursor, error, error_len);
    if (rc < 0) return -1;
    if (rc == 0) {
        out[0] = '\0';
        return 0;
    }
    if (cursor->out_len + 1 > out_cap) {
        snprintf(error, error_len,
                 "output buffer is too small: row needs %lu bytes (buffer %lu)",
                 (unsigned long)(cursor->out_len + 1), (unsigned long)out_cap);
        return -1;
    }
    memcpy(out, cursor->out_buf, cursor->out_len);
    out[cursor->out_len] = '\0';
    return 1;
}

size_t holo_query_rows_scanned(const HoloQueryCursor *cursor) {
    return cursor != NULL ? cursor->scanned_rows : 0;
}
int holo_query_scan_budget_hit(const HoloQueryCursor *cursor) {
    return cursor != NULL ? cursor->scan_budget_hit : 0;
}
int holo_query_is_explain(const HoloQueryCursor *cursor) {
    return cursor != NULL ? cursor->is_explain : 0;
}

typedef struct HqBatchOwner {
    HoloQueryValue *values;
    unsigned char **cells;
    size_t cell_count;
    size_t cell_cap;
} HqBatchOwner;

int holo_query_next_batch(HoloQueryCursor *cursor, HoloQueryBatch *batch,
                          size_t max_rows, char *error, size_t error_len) {
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (cursor == NULL || batch == NULL) {
        snprintf(error, error_len, "invalid batch arguments");
        return -1;
    }
    memset(batch, 0, sizeof(*batch));
    if (cursor->is_explain) {
        snprintf(error, error_len, "EXPLAIN produces a plan document, not a typed row batch");
        return -1;
    }
    if (cursor->ext_sort != NULL) {
        snprintf(error, error_len,
                 "typed batches are unavailable for externally sorted results; use holo_query_next or holo_query_run");
        return -1;
    }
    size_t cols = cursor->out_count;
    size_t limit = max_rows == 0 ? 256 : max_rows;
    if (limit > 65536) limit = 65536;
    HqBatchOwner *owner = (HqBatchOwner *)calloc(1, sizeof(HqBatchOwner));
    if (owner == NULL) {
        snprintf(error, error_len, "out of memory creating batch");
        return -1;
    }
    size_t rows = 0, row_cap = 0;
    for (; rows < limit;) {
        const HqVal *vals = NULL;
        size_t n = 0;
        int rc = produce_values(cursor, &vals, &n, error, error_len);
        if (rc < 0) {
            free(owner->values); free(owner->cells); free(owner);
            return -1;
        }
        if (rc == 0) break;
        if (rows == row_cap) {
            size_t next = row_cap ? row_cap * 2 : 16;
            if (next > limit) next = limit;
            size_t cells = next * cols;
            HoloQueryValue *grown = (HoloQueryValue *)realloc(owner->values,
                                                              (cells ? cells : 1) * sizeof(HoloQueryValue));
            if (grown == NULL) {
                free(owner->values); free(owner->cells); free(owner);
                snprintf(error, error_len, "out of memory growing batch");
                return -1;
            }
            owner->values = grown; row_cap = next;
        }
        for (size_t c = 0; c < cols; c++) {
            HoloQueryValue *pv = &owner->values[rows * cols + c];
            memset(pv, 0, sizeof(*pv));
            const HqVal *v = &vals[c];
            pv->type = (int)v->type;
            pv->integer = v->i;
            pv->real = v->r;
            if ((v->type == HQ_TEXT || v->type == HQ_BLOB) && v->n > 0) {
                if (owner->cell_count == owner->cell_cap) {
                    size_t next = owner->cell_cap ? owner->cell_cap * 2 : 64;
                    unsigned char **grown = (unsigned char **)realloc(owner->cells,
                                                                      next * sizeof(unsigned char *));
                    if (grown == NULL) {
                        for (size_t k = 0; k < owner->cell_count; k++) free(owner->cells[k]);
                        free(owner->cells); free(owner->values); free(owner);
                        snprintf(error, error_len, "out of memory copying batch bytes");
                        return -1;
                    }
                    owner->cells = grown; owner->cell_cap = next;
                }
                unsigned char *copy = (unsigned char *)malloc(v->n);
                if (copy == NULL) {
                    for (size_t k = 0; k < owner->cell_count; k++) free(owner->cells[k]);
                    free(owner->cells); free(owner->values); free(owner);
                    snprintf(error, error_len, "out of memory copying batch bytes");
                    return -1;
                }
                memcpy(copy, v->p, v->n);
                owner->cells[owner->cell_count++] = copy;
                pv->bytes = copy;
                pv->len = v->n;
            } else if (v->type == HQ_TEXT || v->type == HQ_BLOB) {
                pv->bytes = (const unsigned char *)"";
                pv->len = 0;
            }
        }
        rows++;
    }
    batch->row_count = rows;
    batch->column_count = cols;
    batch->values = owner->values;
    batch->column_names = (const char *const *)cursor->out_names;
    batch->owner = owner;
    if (rows == 0) {
        free(owner->cells); free(owner->values); free(owner);
        batch->values = NULL; batch->owner = NULL;
        return 0;
    }
    return 1;
}

void holo_query_batch_free(HoloQueryBatch *batch) {
    if (batch == NULL) return;
    HqBatchOwner *owner = (HqBatchOwner *)batch->owner;
    if (owner != NULL) {
        for (size_t i = 0; i < owner->cell_count; i++) free(owner->cells[i]);
        free(owner->cells);
        free(owner->values);
        free(owner);
    }
    memset(batch, 0, sizeof(*batch));
}

int holo_query_run_options(HoloQueryCatalog *catalog, const char *sql,
                           const HoloQueryOptions *options, char *out,
                           size_t out_cap, char *error, size_t error_len) {
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (catalog == NULL || sql == NULL || out == NULL || out_cap == 0) {
        snprintf(error, error_len, "invalid query arguments");
        return -1;
    }
    HoloQueryCursor *cursor = holo_query_open_options(catalog, sql, options, error, error_len);
    if (cursor == NULL) return -1;
    HqJw w;
    memset(&w, 0, sizeof(w));
    if (cursor->is_explain) {
        jw_raw(&w, cursor->explain_text ? cursor->explain_text : "{}");
        jw_char(&w, '\n');
    } else {
        jw_char(&w, '[');
        int first = 1;
        for (;;) {
            int rc = produce_next(cursor, error, error_len);
            if (rc < 0) { free(w.buf); holo_query_close(cursor); return -1; }
            if (rc == 0) break;
            if (!first) jw_char(&w, ',');
            first = 0;
            jw_reserve(&w, cursor->out_len);
            if (!w.failed) {
                memcpy(w.buf + w.len, cursor->out_buf, cursor->out_len);
                w.len += cursor->out_len;
                w.buf[w.len] = '\0';
            }
        }
        jw_raw(&w, "]\n");
    }
    holo_query_close(cursor);
    if (w.failed || w.buf == NULL) {
        free(w.buf);
        snprintf(error, error_len, "out of memory formatting query result");
        return -1;
    }
    if (w.len + 1 > out_cap) {
        snprintf(error, error_len,
                 "output buffer is too small: result needs %lu bytes (buffer %lu)",
                 (unsigned long)(w.len + 1), (unsigned long)out_cap);
        free(w.buf);
        return -1;
    }
    memcpy(out, w.buf, w.len);
    out[w.len] = '\0';
    free(w.buf);
    return 0;
}

int holo_query_run_ex(HoloQueryCatalog *catalog, const char *sql,
                      unsigned flags, char *out, size_t out_cap,
                      char *error, size_t error_len) {
    HoloQueryOptions options;
    memset(&options, 0, sizeof(options));
    options.flags = flags;
    return holo_query_run_options(catalog, sql, &options, out, out_cap, error, error_len);
}

int holo_query_run(HoloQueryCatalog *catalog, const char *sql, char *out,
                   size_t out_cap, char *error, size_t error_len) {
    return holo_query_run_ex(catalog, sql, 0, out, out_cap, error, error_len);
}
