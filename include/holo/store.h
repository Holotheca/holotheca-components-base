#ifndef HOLO_STORE_H
#define HOLO_STORE_H

/*
 * holo-store: the minimal node/edge collection (ADR-0015).
 *
 * Layout of a store directory:
 *
 *   nodes.jsonl   one JSON object per line: {"id","type","props":{...}}
 *   edges.jsonl   one JSON object per line: {"src","label","dst","props":{}}
 *
 * Nodes and edges are flat JSONL on purpose: appendable, diffable, and each
 * line is independent (a corrupt line names itself). Indexes are derived and
 * rebuildable; this version scans for property equality.
 *
 * Write contract for an ordinary directory (plan task C3)
 * -------------------------------------------------------
 * A store handle is a *reader snapshot*, not a live view:
 *
 * - A compact store (default for small inputs) validates every node line at
 *   open and pins the exact nodes.jsonl bytes as its snapshot. Node documents
 *   are then parsed on demand from that pinned copy, with a bounded document
 *   cache, so later edits are invisible and become visible only on the next
 *   open. No single handle ever mixes two revisions.
 * - A lazy store (nodes.jsonl above HOLO_STORE_LAZY_BYTES, 8 MiB by default)
 *   pins one file handle on first use and seeks within it. Nodes already read
 *   keep answering from that revision; a node whose recorded range no longer
 *   exists (because the file shrank) fails loudly instead of returning bytes
 *   stitched from two revisions.
 * - Editors must close all readers before rewriting a store in place. For
 *   concurrent writers use the managed snapshot path (a separate generation
 *   published atomically) rather than editing a directory other readers hold.
 * - Derived indexes (index/) are validated against the full digest of the
 *   nodes.jsonl bytes the handle parsed. A stale index is never trusted; see
 *   holo_store_text_index_state(). A read-only directory does not need a
 *   writable cache: the store works with no index/ directory at all, and the
 *   builders (holo_store_build_*) are the only writers.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct HoloStore HoloStore;

/* Opens and validates a store directory. NULL + `error` on failure. */
HoloStore *holo_store_open(const char *dir, char *error, size_t error_len);
void holo_store_free(HoloStore *store);

size_t holo_store_node_count(const HoloStore *store);
size_t holo_store_edge_count(const HoloStore *store);

/* Edge fields by index; NULL when `index` is out of range. */
const char *holo_store_edge_src(const HoloStore *store, size_t index);
const char *holo_store_edge_label(const HoloStore *store, size_t index);
const char *holo_store_edge_dst(const HoloStore *store, size_t index);

/*
 * Node index for `id` via the sorted id map (O(log n)); -1 when absent.
 * holo_store_find_id keeps its linear-scan behaviour for compatibility.
 */
long holo_store_index_of_id(const HoloStore *store, const char *id);

/* Node accessors return NULL when `index` is out of range. */
long holo_store_find_id(const HoloStore *store, const char *id);

/* Returns the string value of props[key], or NULL when absent/not a string. */
const char *holo_store_prop_string(const HoloStore *store, size_t index,
                                   const char *key);
/* Property key enumeration for schema discovery.  Keys are returned in the
 * order they appear in the node's props object; NULL when out of range. */
size_t holo_store_prop_count(const HoloStore *store, size_t index);
const char *holo_store_prop_key_at(const HoloStore *store, size_t index,
                                   size_t ordinal);

/*
 * Type of props[key], so callers can compare by value instead of guessing from
 * a string form (G4). `HOLO_PROP_OTHER` covers bools, arrays and objects, which
 * this layer does not order or compare.
 */
typedef enum {
    HOLO_PROP_NONE = 0,
    HOLO_PROP_STRING = 1,
    HOLO_PROP_INTEGER = 2,
    HOLO_PROP_OTHER = 3,
    HOLO_PROP_REAL = 4
} HoloPropType;

HoloPropType holo_store_prop_type(const HoloStore *store, size_t index,
                                  const char *key);

/* Writes the integer value of props[key]; returns 0 when absent/not an integer. */
int holo_store_prop_integer(const HoloStore *store, size_t index, const char *key,
                            long long *out);
/* Writes the real value of props[key]; returns 0 when absent/not a real. */
int holo_store_prop_real(const HoloStore *store, size_t index, const char *key,
                         double *out);
const char *holo_store_node_id(const HoloStore *store, size_t index);
const char *holo_store_node_type(const HoloStore *store, size_t index);

/*
 * Finds nodes whose `props[key]` equals `value`: strings compare exactly;
 * integers compare numerically when `value` parses as an integer; reals
 * compare numerically when `value` parses as a finite number.
 * Writes up to `cap` indices into `out` and returns the total match count.
 */
/* True when a loaded index serves property lookups. */
int holo_store_has_index(const HoloStore *store);

/*
 * Builds index/props.json from the current nodes (derived, rebuildable).
 * Entries are sorted by key, then type, then value. String, integer and real
 * props are indexed; other JSON types are skipped.
 */
int holo_store_build_index(const char *dir, char *error, size_t error_len);

/* Text index over one string property (default "text"). */
int holo_store_build_text_index(const char *dir, const char *key, char *error,
                                size_t error_len);
int holo_store_has_text_index(const HoloStore *store);

/*
 * Whether the loaded text index may be trusted for `nodes.jsonl` as it is on
 * disk *now*. A derived index is never truth, so the reader decides between
 * three states instead of a yes/no that cannot express "I could not answer":
 *
 *   NONE   no index was found; MATCH answers by scanning.
 *   VALID  the index was built from exactly this nodes.jsonl (full digest,
 *          format version and indexed property all agree); MATCH uses it.
 *   STALE  an index exists but does not match the data; MATCH answers by
 *          scanning and the caller can report the degradation plus the
 *          rebuild command instead of presenting an empty result as a miss.
 *
 * A successful empty MATCH is only meaningful when the state is VALID.
 */
typedef enum {
    HOLO_TEXT_INDEX_NONE = 0,
    HOLO_TEXT_INDEX_VALID = 1,
    HOLO_TEXT_INDEX_STALE = 2
} HoloTextIndexState;

HoloTextIndexState holo_store_text_index_state(const HoloStore *store);

/* Property the loaded text index covers; NULL when none is loaded. */
const char *holo_store_text_index_key(const HoloStore *store);

/*
 * Identity of the index *definition*: indexed property, tokenizer version and
 * posting algorithm. It is recorded in the index metadata and in a managed
 * snapshot's manifest, so "the same data" cannot be silently re-indexed under a
 * different definition. NULL when no index is loaded.
 */
const char *holo_store_index_definition_id(const HoloStore *store);

/*
 * Per-query status, separate from the index state.
 *
 *   OK        the answer is complete and came from a verified index.
 *   DEGRADED  the answer is complete but came from a scan, because the index
 *             was absent, unverified or failed mid-read.
 *   FAILED    the answer is NOT complete (out of memory during the scan).
 *             The returned count must not be presented as a result.
 */
/*
 * WP05/E06: access-path selection for text queries.
 *
 *   AUTO   new mounted index (v1) when valid, else the legacy index when
 *          valid, else scan. (Default.)
 *   SCAN   always scan the indexed property (never reads an index).
 *   LEGACY force the legacy index; scan only when it is unusable.
 *   V1     force the new mounted index; scan when it is unusable.
 *
 * The answer (hits, order, offsets, scores) is identical on every path; only
 * the reported source and degraded state differ. The environment variable
 * HOLO_INDEX_BACKEND (auto|scan|legacy|v1) sets the initial value at open.
 */
typedef enum {
    HOLO_TEXT_BACKEND_AUTO = 0,
    HOLO_TEXT_BACKEND_SCAN = 1,
    HOLO_TEXT_BACKEND_LEGACY = 2,
    HOLO_TEXT_BACKEND_V1 = 3
} HoloTextBackend;

int holo_store_set_text_backend(HoloStore *store, int backend);
int holo_store_text_backend(const HoloStore *store);
const char *holo_store_text_backend_name(int backend);

/* Full SHA-256 of nodes.jsonl as parsed by this handle (for indexing). */
int holo_store_content_digest(const HoloStore *store, char out[65]);

/* New-index state of this handle, independent of the legacy index:
 * "ok", "no_index", "missing_segment", "corrupt", "stale", "source_missing",
 * "mismatch", "unsupported", ... (see holo/index.h). */
const char *holo_store_index_v1_state_name(const HoloStore *store);
const char *holo_store_index_v1_reason(const HoloStore *store);
const char *holo_store_index_v1_identity(const HoloStore *store);
const char *holo_store_index_v1_mount(const HoloStore *store);
/* Reason recorded by the most recent MATCH/PHRASE/NEAR call (empty if none). */
const char *holo_store_last_query_reason(const HoloStore *store);
/* HoloQueryStatus of the most recent MATCH/PHRASE/NEAR call. */
int holo_store_last_query_status(const HoloStore *store);

typedef enum {
    HOLO_QUERY_OK = 0,
    HOLO_QUERY_DEGRADED = 1,
    HOLO_QUERY_FAILED = 2
} HoloQueryStatus;

size_t holo_store_match_ex(const HoloStore *store, const char *query,
                           size_t *out, size_t *offsets, size_t cap,
                           HoloQueryStatus *status);

size_t holo_store_match_phrase_ex(const HoloStore *store, const char *query,
                                  size_t gap, size_t *out, size_t *offsets,
                                  double *scores, size_t cap,
                                  HoloQueryStatus *status);

/*
 * Finds nodes whose indexed text contains every token of `query` (AND).
 * Writes node indices and, when `offsets` is not NULL, the first byte offset
 * where the first query token occurs. Returns the total match count.
 */
size_t holo_store_match(const HoloStore *store, const char *query,
                        size_t *out, size_t *offsets, size_t cap);

/* Phrase / near matching. gap == 0 requires the tokens to be consecutive and
 * in order (MATCH PHRASE); gap > 0 requires them to fit in a window of gap
 * positions in any order (MATCH NEAR). scores receives idf*tf sums. */
size_t holo_store_match_phrase(const HoloStore *store, const char *query,
                               size_t gap, size_t *out, size_t *offsets,
                               double *scores, size_t cap);
/* Edge traversal (both directions), filtered by label when non-NULL. */
size_t holo_store_edges_from(const HoloStore *store, const char *id,
                             const char *label, const char **out, size_t cap);
size_t holo_store_edges_to(const HoloStore *store, const char *id,
                           const char *label, const char **out, size_t cap);

/*
 * Same traversal, but returning edge indices (for JOIN, which needs both the
 * edge row and the node row). Binary search on the edge index, not a scan.
 */
size_t holo_store_edges_from_index(const HoloStore *store, const char *id,
                                   const char *label, size_t *out, size_t cap);
size_t holo_store_edges_to_index(const HoloStore *store, const char *id,
                                 const char *label, size_t *out, size_t cap);
/* All edge indices whose label equals `label`, via the persisted label order.
 * Returns the total match count; fills at most `cap` indices. */
size_t holo_store_edges_by_label_index(const HoloStore *store, const char *label,
                                       size_t *out, size_t cap);
int holo_store_has_edge_index(const HoloStore *store);

/* Exact edge existence, O(log edges); no truncation. */
int holo_store_has_edge_from(const HoloStore *store, const char *src,
                             const char *label, const char *dst);
/* String property of an exact edge, or NULL. */
const char *holo_store_edge_prop_string(const HoloStore *store, const char *src,
                                        const char *label, const char *dst,
                                        const char *key);
/* Edge property enumeration/accessors by edge index. */
size_t holo_store_edge_prop_count(const HoloStore *store, size_t index);
const char *holo_store_edge_prop_key_at(const HoloStore *store, size_t index,
                                        size_t ordinal);
HoloPropType holo_store_edge_prop_type(const HoloStore *store, size_t index,
                                       const char *key);
const char *holo_store_edge_prop_string_at(const HoloStore *store, size_t index,
                                           const char *key);
int holo_store_edge_prop_integer(const HoloStore *store, size_t index,
                                 const char *key, long long *out);
int holo_store_edge_prop_real(const HoloStore *store, size_t index,
                              const char *key, double *out);

int holo_store_has_edge_to(const HoloStore *store, const char *dst,
                           const char *label, const char *src);

size_t holo_store_find_prop(const HoloStore *store, const char *key,
                            const char *value, size_t *out, size_t cap);
/* Numeric property lookup for REAL columns: matches JSON REAL values and
 * numerically equal JSON INTEGER values.  Uses the loaded property index when
 * it contains real entries, otherwise scans the Store. */
int holo_store_has_real_prop_index(const HoloStore *store);
size_t holo_store_find_prop_real(const HoloStore *store, const char *key,
                                 double value, size_t *out, size_t cap);
/* Edge-property index (index/edge_props.jsonl), if loaded: finds edge indices
 * whose props[key] matches a string, integer or real value. */
int holo_store_has_edge_prop_index(const HoloStore *store);
size_t holo_store_find_edge_prop(const HoloStore *store, const char *key,
                                 const char *value, size_t *out, size_t cap);
/* Node-type index (index/node_types.jsonl), if loaded: finds node indices whose
 * type equals the given text. */
int holo_store_has_type_index(const HoloStore *store);
size_t holo_store_find_type_index(const HoloStore *store, const char *type,
                                  size_t *out, size_t cap);

/*
 * Managed snapshots (plan tasks S1-S4)
 * ------------------------------------
 * An ordinary directory is edited in place and strictly validated on every
 * open. A *managed* root instead publishes immutable generations:
 *
 *   <root>/.holosnap/FORMAT           "HOLOSNAP1\n"
 *   <root>/.holosnap/CURRENT          "gen-0001\n"   (atomically replaced)
 *   <root>/.holosnap/LOCK             single writer, created O_EXCL
 *   <root>/.holosnap/gen-0001/manifest.json
 *   <root>/.holosnap/gen-0001/data/nodes.jsonl
 *   <root>/.holosnap/gen-0001/data/edges.jsonl
 *   <root>/.holosnap/gen-0001/data/index/...         (derived, per generation)
 *
 * A published generation is never modified. Rebuilding an index publishes a
 * new generation whose data_id is unchanged, so "same data, new index" is
 * observable. holo_store_open() resolves CURRENT once and pins that generation
 * for the whole handle, so a reader that opened before a publish keeps reading
 * the old generation and a reader that opens after sees the new one.
 *
 * If the marker is present but CURRENT is missing, malformed or points at a
 * missing generation, opening fails with an explicit error: a managed root is
 * never silently read as an ordinary directory.
 */
int holo_store_is_managed(const char *dir);

typedef struct HoloSnapshotInfo {
    char generation[32];   /* "gen-0001" */
    char source_sha256[65];
    char data_id[65];
    char index_id[65];
    /* Property the text index covers. Part of the identity, so a rebuild must
     * reproduce it rather than reverting to "text" (audit P1-9). */
    char text_key[256];
    /* Posting algorithm and the id derived from (text_key, tokenizer,
     * algorithm). A manifest whose text_key was edited without the matching
     * id is internally inconsistent and must not verify. */
    char algorithm[32];
    char index_definition_id[65];
    long long nodes;
    long long edges;
} HoloSnapshotInfo;

/* Imports an ordinary store directory into a NEW managed root (full rebuild).
 * The source directory is never modified or deleted. */
int holo_snapshot_import(const char *source_dir, const char *root_dir,
                         char *error, size_t error_len);

/* Resolves CURRENT without opening the store. */
int holo_snapshot_current(const char *root_dir, HoloSnapshotInfo *out,
                          char *error, size_t error_len);

/* Fills `out` (generation names, UTF-8) oldest first; returns the count. */
size_t holo_snapshot_list(const char *root_dir, char out[][32], size_t cap);

/* Re-hashes every file recorded in a generation's manifest.
 * `generation` == NULL means the one CURRENT points at. */
int holo_snapshot_verify(const char *root_dir, const char *generation,
                         char *error, size_t error_len);

/* Publishes a new generation with the same data and a rebuilt index. */
int holo_snapshot_rebuild_index(const char *root_dir, char *error,
                                size_t error_len);

/* Re-verifies `generation`, then atomically points CURRENT at it. */
int holo_snapshot_rollback(const char *root_dir, const char *generation,
                           char *error, size_t error_len);

/*
 * Generation reclaim (ADR-0018). Minimal safe form: one managed store, only
 * generations that are neither CURRENT nor the fallback, and only when no
 * reader lease exists and the manifest is complete. Preview never deletes.
 */
typedef struct HoloSnapshotReclaim {
    char generation[32];
    long long bytes;
    int is_current;
    int is_fallback;
    int is_retained;
    int has_reader;
    int manifest_ok;
    int deep_verified;  /* 1 only when every referenced byte was re-hashed */
    int candidate;      /* deletable now */
    char reason[128];   /* why it is not a candidate; empty when it is */
} HoloSnapshotReclaim;

/* Fills `out` oldest first; returns the number of generations listed.
 * Pass out == NULL and cap == 0 to obtain just the number of generations: the
 * list is not capped at 256 (ADR-0018). */
size_t holo_snapshot_reclaim_preview(const char *root_dir,
                                     HoloSnapshotReclaim *out, size_t cap);

/* Deletes one generation after re-checking every condition under the lock. */
int holo_snapshot_reclaim(const char *root_dir, const char *generation,
                          char *error, size_t error_len);

/* Explicit retention (ADR-0018): a retained generation is never reclaimed,
 * even when it is neither CURRENT nor the fallback. `retained` != 0 marks it,
 * 0 clears the mark. The generation must exist. */
int holo_snapshot_retain(const char *root_dir, const char *generation,
                         int retained, char *error, size_t error_len);

/* Generation this handle pinned, or NULL for an ordinary directory. */
const char *holo_store_generation(const HoloStore *store);
/* Managed root this handle was opened through, or NULL. */
const char *holo_store_managed_root(const HoloStore *store);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_STORE_H */
