/* SPDX-License-Identifier: Apache-2.0 */
/* Internal declarations shared across the holo-store translation units.
 * Nothing in this header is part of the public C ABI; public prototypes and
 * symbols live in include/holo/store.h and are intentionally unchanged. */
#ifndef HOLO_STORE_INTERNAL_H
#define HOLO_STORE_INTERNAL_H

#include "holo/store.h"

#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <math.h>
#include <string.h>

#include "holo/io.h"
#include "holo/json.h"
#include "holo/sha256.h"
#include "holo/index.h"

#ifdef _WIN32
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <sys/stat.h>
#else
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#endif

typedef struct TextSegment {
    char path[2048];
    size_t entries;
    /* Digest of the segment file, recorded when the index was built. Verified
     * on first use in an open: a same-length edit inside a segment changes no
     * length but must still be caught (index-integrity rework). */
    char sha256[65];
    int verified;
} TextSegment;

typedef struct Node {
    HoloJson *document;
    const char *id;
    const char *type;
} Node;

typedef struct IndexEntry {
    const char *key;
    const char *type; /* "s" or "i" */
    const char *value;
    const char *id;
} IndexEntry;

typedef struct EdgeIndexEntry {
    const char *key;
    const char *type; /* "s", "i" or "r" */
    const char *value;
    size_t edge;
} EdgeIndexEntry;

typedef struct TypeIndexEntry {
    const char *type;
    size_t node;
} TypeIndexEntry;

typedef struct IdEntry {
    const char *id;
    size_t index;
} IdEntry;

typedef struct TextEntry {
    const char *token;
    const char *id;
    size_t offset;
    size_t node;
    size_t pos;
} TextEntry;

typedef struct Edge {
    const char *src;
    const char *label;
    const char *dst;
} Edge;

struct HoloStore {
    Node *nodes;
    size_t node_count;
    size_t node_capacity;
    size_t edge_count;
    HoloJson *index_document;
    IndexEntry *entries;
    size_t entry_count;
    int has_real_prop_index;
    EdgeIndexEntry *edge_entries;
    size_t edge_entry_count;
    TypeIndexEntry *type_entries;
    size_t type_entry_count;
    IdEntry *ids;
    TextEntry *text_entries;
    size_t text_count;
    TextSegment *segments;
    size_t segment_count;
    Edge *edges;
    size_t edge_total;
    HoloJson **edge_docs;
    size_t *by_src;
    size_t *by_dst;
    size_t *by_label;
    /* Large-node-set mode: lines are parsed on demand instead of at open, so a
     * multi-gigabyte nodes.jsonl does not have to fit in memory (item 3a). */
    int lazy;
    /* Small stores keep one pinned copy of the raw nodes bytes but parse a
     * node document only when an accessor asks for it.  This preserves the
     * open handle's snapshot while avoiding a fully materialized JSON tree
     * per node. */
    int compact_nodes;
    unsigned char *nodes_shadow;
    size_t nodes_shadow_len;
    char nodes_path[2048];
    FILE *nodes_file; /* kept open in lazy mode: one fseek per node, not an open */
    size_t *node_offsets;
    size_t *node_lengths;
    struct {
        size_t index;
        HoloJson *document;
    } cache[4];
    int cache_next;
    /* M1 C1: a derived cache is keyed by the *full* digest of the source file
     * it was built from, computed once per open and reused by every cache.
     * The cheap fingerprint is only an early "something changed" hint and is
     * never sufficient to declare a cache fresh: an equal-length edit in the
     * middle of the file leaves size and both 64 KiB windows untouched. */
    char nodes_digest[65];
    int nodes_digest_state; /* 0 = not computed, 1 = valid, -1 = unreadable */
    char edges_digest[65];
    int edges_digest_state;
    /* M1 C2: what MATCH may do with the text index that was loaded. */
    int text_state; /* HoloTextIndexState */
    /* The indexed property name is part of the index identity: a 70-byte key
     * was truncated at 63 and silently searched a different property
     * (audit P1-11). */
    char text_key[256];
    /* Definition of the loaded index: property + tokenizer + algorithm. Two
     * runs over the same data under different definitions are different
     * indexes, and a rebuild must not change it silently. */
    char index_definition_id[65];
    /* Set when a segment failed its digest or a read; remaining queries in
     * this open must answer by scanning. */
    int index_damaged;
    /* Set when a scan could not finish (out of memory). A caller must not
     * present the resulting count as a complete answer. */
    int query_oom;
    /* A published generation is immutable: a reader must not write a cache
     * into it (M2a S2/S4). */
    int read_only;
    int managed;
    char managed_root[2048];
    char generation[32];
    /* Reader lease taken out while this handle is open (ADR-0018). Empty when
     * no lease could be created (read-only media), which reclaim treats as
     * "cannot prove there is no reader" and refuses. */
    char reader_lease[2048];
    /* ---- WP05: independent new-format text index alongside the legacy one */
    char source_dir[2048];      /* absolute store directory */
    HoloIndex *index_v1;        /* opened and validated new index, or NULL */
    HoloIndexStatus index_v1_state;
    char index_v1_reason[320];
    char index_v1_identity[65];
    char index_v1_definition[65];
    char index_v1_mount[HOLO_INDEX_MAX_MOUNT_NAME + 1];
    int text_backend;           /* HoloTextBackend */
    /* Property the scan fallback reads (new index field, else legacy key). */
    char scan_key[256];
    /* Reason/status of the most recent text query on this handle. */
    int last_query_status;
    char last_query_reason[640];
};

typedef struct DocHit {
    size_t node;
    size_t offset;
    size_t pos;
} DocHit;

/* Managed snapshot layout markers (shared by open and the snapshot module). */
#define HOLO_SNAP_MARKER "HOLOSNAP1\n"
#define HOLO_SNAP_MARKER_TEXT "HOLOSNAP1"
#define HOLO_SNAP_DIR ".holosnap"
#define HOLO_SNAP_MANIFEST_VERSION 3

/* Text index constants shared by the builder and the query engine. */
#define HOLO_TOKEN_MAX 16
#define HOLO_MAX_QUERY_TOKENS 8
#define HOLO_RECORD_SIZE 28
#define HOLO_TOKEN_FIELD 16
#define HOLO_TEXT_META_VERSION 5
#define HOLO_TOKENIZER_VERSION 1
#define HOLO_TEXT_ALGORITHM "token-posting-v1"

/* ---- store_read.c: source reads, lazy node access, shared file helpers ---- */
long long hsi_store_file_size(FILE *file);
int hsi_store_seek(FILE *file, long long offset);
char *hsi_read_text(const char *path, size_t *out_len, char *error,
                    size_t error_len);
int hsi_join_path(char *out, size_t out_len, const char *dir,
                  const char *name);
int hsi_absolute_path(const char *path, char *out, size_t out_len);
int hsi_file_exists(const char *path);
long long hsi_file_bytes(const char *path);
int hsi_digest_path(const char *path, char out[65]);
int hsi_dir_exists(const char *path);
int hsi_store_nodes_digest(HoloStore *store, const char *dir, char out[65]);
int hsi_store_edges_digest(HoloStore *store, const char *dir, char out[65]);
HoloJson *hsi_node_document(const HoloStore *store, size_t index);
long hsi_lookup_id(const HoloStore *store, const char *id);
HoloStore *hsi_store_open_read_only(const char *dir, char *error,
                                    size_t error_len);

/* ---- store.c helpers shared with open (moved per card later) ---- */
int hsi_load_catalog(HoloStore *store, const char *dir, const char *digest);
int hsi_write_catalog(const char *dir, const char *digest, Node *nodes,
                      size_t *offsets, size_t *lengths, size_t count);
void hsi_build_edge_index(HoloStore *store);
int hsi_load_edge_index(HoloStore *store, const char *dir, const char *digest);
void hsi_save_edge_index(HoloStore *store, const char *dir,
                         const char *digest);
void hsi_load_index(HoloStore *store, const char *dir);
void hsi_load_edge_prop_index(HoloStore *store, const char *dir);
void hsi_load_type_index(HoloStore *store, const char *dir);
int hsi_save_type_index(HoloStore *store, const char *dir,
                        char *error, size_t error_len);
int hsi_save_edge_prop_index(HoloStore *store, const char *dir,
                             char *error, size_t error_len);
void hsi_load_text_index(HoloStore *store, const char *dir);
void hsi_load_v1_index(HoloStore *store, const char *dir);
int hsi_backend_from_env(void);
int hsi_snap_read_current(const char *root, char out[32], char *error,
                          size_t error_len);
int hsi_snap_gen_dir(const char *root, const char *generation, char *out,
                     size_t out_len);
int hsi_snap_gen_data_dir(const char *root, const char *generation, char *out,
                          size_t out_len);
int hsi_snap_read_format(const char *root, char *out, size_t out_len);
int hsi_snap_manifest_check_files(const char *gen_dir, char *error,
                                  size_t error_len);
int hsi_snap_lease_acquire(const char *root, const char *generation,
                           char *lease_out, size_t lease_len, char *error,
                           size_t error_len);
void hsi_snap_unlock(const char *lock_path);
int hsi_snap_lock_wait(const char *root, char *lock_path, size_t lock_len,
                       char *error, size_t error_len);

/* ---- store_dir.c: directory layer shared with open/read ---- */
size_t hsi_lazy_threshold(void);
int hsi_scan_top_level_id(const char *line, size_t len, char *out,
                          size_t out_cap);
int hsi_edges_cache_exists(const char *dir);
void hsi_put_u32(uint8_t *out, uint32_t value);
uint32_t hsi_get_u32(const uint8_t *in);

typedef HoloIndexTokenList TokenBuf;

/* ---- store_index.c: index state/build helpers shared with query glue ---- */
void hsi_escape_to(FILE *file, const char *text);
void hsi_text_definition_id(const char *key, int tokenizer,
                            const char *algorithm, char out[65]);
size_t hsi_tokenize(const char *text, char tokens[][HOLO_TOKEN_MAX],
                    size_t *offsets, size_t max);
void hsi_token_buf_free(TokenBuf *buf);
int hsi_tokenize_all(const char *text, TokenBuf *buf);
void hsi_encode_token(uint8_t out[HOLO_TOKEN_FIELD], const char *token);
const char *hsi_text_property(const HoloStore *store);
int hsi_segment_trusted(const HoloStore *store, size_t index);
int hsi_segment_token_positions(const TextSegment *segment,
                                const uint8_t key[HOLO_TOKEN_FIELD],
                                DocHit **out, size_t *out_count, char *error,
                                size_t error_len);
int hsi_legacy_match_attempt(const HoloStore *store, const char *query,
                             size_t *out, size_t *offsets, size_t cap,
                             size_t *count);
void hsi_record_query(HoloStore *store, HoloQueryStatus status,
                      const char *reason);
int hsi_backend_allows_v1(const HoloStore *store);
int hsi_backend_allows_legacy(const HoloStore *store);
int hsi_v1_valid(const HoloStore *store);
int hsi_legacy_valid(const HoloStore *store);
int hsi_any_index_present(const HoloStore *store);
int hsi_v1_usable(const HoloStore *store);
int hsi_legacy_usable(const HoloStore *store);

#endif /* HOLO_STORE_INTERNAL_H */
