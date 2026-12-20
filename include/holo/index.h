#ifndef HOLO_INDEX_H
#define HOLO_INDEX_H

/*
 * holo-index: independent segmented inverted text index (WP05 / E01-E06).
 *
 * The format is versioned separately from the legacy index written by
 * holo_store_build_text_index() (index/text.meta.json + index/text-NNNN.bin).
 * Both may live in one store: the legacy files stay where they are and are
 * still read through the legacy path; the new index is mounted under
 *
 *   <store>/index/textv1/mounts.json          mount registry (atomic)
 *   <store>/index/textv1/g-NNNN/manifest.json index generation manifest
 *   <store>/index/textv1/g-NNNN/vol-NNNN.hidx segment ("volume")
 *
 * The authoritative description is repos/holotheca-spec/docs/index-v1.md.
 * In short: a segment holds a segment-local sorted dictionary, a directory of
 * small dictionary pages, and per-token posting slices. A slice is three
 * streams: (doc_delta, freq) groups, first token offsets, and position
 * deltas. Document numbers are node ordinals in nodes.jsonl, the logical
 * mapping is "node-index-to-doc-ordinal-v1". Physical volume names are not
 * part of the identity; the ordered list of segment checksums, the logical
 * mapping, the model, the version and the indexed field are.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- format constants (frozen; changing any is a new format version) ---- */
#define HOLO_INDEX_FORMAT "holotext-v1"
#define HOLO_INDEX_VERSION 1
#define HOLO_INDEX_MODEL "holo-tokenizer-1"
#define HOLO_INDEX_MODEL_VERSION 1
#define HOLO_INDEX_MAPPING "node-index-to-doc-ordinal-v1"
#define HOLO_INDEX_TOKENIZER 1
#define HOLO_INDEX_ALGORITHM "token-posting-v1"
#define HOLO_INDEX_REGISTRY_FORMAT "holotext-mounts-v1"
#define HOLO_INDEX_REGISTRY_VERSION 1
#define HOLO_INDEX_MOUNTS_DIR "index/textv1"
#define HOLO_INDEX_MAX_MOUNT_NAME 32
#define HOLO_INDEX_MAX_SLOT 16
#define HOLO_INDEX_KEY_MAX 255
#define HOLO_INDEX_TOKEN_MAX 16
#define HOLO_INDEX_MAX_QUERY_TOKENS 8
#define HOLO_INDEX_MAX_SEGMENTS 256
#define HOLO_INDEX_MAX_MOUNTS 32
#define HOLO_TOKEN_FIELD 16

/* ---- status classification ---------------------------------------------- */
/*
 * Open/mount/validation status. "No index", "a segment is missing", "a
 * segment is corrupt", "the source is missing", "the source changed" and "the
 * binding/identity does not match" are separate states: none of them may be
 * reported as a successful empty result.
 */
typedef enum {
    HOLO_INDEX_OK = 0,
    HOLO_INDEX_NO_INDEX = 1,        /* no registry / named mount / no instance */
    HOLO_INDEX_MISSING_SEGMENT = 2, /* manifest names a volume that is absent */
    HOLO_INDEX_CORRUPT = 3,         /* header/dict/page/slice checksum or struct */
    HOLO_INDEX_STALE = 4,           /* source content no longer matches */
    HOLO_INDEX_SOURCE_MISSING = 5,  /* nodes.jsonl absent or unreadable */
    HOLO_INDEX_MISMATCH = 6,        /* binding/identity/field/model/mapping/coverage */
    HOLO_INDEX_UNSUPPORTED = 7,     /* unknown format/version/codec */
    HOLO_INDEX_IO = 8,
    HOLO_INDEX_OOM = 9,
    HOLO_INDEX_OVERFLOW = 10,       /* decoded value/length exceeds limits */
    HOLO_INDEX_BADARG = 11,
    HOLO_INDEX_EXISTS = 12,
    HOLO_INDEX_SPACE = 13,          /* out of space while building */
    HOLO_INDEX_CANCELLED = 14,      /* build cancelled (test hook / signal) */
    HOLO_INDEX_LOCKED = 15
} HoloIndexStatus;

const char *holo_index_status_name(HoloIndexStatus status);

/* Query outcome, separate from the open status. */
typedef enum {
    HOLO_INDEX_QUERY_OK = 0,
    HOLO_INDEX_QUERY_CORRUPT = 1, /* index read failed; caller must fall back */
    HOLO_INDEX_QUERY_OOM = 2,
    HOLO_INDEX_QUERY_BADARG = 3
} HoloIndexQueryStatus;

typedef enum {
    HOLO_INDEX_MODE_MATCH = 0,  /* AND over tokens (MATCH) */
    HOLO_INDEX_MODE_PHRASE = 1, /* consecutive, in order (gap == 0) */
    HOLO_INDEX_MODE_NEAR = 2    /* window of `gap` positions, any order */
} HoloIndexQueryMode;

/* ---- tokenizer (single implementation shared with the store) ------------ */
/*
 * Character-level tokens, identical to the legacy tokenizer: ASCII alnum runs
 * become lowercased words (at most 15 bytes kept for storage in the legacy
 * tokenizer, so the tokenizer stops copying after 15 while still consuming the
 * run); every non-ASCII code point is one token; other bytes separate tokens.
 * `tokens` must have room for `cap` rows of HOLO_INDEX_TOKEN_MAX bytes.
 * Returns the number of tokens stored (<= cap).
 */
size_t holo_index_tokenize(const char *text, char tokens[][HOLO_INDEX_TOKEN_MAX],
                           size_t *offsets, size_t cap);

typedef struct HoloIndexTokenList {
    char (*tokens)[HOLO_INDEX_TOKEN_MAX];
    size_t *offsets;
    size_t count;
    size_t capacity;
} HoloIndexTokenList;

void holo_index_token_list_free(HoloIndexTokenList *list);
int holo_index_tokenize_all(const char *text, HoloIndexTokenList *list);

/* ---- identity helpers ---------------------------------------------------- */
/*
 * definition id = SHA-256( field || 0x00 || tokenizer_decimal || 0x00 ||
 *                          algorithm ) hex. Same formula as the legacy index
 * definition id, so the same definition has the same id under both formats.
 */
void holo_index_definition_id(const char *field, int tokenizer,
                              const char *algorithm, char out[65]);

typedef struct HoloIndexIdentityInput {
    const char *format;
    int version;
    const char *model;
    int model_version;
    const char *mapping;
    const char *field;
    int tokenizer;
    const char *algorithm;
    const char *definition_id;
    const char *content_sha256;
    unsigned long long doc_count;
    unsigned long long postings;
    unsigned long long tokens;
    const char *segment_sha256; /* one entry per segment, in logical order */
    const unsigned long long *segment_bytes;
    const unsigned int *segment_doc_first;
    const unsigned int *segment_doc_count;
    const unsigned long long *segment_postings;
    const unsigned int *segment_tokens;
    size_t segment_count;
} HoloIndexIdentityInput;

/* Canonical, length-prefixed (u32le length + bytes) SHA-256 described in
 * docs/index-v1.md; physical volume file names never enter the digest. */
void holo_index_identity(const HoloIndexIdentityInput *input, char out[65]);

/* Fast non-cryptographic 64-bit integrity hash used inside a segment (header,
 * directory, dictionary pages, posting slices): FNV-1a 64 over the bytes. It
 * is an access-path tamper check; the manifest's per-segment SHA-256 is the
 * cryptographic identity and is re-checked by `index verify`. */
uint64_t holo_index_hash64(const void *data, size_t len);

/* ---- binding and manifest info ------------------------------------------ */
typedef struct HoloIndexSegmentMeta {
    char file[64];       /* physical volume file name, not part of identity */
    char sha256[65];     /* SHA-256 of the whole volume file */
    unsigned long long bytes;
    unsigned long long postings; /* token occurrences in the segment */
    unsigned int tokens;         /* dictionary entries in the segment */
    unsigned int doc_first;
    unsigned int doc_count;
} HoloIndexSegmentMeta;

typedef struct HoloIndexBinding {
    char name[HOLO_INDEX_MAX_MOUNT_NAME + 1];
    char field[256];
    char model[64];
    int model_version;
    char mapping[64];
    char format[32];
    int version;
    int tokenizer;
    char algorithm[32];
    char definition_id[65];
    char identity_sha256[65];
} HoloIndexBinding;

typedef struct HoloIndexInfo {
    char format[32];
    int version;
    char model[64];
    int model_version;
    char mapping[64];
    char field[256];
    int tokenizer;
    char algorithm[32];
    char definition_id[65];
    char content_sha256[65];
    unsigned long long source_size;
    unsigned long long source_mtime_ns;
    char source_sample_sha256[65];
    unsigned long long doc_count;
    unsigned long long postings;
    unsigned long long tokens;
    char identity_sha256[65];
    char mount[HOLO_INDEX_MAX_MOUNT_NAME + 1];
    char generation[32];    /* instance directory name, e.g. g-0002 */
    char created_utc[32];
    char generator[64];
    double generation_seconds;
    size_t segment_count;
    HoloIndexSegmentMeta *segments;
} HoloIndexInfo;

typedef struct HoloIndex HoloIndex;

/*
 * Opens the new index mounted in `store_dir` (ordinary store directory).
 * `mount` == NULL selects the active mount from the registry; a non-NULL name
 * selects that mount. Binding consistency between registry and manifest,
 * identity, coverage, header, directory and source freshness are validated
 * here. On failure returns NULL, writes *status and a human reason. When the
 * status is NO_INDEX there is no new index at all (the legacy path / scan is
 * the normal answer); every other non-OK status is a named failure that the
 * caller must report when it falls back.
 */
HoloIndex *holo_index_open(const char *store_dir, const char *mount,
                           HoloIndexStatus *status, char *reason,
                           size_t reason_len);
void holo_index_close(HoloIndex *index);

/* Fills *out with the validated manifest information (segments owned by the
 * caller via holo_index_info_free). */
int holo_index_get_info(const HoloIndex *index, HoloIndexInfo *out);
void holo_index_info_free(HoloIndexInfo *info);

/* Current state of an opened index (becomes CORRUPT after a failed read). */
HoloIndexStatus holo_index_state(const HoloIndex *index);
const char *holo_index_reason(const HoloIndex *index);

/* Does a registry exist at all (for status even when opening fails)? */
int holo_index_registry_present(const char *store_dir);

/* Reads the active mount's binding and status without opening the source. */
HoloIndexStatus holo_index_registry_active(const char *store_dir,
                                           HoloIndexBinding *binding,
                                           char *reason, size_t reason_len);

/*
 * Diagnostic probe: reports the registry binding (field/model/...) even when
 * the index cannot be opened, without trusting any posting. Used to choose
 * the scan-fallback property. Does not make an unusable index usable.
 */
HoloIndexStatus holo_index_probe(const char *store_dir, const char *mount,
                                 HoloIndexBinding *binding, char *reason,
                                 size_t reason_len);

/*
 * Query. Writes up to `cap` node ordinals to `out` (ascending), and when
 * non-NULL the first byte offset of the first query token in that document,
 * and the idf*tf score (phrase/NEAR; 0 for plain MATCH which does not score).
 * Returns the total hit count. *status is OK only when the complete answer
 * came from a fully validated read; on CORRUPT/OOM the returned count must
 * not be presented as a result. `reason` receives a bounded explanation.
 */
/* Number of documents covered by an open index (0 for NULL). Lets a caller
 * size result buffers before holo_index_query without opening a store. */
size_t holo_index_doc_count(const HoloIndex *index);
size_t holo_index_segment_count(const HoloIndex *index);

size_t holo_index_query(HoloIndex *index, const char *query,
                        HoloIndexQueryMode mode, size_t gap, size_t *out,
                        size_t *offsets, double *scores, size_t cap,
                        HoloIndexQueryStatus *status, char *reason,
                        size_t reason_len);

/* ---- build / merge / generation switch (E04) ---------------------------- */
typedef struct HoloIndexBuildOptions {
    const char *field;      /* indexed property; NULL -> "text" */
    const char *model;      /* NULL -> HOLO_INDEX_MODEL */
    int model_version;      /* 0 -> HOLO_INDEX_MODEL_VERSION */
    const char *mapping;    /* NULL -> HOLO_INDEX_MAPPING */
    const char *name;       /* mount name; NULL -> "default" */
    int activate;           /* 1 = make it the active mount */
    unsigned long long slice_postings; /* 0 -> env/default 8,000,000 */
    unsigned int fanin;     /* 0 -> env/default 16 */
    unsigned int target_segments; /* 0 -> env/default 8 */
    int deep_verify;        /* 1 = decode every posting before publishing */
} HoloIndexBuildOptions;

typedef struct HoloIndexBuildStats {
    unsigned long long doc_count;
    unsigned long long postings;
    unsigned long long tokens;      /* summed over final segments */
    unsigned long long index_bytes; /* final volumes + manifest */
    unsigned long long temp_peak_bytes; /* peak bytes in staging incl. raw slices */
    unsigned long long raw_slices;
    unsigned int merge_passes;
    unsigned int final_segments;
    double elapsed_seconds;
    double merge_seconds;
    char generation[32];
    char identity_sha256[65];
} HoloIndexBuildStats;

/*
 * Builds a new index generation from nodes.jsonl under `store_dir`. Writes
 * only into staging under <store>/index/textv1; raw slices are sorted, merged
 * (when there are more than target_segments), verified, the generation
 * directory is renamed into place and mounts.json is replaced atomically.
 * Any failure leaves the previous registry and every previous generation
 * untouched and removes this attempt's staging. Old generations are kept.
 */
int holo_index_build(const char *store_dir, const HoloIndexBuildOptions *opts,
                     HoloIndexBuildStats *stats, char *error,
                     size_t error_len);

/* ---- mount / unmount / activate / rollback (E05) ------------------------ */
/*
 * Mounts an index instance copied to another environment. `from_dir` is a
 * directory holding manifest.json + volumes (an instance dir), or an instance
 * directory already inside <store>/index/textv1 (adopted in place). The
 * manifest is validated, bound against the expected identity supplied in
 * `expect` (NULL fields mean the documented defaults: field "text", model
 * holo-tokenizer-1, model_version 1, mapping node-index-to-doc-ordinal-v1;
 * format/version/tokenizer/algorithm are always checked), the source content
 * is checked, and the registry is updated atomically. An existing mount of
 * the same name is replaced; its previous generation is remembered as the
 * rollback target. Wrong fields/model/version/mapping are rejected.
 */
int holo_index_mount(const char *store_dir, const char *from_dir,
                     const HoloIndexBinding *expect, const char *name,
                     int activate, HoloIndexBinding *mounted, char *error,
                     size_t error_len);

/* Removes a mount from the registry (instance files are kept; an unmounted
 * generation is never deleted implicitly). */
int holo_index_unmount(const char *store_dir, const char *name, char *error,
                       size_t error_len);

/* Makes an existing mount the active one (MATCH uses the active mount). */
int holo_index_activate(const char *store_dir, const char *name, char *error,
                        size_t error_len);

/* Atomically points the mount back at its remembered previous generation
 * (after re-validating that generation). */
int holo_index_rollback(const char *store_dir, const char *name, char *error,
                        size_t error_len);

/* ---- verification -------------------------------------------------------- */
/*
 * Full offline verification (E03/E07/QE): recomputes the manifest identity,
 * every segment SHA-256, the full source SHA-256 against content_sha256, and
 * (deep) decodes every posting slice and checks streams/order/checksums.
 * `generation` NULL means the active mount. Writes a small JSON report to
 * `report` and returns 0 when valid, -1 with error text otherwise.
 */
int holo_index_verify(const char *store_dir, const char *mount, int deep,
                      char *report, size_t report_len, char *error,
                      size_t error_len);

/* Lists the registry for status/reporting as JSON lines (bounded). Returns
 * the number of mounts written to `out` (or -1 on a broken registry). */
int holo_index_registry_json(const char *store_dir, char *out, size_t out_cap,
                             char *error, size_t error_len);

/*
 * Combined status JSON: {"registry":<mounts.json view>,"state":"ok|...",
 * "reason":"...","active_mount":"...","generation":"...","field":"...",
 * "model":"...","identity_sha256":"..."} for the active mount. Always writes
 * a valid object on success (even when no index or the active one is
 * unusable, in which case state/reason explain why).
 */
int holo_index_status_json(const char *store_dir, char *out, size_t out_cap,
                           char *error, size_t error_len);

/* Monotonic seconds and this process's peak resident/working set in bytes
 * (Windows PeakWorkingSetSize; POSIX ru_maxrss), for E07 measurements. */
double holo_index_monotonic_seconds(void);
unsigned long long holo_index_process_peak_rss_bytes(void);

/* Test/diagnostic hooks (documented in spec section 9): the builder reads
 * HOLO_INDEX_SLICE_POSTINGS, HOLO_INDEX_FANIN, HOLO_INDEX_TARGET_SEGMENTS and
 * HOLO_INDEX_FAIL (space|cancel|swap) so failure paths can be exercised
 * without exhausting real disk space or killing a multi-minute build. */

#ifdef __cplusplus
}
#endif

#endif /* HOLO_INDEX_H */
