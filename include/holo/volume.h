#ifndef HOLO_VOLUME_H
#define HOLO_VOLUME_H

/*
 * holo-volume: volume sets (分卷) for `.holoset` stores.
 *
 * A volume set is a directory:
 *
 *   volume-set.json            committed catalog (the single switch point)
 *   volumes/vol-0001.json      volume manifest (v2 holoset manifest, old-reader
 *                              compatible for codec 0 single-segment objects)
 *   volumes/vol-0001.part-0001.chunk   block files (HOLOCHN1, header v2)
 *   index/text-index.g0001.json        derived text-search snapshot
 *   volume-set.lock            transient write lock (pid + token)
 *
 * Object identity is the SHA-256 of the logical bytes. A reference is that
 * object id, never a volume number, so repacking, reordering and capacity
 * changes keep identities and references stable. Objects larger than a block
 * are split into ordered segments (each <= block_limit), and may span chunks
 * and volumes; logical offsets are the concatenation of the segments.
 *
 * The catalog is the only commit point: volumes and their manifests are
 * written and verified first, then the catalog is atomically replaced with
 * holo_file_replace_atomic(). A crash before the swap leaves the old catalog
 * (and therefore the old state) intact; a crash after it leaves the new state.
 *
 * Sections of the implementation (src/volume.c):
 *   A. planning (B04)        holo_volume_plan
 *   B. transactions (B05)     holo_volume_create / append / set_fault
 *   C. availability (B06)     holo_volume_status / read / search / verify,
 *                             HoloVolumeReader (used by core read_at/file_size)
 *   D. repack/reclaim (B07)   holo_volume_repack / reclaim
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLO_VOLUME_FORMAT_VERSION 1
#define HOLO_VOLUME_DEFAULT_CAPACITY (4ULL * 1024ULL * 1024ULL)
#define HOLO_VOLUME_DEFAULT_BLOCK (1ULL * 1024ULL * 1024ULL)
#define HOLO_VOLUME_MAX_OBJECT_BYTES (64ULL * 1024ULL * 1024ULL)
#define HOLO_VOLUME_MAX_SEGMENTS 4096u

/* Result codes. 0 is success; positive values are stable and documented in
 * docs/volume-set-v1.md section 9. */
#define HOLO_VOLUME_OK 0
#define HOLO_VOLUME_EINVAL 1
#define HOLO_VOLUME_ENOTFOUND 2
#define HOLO_VOLUME_EFORMAT 3
#define HOLO_VOLUME_EOFFLINE 4
#define HOLO_VOLUME_ECORRUPT 5
#define HOLO_VOLUME_EUNTRUSTED 6
#define HOLO_VOLUME_EINCOMPLETE 7
#define HOLO_VOLUME_ELOCKED 8
#define HOLO_VOLUME_ENOSPACE 9
#define HOLO_VOLUME_EOVERSIZE 10
#define HOLO_VOLUME_ECONFLICT 11
#define HOLO_VOLUME_EREADONLY 12
#define HOLO_VOLUME_EEXISTS 13
#define HOLO_VOLUME_EIO 14

/* Planning strategies. */
#define HOLO_VOLUME_STRATEGY_CAPACITY 0   /* one group, cut by capacity */
#define HOLO_VOLUME_STRATEGY_PURPOSE 1    /* group by purpose, then capacity */
#define HOLO_VOLUME_STRATEGY_OBJECT_SET 2 /* group by explicit `group`, then capacity */

/* Test-only fault injection points (holo_volume_set_fault). */
#define HOLO_VOLUME_FAULT_NONE 0
#define HOLO_VOLUME_FAULT_SHORT_CHUNK 1      /* truncate the first chunk write */
#define HOLO_VOLUME_FAULT_MANIFEST_WRITE 2   /* fail writing a volume manifest */
#define HOLO_VOLUME_FAULT_CATALOG_REPLACE 3  /* atomic catalog replace fails */
#define HOLO_VOLUME_FAULT_AFTER_CHUNKS 4     /* fail after chunks, before manifests */

typedef struct HoloVolumeInput {
    const char *name;          /* logical name, relative, '/'-separated */
    const char *purpose;       /* volume group for PURPOSE; NULL -> "mixed" */
    const char *kind;          /* "text" / "image" / "collation" / ...; NULL -> purpose */
    const char *group;         /* OBJECT_SET label; NULL -> purpose */
    const char *const *names;  /* optional full name list (overrides name) */
    size_t name_count;         /* number of entries in names */
    const uint8_t *data;       /* logical bytes */
    size_t len;
    const char *const *deps;   /* dependency object ids (content sha256 hex) */
    size_t dep_count;
} HoloVolumeInput;

typedef struct HoloVolumePlanOptions {
    const char *set_id;        /* only used when creating a new set */
    int strategy;              /* HOLO_VOLUME_STRATEGY_* */
    size_t capacity;           /* max logical bytes per volume; 0 -> default */
    size_t block_limit;        /* max logical bytes per chunk; 0 -> default */
    int codec;                 /* 0 = stored, 1 = zstd */
    int next_volume;           /* first new volume number; 0 -> 1 */
    size_t space_budget;       /* 0 = no budget; estimate above -> ENOSPACE */
    const char *kill_at;       /* test-only staged abrupt exit; NULL = none */
} HoloVolumePlanOptions;

typedef struct HoloVolumeCommitResult {
    int generation;
    unsigned int new_volumes;
    unsigned int volumes;
    unsigned int objects;
    unsigned long long bytes;
    char catalog_sha256[65];
} HoloVolumeCommitResult;

typedef struct HoloVolumeReclaimResult {
    int generation;
    unsigned int removed_volumes;
    unsigned int removed_files;
    unsigned long long removed_bytes;
    char catalog_sha256[65];
} HoloVolumeReclaimResult;

/* ------------------------------------------------------------------------- */
/* A. planning (B04)                                                         */
/* ------------------------------------------------------------------------- */

/*
 * Plans a volume layout without touching the disk. Returns a malloc'd JSON
 * document in *plan_json (free with holo_volume_free). The document lists the
 * separate volumes (ids, purpose, chunks, logical bytes), every object with
 * its content hash, names, deps and segment list, and the counts.
 *
 * Input rules:
 *   - content is deduplicated by SHA-256: only one object/segment copy exists;
 *     repeated inputs add names/deps to the same object;
 *   - duplicate names with different content, dangling deps, unsafe names and
 *     duplicate names across objects are rejected;
 *   - an object larger than the block limit is split into ordered segments;
 *     one larger than HOLO_VOLUME_MAX_OBJECT_BYTES (or > 4096 segments) is
 *     rejected with HOLO_VOLUME_EOVERSIZE;
 *   - capacity counts logical bytes per volume; a volume never mixes groups
 *     under PURPOSE/OBJECT_SET.
 */
int holo_volume_plan(const HoloVolumeInput *inputs, size_t input_count,
                     const HoloVolumePlanOptions *options, char **plan_json,
                     char *error, size_t error_len);

/* Frees any buffer returned through a `char **json` / `uint8_t **data` out
 * parameter of this module (malloc-backed). */
void holo_volume_free(void *pointer);

/* ------------------------------------------------------------------------- */
/* B. transactions (B05)                                                     */
/* ------------------------------------------------------------------------- */

/*
 * Creates a new volume set in `set_dir` (which must not already contain a
 * volume-set.json). On failure nothing is published: the catalog does not
 * exist and files created by this transaction are removed.
 */
int holo_volume_create(const char *set_dir, const HoloVolumeInput *inputs,
                       size_t input_count, const HoloVolumePlanOptions *options,
                       HoloVolumeCommitResult *result, char *error,
                       size_t error_len);

/*
 * Appends to an existing set. Under an exclusive write lock the catalog is
 * re-read, new volume ids are allocated without colliding with any existing
 * file, new volumes are written and verified, and the catalog is atomically
 * replaced last. Existing volumes are never modified. On failure only the
 * volume files created by this transaction are removed; the old catalog and
 * old volumes are unchanged. Offline volumes are tolerated: new objects may
 * reference only objects in available volumes (a dependency in an offline
 * volume is refused with HOLO_VOLUME_EOFFLINE). A corrupt or untrusted set is
 * refused.
 */
int holo_volume_append(const char *set_dir, const HoloVolumeInput *inputs,
                       size_t input_count, const HoloVolumePlanOptions *options,
                       HoloVolumeCommitResult *result, char *error,
                       size_t error_len);

/* Test-only fault injection for the transaction tests. Sticky until reset. */
void holo_volume_set_fault(int fault);

/* ------------------------------------------------------------------------- */
/* C. availability and read (B06)                                            */
/* ------------------------------------------------------------------------- */

/*
 * Classifies the set: "ok", "empty", "offline", "corrupt", "untrusted" or
 * "incomplete" (index coverage cannot be established). Returns a malloc'd
 * JSON status document. Return code: OK for ok/empty/offline, ECORRUPT for
 * corrupt, EUNTRUSTED for untrusted, EINCOMPLETE only from search; a missing
 * catalog is ENOTFOUND.
 */
int holo_volume_status(const char *set_dir, char **json, char *error,
                       size_t error_len);

/*
 * Reads one logical object (by content id, or by any of its names) into a
 * malloc'd buffer, verifying the content SHA-256. A segment in an offline
 * volume is HOLO_VOLUME_EOFFLINE; a corrupt block or digest mismatch is
 * HOLO_VOLUME_ECORRUPT; an unknown reference is ENOTFOUND. Errors are never
 * reported as an empty file.
 */
int holo_volume_read(const char *set_dir, const char *object_ref,
                     uint8_t **data, size_t *out_len, char *error,
                     size_t error_len);

/*
 * Operation-dependency availability: the object itself and its transitive
 * dependency closure must live only in available volumes. Returns 0 when the
 * operation can proceed, EOFFLINE when a needed volume is offline (the error
 * names it), ECORRUPT / EUNTRUSTED accordingly. The JSON report (optional)
 * lists missing_volumes and the number of checked objects.
 */
int holo_volume_check_available(const char *set_dir, const char *object_ref,
                                char **json, char *error, size_t error_len);

/*
 * Substring search over text objects (kind == "text"). Uses the pinned index
 * when present; otherwise rescans the available text volumes. Returns a
 * malloc'd JSON document with status, complete, hits, scanned and coverage
 * details. If some text objects cannot be covered (missing index and an
 * offline text volume), the return code is EINCOMPLETE and complete=false;
 * hits found in available objects are still reported. A corrupt/untrusted
 * index or catalog is an error, never an empty success.
 */
int holo_volume_search(const char *set_dir, const char *needle, char **json,
                       char *error, size_t error_len);

/*
 * Verifies the set. deep=0 validates the catalog, manifest pins, part file
 * digests and index pin; deep=1 also verifies every block (decode + plaintext
 * hash) and every object content hash across its segments. Returns a malloc'd
 * JSON summary; non-zero on any failure (ENOTFOUND/EOFFLINE/ECORRUPT/
 * EUNTRUSTED) and the error text names the first failing item.
 */
int holo_volume_verify(const char *set_dir, int deep, char **json, char *error,
                       size_t error_len);

/* ---- logical reader used by the core host read_at/file_size adapter ------ */

typedef struct HoloVolumeReader HoloVolumeReader;

typedef struct HoloVolumeReaderStats {
    unsigned long long decompressed_blocks; /* cache misses / decompressions */
    unsigned long long cache_hits;
    unsigned long long segments_touched;
    unsigned long long bytes_copied;
    size_t budget_bytes;
    size_t max_blocks;
    size_t resident_bytes;
    size_t peak_resident_bytes; /* high-water mark of cached plaintext */
    size_t peak_working_bytes;  /* resident + one transient decoded block */
    size_t cached_blocks;
} HoloVolumeReaderStats;

/*
 * Opens a set for logical reads. Validates the catalog and manifests (a
 * missing volume is tolerated as offline; a corrupt/untrusted one fails).
 * The reader caches at most `max_blocks` decoded blocks (default 4) and at
 * most `budget_bytes` decoded plaintext (default 2 MiB); it never holds a
 * whole volume. Eviction is LRU. `holo_volume_reader_set_budget` must be
 * called before the first read.
 */
int holo_volume_reader_open(const char *set_dir, HoloVolumeReader **out,
                            char *error, size_t error_len);
void holo_volume_reader_close(HoloVolumeReader *reader);
int holo_volume_reader_set_budget(HoloVolumeReader *reader, size_t budget_bytes,
                                  size_t max_blocks);
int holo_volume_reader_file_size(HoloVolumeReader *reader, const char *name,
                                 uint64_t *size, char *error, size_t error_len);
int holo_volume_reader_read_at(HoloVolumeReader *reader, const char *name,
                               uint64_t offset, size_t len, uint8_t **data,
                               size_t *out_len, char *error, size_t error_len);
int holo_volume_reader_stats(const HoloVolumeReader *reader,
                             HoloVolumeReaderStats *stats);

/* ------------------------------------------------------------------------- */
/* D. explicit repack and reclaim (B07)                                      */
/* ------------------------------------------------------------------------- */

/*
 * Rewrites every active object of a fully available set into a new generation
 * of volumes (capacity/block/strategy/codec may change), verifies them, and
 * atomically switches the catalog. Old volumes are kept in the catalog's
 * `retired` list (still readable, not referenced by active objects) until
 * holo_volume_reclaim. A missing/offline volume or a corrupt set is refused
 * before the old catalog is touched; a space estimate above
 * options->space_budget is refused with ENOSPACE before writing anything.
 * `kill_at` can interrupt the write at named stages for crash-recovery tests:
 * "lock", "after-volume-1", "after-volumes", "before-swap", "after-swap".
 */
int holo_volume_repack(const char *set_dir,
                       const HoloVolumePlanOptions *options,
                       HoloVolumeCommitResult *result, char *error,
                       size_t error_len);

/*
 * Explicitly reclaims retired generations: removes retired volume files and
 * unreferenced staging files under volumes/, drops the retired entries from
 * the catalog (atomically replaced), and removes index snapshots not
 * referenced by the active catalog. Never touches active volumes. Reports
 * removed volumes/files/bytes as JSON.
 */
int holo_volume_reclaim(const char *set_dir, HoloVolumeReclaimResult *result,
                        char **json, char *error, size_t error_len);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_VOLUME_H */
