#ifndef HOLO_RELEASE_H
#define HOLO_RELEASE_H

/*
 * holo-release: WP04 / D19 current-snapshot release export.
 *
 * Reads a history repository (full / light / none retention; see
 * docs/history-v1.md), pins its visible CURRENT commit through a history
 * reader lease, and writes the pinned tree as a brand-new, self-contained
 * WP02 volume set plus a release manifest (`release.json`).
 *
 *   release.json          holo.release.v1 manifest (name, version, edition,
 *                         source pin, snapshot digest, volume pins, entries)
 *   volume-set.json       fresh holo-volume catalog
 *   volumes/vol-*.json    fresh holoset v2 volume manifests
 *   volumes/vol-*.part-*.chunk  fresh HOLOCHN1 v2 chunks (only pinned bytes)
 *   index/text-index.g*.json    fresh text index snapshot pinned by the catalog
 *
 * Editions:
 *   HOLO_RELEASE_STANDALONE  copy every pinned entry (repo volumes + shared
 *                            pool blobs read through the history reader).
 *                            Any missing entry => EINCOMPLETE, nothing written.
 *   HOLO_RELEASE_REFERENCE   copy only repository-local entries; shared-pool
 *                            entries become explicit external references.
 *                            Missing local entries are listed and the release
 *                            never claims complete/standalone.
 *
 * Failures never overwrite an existing destination: the release is staged in
 * a sibling directory, deep-verified with holo_release_verify(), and the
 * directory is renamed into place only after self-verification succeeds.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Result codes follow docs/volume-set-v1.md section 9 (CLI exit = 10 + code). */
#define HOLO_RELEASE_OK 0
#define HOLO_RELEASE_EINVAL 1
#define HOLO_RELEASE_ENOTFOUND 2
#define HOLO_RELEASE_EFORMAT 3
#define HOLO_RELEASE_EOFFLINE 4
#define HOLO_RELEASE_ECORRUPT 5
#define HOLO_RELEASE_EUNTRUSTED 6
#define HOLO_RELEASE_EINCOMPLETE 7
#define HOLO_RELEASE_ELOCKED 8
#define HOLO_RELEASE_ENOSPACE 9
#define HOLO_RELEASE_EOVERSIZE 10
#define HOLO_RELEASE_ECONFLICT 11
#define HOLO_RELEASE_EREADONLY 12
#define HOLO_RELEASE_EEXISTS 13
#define HOLO_RELEASE_EIO 14

#define HOLO_RELEASE_EDITION_STANDALONE 0
#define HOLO_RELEASE_EDITION_REFERENCE 1

/* Required warning carried by every release manifest (D19: user files may
 * embed their own history which a repository export cannot remove). */
#define HOLO_RELEASE_WARNING_EMBEDDED \
    "user files may embed their own history; repository export cannot remove it"

typedef struct HoloReleaseOptions {
    const char *name;        /* release name, [A-Za-z0-9][A-Za-z0-9._-]{0,127} */
    const char *version;     /* release version, same token rules */
    int edition;             /* HOLO_RELEASE_EDITION_* (explicit) */
    int strategy;            /* HOLO_VOLUME_STRATEGY_*; 0 -> purpose */
    size_t capacity;         /* 0 -> component default */
    size_t block_limit;      /* 0 -> component default */
    int codec;               /* 0 stored (default), 1 zstd */
    size_t space_budget;     /* 0 = no budget */
    int pause_ms;            /* test hook: sleep after pinning the snapshot */
    const char *ready_file;  /* test hook: marker written after pinning */
} HoloReleaseOptions;

/*
 * Read-only export preview. Pins CURRENT through a reader lease, computes the
 * canonical snapshot digest (path \t blob \t size \t kind, sorted by path),
 * lists per-entry state (included / external / missing), bytes, missing
 * items and retained capabilities. Never writes to the source repository
 * (apart from the transient reader lease removed before returning).
 */
int holo_release_plan(const char *repo_root, int edition, char **json,
                      char *error, size_t error_len);

/*
 * Export the pinned CURRENT snapshot into a NEW directory `dest_dir`.
 * `options` may be NULL? No: name, version and edition are required (explicit
 * edition). All validation and writing happens in a sibling staging
 * directory; the destination is published by one directory rename only after
 * a deep self-verification. An existing destination is never modified
 * (EEXISTS). A source repository is never trimmed or re-policied.
 *
 * On success *json (if non-NULL) receives a holo.release.export.v1 document.
 */
int holo_release_export(const char *repo_root, const char *dest_dir,
                        const HoloReleaseOptions *options, char **json,
                        char *error, size_t error_len);

/*
 * Verify a release directory without any source repository, pool or cache.
 * Checks release.json, snapshot digest, catalog pin, volume/manifest/part
 * pins, deep volume verify (when deep), entry/content correspondence, and a
 * strict physical allowlist (no extra files, stale index snapshots, locks or
 * staging residue). A valid reference release reports complete=false when it
 * carries external/missing entries; standalone releases must be complete.
 */
int holo_release_verify(const char *release_dir, int deep, char **json,
                        char *error, size_t error_len);

/*
 * Release read: reads an included object by path or content id. An external
 * or missing reference is refused with EOFFLINE and an explicit message
 * naming its pin (never silently empty).
 */
int holo_release_read(const char *release_dir, const char *object_ref,
                      uint8_t **data, size_t *out_len, char *error,
                      size_t error_len);

/*
 * Release search over included text objects. Always reports completeness
 * relative to the whole pinned snapshot: external/missing text entries make
 * `complete=false` / `status="incomplete"` and return EINCOMPLETE (17) while
 * still returning hits from included local text.
 */
int holo_release_search(const char *release_dir, const char *needle,
                        char **json, char *error, size_t error_len);

/* CLI dispatcher for `holotheca release ...` (argv[1] == "release"). */
int holo_release_main(int argc, char **argv);

void holo_release_free(void *pointer);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_RELEASE_H */
