#ifndef HOLO_HISTORY_H
#define HOLO_HISTORY_H

/*
 * holo-history: single-repository immutable commits with three retention modes
 * (full / light / none), fixed reader views, restore, rollback and safe trim.
 * Protocol: holotheca-spec/docs/history-v1.md; decisions: ADR-0019.
 *
 * A history repository lives in <root>/.holorepo/ and is independent from the
 * ADR-0018 managed snapshot store (<root>/.holosnap/) and from WP02 volume
 * sets. It reuses their safety semantics: writer lock, per-handle reader
 * leases, CURRENT/FALLBACK, explicit retention, deep verification and
 * "uncertain => zero physical deletion".
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Internal result codes; the CLI exit code is 10 + code (usage is 2). */
#define HOLO_HIST_OK 0
#define HOLO_HIST_NOT_FOUND 12
#define HOLO_HIST_INVALID 13
#define HOLO_HIST_OFFLINE 14
#define HOLO_HIST_CORRUPT 15
#define HOLO_HIST_UNCERTAIN 16
#define HOLO_HIST_INCOMPLETE 17
#define HOLO_HIST_LOCKED 18
#define HOLO_HIST_NOSPACE 19
#define HOLO_HIST_CONFLICT 22
#define HOLO_HIST_TRIMMED 23
#define HOLO_HIST_UNAVAILABLE 24

/* Modes. */
#define HOLO_HISTORY_FULL 0
#define HOLO_HISTORY_LIGHT 1
#define HOLO_HISTORY_NONE 2

/* Fixed reader view: pins one commit and holds a per-handle lease. */
typedef struct HoloHistoryReader HoloHistoryReader;

/*
 * Opens a reader. `commit` == NULL pins CURRENT. The commit is resolved,
 * validated and leased under the repository write lock; after open the reader
 * keeps reading that commit even if CURRENT moves or the mode becomes none.
 * Returns HOLO_HIST_NOT_FOUND for a hidden/absent commit, HOLO_HIST_LOCKED
 * when the writer lock cannot be taken, HOLO_HIST_CORRUPT on bad state.
 */
int holo_history_reader_open(const char *root, const char *commit,
                             HoloHistoryReader **out, char *error,
                             size_t error_len);
void holo_history_reader_close(HoloHistoryReader *reader);

/* Pinned commit id ("c-0003"), owned by the reader. */
const char *holo_history_reader_commit(const HoloHistoryReader *reader);

/*
 * Reads one object of the pinned commit. On success returns 0 and a malloc'ed
 * buffer in *data/*len (free with holo_history_free). Errors:
 * NOT_FOUND (path not in tree), TRIMMED (permanently trimmed by policy),
 * OFFLINE (volume/pool/object missing), CORRUPT (digest/size mismatch or bad
 * manifest), LOCKED (could not lease at open).
 */
int holo_history_reader_read(HoloHistoryReader *reader, const char *path,
                             unsigned char **data, size_t *len, char *error,
                             size_t error_len);

/* ---- high-level operations (also used by the CLI dispatcher) ---------- */

int holo_history_init(const char *root, const char *mode, int light_keep,
                      int light_partial, const char *repo_id,
                      char **out_json, char *error, size_t error_len);

/* Builds one commit from every regular file under source_dir. `share_csv` is
 * a comma-separated list of source-relative paths stored in the shared pool
 * (requires `pool`). With `kill_at` == "after_pool_ref" the process exits(86)
 * after the pool blob + durable reference registration and before publishing
 * the commit (interrupted-registration test hook). */
int holo_history_commit(const char *root, const char *source_dir,
                        const char *message, const char *pool,
                        const char *share_csv, const char *kill_at,
                        char **out_json, char *error, size_t error_len);

int holo_history_log_json(const char *root, char **out_json, char *error,
                          size_t error_len);
int holo_history_show_json(const char *root, const char *commit,
                           char **out_json, char *error, size_t error_len);
int holo_history_status_json(const char *root, char **out_json, char *error,
                             size_t error_len);
int holo_history_verify(const char *root, const char *commit, int deep,
                        char **out_json, char *error, size_t error_len);
int holo_history_rollback(const char *root, const char *commit,
                          char **out_json, char *error, size_t error_len);
int holo_history_restore(const char *root, const char *commit,
                         char **out_json, char *error, size_t error_len);
int holo_history_retain(const char *root, const char *commit, int retain,
                        char **out_json, char *error, size_t error_len);

/*
 * Preview (confirm == 0, read-only, never mutates) or apply (confirm != 0,
 * locks and re-evaluates under the lock) a retention policy. `mode` may be
 * NULL to keep the current mode; light_keep/light_partial < 0 keep the current
 * values. For none, old commit records become hidden at the STATE switch and
 * old bytes are deleted only when not protected by readers/FALLBACK/retain.
 */
int holo_history_policy(const char *root, const char *mode, int light_keep,
                        int light_partial, int confirm, char **out_json,
                        char *error, size_t error_len);

/* Physical cleanup under the current mode: preview (confirm == 0) or execute.
 * Never touches shared-pool bytes. */
int holo_history_gc(const char *root, int confirm, char **out_json,
                    char *error, size_t error_len);

/* Reader demo: pin a commit, print JSON, hold the lease for `seconds`, then
 * optionally read `read_path` (after the sleep) and print its bytes length /
 * sha256 to prove the fixed view survived a concurrent mode switch. */
int holo_history_hold(const char *root, const char *commit, int seconds,
                      const char *read_path, char **out_json, char *error,
                      size_t error_len);

/* CLI dispatcher for `holotheca history ...` (argv[1] == "history"). */
int holo_history_main(int argc, char **argv);

/* Used by holo/pool.h reclaim under the common lock: scans one member repo
 * for all pool references (durable registry + every existing commit manifest),
 * validates the repo (deep when `deep` != 0) and reports reader leases.
 * Returns 0 or OFFLINE/CORRUPT/UNCERTAIN; *closure_csv is malloc'ed (comma
 * separated SHA-256 digests, free with holo_history_free). */
int holo_history_pool_scan(const char *root, const char *pool, int deep,
                           char **closure_csv, int *reader_count,
                           char *error, size_t error_len);

void holo_history_free(void *pointer);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_HISTORY_H */
