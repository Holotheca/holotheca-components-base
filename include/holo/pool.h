#ifndef HOLO_POOL_H
#define HOLO_POOL_H

/*
 * holo-pool: local cross-repository content pool, durable reference registry
 * and explicit, uncertain => zero-deletion reclaim. Protocol:
 * holotheca-spec/docs/shared-pool-v1.md; decisions: ADR-0020.
 *
 * The pool stores bytes by SHA-256 only (one copy per digest). Object identity,
 * permissions and history stay in the owning repository's commit trees; there
 * is no anonymous read entry. A pool blob is deleted only by
 * holo_pool_reclaim(confirm=1) after the common lock is taken and the full
 * reference closure over every member repository was recomputed and deep
 * verified. Single-repository GC never deletes pool bytes.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Uses the same numeric result codes as holo/history.h. */
#define HOLO_POOL_OK 0
#define HOLO_POOL_NOT_FOUND 12
#define HOLO_POOL_INVALID 13
#define HOLO_POOL_OFFLINE 14
#define HOLO_POOL_CORRUPT 15
#define HOLO_POOL_UNCERTAIN 16
#define HOLO_POOL_INCOMPLETE 17
#define HOLO_POOL_LOCKED 18
#define HOLO_POOL_CONFLICT 22

int holo_pool_init(const char *pool, char **out_json, char *error,
                   size_t error_len);
int holo_pool_status_json(const char *pool, char **out_json, char *error,
                          size_t error_len);

/*
 * Preview (confirm == 0) is read-only, lock-free and not an authorization.
 * Execute (confirm != 0) takes the pool lock, every member repository lock,
 * recomputes the closure, deep-verifies, and deletes only confirmed orphan
 * blobs. `pause_ms` (> 0) is a test hook: sleep while holding the common lock
 * after it was acquired and before scanning (concurrent-registration test).
 * Any uncertainty returns OFFLINE / CORRUPT / UNCERTAIN / LOCKED with zero
 * physical deletions.
 */
int holo_pool_reclaim(const char *pool, int confirm, int pause_ms,
                      char **out_json, char *error, size_t error_len);

/* CLI dispatcher for `holotheca pool ...` (argv[1] == "pool"). */
int holo_pool_main(int argc, char **argv);

/* ---- helpers shared with history.c (the caller holds the pool lock) --- */

/* Takes <pool>/LOCK (O_EXCL); returns 0 or HOLO_POOL_LOCKED. */
int holo_pool_lock_acquire(const char *pool, int timeout_ms, char *error,
                           size_t error_len);
void holo_pool_lock_release(const char *pool);

/*
 * Registers `repo` as a pool member (idempotent) and makes `sha`/bytes durable
 * in the pool; an existing blob is reused after size+digest verification.
 * Assumes the caller holds both the pool lock and the repo lock. Durable pool
 * bytes/index/members are written before returning; the repo reference
 * registration is the caller's next step (and happens before commit publish).
 */
int holo_pool_register_blob(const char *pool, const char *repo_id,
                            const char *repo_path, const char *sha,
                            const unsigned char *data, size_t len,
                            char *error, size_t error_len);

/* Reads and verifies <pool>/blobs/<sha>; malloc'ed in *out (holo_pool_free). */
int holo_pool_read_blob(const char *pool, const char *sha, unsigned char **out,
                        size_t *len, char *error, size_t error_len);

int holo_pool_lock_held(const char *pool);

void holo_pool_free(void *pointer);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_POOL_H */
