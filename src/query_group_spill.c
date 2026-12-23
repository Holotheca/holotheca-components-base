/* SPDX-License-Identifier: Apache-2.0 */
/* Partitioned input spill and replay for GROUP BY.
 *
 * The executor writes opaque evaluated row records to one explicit temp file.
 * On replay, records are partitioned by a mixed hash of the grouping key so
 * that all records of a group reach the same partition.  If one partition still
 * exceeds the hash-state budget, that partition is hash-split again and
 * replayed by the caller.  No implicit temporary location is used. */
#include "query_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
#define HQ_GRP_GETPID _getpid
#define HQ_GRP_SEP '\\'
#else
#include <unistd.h>
#define HQ_GRP_GETPID getpid
#define HQ_GRP_SEP '/'
#endif

#define HQ_GRP_MAX_FANOUT 64u
#define HQ_GRP_MAX_DEPTH 12u
#define HQ_GRP_MAX_RECORD ((uint64_t)2u * 1024u * 1024u * 1024u)

struct HqGroupSpool {
    char *temp_dir;
    char *root_path;
    FILE *root;
    char **files;
    size_t file_count, file_cap;
    uint64_t total_bytes;
    uint64_t total_records;
    size_t memory_limit;
    unsigned long seq;
    int replayed;
};

static int grp_put_u64(FILE *f, uint64_t v) {
    unsigned char b[8];
    for (int i = 0; i < 8; i++) b[i] = (unsigned char)(v >> (8 * i));
    return fwrite(b, 1, 8, f) == 8;
}

static uint64_t grp_get_u64(const unsigned char *b) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | b[i];
    return v;
}

/* 1 complete, 0 clean EOF before any byte, -1 partial/IO error */
static int grp_read_exact(FILE *f, void *buf, size_t n) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < n) {
        size_t r = fread(p + got, 1, n - got, f);
        if (r == 0) {
            if (ferror(f)) return -1;
            if (got == 0) return 0;
            return -1;
        }
        got += r;
    }
    return 1;
}

static char *grp_new_path(HqGroupSpool *s) {
    size_t n = strlen(s->temp_dir) + 96;
    char *path = (char *)malloc(n);
    if (path == NULL) return NULL;
    snprintf(path, n, "%s%chologrp-%lu-%lx-%lu.tmp", s->temp_dir,
             HQ_GRP_SEP, (unsigned long)HQ_GRP_GETPID(),
             (unsigned long)((unsigned long)(uintptr_t)s & 0xffffUL), s->seq++);
    return path;
}

static int grp_track(HqGroupSpool *s, const char *path, char *error,
                     size_t error_len) {
    if (s->file_count == s->file_cap) {
        size_t next = s->file_cap ? s->file_cap * 2 : 16;
        char **grown = (char **)realloc(s->files, next * sizeof(char *));
        if (grown == NULL) {
            snprintf(error, error_len, "out of memory tracking GROUP BY spill files");
            return -1;
        }
        s->files = grown;
        s->file_cap = next;
    }
    char *copy = (char *)malloc(strlen(path) + 1);
    if (copy == NULL) {
        snprintf(error, error_len, "out of memory tracking GROUP BY spill files");
        return -1;
    }
    strcpy(copy, path);
    s->files[s->file_count++] = copy;
    return 0;
}

static int grp_write_record(FILE *f, uint64_t hash,
                            const unsigned char *record, size_t len) {
    if ((uint64_t)len > HQ_GRP_MAX_RECORD) return 0;
    return grp_put_u64(f, (uint64_t)len) && grp_put_u64(f, hash) &&
           (len == 0 || fwrite(record, 1, len, f) == len);
}

/* Returns 1 with an owned record, 0 at clean EOF, -1 on truncation/I/O/OOM. */
static int grp_read_record(FILE *f, uint64_t *hash_out,
                           unsigned char **record_out, size_t *len_out) {
    unsigned char head[16];
    *record_out = NULL;
    *len_out = 0;
    int rc = grp_read_exact(f, head, sizeof(head));
    if (rc == 0) return 0;
    if (rc < 0) return -1;
    uint64_t len = grp_get_u64(head);
    uint64_t hash = grp_get_u64(head + 8);
    if (len > HQ_GRP_MAX_RECORD) return -1;
    unsigned char *record = (unsigned char *)malloc(len == 0 ? 1 : (size_t)len);
    if (record == NULL) return -1;
    if (len > 0 && grp_read_exact(f, record, (size_t)len) != 1) {
        free(record);
        return -1;
    }
    *hash_out = hash;
    *record_out = record;
    *len_out = (size_t)len;
    return 1;
}

static uint64_t grp_mix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static unsigned grp_partition_index(uint64_t hash, unsigned depth,
                                    unsigned fanout) {
    uint64_t h = grp_mix64(hash ^ (0x9e3779b97f4a7c15ULL * (uint64_t)(depth + 1)));
    return (unsigned)((h >> 32) & (uint64_t)(fanout - 1));
}

/* Split one spool file into `fanout` hash-selected files.  Returns 0 on
 * success, -1 on error (all partial outputs are tracked for cleanup). */
static int grp_partition_file(HqGroupSpool *s, const char *src_path,
                              unsigned depth, unsigned fanout,
                              char ***paths_out, uint64_t **sizes_out,
                              char *error, size_t error_len) {
    FILE *in = fopen(src_path, "rb");
    if (in == NULL) {
        snprintf(error, error_len, "cannot reopen temporary GROUP BY spill file: %s",
                 src_path);
        return -1;
    }
    char **paths = (char **)calloc(fanout, sizeof(char *));
    uint64_t *sizes = (uint64_t *)calloc(fanout, sizeof(uint64_t));
    FILE **outs = (FILE **)calloc(fanout, sizeof(FILE *));
    int ok = 1;
    if (paths == NULL || sizes == NULL || outs == NULL) {
        snprintf(error, error_len, "out of memory partitioning GROUP BY spill input");
        ok = 0;
    }
    for (unsigned i = 0; ok && i < fanout; i++) {
        paths[i] = grp_new_path(s);
        if (paths[i] == NULL || grp_track(s, paths[i], error, error_len) != 0) {
            if (paths[i] == NULL)
                snprintf(error, error_len, "out of memory naming GROUP BY spill file");
            ok = 0;
            break;
        }
        outs[i] = fopen(paths[i], "wb");
        if (outs[i] == NULL) {
            snprintf(error, error_len,
                     "cannot create temporary GROUP BY spill file in --temp-dir: %s",
                     paths[i]);
            ok = 0;
        }
    }
    while (ok) {
        uint64_t hash = 0;
        unsigned char *record = NULL;
        size_t len = 0;
        int rc = grp_read_record(in, &hash, &record, &len);
        if (rc == 0) break;
        if (rc < 0) {
            snprintf(error, error_len,
                     "corrupt or truncated temporary GROUP BY spill file");
            ok = 0;
            break;
        }
        unsigned part = grp_partition_index(hash, depth, fanout);
        if (!grp_write_record(outs[part], hash, record, len)) {
            snprintf(error, error_len,
                     "cannot write temporary GROUP BY spill file (disk full or I/O error)");
            ok = 0;
        } else {
            sizes[part] += (uint64_t)len + 16;
        }
        free(record);
    }
    if (fclose(in) != 0 && ok) {
        snprintf(error, error_len, "cannot close temporary GROUP BY spill input");
        ok = 0;
    }
    for (unsigned i = 0; i < fanout; i++) {
        if (outs[i] != NULL) {
            if (fflush(outs[i]) != 0 && ok) {
                snprintf(error, error_len,
                         "cannot flush temporary GROUP BY spill file (disk full or I/O error)");
                ok = 0;
            }
            if (fclose(outs[i]) != 0 && ok) {
                snprintf(error, error_len,
                         "cannot close temporary GROUP BY spill file");
                ok = 0;
            }
        }
    }
    free(outs);
    if (!ok) {
        for (unsigned i = 0; i < fanout; i++) {
            if (paths != NULL && paths[i] != NULL) { remove(paths[i]); free(paths[i]); }
        }
        free(paths);
        free(sizes);
        return -1;
    }
    /* Drop empty partitions immediately. */
    for (unsigned i = 0; i < fanout; i++) {
        if (sizes[i] == 0) {
            remove(paths[i]);
            free(paths[i]);
            paths[i] = NULL;
        }
    }
    *paths_out = paths;
    *sizes_out = sizes;
    return 0;
}

static void grp_free_children(char **paths, uint64_t *sizes, unsigned fanout) {
    if (paths != NULL) {
        for (unsigned i = 0; i < fanout; i++) free(paths[i]);
        free(paths);
    }
    free(sizes);
}

static int grp_process_file(HqGroupSpool *s, const char *path, unsigned depth,
                            unsigned fanout,
                            const HqGroupSpoolCallbacks *callbacks,
                            char *error, size_t error_len) {
    int rc = callbacks->begin_partition(callbacks->ctx, error, error_len);
    if (rc != 0) return -1;
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        snprintf(error, error_len,
                 "cannot reopen temporary GROUP BY spill file: %s", path);
        return -1;
    }
    int split = 0;
    while (!split) {
        uint64_t hash = 0;
        unsigned char *record = NULL;
        size_t len = 0;
        int r = grp_read_record(f, &hash, &record, &len);
        if (r == 0) break;
        if (r < 0) {
            snprintf(error, error_len,
                     "corrupt or truncated temporary GROUP BY spill file");
            fclose(f);
            return -1;
        }
        int cr = callbacks->record(callbacks->ctx, record, len, error, error_len);
        free(record);
        if (cr == -2) {
            split = 1;
        } else if (cr != 0) {
            fclose(f);
            return -1;
        }
    }
    if (fclose(f) != 0 && !split) {
        snprintf(error, error_len, "cannot close temporary GROUP BY spill input");
        return -1;
    }
    if (!split) {
        if (callbacks->end_partition(callbacks->ctx, error, error_len) != 0)
            return -1;
        remove(path);
        return 0;
    }
    if (depth >= HQ_GRP_MAX_DEPTH) {
        snprintf(error, error_len,
                 "GROUP BY partition still exceeds --hash-memory-limit (%lu bytes) "
                 "after %u hash splits; the budget is too small for a group or too "
                 "many rows share one key - raise the limit",
                 (unsigned long)s->memory_limit, HQ_GRP_MAX_DEPTH);
        return -1;
    }
    char **children = NULL;
    uint64_t *sizes = NULL;
    if (grp_partition_file(s, path, depth, fanout, &children, &sizes,
                           error, error_len) != 0)
        return -1;
    remove(path);
    for (unsigned i = 0; i < fanout; i++) {
        if (children[i] != NULL) {
            if (grp_process_file(s, children[i], depth + 1, fanout, callbacks,
                                 error, error_len) != 0) {
                grp_free_children(children, sizes, fanout);
                return -1;
            }
        }
    }
    grp_free_children(children, sizes, fanout);
    return 0;
}

int hq_group_spool_new(HqGroupSpool **out, const char *temp_dir,
                       size_t memory_limit, char *error, size_t error_len) {
    if (out == NULL || temp_dir == NULL || temp_dir[0] == '\0') {
        snprintf(error, error_len, "GROUP BY spill requires an explicit --temp-dir");
        return -1;
    }
    *out = NULL;
    HqGroupSpool *s = (HqGroupSpool *)calloc(1, sizeof(HqGroupSpool));
    if (s == NULL) {
        snprintf(error, error_len, "out of memory creating GROUP BY spill state");
        return -1;
    }
    s->temp_dir = (char *)malloc(strlen(temp_dir) + 1);
    if (s->temp_dir == NULL) {
        free(s);
        snprintf(error, error_len, "out of memory copying temp directory");
        return -1;
    }
    strcpy(s->temp_dir, temp_dir);
    s->memory_limit = memory_limit ? memory_limit : 256ULL * 1024 * 1024;
    s->root_path = grp_new_path(s);
    if (s->root_path == NULL) {
        hq_group_spool_free(s);
        snprintf(error, error_len, "out of memory naming GROUP BY spill file");
        return -1;
    }
    s->root = fopen(s->root_path, "wb");
    if (s->root == NULL) {
        snprintf(error, error_len,
                 "cannot create temporary GROUP BY spill file in --temp-dir: %s",
                 s->root_path);
        hq_group_spool_free(s);
        return -1;
    }
    *out = s;
    return 0;
}

int hq_group_spool_push(HqGroupSpool *s, uint64_t hash,
                        const unsigned char *record, size_t len,
                        char *error, size_t error_len) {
    if (s == NULL || s->root == NULL || s->replayed ||
        (len > 0 && record == NULL)) {
        snprintf(error, error_len, "invalid GROUP BY spill push");
        return -1;
    }
    if ((uint64_t)len > HQ_GRP_MAX_RECORD ||
        !grp_write_record(s->root, hash, record, len)) {
        snprintf(error, error_len,
                 "cannot write temporary GROUP BY spill file (disk full or record too large)");
        return -1;
    }
    s->total_bytes += (uint64_t)len + 16;
    s->total_records++;
    return 0;
}

int hq_group_spool_replay(HqGroupSpool *s,
                          const HqGroupSpoolCallbacks *callbacks,
                          char *error, size_t error_len) {
    if (s == NULL || callbacks == NULL || callbacks->begin_partition == NULL ||
        callbacks->record == NULL || callbacks->end_partition == NULL) {
        snprintf(error, error_len, "invalid GROUP BY spill replay");
        return -1;
    }
    if (s->replayed) {
        snprintf(error, error_len, "GROUP BY spill was already replayed");
        return -1;
    }
    s->replayed = 1;
    if (s->root != NULL) {
        int flush_bad = fflush(s->root) != 0;
        int close_bad = fclose(s->root) != 0;
        s->root = NULL;
        if (flush_bad || close_bad) {
            snprintf(error, error_len,
                     "cannot flush temporary GROUP BY spill file (disk full or I/O error)");
            return -1;
        }
        s->root = NULL;
    }
    if (s->total_records == 0) return 0;
    unsigned fanout = 8;
    uint64_t soft_budget = (uint64_t)(s->memory_limit / 2);
    if (soft_budget < 1) soft_budget = 1;
    while (fanout < HQ_GRP_MAX_FANOUT &&
           s->total_bytes / (uint64_t)fanout > soft_budget)
        fanout *= 2;
    char **children = NULL;
    uint64_t *sizes = NULL;
    if (grp_partition_file(s, s->root_path, 0, fanout, &children, &sizes,
                           error, error_len) != 0)
        return -1;
    remove(s->root_path);
    for (unsigned i = 0; i < fanout; i++) {
        if (children[i] != NULL) {
            if (grp_process_file(s, children[i], 1, fanout, callbacks,
                                 error, error_len) != 0) {
                grp_free_children(children, sizes, fanout);
                return -1;
            }
        }
    }
    grp_free_children(children, sizes, fanout);
    return 0;
}

void hq_group_spool_free(HqGroupSpool *s) {
    if (s == NULL) return;
    if (s->root != NULL) fclose(s->root);
    for (size_t i = 0; i < s->file_count; i++) {
        if (s->files[i] != NULL) remove(s->files[i]);
    }
    if (s->root_path != NULL) remove(s->root_path);
    for (size_t i = 0; i < s->file_count; i++) free(s->files[i]);
    free(s->files);
    free(s->root_path);
    free(s->temp_dir);
    free(s);
}
