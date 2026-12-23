/* SPDX-License-Identifier: Apache-2.0 */
/* Partitioned row-index spill for a two-table hash JOIN.
 *
 * Only (mixed hash, row index) pairs are written; original table rows stay in
 * their read-only source.  The build side is first collected in one spool; on
 * budget overflow it is partitioned at depth 0, probe row indices are routed
 * into matching partition files, and a pair that still does not fit is split
 * again at a deeper mixed-hash level.  All files live below an explicit
 * temp_dir and are tracked for cleanup on success or error. */
#include "query_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
#define HQ_JS_GETPID _getpid
#define HQ_JS_SEP '\\'
#else
#include <unistd.h>
#define HQ_JS_GETPID getpid
#define HQ_JS_SEP '/'
#endif

#define HQ_JS_FANOUT 16u

struct HqJoinSpillReader {
    FILE *f;
};

struct HqJoinSpill {
    char *temp_dir;
    char *root_path;
    FILE *root;
    char **files;
    size_t file_count, file_cap;
    char **build_paths;
    char **probe_paths;
    FILE **probe_out;
    uint64_t *build_sizes;
    uint64_t *probe_sizes;
    size_t fanout;
    unsigned long seq;
    int probe_started;
    int probe_finished;
};

static int js_put_u64(FILE *f, uint64_t v) {
    unsigned char b[8];
    for (int i = 0; i < 8; i++) b[i] = (unsigned char)(v >> (8 * i));
    return fwrite(b, 1, 8, f) == 8;
}

static uint64_t js_get_u64(const unsigned char *b) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | b[i];
    return v;
}

static int js_read_exact(FILE *f, void *buf, size_t n) {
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

static int js_write_pair(FILE *f, uint64_t hash, uint64_t row_index) {
    return js_put_u64(f, hash) && js_put_u64(f, row_index);
}

/* 1 pair, 0 clean EOF, -1 error/truncation */
static int js_read_pair(FILE *f, uint64_t *hash, uint64_t *row_index) {
    unsigned char b[16];
    int rc = js_read_exact(f, b, sizeof(b));
    if (rc == 0) return 0;
    if (rc < 0) return -1;
    *hash = js_get_u64(b);
    *row_index = js_get_u64(b + 8);
    return 1;
}

static uint64_t js_mix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static unsigned js_partition_index(uint64_t hash, unsigned depth,
                                   unsigned fanout) {
    uint64_t h = js_mix64(hash ^ (0x9e3779b97f4a7c15ULL * (uint64_t)(depth + 1)));
    return (unsigned)((h >> 32) & (uint64_t)(fanout - 1));
}

static char *js_new_path(HqJoinSpill *s) {
    size_t n = strlen(s->temp_dir) + 96;
    char *path = (char *)malloc(n);
    if (path == NULL) return NULL;
    snprintf(path, n, "%s%cholsonj-%lu-%lx-%lu.tmp", s->temp_dir,
             HQ_JS_SEP, (unsigned long)HQ_JS_GETPID(),
             (unsigned long)((unsigned long)(uintptr_t)s & 0xffffUL), s->seq++);
    return path;
}

static int js_track(HqJoinSpill *s, const char *path, char *error,
                    size_t error_len) {
    if (s->file_count == s->file_cap) {
        size_t next = s->file_cap ? s->file_cap * 2 : 32;
        char **grown = (char **)realloc(s->files, next * sizeof(char *));
        if (grown == NULL) {
            snprintf(error, error_len, "out of memory tracking JOIN spill files");
            return -1;
        }
        s->files = grown;
        s->file_cap = next;
    }
    char *copy = (char *)malloc(strlen(path) + 1);
    if (copy == NULL) {
        snprintf(error, error_len, "out of memory tracking JOIN spill files");
        return -1;
    }
    strcpy(copy, path);
    s->files[s->file_count++] = copy;
    return 0;
}

static char *js_dup(const char *path) {
    size_t n = strlen(path) + 1;
    char *copy = (char *)malloc(n);
    if (copy != NULL) memcpy(copy, path, n);
    return copy;
}

static void js_free_path_array(char **paths, size_t n) {
    if (paths == NULL) return;
    for (size_t i = 0; i < n; i++) free(paths[i]);
    free(paths);
}

int hq_join_spill_new(HqJoinSpill **out, const char *temp_dir,
                      char *error, size_t error_len) {
    if (out == NULL || temp_dir == NULL || temp_dir[0] == '\0') {
        snprintf(error, error_len, "JOIN spill requires an explicit --temp-dir");
        return -1;
    }
    *out = NULL;
    HqJoinSpill *s = (HqJoinSpill *)calloc(1, sizeof(HqJoinSpill));
    if (s == NULL) {
        snprintf(error, error_len, "out of memory creating JOIN spill state");
        return -1;
    }
    s->temp_dir = js_dup(temp_dir);
    if (s->temp_dir == NULL) {
        free(s);
        snprintf(error, error_len, "out of memory copying temp directory");
        return -1;
    }
    s->fanout = HQ_JS_FANOUT;
    s->root_path = js_new_path(s);
    if (s->root_path == NULL) {
        hq_join_spill_free(s);
        snprintf(error, error_len, "out of memory naming JOIN spill file");
        return -1;
    }
    s->root = fopen(s->root_path, "wb");
    if (s->root == NULL) {
        snprintf(error, error_len,
                 "cannot create temporary JOIN spill file in --temp-dir: %s",
                 s->root_path);
        hq_join_spill_free(s);
        return -1;
    }
    *out = s;
    return 0;
}

int hq_join_spill_push_build(HqJoinSpill *s, uint64_t hash,
                             uint64_t row_index, char *error,
                             size_t error_len) {
    if (s == NULL || s->root == NULL || s->probe_started ||
        !js_write_pair(s->root, hash, row_index)) {
        snprintf(error, error_len,
                 "cannot write temporary JOIN build spill file (disk full or I/O error)");
        return -1;
    }
    return 0;
}

static int js_open_output(HqJoinSpill *s, FILE **out, char **path_out,
                          char *error, size_t error_len) {
    char *path = js_new_path(s);
    if (path == NULL) {
        snprintf(error, error_len, "out of memory naming JOIN spill file");
        return -1;
    }
    if (js_track(s, path, error, error_len) != 0) {
        free(path);
        return -1;
    }
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        snprintf(error, error_len,
                 "cannot create temporary JOIN spill file in --temp-dir: %s", path);
        free(path);
        return -1;
    }
    *out = f;
    *path_out = path;
    return 0;
}

static int js_close_output(FILE **f, int ok, char *error, size_t error_len) {
    if (*f == NULL) return ok;
    int local = ok;
    if (fflush(*f) != 0) local = 0;
    if (fclose(*f) != 0) local = 0;
    *f = NULL;
    if (!local && ok)
        snprintf(error, error_len,
                 "cannot write temporary JOIN spill file (disk full or I/O error)");
    return local;
}

int hq_join_spill_start_probe(HqJoinSpill *s, char *error, size_t error_len) {
    if (s == NULL || s->root == NULL || s->probe_started) {
        snprintf(error, error_len, "invalid JOIN spill probe start");
        return -1;
    }
    int flush_bad = fflush(s->root) != 0;
    int close_bad = fclose(s->root) != 0;
    s->root = NULL;
    if (flush_bad || close_bad) {
        snprintf(error, error_len,
                 "cannot flush temporary JOIN build spill file");
        return -1;
    }
    s->probe_started = 1;
    size_t n = s->fanout;
    s->build_paths = (char **)calloc(n, sizeof(char *));
    s->probe_paths = (char **)calloc(n, sizeof(char *));
    s->probe_out = (FILE **)calloc(n, sizeof(FILE *));
    s->build_sizes = (uint64_t *)calloc(n, sizeof(uint64_t));
    s->probe_sizes = (uint64_t *)calloc(n, sizeof(uint64_t));
    FILE **bout = (FILE **)calloc(n, sizeof(FILE *));
    int ok = (s->build_paths != NULL && s->probe_paths != NULL &&
              s->probe_out != NULL && s->build_sizes != NULL &&
              s->probe_sizes != NULL && bout != NULL);
    if (!ok)
        snprintf(error, error_len, "out of memory allocating JOIN spill partitions");
    FILE *in = NULL;
    if (ok) {
        in = fopen(s->root_path, "rb");
        if (in == NULL) {
            snprintf(error, error_len, "cannot reopen temporary JOIN build spill file");
            ok = 0;
        }
    }
    for (size_t i = 0; ok && i < n; i++) {
        if (js_open_output(s, &bout[i], &s->build_paths[i], error, error_len) != 0) {
            ok = 0;
            break;
        }
    }
    for (size_t i = 0; ok && i < n; i++) {
        if (js_open_output(s, &s->probe_out[i], &s->probe_paths[i],
                           error, error_len) != 0) {
            ok = 0;
            break;
        }
    }
    while (ok) {
        uint64_t hash = 0, row = 0;
        int rc = js_read_pair(in, &hash, &row);
        if (rc == 0) break;
        if (rc < 0) {
            snprintf(error, error_len,
                     "corrupt or truncated temporary JOIN build spill file");
            ok = 0;
            break;
        }
        unsigned part = js_partition_index(hash, 0, n);
        if (!js_write_pair(bout[part], hash, row)) {
            snprintf(error, error_len,
                     "cannot write temporary JOIN build spill file (disk full or I/O error)");
            ok = 0;
        } else {
            s->build_sizes[part] += 16;
        }
    }
    if (in != NULL && fclose(in) != 0 && ok) {
        snprintf(error, error_len, "cannot close temporary JOIN build spill file");
        ok = 0;
    }
    for (size_t i = 0; i < n; i++) {
        if (bout != NULL && bout[i] != NULL) ok = js_close_output(&bout[i], ok, error, error_len);
    }
    free(bout);
    if (!ok) {
        for (size_t i = 0; i < n; i++) {
            if (s->probe_out != NULL && s->probe_out[i] != NULL) {
                fclose(s->probe_out[i]);
                s->probe_out[i] = NULL;
            }
        }
        return -1;
    }
    remove(s->root_path);
    return 0;
}

int hq_join_spill_push_probe(HqJoinSpill *s, uint64_t hash,
                             uint64_t row_index, char *error,
                             size_t error_len) {
    if (s == NULL || !s->probe_started || s->probe_finished ||
        s->probe_out == NULL) {
        snprintf(error, error_len, "invalid JOIN spill probe push");
        return -1;
    }
    unsigned part = js_partition_index(hash, 0, (unsigned)s->fanout);
    if (!js_write_pair(s->probe_out[part], hash, row_index)) {
        snprintf(error, error_len,
                 "cannot write temporary JOIN probe spill file (disk full or I/O error)");
        return -1;
    }
    s->probe_sizes[part] += 16;
    return 0;
}

static int js_collect_pairs(HqJoinSpill *s, char **bp, char **pp, size_t n,
                            const uint64_t *bs, const uint64_t *ps,
                            char ***build_paths_out, char ***probe_paths_out,
                            size_t *count_out, char *error, size_t error_len) {
    (void)s;
    size_t count = 0;
    for (size_t i = 0; i < n; i++) if (bs[i] > 0 && ps[i] > 0) count++;
    char **bout = (char **)calloc(count ? count : 1, sizeof(char *));
    char **pout = (char **)calloc(count ? count : 1, sizeof(char *));
    if (bout == NULL || pout == NULL) {
        free(bout); free(pout);
        snprintf(error, error_len, "out of memory collecting JOIN spill partitions");
        return -1;
    }
    size_t at = 0;
    for (size_t i = 0; i < n; i++) {
        if (bs[i] > 0 && ps[i] > 0) {
            char *b = js_dup(bp[i]);
            char *p = js_dup(pp[i]);
            if (b == NULL || p == NULL) {
                free(b); free(p);
                js_free_path_array(bout, count);
                js_free_path_array(pout, count);
                snprintf(error, error_len, "out of memory collecting JOIN spill partitions");
                return -1;
            }
            bout[at] = b;
            pout[at] = p;
            at++;
        } else {
            /* No row from one side can ever match: remove both files now. */
            if (bp[i] != NULL) remove(bp[i]);
            if (pp[i] != NULL) remove(pp[i]);
        }
    }
    *build_paths_out = bout;
    *probe_paths_out = pout;
    *count_out = count;
    return 0;
}

int hq_join_spill_finish_probe(HqJoinSpill *s, char ***build_paths_out,
                               char ***probe_paths_out, size_t *count_out,
                               char *error, size_t error_len) {
    if (s == NULL || !s->probe_started || s->probe_finished) {
        snprintf(error, error_len, "invalid JOIN spill probe finish");
        return -1;
    }
    int ok = 1;
    for (size_t i = 0; i < s->fanout; i++) {
        if (s->probe_out != NULL && s->probe_out[i] != NULL)
            ok = js_close_output(&s->probe_out[i], ok, error, error_len);
    }
    if (!ok) return -1;
    s->probe_finished = 1;
    int rc = js_collect_pairs(s, s->build_paths, s->probe_paths, s->fanout,
                              s->build_sizes, s->probe_sizes,
                              build_paths_out, probe_paths_out, count_out,
                              error, error_len);
    s->probe_out = NULL;
    return rc;
}

int hq_join_spill_split(HqJoinSpill *s, const char *build_path,
                        const char *probe_path, unsigned depth,
                        char ***build_paths_out, char ***probe_paths_out,
                        size_t *count_out, char *error, size_t error_len) {
    if (s == NULL || build_path == NULL || probe_path == NULL ||
        depth >= HQ_JOIN_SPILL_MAX_DEPTH) {
        snprintf(error, error_len, "invalid JOIN spill partition split");
        return -1;
    }
    size_t n = s->fanout;
    FILE *bin = fopen(build_path, "rb");
    FILE *pin = fopen(probe_path, "rb");
    if (bin == NULL || pin == NULL) {
        if (bin != NULL) fclose(bin);
        if (pin != NULL) fclose(pin);
        snprintf(error, error_len, "cannot reopen temporary JOIN spill partition");
        return -1;
    }
    char **bp = (char **)calloc(n, sizeof(char *));
    char **pp = (char **)calloc(n, sizeof(char *));
    FILE **bf = (FILE **)calloc(n, sizeof(FILE *));
    FILE **pf = (FILE **)calloc(n, sizeof(FILE *));
    uint64_t *bs = (uint64_t *)calloc(n, sizeof(uint64_t));
    uint64_t *ps = (uint64_t *)calloc(n, sizeof(uint64_t));
    int ok = (bp != NULL && pp != NULL && bf != NULL && pf != NULL &&
              bs != NULL && ps != NULL);
    if (!ok)
        snprintf(error, error_len, "out of memory splitting JOIN spill partition");
    for (size_t i = 0; ok && i < n; i++) {
        if (js_open_output(s, &bf[i], &bp[i], error, error_len) != 0 ||
            js_open_output(s, &pf[i], &pp[i], error, error_len) != 0) {
            ok = 0;
            break;
        }
    }
    while (ok) {
        uint64_t hash = 0, row = 0;
        int rc = js_read_pair(bin, &hash, &row);
        if (rc == 0) break;
        if (rc < 0) {
            snprintf(error, error_len,
                     "corrupt or truncated temporary JOIN build spill partition");
            ok = 0;
            break;
        }
        unsigned part = js_partition_index(hash, depth, n);
        if (!js_write_pair(bf[part], hash, row)) {
            snprintf(error, error_len,
                     "cannot write temporary JOIN build spill partition");
            ok = 0;
        } else {
            bs[part] += 16;
        }
    }
    while (ok) {
        uint64_t hash = 0, row = 0;
        int rc = js_read_pair(pin, &hash, &row);
        if (rc == 0) break;
        if (rc < 0) {
            snprintf(error, error_len,
                     "corrupt or truncated temporary JOIN probe spill partition");
            ok = 0;
            break;
        }
        unsigned part = js_partition_index(hash, depth, n);
        if (!js_write_pair(pf[part], hash, row)) {
            snprintf(error, error_len,
                     "cannot write temporary JOIN probe spill partition");
            ok = 0;
        } else {
            ps[part] += 16;
        }
    }
    if (fclose(bin) != 0 && ok) {
        snprintf(error, error_len, "cannot close temporary JOIN spill partition");
        ok = 0;
    }
    if (fclose(pin) != 0 && ok) {
        snprintf(error, error_len, "cannot close temporary JOIN spill partition");
        ok = 0;
    }
    for (size_t i = 0; i < n; i++) {
        if (bf != NULL && bf[i] != NULL) ok = js_close_output(&bf[i], ok, error, error_len);
        if (pf != NULL && pf[i] != NULL) ok = js_close_output(&pf[i], ok, error, error_len);
    }
    if (!ok) {
        free(bf); free(pf); free(bs); free(ps);
        js_free_path_array(bp, n); js_free_path_array(pp, n);
        return -1;
    }
    int rc = js_collect_pairs(s, bp, pp, n, bs, ps,
                              build_paths_out, probe_paths_out, count_out,
                              error, error_len);
    js_free_path_array(bp, n);
    js_free_path_array(pp, n);
    free(bf); free(pf); free(bs); free(ps);
    return rc;
}

int hq_join_spill_reader_open(HqJoinSpill *s, const char *path,
                              HqJoinSpillReader **out, char *error,
                              size_t error_len) {
    (void)s;
    if (out == NULL || path == NULL) {
        snprintf(error, error_len, "invalid JOIN spill reader");
        return -1;
    }
    *out = NULL;
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        snprintf(error, error_len, "cannot reopen temporary JOIN spill file: %s", path);
        return -1;
    }
    HqJoinSpillReader *r = (HqJoinSpillReader *)calloc(1, sizeof(HqJoinSpillReader));
    if (r == NULL) {
        fclose(f);
        snprintf(error, error_len, "out of memory opening JOIN spill reader");
        return -1;
    }
    r->f = f;
    *out = r;
    return 0;
}

int hq_join_spill_reader_next(HqJoinSpillReader *r, uint64_t *hash_out,
                              uint64_t *row_index_out, char *error,
                              size_t error_len) {
    if (r == NULL || r->f == NULL) {
        snprintf(error, error_len, "invalid JOIN spill reader");
        return -1;
    }
    int rc = js_read_pair(r->f, hash_out, row_index_out);
    if (rc < 0)
        snprintf(error, error_len, "corrupt or truncated temporary JOIN spill file");
    return rc;
}

void hq_join_spill_reader_close(HqJoinSpillReader *r) {
    if (r == NULL) return;
    if (r->f != NULL) fclose(r->f);
    free(r);
}

void hq_join_spill_remove_file(HqJoinSpill *s, const char *path) {
    (void)s;
    if (path != NULL) remove(path);
}

void hq_join_spill_free(HqJoinSpill *s) {
    if (s == NULL) return;
    if (s->root != NULL) fclose(s->root);
    if (s->probe_out != NULL) {
        for (size_t i = 0; i < s->fanout; i++)
            if (s->probe_out[i] != NULL) fclose(s->probe_out[i]);
    }
    if (s->build_paths != NULL) {
        for (size_t i = 0; i < s->fanout; i++) free(s->build_paths[i]);
    }
    if (s->probe_paths != NULL) {
        for (size_t i = 0; i < s->fanout; i++) free(s->probe_paths[i]);
    }
    free(s->build_paths); free(s->probe_paths); free(s->probe_out);
    free(s->build_sizes); free(s->probe_sizes);
    for (size_t i = 0; i < s->file_count; i++) {
        if (s->files[i] != NULL) remove(s->files[i]);
        free(s->files[i]);
    }
    free(s->files);
    if (s->root_path != NULL) remove(s->root_path);
    free(s->root_path);
    free(s->temp_dir);
    free(s);
}
