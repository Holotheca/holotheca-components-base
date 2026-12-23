/* SPDX-License-Identifier: Apache-2.0 */
/* External merge sort for materialized ORDER BY results.  Rows are kept as
 * sort keys plus already formatted JSON in a bounded memory buffer; when the
 * budget is exceeded the sorted buffer is written to an explicit temp_dir as
 * a run, and the runs are k-way merged with a binary heap.  No implicit temp
 * location is used: without temp_dir an overflow is an explicit error. */
#include "query_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
#define HQ_GETPID _getpid
#define HQ_PATH_SEP '\\'
#else
#include <unistd.h>
#define HQ_GETPID getpid
#define HQ_PATH_SEP '/'
#endif

typedef struct HqExtRunReader {
    FILE *f;
    HqExtRow head;
    int active;
} HqExtRunReader;

struct HqExternalSort {
    const HqStmt *stmt;
    size_t memory_limit;
    char *temp_dir;
    HqExtRow *buf;
    size_t count, cap, buf_bytes;
    char **files;
    size_t file_count, file_cap;
    HqExtRunReader *readers;
    size_t *heap;
    size_t heap_count;
    size_t last_run; /* SIZE_MAX when none */
    unsigned long seq;
    int finish_done;
    int mem_mode;
    size_t mem_pos;
};

static void reader_head_free(HqExtRunReader *r);

static void ext_row_clear(HqExtRow *row) {
    if (row == NULL) return;
    if (row->keys != NULL) {
        for (size_t i = 0; i < row->nkeys; i++) hq_val_clear(&row->keys[i]);
        free(row->keys);
    }
    free(row->json);
    memset(row, 0, sizeof(*row));
}

static size_t val_owned_bytes(const HqVal *v) {
    return (v->type == HQ_TEXT || v->type == HQ_BLOB) ? v->n + 1 : 0;
}

static size_t ext_row_memory(const HqExtRow *row) {
    size_t n = sizeof(HqExtRow) + row->json_len + 1 +
               row->nkeys * sizeof(HqVal) + 64;
    for (size_t i = 0; i < row->nkeys; i++) n += val_owned_bytes(&row->keys[i]);
    return n;
}

static int ext_compare(const HqStmt *stmt, const HqVal *ka, uint64_t oa,
                       const HqVal *kb, uint64_t ob) {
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
    if (oa < ob) return -1;
    if (oa > ob) return 1;
    return 0;
}

static int sort_rows(const HqStmt *stmt, HqExtRow *rows, size_t n) {
    if (n < 2) return 0;
    HqExtRow *tmp = (HqExtRow *)malloc(n * sizeof(HqExtRow));
    if (tmp == NULL) return -1;
    HqExtRow *src = rows, *dst = tmp;
    for (size_t width = 1; width < n; width *= 2) {
        for (size_t left = 0; left < n; left += width * 2) {
            size_t mid = left + width < n ? left + width : n;
            size_t right = left + width * 2 < n ? left + width * 2 : n;
            size_t i = left, j = mid, k = left;
            while (i < mid && j < right)
                dst[k++] = ext_compare(stmt, src[i].keys, src[i].ordinal,
                                       src[j].keys, src[j].ordinal) <= 0
                               ? src[i++] : src[j++];
            while (i < mid) dst[k++] = src[i++];
            while (j < right) dst[k++] = src[j++];
        }
        HqExtRow *swap = src; src = dst; dst = swap;
    }
    if (src != rows) memcpy(rows, src, n * sizeof(HqExtRow));
    free(tmp);
    return 0;
}

/* ---- binary run format -------------------------------------------------- */

static int put_bytes(FILE *f, const void *p, size_t n) {
    return n == 0 || fwrite(p, 1, n, f) == n;
}
static int put_u32(FILE *f, uint32_t v) {
    unsigned char b[4] = { (unsigned char)v, (unsigned char)(v >> 8),
                           (unsigned char)(v >> 16), (unsigned char)(v >> 24) };
    return put_bytes(f, b, 4);
}
static int put_u64(FILE *f, uint64_t v) {
    unsigned char b[8];
    for (int i = 0; i < 8; i++) b[i] = (unsigned char)(v >> (8 * i));
    return put_bytes(f, b, 8);
}
static uint32_t get_u32(const unsigned char *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) |
           ((uint32_t)b[3] << 24);
}
static uint64_t get_u64(const unsigned char *b) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | b[i];
    return v;
}

static int write_val(FILE *f, const HqVal *v) {
    unsigned char tag = (unsigned char)v->type;
    if (!put_bytes(f, &tag, 1)) return 0;
    if (v->type == HQ_INT) {
        uint64_t u = (uint64_t)v->i;
        return put_u64(f, u);
    }
    if (v->type == HQ_REAL) {
        uint64_t u = 0;
        memcpy(&u, &v->r, 8);
        return put_u64(f, u);
    }
    if (v->type == HQ_TEXT || v->type == HQ_BLOB) {
        if (v->n > 0xffffffffu) return 0;
        return put_u32(f, (uint32_t)v->n) &&
               put_bytes(f, v->p != NULL ? (const void *)v->p : "", v->n);
    }
    return v->type == HQ_NULL;
}

static int write_row(FILE *f, const HqExtRow *r) {
    if (r->nkeys > 0xffffffffu || r->json_len > 0xffffffffffffffffULL) return 0;
    if (!put_u32(f, (uint32_t)r->nkeys)) return 0;
    for (size_t i = 0; i < r->nkeys; i++)
        if (!write_val(f, &r->keys[i])) return 0;
    return put_u64(f, r->ordinal) && put_u64(f, (uint64_t)r->json_len) &&
           put_bytes(f, r->json, r->json_len);
}

/* 1 full, 0 clean EOF, -1 partial/IO error */
static int read_exact(FILE *f, void *buf, size_t n) {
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

static int read_val(FILE *f, HqVal *v) {
    memset(v, 0, sizeof(*v));
    unsigned char tag = 0;
    if (read_exact(f, &tag, 1) != 1) return -1;
    v->type = (unsigned char)tag;
    if (tag == HQ_NULL) return 0;
    if (tag == HQ_INT) {
        unsigned char b[8];
        if (read_exact(f, b, 8) != 1) return -1;
        v->i = (long long)get_u64(b);
        return 0;
    }
    if (tag == HQ_REAL) {
        unsigned char b[8];
        if (read_exact(f, b, 8) != 1) return -1;
        uint64_t u = get_u64(b);
        memcpy(&v->r, &u, 8);
        return 0;
    }
    if (tag == HQ_TEXT || tag == HQ_BLOB) {
        unsigned char b[4];
        if (read_exact(f, b, 4) != 1) return -1;
        uint32_t n = get_u32(b);
        if ((uint64_t)n > (uint64_t)4096 * 1024 * 1024) return -1;
        unsigned char *p = (unsigned char *)malloc((size_t)n + 1);
        if (p == NULL) return -1;
        if (n > 0 && read_exact(f, p, n) != 1) { free(p); return -1; }
        p[n] = 0;
        v->p = p; v->n = n; v->owned = 1;
        return 0;
    }
    return -1;
}

/* 1 row, 0 EOF, -1 error */
static int read_run_row(FILE *f, HqExtRow *row, char *error, size_t error_len) {
    memset(row, 0, sizeof(*row));
    unsigned char b[4];
    int rc = read_exact(f, b, 4);
    if (rc <= 0) return rc;
    uint32_t nkeys = get_u32(b);
    if (nkeys > 100000) {
        snprintf(error, error_len, "external sort run has invalid key count");
        return -1;
    }
    row->keys = (HqVal *)calloc(nkeys ? nkeys : 1, sizeof(HqVal));
    if (row->keys == NULL) {
        snprintf(error, error_len, "out of memory reading external sort run");
        return -1;
    }
    row->nkeys = nkeys;
    for (size_t i = 0; i < nkeys; i++) {
        if (read_val(f, &row->keys[i]) != 0) {
            snprintf(error, error_len, "corrupt or truncated external sort run key");
            ext_row_clear(row);
            return -1;
        }
    }
    unsigned char b8[8];
    if (read_exact(f, b8, 8) != 1) {
        snprintf(error, error_len, "corrupt or truncated external sort run ordinal");
        ext_row_clear(row); return -1;
    }
    row->ordinal = get_u64(b8);
    if (read_exact(f, b8, 8) != 1) {
        snprintf(error, error_len, "corrupt or truncated external sort run row length");
        ext_row_clear(row); return -1;
    }
    uint64_t jl = get_u64(b8);
    if (jl > (uint64_t)4096 * 1024 * 1024) {
        snprintf(error, error_len, "external sort run row is too large");
        ext_row_clear(row); return -1;
    }
    row->json = (char *)malloc((size_t)jl + 1);
    if (row->json == NULL) {
        snprintf(error, error_len, "out of memory reading external sort run row");
        ext_row_clear(row); return -1;
    }
    if (jl > 0 && read_exact(f, row->json, (size_t)jl) != 1) {
        snprintf(error, error_len, "corrupt or truncated external sort run row bytes");
        ext_row_clear(row); return -1;
    }
    row->json[jl] = '\0';
    row->json_len = (size_t)jl;
    return 1;
}

/* ---- heap merge --------------------------------------------------------- */

static int heap_less(HqExternalSort *s, size_t a_idx, size_t b_idx) {
    const HqExtRunReader *a = &s->readers[a_idx];
    const HqExtRunReader *b = &s->readers[b_idx];
    return ext_compare(s->stmt, a->head.keys, a->head.ordinal,
                       b->head.keys, b->head.ordinal) < 0;
}

static void heap_sift_down(HqExternalSort *s, size_t pos) {
    for (;;) {
        size_t left = pos * 2 + 1, right = left + 1, best = pos;
        if (left < s->heap_count &&
            heap_less(s, s->heap[left], s->heap[best])) best = left;
        if (right < s->heap_count &&
            heap_less(s, s->heap[right], s->heap[best])) best = right;
        if (best == pos) return;
        size_t t = s->heap[pos]; s->heap[pos] = s->heap[best]; s->heap[best] = t;
        pos = best;
    }
}

static int spill_buffer(HqExternalSort *s, char *error, size_t error_len) {
    if (s->count == 0) return 0;
    if (s->temp_dir == NULL || s->temp_dir[0] == '\0') {
        snprintf(error, error_len,
                 "ORDER BY result exceeded the %lu-byte sort memory limit; "
                 "add LIMIT (top-N) or supply --temp-dir for disk spill",
                 (unsigned long)s->memory_limit);
        return -1;
    }
    if (sort_rows(s->stmt, s->buf, s->count) != 0) {
        snprintf(error, error_len, "out of memory sorting spill run");
        return -1;
    }
    size_t path_len = strlen(s->temp_dir) + 96;
    char *path = (char *)malloc(path_len);
    if (path == NULL) {
        snprintf(error, error_len, "out of memory naming sort spill file");
        return -1;
    }
    snprintf(path, path_len, "%s%cholosort-%lu-%lx-%lu.tmp", s->temp_dir,
             HQ_PATH_SEP, (unsigned long)HQ_GETPID(),
             (unsigned long)((unsigned long)(uintptr_t)s & 0xffffUL), s->seq++);
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        snprintf(error, error_len,
                 "cannot create temporary sort file in --temp-dir: %s", path);
        free(path);
        return -1;
    }
    int ok = 1;
    for (size_t i = 0; i < s->count && ok; i++) ok = write_row(f, &s->buf[i]);
    if (ok && fflush(f) != 0) ok = 0;
    if (fclose(f) != 0) ok = 0;
    if (!ok) {
        remove(path);
        snprintf(error, error_len, "cannot write temporary sort file (disk full or I/O error)");
        free(path);
        return -1;
    }
    if (s->file_count == s->file_cap) {
        size_t next = s->file_cap ? s->file_cap * 2 : 8;
        char **grown = (char **)realloc(s->files, next * sizeof(char *));
        if (grown == NULL) {
            remove(path); free(path);
            snprintf(error, error_len, "out of memory tracking sort spill files");
            return -1;
        }
        s->files = grown; s->file_cap = next;
    }
    s->files[s->file_count++] = path;
    for (size_t i = 0; i < s->count; i++) ext_row_clear(&s->buf[i]);
    s->count = 0;
    s->buf_bytes = 0;
    return 0;
}

static int open_runs(HqExternalSort *s, char *error, size_t error_len) {
    size_t n = s->file_count;
    s->readers = (HqExtRunReader *)calloc(n ? n : 1, sizeof(HqExtRunReader));
    s->heap = (size_t *)calloc(n ? n : 1, sizeof(size_t));
    if (s->readers == NULL || s->heap == NULL) {
        snprintf(error, error_len, "out of memory opening external sort runs");
        return -1;
    }
    s->heap_count = n;
    for (size_t i = 0; i < n; i++) {
        s->readers[i].f = fopen(s->files[i], "rb");
        if (s->readers[i].f == NULL) {
            snprintf(error, error_len, "cannot reopen temporary sort run");
            return -1;
        }
        int rc = read_run_row(s->readers[i].f, &s->readers[i].head, error, error_len);
        if (rc != 1) {
            if (rc == 0) snprintf(error, error_len, "temporary sort run is empty");
            return -1;
        }
        s->readers[i].active = 1;
        s->heap[i] = i;
    }
    for (size_t i = n / 2; i > 0; i--) heap_sift_down(s, i - 1);
    s->last_run = (size_t)-1;
    return 0;
}

/* Merge up to `n` sorted runs into one new run file.  Existing heap helpers
 * operate on s->readers/s->heap, so temporarily install local arrays. */
static int merge_run_group(HqExternalSort *s, char **paths, size_t n,
                           char **new_path_out, char *error, size_t error_len) {
    HqExtRunReader *readers = (HqExtRunReader *)calloc(n ? n : 1, sizeof(HqExtRunReader));
    size_t *heap = (size_t *)calloc(n ? n : 1, sizeof(size_t));
    char *path = NULL;
    FILE *out = NULL;
    HqExtRunReader *old_readers = s->readers;
    size_t *old_heap = s->heap;
    size_t old_heap_count = s->heap_count;
    size_t old_last_run = s->last_run;
    int ok = 0;
    if (readers == NULL || heap == NULL) {
        snprintf(error, error_len, "out of memory merging temporary sort runs");
        goto done;
    }
    size_t path_len = strlen(s->temp_dir) + 96;
    path = (char *)malloc(path_len);
    if (path == NULL) {
        snprintf(error, error_len, "out of memory naming sort spill file");
        goto done;
    }
    snprintf(path, path_len, "%s%cholosort-%lu-%lx-%lu.tmp", s->temp_dir,
             HQ_PATH_SEP, (unsigned long)HQ_GETPID(),
             (unsigned long)((unsigned long)(uintptr_t)s & 0xffffUL), s->seq++);
    out = fopen(path, "wb");
    if (out == NULL) {
        snprintf(error, error_len, "cannot create temporary sort file in --temp-dir: %s", path);
        goto done;
    }
    for (size_t i = 0; i < n; i++) {
        readers[i].f = fopen(paths[i], "rb");
        if (readers[i].f == NULL) {
            snprintf(error, error_len, "cannot reopen temporary sort run");
            goto done;
        }
        int rc = read_run_row(readers[i].f, &readers[i].head, error, error_len);
        if (rc != 1) {
            if (rc == 0) snprintf(error, error_len, "temporary sort run is empty");
            goto done;
        }
        readers[i].active = 1;
        heap[i] = i;
    }
    s->readers = readers;
    s->heap = heap;
    s->heap_count = n;
    s->last_run = (size_t)-1;
    for (size_t i = n / 2; i > 0; i--) heap_sift_down(s, i - 1);
    while (s->heap_count > 0) {
        size_t r = heap[0];
        HqExtRow row = readers[r].head;
        memset(&readers[r].head, 0, sizeof(readers[r].head));
        if (!write_row(out, &row)) {
            ext_row_clear(&row);
            snprintf(error, error_len, "cannot write merged temporary sort run (disk full or I/O error)");
            goto done;
        }
        ext_row_clear(&row);
        int rc = read_run_row(readers[r].f, &readers[r].head, error, error_len);
        if (rc < 0) goto done;
        if (rc == 0) {
            readers[r].active = 0;
            s->heap_count--;
            if (s->heap_count > 0) heap[0] = heap[s->heap_count];
        }
        if (s->heap_count > 0) heap_sift_down(s, 0);
    }
    int wbad = 0;
    if (fflush(out) != 0) wbad = 1;
    if (fclose(out) != 0) wbad = 1;
    out = NULL;
    if (wbad) {
        snprintf(error, error_len, "cannot write merged temporary sort run (disk full or I/O error)");
        goto done;
    }
    ok = 1;

done:
    if (out != NULL) fclose(out);
    s->readers = old_readers;
    s->heap = old_heap;
    s->heap_count = old_heap_count;
    s->last_run = old_last_run;
    if (readers != NULL) {
        for (size_t i = 0; i < n; i++) {
            reader_head_free(&readers[i]);
            if (readers[i].f != NULL) fclose(readers[i].f);
        }
    }
    free(readers);
    free(heap);
    if (!ok) {
        if (path != NULL) { remove(path); free(path); }
        return -1;
    }
    *new_path_out = path;
    return 0;
}

/* Keep at most 128 run files open at once: merge groups of 128 runs into
 * larger runs until the count is bounded (multi-pass external merge). */
static int reduce_runs(HqExternalSort *s, char *error, size_t error_len) {
    const size_t MAX_RUNS = 128;
    while (s->file_count > MAX_RUNS) {
        size_t old_count = s->file_count;
        size_t groups = (old_count + MAX_RUNS - 1) / MAX_RUNS;
        char **new_files = (char **)calloc(groups, sizeof(char *));
        if (new_files == NULL) {
            snprintf(error, error_len, "out of memory merging temporary sort runs");
            return -1;
        }
        size_t made = 0;
        for (size_t start = 0; start < old_count; start += MAX_RUNS) {
            size_t g = old_count - start < MAX_RUNS ? old_count - start : MAX_RUNS;
            if (merge_run_group(s, s->files + start, g, &new_files[made],
                                error, error_len) != 0) {
                for (size_t i = 0; i < made; i++) { remove(new_files[i]); free(new_files[i]); }
                free(new_files);
                return -1;
            }
            made++;
        }
        for (size_t i = 0; i < old_count; i++) {
            remove(s->files[i]);
            free(s->files[i]);
        }
        free(s->files);
        s->files = new_files;
        s->file_cap = groups;
        s->file_count = made;
    }
    return 0;
}

int hq_ext_sort_new(HqExternalSort **out, const HqStmt *stmt,
                    size_t memory_limit_bytes, const char *temp_dir,
                    char *error, size_t error_len) {
    if (out == NULL || stmt == NULL) {
        snprintf(error, error_len, "invalid external sort arguments");
        return -1;
    }
    *out = NULL;
    HqExternalSort *s = (HqExternalSort *)calloc(1, sizeof(HqExternalSort));
    if (s == NULL) {
        snprintf(error, error_len, "out of memory creating external sorter");
        return -1;
    }
    s->stmt = stmt;
    s->memory_limit = memory_limit_bytes ? memory_limit_bytes : HQ_DEFAULT_SORT_MEMORY_BYTES;
    if (temp_dir != NULL && temp_dir[0] != '\0') {
        s->temp_dir = (char *)malloc(strlen(temp_dir) + 1);
        if (s->temp_dir == NULL) {
            free(s);
            snprintf(error, error_len, "out of memory copying temp directory");
            return -1;
        }
        strcpy(s->temp_dir, temp_dir);
    }
    s->last_run = (size_t)-1;
    *out = s;
    return 0;
}

int hq_ext_sort_push(HqExternalSort *s, HqExtRow *row, char *error,
                     size_t error_len) {
    if (s == NULL || row == NULL || s->finish_done) {
        snprintf(error, error_len, "invalid external sort push");
        return -1;
    }
    if (s->count == s->cap) {
        size_t next = s->cap ? s->cap * 2 : 64;
        HqExtRow *grown = (HqExtRow *)realloc(s->buf, next * sizeof(HqExtRow));
        if (grown == NULL) {
            ext_row_clear(row);
            snprintf(error, error_len, "out of memory growing sort buffer");
            return -1;
        }
        s->buf = grown; s->cap = next;
    }
    s->buf[s->count++] = *row;
    s->buf_bytes += ext_row_memory(row);
    memset(row, 0, sizeof(*row)); /* ownership moved into the buffer */
    if (s->buf_bytes > s->memory_limit && s->count > 1) {
        return spill_buffer(s, error, error_len);
    }
    return 0;
}

int hq_ext_sort_finish(HqExternalSort *s, char *error, size_t error_len) {
    if (s == NULL || s->finish_done) {
        snprintf(error, error_len, "invalid external sort finish");
        return -1;
    }
    s->finish_done = 1;
    if (s->file_count > 0) {
        if (s->count > 0 && spill_buffer(s, error, error_len) != 0) return -1;
        if (reduce_runs(s, error, error_len) != 0) return -1;
        if (open_runs(s, error, error_len) != 0) return -1;
        s->mem_mode = 0;
    } else {
        if (sort_rows(s->stmt, s->buf, s->count) != 0) {
            snprintf(error, error_len, "out of memory sorting result rows");
            return -1;
        }
        s->mem_mode = 1;
        s->mem_pos = 0;
    }
    return 0;
}

static void reader_head_free(HqExtRunReader *r) {
    if (r->head.keys != NULL) {
        for (size_t i = 0; i < r->head.nkeys; i++) hq_val_clear(&r->head.keys[i]);
        free(r->head.keys);
    }
    free(r->head.json);
    memset(&r->head, 0, sizeof(r->head));
}

int hq_ext_sort_next(HqExternalSort *s, const char **json, size_t *len,
                     char *error, size_t error_len) {
    if (s == NULL || !s->finish_done || json == NULL || len == NULL) {
        snprintf(error, error_len, "invalid external sort next");
        return -1;
    }
    if (s->mem_mode) {
        if (s->mem_pos >= s->count) return 0;
        *json = s->buf[s->mem_pos].json;
        *len = s->buf[s->mem_pos].json_len;
        s->mem_pos++;
        return 1;
    }
    if (s->last_run != (size_t)-1) {
        size_t r = s->last_run;
        HqExtRow next;
        int rc = read_run_row(s->readers[r].f, &next, error, error_len);
        if (rc < 0) return -1;
        if (rc == 0) {
            reader_head_free(&s->readers[r]);
            s->readers[r].active = 0;
            s->heap_count--;
            if (s->heap_count > 0) {
                s->heap[0] = s->heap[s->heap_count];
                heap_sift_down(s, 0);
            }
        } else {
            reader_head_free(&s->readers[r]);
            s->readers[r].head = next;
            heap_sift_down(s, 0);
        }
        s->last_run = (size_t)-1;
    }
    if (s->heap_count == 0) return 0;
    size_t r = s->heap[0];
    s->last_run = r;
    *json = s->readers[r].head.json;
    *len = s->readers[r].head.json_len;
    return 1;
}

void hq_ext_sort_free(HqExternalSort *s) {
    if (s == NULL) return;
    if (s->buf != NULL) {
        for (size_t i = 0; i < s->count; i++) ext_row_clear(&s->buf[i]);
        free(s->buf);
    }
    if (s->readers != NULL) {
        for (size_t i = 0; i < s->file_count; i++) {
            reader_head_free(&s->readers[i]);
            if (s->readers[i].f != NULL) fclose(s->readers[i].f);
        }
        free(s->readers);
    }
    free(s->heap);
    for (size_t i = 0; i < s->file_count; i++) {
        if (s->files[i] != NULL) {
            remove(s->files[i]);
            free(s->files[i]);
        }
    }
    free(s->files);
    free(s->temp_dir);
    free(s);
}
