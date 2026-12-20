/* SPDX-License-Identifier: Apache-2.0 */
/*
 * R01 aggregate ownership regression.
 *
 * Built by GCC with GNU ld --wrap for malloc/calloc/realloc/free/strdup.  The
 * test uses one process, one connection and repeated calls after warm-up; it
 * records live allocation count/bytes and their per-round peaks for the plain
 * aggregate, empty result, grouping, error and early-close paths.  A zero
 * delta after each call (not merely process RSS or exit) is required.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <malloc.h>
#include <process.h>
#define get_process_id() _getpid()
#define make_dir(path) _mkdir(path)
#define remove_dir(path) _rmdir(path)
#define allocation_bytes(p) _msize(p)
#else
#include <malloc.h>
#include <sys/stat.h>
#include <unistd.h>
#define get_process_id() getpid()
#define make_dir(path) mkdir((path), 0700)
#define remove_dir(path) rmdir(path)
#define allocation_bytes(p) malloc_usable_size(p)
#endif

#include "holo/store.h"
#include "holo/sql.h"

static long g_live = 0;
static size_t g_bytes = 0;
static long g_peak_live = 0;
static size_t g_peak_bytes = 0;

static void note_peak(void) {
    if (g_live > g_peak_live) g_peak_live = g_live;
    if (g_bytes > g_peak_bytes) g_peak_bytes = g_bytes;
}

void *__real_malloc(size_t n);
void *__real_calloc(size_t n, size_t size);
void *__real_realloc(void *old, size_t n);
void __real_free(void *p);
char *__real_strdup(const char *text);

void *__wrap_malloc(size_t n) {
    void *p = __real_malloc(n);
    if (p != NULL) {
        g_live++;
        g_bytes += allocation_bytes(p);
        note_peak();
    }
    return p;
}

void *__wrap_calloc(size_t n, size_t size) {
    void *p = __real_calloc(n, size);
    if (p != NULL) {
        g_live++;
        g_bytes += allocation_bytes(p);
        note_peak();
    }
    return p;
}

void *__wrap_realloc(void *old, size_t n) {
    size_t old_bytes = old == NULL ? 0 : allocation_bytes(old);
    void *p = __real_realloc(old, n);
    if (p != NULL) {
        if (old == NULL) g_live++;
        g_bytes = g_bytes - old_bytes + allocation_bytes(p);
        note_peak();
    } else if (old != NULL && n == 0) {
        g_live--;
        g_bytes -= old_bytes;
    }
    return p;
}

void __wrap_free(void *p) {
    if (p != NULL) {
        g_live--;
        g_bytes -= allocation_bytes(p);
    }
    __real_free(p);
}

char *__wrap_strdup(const char *text) {
    size_t n = strlen(text) + 1;
    char *p = (char *)__real_malloc(n);
    if (p != NULL) {
        memcpy(p, text, n);
        g_live++;
        g_bytes += allocation_bytes(p);
        note_peak();
    }
    return p;
}

static int failures = 0;
static int checks = 0;

static void check(const char *name, int condition) {
    checks++;
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static int write_text(const char *path, const char *text) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) return -1;
    size_t len = strlen(text);
    int ok = fwrite(text, 1, len, file) == len;
    return fclose(file) == 0 && ok ? 0 : -1;
}

typedef struct QueryCase {
    const char *label;
    const char *sql;
    const char *expected;
} QueryCase;

/* One round = three calls.  Returns nonzero when any value or ownership check
 * fails and emits the measured count/byte/peak summary on one stdout line. */
static int aggregate_round(HoloStore *store, const QueryCase *qc, int round) {
    char out[2048];
    char error[512];
    long base_live = g_live;
    size_t base_bytes = g_bytes;
    g_peak_live = g_live;
    g_peak_bytes = g_bytes;
    int values_ok = 1;
    for (int call = 0; call < 3; call++) {
        out[0] = '\0';
        error[0] = '\0';
        if (holo_sql_run(store, qc->sql, out, sizeof(out), error,
                         sizeof(error)) != 0 ||
            strcmp(out, qc->expected) != 0) {
            values_ok = 0;
        }
    }
    long live_delta = g_live - base_live;
    long long byte_delta =
        (long long)g_bytes - (long long)base_bytes;
    long peak_alloc_growth = g_peak_live - base_live;
    long long peak_byte_growth =
        (long long)g_peak_bytes - (long long)base_bytes;
    int ok = values_ok && live_delta == 0 && byte_delta == 0 &&
             peak_alloc_growth >= 0 && peak_byte_growth >= 0;
    printf("R01 round=%s/%d calls=3 live_alloc_delta=%ld live_byte_delta=%lld "
           "peak_alloc_growth=%ld peak_byte_growth=%lld values_ok=%d ok=%d\n",
           qc->label, round, live_delta, byte_delta, peak_alloc_growth,
           peak_byte_growth, values_ok, ok);
    return ok;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char root[512];
    const char *temp = getenv("TEMP");
    if (temp == NULL || temp[0] == '\0') temp = ".";
    snprintf(root, sizeof(root), "%s/holo-sql-alloc-%d", temp,
             (int)get_process_id());
    make_dir(root);
    char nodes_path[700];
    char edges_path[700];
    snprintf(nodes_path, sizeof(nodes_path), "%s/nodes.jsonl", root);
    snprintf(edges_path, sizeof(edges_path), "%s/edges.jsonl", root);
    const char *nodes =
        "{\"id\":\"n1\",\"type\":\"note\",\"props\":{\"kind\":\"alpha\",\"n\":1}}\n"
        "{\"id\":\"n2\",\"type\":\"note\",\"props\":{\"kind\":\"alpha\",\"n\":2}}\n"
        "{\"id\":\"n3\",\"type\":\"page\",\"props\":{\"kind\":\"beta\",\"n\":3}}\n"
        "{\"id\":\"n4\",\"type\":\"note\",\"props\":{\"n\":4}}\n";
    check("fixture nodes written", write_text(nodes_path, nodes) == 0);
    check("fixture edges written", write_text(edges_path, "") == 0);

    char error[512] = {0};
    long before_open_live = g_live;
    size_t before_open_bytes = g_bytes;
    HoloStore *store = holo_store_open(root, error, sizeof(error));
    check("one tracked store opens", store != NULL);
    if (store != NULL) {
        const QueryCase cases[] = {
            {"count_star", "SELECT COUNT(*) FROM nodes", "[{\"count\":4}]\n"},
            {"count_filtered", "SELECT COUNT(*) FROM nodes WHERE type = 'note'",
             "[{\"count\":3}]\n"},
            {"count_column", "SELECT COUNT(type) FROM nodes", "[{\"count\":4}]\n"},
            {"empty_match", "SELECT COUNT(*) FROM nodes WHERE type = 'none'",
             "[]\n"},
            {"group_duplicate", "SELECT COUNT(*) FROM nodes GROUP BY type",
             "[{\"type\":\"note\",\"count\":3},{\"type\":\"page\",\"count\":1}]\n"},
            {"group_skips_missing",
             "SELECT COUNT(*) FROM nodes GROUP BY prop('kind')",
             "[{\"prop:kind\":\"alpha\",\"count\":2},"
             "{\"prop:kind\":\"beta\",\"count\":1}]\n"},
            {"bad_column", "SELECT COUNT(mystery) FROM nodes", NULL},
            {"bad_syntax", "SELECT COUNT(*) FROM nodes WHERE", NULL},
        };
        int all_rounds_ok = 1;
        for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
            if (cases[c].expected != NULL) {
                char warm[2048];
                error[0] = '\0';
                if (holo_sql_run(store, cases[c].sql, warm, sizeof(warm), error,
                                 sizeof(error)) != 0 ||
                    strcmp(warm, cases[c].expected) != 0) {
                    all_rounds_ok = 0;
                    printf("FAIL warmup %s got=%s error=%s\n", cases[c].label,
                           warm, error);
                }
                for (int round = 1; round <= 5; round++) {
                    if (!aggregate_round(store, &cases[c], round))
                        all_rounds_ok = 0;
                }
            }
        }
        check("plain, empty and grouped aggregates keep values and zero net ownership across all rounds",
              all_rounds_ok);

        for (size_t c = 6; c < sizeof(cases) / sizeof(cases[0]); c++) {
            char out[512];
            char err[256];
            long base_live = g_live;
            size_t base_bytes = g_bytes;
            g_peak_live = g_live;
            g_peak_bytes = g_bytes;
            int rejected = 1;
            for (int call = 0; call < 5; call++) {
                err[0] = '\0';
                if (holo_sql_run(store, cases[c].sql, out, sizeof(out), err,
                                 sizeof(err)) == 0 ||
                    err[0] == '\0') {
                    rejected = 0;
                }
            }
            long live_delta = g_live - base_live;
            long long byte_delta = (long long)g_bytes - (long long)base_bytes;
            printf("R01 round=%s/5 calls=5 live_alloc_delta=%ld "
                   "live_byte_delta=%lld peak_alloc_growth=%ld "
                   "peak_byte_growth=%lld rejected=%d\n",
                   cases[c].label, live_delta, byte_delta,
                   g_peak_live - base_live,
                   (long long)g_peak_bytes - (long long)base_bytes, rejected);
            check(cases[c].label,
                  rejected && live_delta == 0 && byte_delta == 0);
        }
        {
            long base_live = g_live;
            size_t base_bytes = g_bytes;
            char tiny[4];
            char err[256];
            g_peak_live = g_live;
            g_peak_bytes = g_bytes;
            err[0] = '\0';
            int rc = holo_sql_run(store, "SELECT COUNT(*) FROM nodes", tiny,
                                  sizeof(tiny), err, sizeof(err));
            long live_delta = g_live - base_live;
            long long byte_delta = (long long)g_bytes - (long long)base_bytes;
            printf("R01 round=small_output/1 calls=1 live_alloc_delta=%ld "
                   "live_byte_delta=%lld peak_alloc_growth=%ld "
                   "peak_byte_growth=%lld rc=%d\n",
                   live_delta, byte_delta, g_peak_live - base_live,
                   (long long)g_peak_bytes - (long long)base_bytes, rc);
            check("aggregate output-buffer failure releases every allocation",
                  rc != 0 && err[0] != '\0' && live_delta == 0 &&
                      byte_delta == 0);
        }
        {
            char err[256];
            char row[256];
            long base_live = g_live;
            size_t base_bytes = g_bytes;
            g_peak_live = g_live;
            g_peak_bytes = g_bytes;
            err[0] = '\0';
            HoloSqlCursor *cursor = holo_sql_cursor_open(
                store, NULL, "SELECT COUNT(*) FROM nodes", err, sizeof(err));
            int first = cursor == NULL
                            ? -1
                            : holo_sql_cursor_next(cursor, row, sizeof(row), err,
                                                   sizeof(err));
            int rows = (int)holo_sql_cursor_row_count(cursor);
            holo_sql_cursor_close(cursor);
            long live_delta = g_live - base_live;
            long long byte_delta = (long long)g_bytes - (long long)base_bytes;
            printf("R01 round=cursor_early_close/1 calls=1 "
                   "live_alloc_delta=%ld live_byte_delta=%lld "
                   "peak_alloc_growth=%ld peak_byte_growth=%lld first=%d "
                   "rows=%d\n",
                   live_delta, byte_delta, g_peak_live - base_live,
                   (long long)g_peak_bytes - (long long)base_bytes, first, rows);
            check("aggregate cursor closed before EOF releases once",
                  first == 1 && rows == 1 && strcmp(row, "{\"count\":4}") == 0 &&
                      live_delta == 0 && byte_delta == 0);
        }
        {
            char err[256];
            char row[256];
            long base_live = g_live;
            size_t base_bytes = g_bytes;
            g_peak_live = g_live;
            g_peak_bytes = g_bytes;
            err[0] = '\0';
            HoloSqlCursor *cursor = holo_sql_cursor_open(
                store, NULL,
                "SELECT COUNT(*) FROM nodes GROUP BY type", err, sizeof(err));
            int first = cursor == NULL
                            ? -1
                            : holo_sql_cursor_next(cursor, row, sizeof(row), err,
                                                   sizeof(err));
            int rows = (int)holo_sql_cursor_row_count(cursor);
            holo_sql_cursor_close(cursor);
            long live_delta = g_live - base_live;
            long long byte_delta = (long long)g_bytes - (long long)base_bytes;
            printf("R01 round=group_cursor_early_close/1 calls=1 "
                   "live_alloc_delta=%ld live_byte_delta=%lld "
                   "peak_alloc_growth=%ld peak_byte_growth=%lld first=%d "
                   "rows=%d\n",
                   live_delta, byte_delta, g_peak_live - base_live,
                   (long long)g_peak_bytes - (long long)base_bytes, first, rows);
            check("grouped aggregate cursor closed before EOF releases keys once",
                  first == 1 && rows == 2 &&
                      strcmp(row, "{\"type\":\"note\",\"count\":3}") == 0 &&
                      live_delta == 0 && byte_delta == 0);
        }
        holo_store_free(store);
        check("closing the connection leaves no net allocation or bytes",
              g_live == before_open_live && g_bytes == before_open_bytes);
        printf("R01 summary live_allocs=%ld live_bytes=%zu base_allocs=%ld "
               "base_bytes=%zu checks=%d failures=%d\n",
               g_live, g_bytes, before_open_live, before_open_bytes, checks,
               failures);
    }
    remove(edges_path);
    remove(nodes_path);
    remove_dir(root);
    if (failures != 0) {
        printf("sql alloc tests: %d/%d failed\n", failures, checks);
        return 1;
    }
    printf("sql alloc tests: %d checks ok\n", checks);
    return 0;
}
