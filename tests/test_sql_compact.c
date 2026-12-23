/* SPDX-License-Identifier: Apache-2.0 */
/*
 * R02 Store memory regression: a 100,000-row node-backed JSONL store opens
 * without building a JSON tree per row, answers SQL queries on demand from a
 * pinned snapshot, and keeps strict open-time validation and index integrity.
 * Peak working-set measurements are collected externally on fresh processes;
 * this test locks the observable behavior that makes the compact path safe.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define get_process_id() _getpid()
#define make_dir(path) _mkdir(path)
#define remove_dir(path) _rmdir(path)
#define set_env(name, value) _putenv_s((name), (value))
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_process_id() getpid()
#define make_dir(path) mkdir((path), 0700)
#define remove_dir(path) rmdir(path)
#define set_env(name, value) setenv((name), (value), 1)
#endif

#include "holo/sql.h"
#include "holo/store.h"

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

static int run_sql(HoloStore *store, const char *sql, char *out, size_t cap,
                   char *error, size_t error_len) {
    out[0] = '\0';
    error[0] = '\0';
    return holo_sql_run(store, sql, out, cap, error, error_len);
}

int main(void) {
    /* A normal small store must take the compact path independently of the
     * old >8 MiB lazy threshold. */
    set_env("HOLO_STORE_LAZY_BYTES", "");
    char root[512];
    const char *temp = getenv("TEMP");
    if (temp == NULL || temp[0] == '\0') temp = ".";
    snprintf(root, sizeof(root), "%s/holo-sql-compact-%d", temp,
             (int)get_process_id());
    make_dir(root);
    char dir[700];
    char path[900];
    char error[512] = {0};
    snprintf(dir, sizeof(dir), "%s/large", root);
    make_dir(dir);
    snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
    FILE *file = fopen(path, "wb");
    check("100k-row fixture opens for writing", file != NULL);
    if (file != NULL) {
        int ok = 1;
        for (int i = 0; i < 100000; i++) {
            if (fprintf(file,
                        "{\"id\":\"n%06d\",\"type\":\"doc\",\"props\":{\"n\":%d}}\n",
                        i, i) < 0) {
                ok = 0;
                break;
            }
        }
        if (fclose(file) != 0) ok = 0;
        check("100k-row fixture written completely", ok);
    }
    snprintf(path, sizeof(path), "%s/edges.jsonl", dir);
    check("empty edge file written", write_text(path, "") == 0);

    error[0] = '\0';
    HoloStore *store = holo_store_open(dir, error, sizeof(error));
    check("100k-row store opens", store != NULL);
    if (store != NULL) {
        check("all 100000 nodes are catalogued", holo_store_node_count(store) == 100000);
        check("first and last ids are available without re-parsing",
              strcmp(holo_store_node_id(store, 0), "n000000") == 0 &&
                  strcmp(holo_store_node_id(store, 99999), "n099999") == 0);
        check("type and property are parsed on demand",
              strcmp(holo_store_node_type(store, 99999), "doc") == 0);
        long long number = 0;
        check("last row integer property value",
              holo_store_prop_integer(store, 99999, "n", &number) == 1 &&
                  number == 99999);
        check("missing property stays absent",
              holo_store_prop_string(store, 0, "missing") == NULL);

        char out[8192];
        check("full-scan COUNT(*) returns 100000",
              run_sql(store, "SELECT COUNT(*) FROM nodes", out, sizeof(out),
                      error, sizeof(error)) == 0 &&
                  strcmp(out, "[{\"count\":100000}]\n") == 0);
        check("COUNT(*) with an empty match keeps []",
              run_sql(store, "SELECT COUNT(*) FROM nodes WHERE type = 'none'",
                      out, sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out, "[]\n") == 0);
        check("last page is ordered and complete",
              run_sql(store,
                      "SELECT id FROM nodes ORDER BY id DESC LIMIT 3 OFFSET 99997",
                      out, sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out,
                         "[{\"id\":\"n000002\"},{\"id\":\"n000001\"},"
                         "{\"id\":\"n000000\"}]\n") == 0);
        check("point lookup by id",
              holo_store_index_of_id(store, "n054321") == 54321 &&
                  holo_store_index_of_id(store, "n999999") == -1);
        check("point lookup of a property by full scan",
              run_sql(store,
                      "SELECT id FROM nodes WHERE prop('n') = '54321'", out,
                      sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out, "[{\"id\":\"n054321\"}]\n") == 0);

        {
            char row[256];
            char cursor_error[256] = {0};
            char first_row[256] = {0};
            HoloSqlCursor *cursor = holo_sql_cursor_open(
                store, NULL, "SELECT id, prop('n') FROM nodes LIMIT 100",
                cursor_error, sizeof(cursor_error));
            int first = cursor == NULL
                            ? -1
                            : holo_sql_cursor_next(cursor, row, sizeof(row),
                                                   cursor_error,
                                                   sizeof(cursor_error));
            if (first == 1) snprintf(first_row, sizeof(first_row), "%s", row);
            int second = first == 1
                             ? holo_sql_cursor_next(cursor, row, sizeof(row),
                                                    cursor_error,
                                                    sizeof(cursor_error))
                             : -1;
            if (cursor != NULL) holo_sql_cursor_close(cursor);
            check("cursor streams first page then closes early cleanly",
                  first == 1 && second == 1 &&
                      strcmp(first_row, "{\"id\":\"n000000\",\"prop:n\":0}") == 0 &&
                      strcmp(row, "{\"id\":\"n000001\",\"prop:n\":1}") == 0);
        }
        holo_store_free(store);
    }

    /* An open handle retains the revision it opened even when the short file
     * is rewritten in place; a fresh handle reads the new revision. */
    snprintf(dir, sizeof(dir), "%s/snapshot", root);
    make_dir(dir);
    snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
    check("snapshot fixture written",
          write_text(path,
                     "{\"id\":\"s1\",\"type\":\"doc\",\"props\":{\"word\":\"old\",\"k\":1}}\n"
                     "{\"id\":\"s2\",\"type\":\"doc\",\"props\":{\"word\":\"same\",\"k\":2}}\n") == 0);
    snprintf(error, sizeof(error), "");
    HoloStore *pinned = holo_store_open(dir, error, sizeof(error));
    check("snapshot handle opens", pinned != NULL);
    if (pinned != NULL) {
        check("snapshot initially reads old value",
              strcmp(holo_store_prop_string(pinned, 0, "word"), "old") == 0 &&
                  strcmp(holo_store_node_type(pinned, 0), "doc") == 0);
        check("same-length in-place rewrite happens while handle is open",
              write_text(path,
                         "{\"id\":\"s1\",\"type\":\"doc\",\"props\":{\"word\":\"new\",\"k\":9}}\n"
                         "{\"id\":\"s2\",\"type\":\"doc\",\"props\":{\"word\":\"same\",\"k\":2}}\n") == 0);
        check("open compact handle still serves the pinned old revision",
              strcmp(holo_store_prop_string(pinned, 0, "word"), "old") == 0);
        holo_store_free(pinned);
    }
    {
        HoloStore *fresh = holo_store_open(dir, error, sizeof(error));
        long long k = 0;
        check("fresh handle sees rewritten revision",
              fresh != NULL &&
                  strcmp(holo_store_prop_string(fresh, 0, "word"), "new") == 0 &&
                  holo_store_prop_integer(fresh, 0, "k", &k) == 1 && k == 9);
        holo_store_free(fresh);
    }

    /* Bad rows are rejected at open with their line number, not deferred until
     * an accessor happens to read the row. */
    {
        struct BadCase {
            const char *label;
            const char *text;
            const char *needle;
            int require_file;
        } bad_cases[] = {
            {"bad JSON", "{\"id\":\"a\"}\n{\"id\":\"b\"}\n{\"id\":\n", "line 3", 1},
            {"non-object root", "{\"id\":\"a\"}\n[]\n", "not an object", 0},
            {"missing id", "{\"type\":\"doc\"}\n", "has no id", 0},
        };
        for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
            snprintf(dir, sizeof(dir), "%s/bad-%zu", root, i);
            make_dir(dir);
            snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
            int wrote = write_text(path, bad_cases[i].text) == 0;
            snprintf(error, sizeof(error), "");
            HoloStore *bad = holo_store_open(dir, error, sizeof(error));
            char label[128];
            snprintf(label, sizeof(label), "%s is rejected at open with diagnostic",
                     bad_cases[i].label);
            check(label, wrote && bad == NULL &&
                             strstr(error, bad_cases[i].needle) != NULL &&
                             (!bad_cases[i].require_file ||
                              strstr(error, "nodes.jsonl") != NULL));
            if (bad != NULL) holo_store_free(bad);
        }
    }
    {
        snprintf(dir, sizeof(dir), "%s/missing", root);
        make_dir(dir);
        error[0] = '\0';
        HoloStore *missing = holo_store_open(dir, error, sizeof(error));
        check("missing nodes.jsonl is rejected and named",
              missing == NULL && strstr(error, "nodes.jsonl") != NULL &&
                  strstr(error, "cannot open") != NULL);
        if (missing != NULL) holo_store_free(missing);
    }

    /* Index states remain bound to the complete source digest. */
    {
        snprintf(dir, sizeof(dir), "%s/indexed", root);
        make_dir(dir);
        snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
        check("index fixture written",
              write_text(path,
                         "{\"id\":\"i1\",\"type\":\"doc\",\"props\":{\"bucket\":\"a\",\"text\":\"alpha\"}}\n"
                         "{\"id\":\"i2\",\"type\":\"doc\",\"props\":{\"bucket\":\"b\",\"text\":\"beta\"}}\n") == 0);
        error[0] = '\0';
        check("property index built", holo_store_build_index(dir, error, sizeof(error)) == 0);
        check("text index built",
              holo_store_build_text_index(dir, "text", error, sizeof(error)) == 0);
        HoloStore *indexed = holo_store_open(dir, error, sizeof(error));
        check("indexed store opens with valid index state",
              indexed != NULL && holo_store_has_index(indexed) &&
                  holo_store_text_index_state(indexed) == HOLO_TEXT_INDEX_VALID);
        if (indexed != NULL) {
            char out[4096];
            check("valid property index serves indexed lookup and EXPLAIN",
                  run_sql(indexed,
                          "SELECT id FROM nodes WHERE prop('bucket') = 'a'", out,
                          sizeof(out), error, sizeof(error)) == 0 &&
                      strcmp(out, "[{\"id\":\"i1\"}]\n") == 0 &&
                      run_sql(indexed,
                              "EXPLAIN SELECT id FROM nodes WHERE prop('bucket') = 'a'",
                              out, sizeof(out), error, sizeof(error)) == 0 &&
                      strstr(out, "\"access\":\"index\"") != NULL);
            check("valid text index serves MATCH",
                  run_sql(indexed, "SELECT id FROM nodes WHERE MATCH('beta')", out,
                          sizeof(out), error, sizeof(error)) == 0 &&
                      strcmp(out, "[{\"id\":\"i2\"}]\n") == 0);
            holo_store_free(indexed);
        }
        check("equal-length source rewrite changes bucket a -> z",
              write_text(path,
                         "{\"id\":\"i1\",\"type\":\"doc\",\"props\":{\"bucket\":\"z\",\"text\":\"gamma\"}}\n"
                         "{\"id\":\"i2\",\"type\":\"doc\",\"props\":{\"bucket\":\"b\",\"text\":\"beta\"}}\n") == 0);
        HoloStore *stale = holo_store_open(dir, error, sizeof(error));
        check("rewritten source invalidates the old property index",
              stale != NULL && !holo_store_has_index(stale) &&
                  holo_store_text_index_state(stale) != HOLO_TEXT_INDEX_VALID);
        if (stale != NULL) {
            char out[4096];
            check("stale-index property query reports full_scan and scans new rows",
                  run_sql(stale,
                          "EXPLAIN SELECT id FROM nodes WHERE prop('bucket') = 'z'",
                          out, sizeof(out), error, sizeof(error)) == 0 &&
                      strstr(out, "\"access\":\"full_scan\"") != NULL &&
                      run_sql(stale,
                              "SELECT id FROM nodes WHERE prop('bucket') = 'z'",
                              out, sizeof(out), error, sizeof(error)) == 0 &&
                      strcmp(out, "[{\"id\":\"i1\"}]\n") == 0);
            check("degraded text query scans the new revision",
                  run_sql(stale, "SELECT id FROM nodes WHERE MATCH('gamma')", out,
                          sizeof(out), error, sizeof(error)) == 0 &&
                      strcmp(out, "[{\"id\":\"i1\"}]\n") == 0);
            holo_store_free(stale);
        }
    }

    /* Best-effort cleanup: remove generated files and directories. */
    {
        const char *subdirs[] = {"large", "snapshot", "bad-0", "bad-1",
                                 "bad-2", "missing", "indexed"};
        for (size_t i = 0; i < sizeof(subdirs) / sizeof(subdirs[0]); i++) {
            const char *files[] = {"nodes.jsonl", "edges.jsonl", "index/props.jsonl",
                                   "index/edge_props.jsonl", "index/node_types.jsonl",
                                   "index/text.meta.json", "index/text.jsonl",
                                   "index/text-0000.bin", "index/edges.idx"};
            for (size_t f = 0; f < sizeof(files) / sizeof(files[0]); f++) {
                snprintf(path, sizeof(path), "%s/%s/%s", root, subdirs[i],
                         files[f]);
                remove(path);
            }
            snprintf(path, sizeof(path), "%s/%s/index", root, subdirs[i]);
            remove_dir(path);
            snprintf(path, sizeof(path), "%s/%s", root, subdirs[i]);
            remove_dir(path);
        }
        remove_dir(root);
    }
    if (failures != 0) {
        printf("sql compact tests: %d/%d failed\n", failures, checks);
        return 1;
    }
    printf("sql compact tests: %d checks ok\n", checks);
    return 0;
}
