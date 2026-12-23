/* SPDX-License-Identifier: Apache-2.0 */
/*
 * R03 JOIN + WHERE plan/execution consistency regression.
 *
 * The public results and diagnostics are checked with ordinary C linkage.  For
 * the independent trace build, GCC's --wrap redirects the Store accessors used
 * by SQL to counters: a joined query must report the outer full scan it really
 * performs (zero property-index probes), while a plain property query with the
 * same valid index still reports and uses that index.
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
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_process_id() getpid()
#define make_dir(path) mkdir((path), 0700)
#define remove_dir(path) rmdir(path)
#endif

#include "holo/sql.h"
#include "holo/store.h"

#ifdef HOLO_SQL_TRACE
static long g_find_prop = 0;
static long g_edges_from = 0;
static long g_edges_to = 0;
size_t __real_holo_store_find_prop(const HoloStore *, const char *,
                                   const char *, size_t *, size_t);
size_t __wrap_holo_store_find_prop(const HoloStore *store, const char *key,
                                   const char *value, size_t *out, size_t cap) {
    g_find_prop++;
    return __real_holo_store_find_prop(store, key, value, out, cap);
}
size_t __real_holo_store_edges_from_index(const HoloStore *, const char *,
                                          const char *, size_t *, size_t);
size_t __wrap_holo_store_edges_from_index(const HoloStore *store,
                                          const char *id, const char *label,
                                          size_t *out, size_t cap) {
    g_edges_from++;
    return __real_holo_store_edges_from_index(store, id, label, out, cap);
}
size_t __real_holo_store_edges_to_index(const HoloStore *, const char *,
                                        const char *, size_t *, size_t);
size_t __wrap_holo_store_edges_to_index(const HoloStore *store,
                                        const char *id, const char *label,
                                        size_t *out, size_t cap) {
    g_edges_to++;
    return __real_holo_store_edges_to_index(store, id, label, out, cap);
}
static int trace_enabled(void) { return 1; }
static void reset_trace(void) {
    g_find_prop = 0;
    g_edges_from = 0;
    g_edges_to = 0;
}
#else
static long g_find_prop = 0;
static long g_edges_from = 0;
static long g_edges_to = 0;
static int trace_enabled(void) { return 0; }
static void reset_trace(void) {
    g_find_prop = 0;
    g_edges_from = 0;
    g_edges_to = 0;
}
#endif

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

static int write_edges(const char *dir) {
    char path[900];
    snprintf(path, sizeof(path), "%s/edges.jsonl", dir);
    FILE *file = fopen(path, "wb");
    if (file == NULL) return -1;
    const char *text =
        "{\"src\":\"a\",\"label\":\"links\",\"dst\":\"b\"}\n"
        "{\"src\":\"a\",\"label\":\"links\",\"dst\":\"c\"}\n"
        "{\"src\":\"a\",\"label\":\"links\",\"dst\":\"b\"}\n"
        "{\"src\":\"b\",\"label\":\"links\",\"dst\":\"d\"}\n"
        "{\"src\":\"c\",\"label\":\"other\",\"dst\":\"a\"}\n"
        "{\"src\":\"c\",\"label\":\"links\",\"dst\":\"d\"}\n"
        "{\"src\":\"d\",\"label\":\"links\",\"dst\":\"e\"}\n"
        "{\"src\":\"e\",\"label\":\"links\",\"dst\":\"e\"}\n";
    size_t len = strlen(text);
    int ok = fwrite(text, 1, len, file) == len;
    return fclose(file) == 0 && ok ? 0 : -1;
}

typedef struct PlanCase {
    const char *label;
    const char *sql;
    const char *rows;
    const char *on;
    int conditions;
    int ordered;
    long limit;
    long offset;
    int materialized;
    long expected_from;
    long expected_to;
} PlanCase;

static int check_explain(const char *out, const PlanCase *pc) {
    char expected[700];
    snprintf(expected, sizeof(expected),
             "\"table\":\"nodes\",\"access\":\"full_scan\","
             "\"conditions\":%d,\"order_by\":%s,\"limit\":%ld,"
             "\"offset\":%ld,\"materialized\":%s,"
             "\"join\":{\"outer\":\"nodes\",\"inner\":\"edges\","
             "\"on\":\"%s\",\"access\":\"edge_index\"}",
             pc->conditions, pc->ordered ? "true" : "false", pc->limit,
             pc->offset, pc->materialized ? "true" : "false", pc->on);
    return strstr(out, expected) != NULL &&
           strstr(out, "\"access\":\"index\"") == NULL;
}

static void run_matrix(HoloStore *store, const char *state, int expect_index) {
    /* The fixture has six nodes: a-e plus f whose group is an actual JSON null. */
    const long node_total = 6;
    const PlanCase cases[] = {
        {"src_links",
         "SELECT nodes.id, edges.dst FROM nodes JOIN edges ON nodes.id = edges.src WHERE edges.label = 'links'",
         "[{\"id\":\"a\",\"dst\":\"b\"},{\"id\":\"a\",\"dst\":\"b\"},"
         "{\"id\":\"a\",\"dst\":\"c\"},{\"id\":\"b\",\"dst\":\"d\"},"
         "{\"id\":\"c\",\"dst\":\"d\"},{\"id\":\"d\",\"dst\":\"e\"},"
         "{\"id\":\"e\",\"dst\":\"e\"}]\n",
         "id=src", 1, 0, -1, -1, 0, node_total, 0},
        {"src_links_outer_type",
         "SELECT nodes.id, edges.dst FROM nodes JOIN edges ON nodes.id = edges.src WHERE edges.label = 'links' AND nodes.type = 'doc'",
         "[{\"id\":\"a\",\"dst\":\"b\"},{\"id\":\"a\",\"dst\":\"b\"},"
         "{\"id\":\"a\",\"dst\":\"c\"},{\"id\":\"b\",\"dst\":\"d\"}]\n",
         "id=src", 2, 0, -1, -1, 0, 2, 0},
        {"src_other_only",
         "SELECT nodes.id, edges.dst FROM nodes JOIN edges ON nodes.id = edges.src WHERE edges.label = 'other'",
         "[{\"id\":\"c\",\"dst\":\"a\"}]\n",
         "id=src", 1, 0, -1, -1, 0, node_total, 0},
        {"src_outer_prop_x",
         "SELECT nodes.id, edges.dst FROM nodes JOIN edges ON nodes.id = edges.src WHERE edges.label = 'links' AND prop('group') = 'x'",
         "[{\"id\":\"a\",\"dst\":\"b\"},{\"id\":\"a\",\"dst\":\"b\"},"
         "{\"id\":\"a\",\"dst\":\"c\"},{\"id\":\"c\",\"dst\":\"d\"},"
         "{\"id\":\"d\",\"dst\":\"e\"}]\n",
         "id=src", 2, 0, -1, -1, 0, 3, 0},
        {"src_empty_inner",
         "SELECT nodes.id, edges.dst FROM nodes JOIN edges ON nodes.id = edges.src WHERE edges.dst = 'zzz'",
         "[]\n", "id=src", 1, 0, -1, -1, 0, node_total, 0},
        {"src_null_prop_no_match",
         "SELECT nodes.id, edges.dst FROM nodes JOIN edges ON nodes.id = edges.src WHERE prop('group') = 'null'",
         "[]\n", "id=src", 1, 0, -1, -1, 0, 0, 0},
        {"src_missing_prop_no_match",
         "SELECT nodes.id, edges.dst FROM nodes JOIN edges ON nodes.id = edges.src WHERE prop('group') = 'missing'",
         "[]\n", "id=src", 1, 0, -1, -1, 0, 0, 0},
        {"reverse_dst_links",
         "SELECT nodes.id, edges.src FROM nodes JOIN edges ON nodes.id = edges.dst WHERE edges.label = 'links'",
         "[{\"id\":\"b\",\"src\":\"a\"},{\"id\":\"b\",\"src\":\"a\"},"
         "{\"id\":\"c\",\"src\":\"a\"},{\"id\":\"d\",\"src\":\"b\"},"
         "{\"id\":\"d\",\"src\":\"c\"},{\"id\":\"e\",\"src\":\"d\"},"
         "{\"id\":\"e\",\"src\":\"e\"}]\n",
         "id=dst", 1, 0, -1, -1, 0, 0, node_total},
        {"ordered_node_desc_page",
         "SELECT nodes.id, edges.dst FROM nodes JOIN edges ON nodes.id = edges.src WHERE nodes.type = 'doc' ORDER BY nodes.id DESC LIMIT 3 OFFSET 1",
         "[{\"id\":\"a\",\"dst\":\"b\"},{\"id\":\"a\",\"dst\":\"c\"},"
         "{\"id\":\"a\",\"dst\":\"b\"}]\n",
         "id=src", 1, 1, 3, 1, 1, 2, 0},
        {"ordered_edge_desc_page",
         "SELECT nodes.id, edges.dst FROM nodes JOIN edges ON nodes.id = edges.src WHERE edges.label = 'links' ORDER BY edges.dst DESC LIMIT 4 OFFSET 1",
         "[{\"id\":\"e\",\"dst\":\"e\"},{\"id\":\"b\",\"dst\":\"d\"},"
         "{\"id\":\"c\",\"dst\":\"d\"},{\"id\":\"a\",\"dst\":\"c\"}]\n",
         "id=src", 1, 1, 4, 1, 1, node_total, 0},
        {"limit_offset_no_order",
         "SELECT nodes.id, edges.dst FROM nodes JOIN edges ON nodes.id = edges.src WHERE edges.label = 'links' LIMIT 4 OFFSET 2",
         "[{\"id\":\"a\",\"dst\":\"c\"},{\"id\":\"b\",\"dst\":\"d\"},"
         "{\"id\":\"c\",\"dst\":\"d\"},{\"id\":\"d\",\"dst\":\"e\"}]\n",
         "id=src", 1, 0, 4, 2, 0, node_total, 0},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const PlanCase *pc = &cases[i];
        char sql[1024];
        char out[4096];
        char error[512];
        snprintf(sql, sizeof(sql), "EXPLAIN %s", pc->sql);
        error[0] = '\0';
        out[0] = '\0';
        int erc = holo_sql_run(store, sql, out, sizeof(out), error, sizeof(error));
        char label[256];
        snprintf(label, sizeof(label), "%s/%s EXPLAIN reports actual outer full_scan and inner edge_index",
                 state, pc->label);
        check(label, erc == 0 && error[0] == '\0' && check_explain(out, pc));

        reset_trace();
        error[0] = '\0';
        out[0] = '\0';
        int rc = holo_sql_run(store, pc->sql, out, sizeof(out), error, sizeof(error));
        long find_prop = g_find_prop;
        long edges_from = g_edges_from;
        long edges_to = g_edges_to;
        snprintf(label, sizeof(label), "%s/%s rows unchanged", state, pc->label);
        check(label, rc == 0 && error[0] == '\0' && strcmp(out, pc->rows) == 0);
        snprintf(label, sizeof(label), "%s/%s actual access trace", state, pc->label);
        check(label, !trace_enabled() ||
                         (find_prop == 0 && edges_from == pc->expected_from &&
                          edges_to == pc->expected_to));
        if (trace_enabled()) {
            printf("TRACE state=%s case=%s outer_scan_probes=%ld find_prop=%ld "
                   "edges_from_index=%ld edges_to_index=%ld\n",
                   state, pc->label, edges_from + edges_to, find_prop,
                   edges_from, edges_to);
        }
    }

    {
        char out[4096];
        char error[512];
        reset_trace();
        error[0] = '\0';
        out[0] = '\0';
        int rc = holo_sql_run(store,
                              "SELECT id FROM nodes WHERE prop('group') = 'x'",
                              out, sizeof(out), error, sizeof(error));
        long probes = g_find_prop;
        const char *plain_rows = expect_index
                                     ? "[{\"id\":\"d\"},{\"id\":\"c\"},{\"id\":\"a\"}]\n"
                                     : "[{\"id\":\"a\"},{\"id\":\"c\"},{\"id\":\"d\"}]\n";
        check("plain property query keeps its own plan",
              rc == 0 && strcmp(out, plain_rows) == 0);
        if (expect_index) {
            char explain[4096];
            explain[0] = '\0';
            int erc = holo_sql_run(
                store,
                "EXPLAIN SELECT id FROM nodes WHERE prop('group') = 'x'", explain,
                sizeof(explain), error, sizeof(error));
            check("valid property index is still reported for non-join query",
                  erc == 0 && strstr(explain, "\"access\":\"index\"") != NULL &&
                      strstr(explain, "\"join\"") == NULL);
            check("valid property index is still actually probed for non-join query",
                  !trace_enabled() || probes > 0);
        } else {
            char explain[4096];
            explain[0] = '\0';
            int erc = holo_sql_run(
                store,
                "EXPLAIN SELECT id FROM nodes WHERE prop('group') = 'x'", explain,
                sizeof(explain), error, sizeof(error));
            check("without property index the non-join query stays full_scan",
                  erc == 0 && strstr(explain, "\"access\":\"full_scan\"") != NULL);
        }
    }
}

int main(void) {
    char root[512];
    const char *temp = getenv("TEMP");
    if (temp == NULL || temp[0] == '\0') temp = ".";
    snprintf(root, sizeof(root), "%s/holo-sql-plan-r03-%d", temp,
             (int)get_process_id());
    make_dir(root);
    char path[900];
    snprintf(path, sizeof(path), "%s/nodes.jsonl", root);
    FILE *file = fopen(path, "wb");
    check("plan fixture nodes opened", file != NULL);
    if (file == NULL) return 1;
    const char *nodes =
        "{\"id\":\"a\",\"type\":\"doc\",\"props\":{\"group\":\"x\",\"num\":1,\"text\":\"alpha\"}}\n"
        "{\"id\":\"b\",\"type\":\"doc\",\"props\":{\"group\":\"y\",\"num\":2,\"text\":\"beta\"}}\n"
        "{\"id\":\"c\",\"type\":\"note\",\"props\":{\"group\":\"x\",\"num\":3,\"text\":\"alpha\"}}\n"
        "{\"id\":\"d\",\"type\":\"note\",\"props\":{\"group\":\"x\",\"num\":4,\"text\":\"gamma\"}}\n"
        "{\"id\":\"e\",\"type\":\"misc\",\"props\":{\"group\":\"y\",\"num\":5,\"text\":\"delta\"}}\n"
        "{\"id\":\"f\",\"type\":\"note\",\"props\":{\"group\":null,\"num\":6}}\n";
    int wrote = fwrite(nodes, 1, strlen(nodes), file) == strlen(nodes);
    check("plan fixture nodes written", fclose(file) == 0 && wrote);
    check("plan fixture edges written", write_edges(root) == 0);

    char error[512] = {0};
    {
        HoloStore *store = holo_store_open(root, error, sizeof(error));
        check("no-index state opens", store != NULL && !holo_store_has_index(store) &&
                                         !holo_store_has_text_index(store));
        if (store != NULL) run_matrix(store, "no_index", 0);
        holo_store_free(store);
    }
    check("build text index only",
          holo_store_build_text_index(root, "text", error, sizeof(error)) == 0);
    {
        HoloStore *store = holo_store_open(root, error, sizeof(error));
        check("text-only state opens",
              store != NULL && !holo_store_has_index(store) &&
                  holo_store_has_text_index(store));
        if (store != NULL) run_matrix(store, "text_only_index", 0);
        holo_store_free(store);
    }
    check("add valid property index",
          holo_store_build_index(root, error, sizeof(error)) == 0);
    {
        HoloStore *store = holo_store_open(root, error, sizeof(error));
        check("prop+text index state opens",
              store != NULL && holo_store_has_index(store) &&
                  holo_store_has_text_index(store));
        if (store != NULL) run_matrix(store, "valid_prop_text_index", 1);
        holo_store_free(store);
    }

    /* Negative cases must produce the same diagnostics with either index state
     * and never a fabricated result row. */
    {
        struct ErrorCase {
            const char *sql;
            const char *message;
        } errors[] = {
            {"SELECT nodes.mystery FROM nodes JOIN edges ON nodes.id = edges.src",
             "nodes has no column 'mystery'"},
            {"SELECT edges.mystery FROM nodes JOIN edges ON nodes.id = edges.src",
             "edges has no column 'mystery'"},
            {"SELECT mystery FROM nodes JOIN edges ON nodes.id = edges.src",
             "qualify 'mystery' with 'nodes' or 'edges' in a JOIN"},
            {"SELECT nodes.id FROM nodes JOIN edges ON nodes.id = edges.label",
             "JOIN on edges.label is not supported (join on src or dst)"},
            {"SELECT nodes.id FROM nodes JOIN edges ON nodes.id = edges.src WHERE edges.mystery = 'x'",
             "edges has no column 'mystery'"},
            {"SELECT nodes.id FROM nodes JOIN edges ON nodes.id = edges.src WHERE nodes.mystery = 'x'",
             "nodes has no column 'mystery'"},
            {"SELECT COUNT(*) FROM nodes JOIN edges ON nodes.id = edges.src",
             "aggregation on a JOIN is not supported yet"},
            {"SELECT nodes.id FROM nodes JOIN edges ON nodes.id = edges.src WHERE MATCH('alpha')",
             "MATCH and out()/in() are not available in a JOIN"},
        };
        HoloStore *negative = holo_store_open(root, error, sizeof(error));
        check("negative-case handle opens with indexes present",
              negative != NULL && holo_store_has_index(negative));
        int all_ok = negative != NULL;
        if (negative != NULL) {
            for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
                for (int explain = 0; explain <= 1; explain++) {
                    char sql[1024];
                    char out[1024];
                    char err[512];
                    snprintf(sql, sizeof(sql), "%s%s",
                             explain ? "EXPLAIN " : "", errors[i].sql);
                    out[0] = 'x';
                    out[1] = '\0';
                    err[0] = '\0';
                    reset_trace();
                    int rc = holo_sql_run(negative, sql, out, sizeof(out), err,
                                          sizeof(err));
                    if (rc == 0 || strstr(err, errors[i].message) == NULL ||
                        out[0] != 'x' || g_find_prop != 0) {
                        all_ok = 0;
                        printf("FAIL negative case %zu explain=%d rc=%d err=%s\n",
                               i, explain, rc, err);
                    }
                }
            }
            holo_store_free(negative);
        }
        check("invalid columns, join keys and unsupported forms keep diagnostics",
              all_ok);
    }

    {
        const char *files[] = {
            "nodes.jsonl", "edges.jsonl", "index/props.jsonl", "index/edge_props.jsonl", "index/node_types.jsonl",
            "index/text.meta.json", "index/text-0000.bin", "index/edges.idx"
        };
        for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
            snprintf(path, sizeof(path), "%s/%s", root, files[i]);
            remove(path);
        }
        snprintf(path, sizeof(path), "%s/index", root);
        remove_dir(path);
        remove_dir(root);
    }

    if (failures != 0) {
        printf("sql join plan tests: %d/%d failed\n", failures, checks);
        return 1;
    }
    printf("sql join plan tests: %d checks ok trace=%d\n", checks,
           trace_enabled());
    return 0;
}
