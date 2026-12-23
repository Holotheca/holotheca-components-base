/* SPDX-License-Identifier: Apache-2.0 */
/* holo-sql 自测：SELECT/WHERE/LIMIT、错误语句、拒绝写操作。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#include <windows.h>
#include <psapi.h>
#define get_pid() _getpid()
#define make_dir(path) _mkdir(path)
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_pid() getpid()
#define make_dir(path) mkdir(path, 0700)
#endif

#include "holo/sql.h"
#include "holo/store.h"

static int failures = 0;

/* Additive RSS probe used by the parser repeated-failure and streaming tests.
 * Returns 0 where the platform offers no cheap reading. */
static size_t process_rss_kb(void) {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters;
    memset(&counters, 0, sizeof(counters));
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters))) {
        return 0;
    }
    return (size_t)(counters.WorkingSetSize / 1024);
#elif defined(__linux__)
    FILE *file = fopen("/proc/self/statm", "r");
    unsigned long total = 0;
    unsigned long resident = 0;
    if (file == NULL || fscanf(file, "%lu %lu", &total, &resident) != 2) {
        if (file != NULL) {
            fclose(file);
        }
        return 0;
    }
    fclose(file);
    long page = sysconf(_SC_PAGESIZE);
    return page > 0 ? (size_t)(resident * (unsigned long)page / 1024) : 0;
#else
    return 0;
#endif
}

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static int write_file(const char *path, const char *text) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    size_t len = strlen(text);
    int ok = fwrite(text, 1, len, file) == len;
    fclose(file);
    return ok ? 0 : -1;
}

int main(void) {
    char dir[512];
    snprintf(dir, sizeof(dir), "holo-sql-%d", (int)get_pid());
    make_dir(dir);
    char nodes_path[600];
    snprintf(nodes_path, sizeof(nodes_path), "%s/nodes.jsonl", dir);
    write_file(nodes_path,
               "{\"id\":\"a\",\"type\":\"article\",\"props\":{\"dynasty\":\"宋\",\"text\":\"宋代 东坡肉\"}}\n"
               "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"dynasty\":\"宋\",\"text\":\"宋 页\"}}\n"
               "{\"id\":\"c\",\"type\":\"article\",\"props\":{\"dynasty\":\"清\",\"text\":\"清 宫保鸡丁\"}}\n");
    {
        char edges_path[600];
        snprintf(edges_path, sizeof(edges_path), "%s/edges.jsonl", dir);
        write_file(edges_path, "{\"src\":\"a\",\"label\":\"part_of\",\"dst\":\"c\"}\n");
    }

    char error[512] = {0};
    HoloStore *store = holo_store_open(dir, error, sizeof(error));
    check("open the store", store != NULL);
    if (store != NULL) {
        char out[4096];
        check("select ids by type",
              holo_sql_run(store, "SELECT id FROM nodes WHERE type = 'article'",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"a\"") != NULL && strstr(out, "\"c\"") != NULL &&
                  strstr(out, "\"b\"") == NULL);
        check("select a property",
              holo_sql_run(store,
                           "SELECT id, prop('dynasty') FROM nodes WHERE prop('dynasty') = '宋'",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"prop:dynasty\"") != NULL &&
                  strstr(out, "\"a\"") != NULL && strstr(out, "\"b\"") != NULL &&
                  strstr(out, "\"c\"") == NULL);
        check("limit stops early",
              holo_sql_run(store, "SELECT id FROM nodes LIMIT 1", out, sizeof(out),
                           error, sizeof(error)) == 0 &&
                  strstr(out, "[{\"id\":\"a\"}]") != NULL);
        check("conditions combine with AND",
              holo_sql_run(store,
                           "SELECT id FROM nodes WHERE type = 'article' AND prop('dynasty') = '宋'",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"a\"") != NULL && strstr(out, "\"c\"") == NULL);
        check("order by id ascending",
              holo_sql_run(store, "SELECT id FROM nodes ORDER BY id",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "[{\"id\":\"a\"},{\"id\":\"b\"},{\"id\":\"c\"}]") != NULL);
        check("order by id descending",
              holo_sql_run(store, "SELECT id FROM nodes ORDER BY id DESC LIMIT 1",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "[{\"id\":\"c\"}]") != NULL);
        check("order by a property",
              holo_sql_run(store,
                           "SELECT id, prop('dynasty') FROM nodes ORDER BY prop('dynasty') DESC LIMIT 1",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"c\"") != NULL && strstr(out, "清") != NULL);
        check("explain uses the type index",
              holo_sql_run(store, "EXPLAIN SELECT id FROM nodes WHERE type = 'article'",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"access\":\"type_index\"") != NULL &&
                  strstr(out, "\"conditions\":1") != NULL);
        check("build the text index",
              holo_store_build_text_index(dir, "text", error, sizeof(error)) == 0);
        holo_store_free(store);
        store = holo_store_open(dir, error, sizeof(error));
        check("reopen after indexing", store != NULL);
        check("MATCH finds nodes through the text index",
              holo_sql_run(store, "SELECT id FROM nodes WHERE MATCH('宋')",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"a\"") != NULL && strstr(out, "\"b\"") != NULL);
        check("MATCH combines with property conditions",
              holo_sql_run(store,
                           "SELECT id FROM nodes WHERE MATCH('宋') AND prop('dynasty') = '宋'",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"a\"") != NULL && strstr(out, "\"b\"") != NULL);
        check("EXPLAIN reports the text index",
              holo_sql_run(store, "EXPLAIN SELECT id FROM nodes WHERE MATCH('宋')",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"access\":\"text_index\"") != NULL);
        check("out() follows an edge",
              holo_sql_run(store, "SELECT id FROM nodes WHERE out('part_of', 'c')",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"a\"") != NULL && strstr(out, "\"b\"") == NULL);
        check("in() follows the reverse direction",
              holo_sql_run(store, "SELECT id FROM nodes WHERE in('part_of', 'a')",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"c\"") != NULL && strstr(out, "\"a\"") == NULL);
        check("EXPLAIN reports the edge index",
              holo_sql_run(store, "EXPLAIN SELECT id FROM nodes WHERE out('part_of', 'c')",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"access\":\"edge_index\"") != NULL);
        check("FROM edges lists the edge",
              holo_sql_run(store, "SELECT src, label, dst FROM edges", out,
                           sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"src\":\"a\"") != NULL &&
                  strstr(out, "\"label\":\"part_of\"") != NULL &&
                  strstr(out, "\"dst\":\"c\"") != NULL);
        check("edges accept conditions",
              holo_sql_run(store,
                           "SELECT dst FROM edges WHERE src = 'a' AND label = 'part_of'",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"d\"") == NULL && strstr(out, "\"c\"") != NULL);
        check("EXPLAIN names edges",
              holo_sql_run(store, "EXPLAIN SELECT src FROM edges", out,
                           sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"table\":\"edges\"") != NULL &&
                  strstr(out, "\"materialized\":false") != NULL);
        check("OFFSET skips rows",
              holo_sql_run(store,
                           "SELECT id FROM nodes ORDER BY id LIMIT 1 OFFSET 1", out,
                           sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"b\"") != NULL && strstr(out, "\"a\"") == NULL);
        check("OFFSET without LIMIT",
              holo_sql_run(store, "SELECT id FROM nodes ORDER BY id OFFSET 2",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"c\"") != NULL && strstr(out, "\"a\"") == NULL);
        check("OFFSET with junk is rejected",
              holo_sql_run(store, "SELECT id FROM nodes OFFSET 1x", out,
                           sizeof(out), error, sizeof(error)) != 0);
        check("JOIN pairs nodes with edges",
              holo_sql_run(store,
                           "SELECT nodes.id, edges.dst FROM nodes JOIN edges "
                           "ON nodes.id = edges.src",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"id\":\"a\"") != NULL &&
                  strstr(out, "\"dst\":\"c\"") != NULL &&
                  strstr(out, "\"id\":\"b\"") == NULL);
        check("JOIN works in the reverse direction",
              holo_sql_run(store,
                           "SELECT id, src FROM nodes JOIN edges "
                           "ON edges.dst = nodes.id",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"id\":\"c\"") != NULL &&
                  strstr(out, "\"src\":\"a\"") != NULL);
        check("JOIN filters on both sides",
              holo_sql_run(store,
                           "SELECT nodes.id FROM nodes JOIN edges "
                           "ON nodes.id = edges.src "
                           "WHERE edges.label = 'part_of' AND nodes.id = 'a'",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"a\"") != NULL &&
                  strstr(out, "\"b\"") == NULL && strstr(out, "\"c\"") == NULL);
        check("EXPLAIN reports the join",
              holo_sql_run(store,
                           "EXPLAIN SELECT nodes.id FROM nodes JOIN edges "
                           "ON nodes.id = edges.src",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"outer\":\"nodes\"") != NULL &&
                  strstr(out, "\"inner\":\"edges\"") != NULL &&
                  strstr(out, "\"on\":\"id=src\"") != NULL &&
                  strstr(out, "\"access\":\"edge_index\"") != NULL);
        check("unsupported join is rejected",
              holo_sql_run(store,
                           "SELECT id FROM nodes JOIN nodes ON nodes.id = nodes.id",
                           out, sizeof(out), error, sizeof(error)) != 0);
        check("unqualified join column is rejected",
              holo_sql_run(store,
                           "SELECT mystery FROM nodes JOIN edges "
                           "ON nodes.id = edges.src",
                           out, sizeof(out), error, sizeof(error)) != 0);
        check("join on a non-id node column is rejected",
              holo_sql_run(store,
                           "SELECT id FROM nodes JOIN edges "
                           "ON nodes.type = edges.label",
                           out, sizeof(out), error, sizeof(error)) != 0);
        check("COUNT(*) over nodes",
              holo_sql_run(store, "SELECT COUNT(*) FROM nodes", out,
                           sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out, "[{\"count\":3}]\n") == 0);
        check("COUNT(*) respects WHERE",
              holo_sql_run(store, "SELECT COUNT(*) FROM nodes WHERE type = 'article'",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out, "[{\"count\":2}]\n") == 0);
        check("COUNT(column) counts non-null",
              holo_sql_run(store, "SELECT COUNT(id) FROM nodes", out,
                           sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out, "[{\"count\":3}]\n") == 0);
        check("COUNT(*) over edges",
              holo_sql_run(store, "SELECT COUNT(*) FROM edges", out,
                           sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out, "[{\"count\":1}]\n") == 0);
        check("GROUP BY a property",
              holo_sql_run(store, "SELECT COUNT(*) FROM nodes GROUP BY prop('dynasty')",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"prop:dynasty\":\"宋\"") != NULL &&
                  strstr(out, "\"count\":2") != NULL &&
                  strstr(out, "\"清\"") != NULL &&
                  strstr(out, "\"count\":1") != NULL);
        check("GROUP BY by type",
              holo_sql_run(store, "SELECT COUNT(*) FROM nodes GROUP BY type", out,
                           sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"article\"") != NULL &&
                  strstr(out, "\"count\":2") != NULL);
        check("GROUP BY projects the selected type column",
              holo_sql_run(store, "SELECT type, COUNT(*) FROM nodes GROUP BY type",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"article\"") != NULL &&
                  strstr(out, "\"count\":2") != NULL);
        check("GROUP BY rejects a different selected column",
              holo_sql_run(store, "SELECT id, COUNT(*) FROM nodes GROUP BY type",
                           out, sizeof(out), error, sizeof(error)) != 0);
        check("GROUP BY projects the selected property column",
              holo_sql_run(store,
                           "SELECT prop('dynasty'), COUNT(*) FROM nodes "
                           "GROUP BY prop('dynasty')",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"prop:dynasty\"") != NULL &&
                  strstr(out, "\"count\":2") != NULL);
        check("GROUP BY ORDER BY group column DESC",
              holo_sql_run(store,
                           "SELECT type, COUNT(*) FROM nodes GROUP BY type "
                           "ORDER BY type DESC",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"page\"") != NULL &&
                  strstr(out, "\"type\":\"article\"") != NULL &&
                  strstr(out, "\"type\":\"page\"") < strstr(out, "\"type\":\"article\""));
        check("GROUP BY ORDER BY a different column is rejected",
              holo_sql_run(store,
                           "SELECT type, COUNT(*) FROM nodes GROUP BY type "
                           "ORDER BY id",
                           out, sizeof(out), error, sizeof(error)) != 0);
        check("GROUP BY ORDER BY COUNT(*) DESC",
              holo_sql_run(store,
                           "SELECT type, COUNT(*) FROM nodes GROUP BY type "
                           "ORDER BY COUNT(*) DESC",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"article\"") != NULL &&
                  strstr(out, "\"type\":\"page\"") != NULL &&
                  strstr(out, "\"type\":\"article\"") < strstr(out, "\"type\":\"page\""));
        check("GROUP BY ORDER BY COUNT(*) ASC",
              holo_sql_run(store,
                           "SELECT type, COUNT(*) FROM nodes GROUP BY type "
                           "ORDER BY COUNT(*) ASC",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"page\"") != NULL &&
                  strstr(out, "\"type\":\"article\"") != NULL &&
                  strstr(out, "\"type\":\"page\"") < strstr(out, "\"type\":\"article\""));
        check("GROUP BY ORDER BY COUNT(*) applies LIMIT after sorting",
              holo_sql_run(store,
                           "SELECT type, COUNT(*) FROM nodes GROUP BY type "
                           "ORDER BY COUNT(*) DESC LIMIT 1",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"article\"") != NULL &&
                  strstr(out, "\"type\":\"page\"") == NULL);
        check("GROUP BY HAVING COUNT(*) > 1",
              holo_sql_run(store,
                           "SELECT type, COUNT(*) FROM nodes GROUP BY type "
                           "HAVING COUNT(*) > 1",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"article\"") != NULL &&
                  strstr(out, "\"type\":\"page\"") == NULL);
        check("GROUP BY HAVING COUNT(*) = 1",
              holo_sql_run(store,
                           "SELECT type, COUNT(*) FROM nodes GROUP BY type "
                           "HAVING COUNT(*) = 1",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"page\"") != NULL &&
                  strstr(out, "\"type\":\"article\"") == NULL);
        check("HAVING COUNT(*) on a plain aggregate",
              holo_sql_run(store,
                           "SELECT COUNT(*) FROM nodes HAVING COUNT(*) >= 3",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out, "[{\"count\":3}]\n") == 0);
        check("HAVING COUNT(*) can filter out a plain aggregate",
              holo_sql_run(store,
                           "SELECT COUNT(*) FROM nodes HAVING COUNT(*) > 3",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out, "[]\n") == 0);
        check("HAVING COUNT(*) works with a property group",
              holo_sql_run(store,
                           "SELECT prop('dynasty'), COUNT(*) FROM nodes "
                           "GROUP BY prop('dynasty') HAVING COUNT(*) > 1",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"prop:dynasty\"") != NULL &&
                  strstr(out, "\"count\":2") != NULL);
        check("HAVING COUNT(column) comparison",
              holo_sql_run(store,
                           "SELECT COUNT(id) FROM nodes GROUP BY type "
                           "HAVING COUNT(id) > 1",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"article\"") != NULL &&
                  strstr(out, "\"count\":2") != NULL);
        check("HAVING COUNT(*) BETWEEN two bounds",
              holo_sql_run(store,
                           "SELECT type, COUNT(*) FROM nodes GROUP BY type "
                           "HAVING COUNT(*) BETWEEN 1 AND 1",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"page\"") != NULL &&
                  strstr(out, "\"type\":\"article\"") == NULL);
        check("HAVING COUNT(*) BETWEEN on a plain aggregate",
              holo_sql_run(store,
                           "SELECT COUNT(*) FROM nodes HAVING COUNT(*) BETWEEN 3 AND 3",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out, "[{\"count\":3}]\n") == 0);
        check("HAVING COUNT(*) NOT BETWEEN excludes the range",
              holo_sql_run(store,
                           "SELECT type, COUNT(*) FROM nodes GROUP BY type "
                           "HAVING COUNT(*) NOT BETWEEN 1 AND 1",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"article\"") != NULL &&
                  strstr(out, "\"type\":\"page\"") == NULL);
        check("HAVING COUNT(*) NOT BETWEEN on a plain aggregate",
              holo_sql_run(store,
                           "SELECT COUNT(*) FROM nodes HAVING COUNT(*) NOT BETWEEN 1 AND 2",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strcmp(out, "[{\"count\":3}]\n") == 0);
        check("ORDER BY COUNT(column) DESC sorts grouped rows by count",
              holo_sql_run(store,
                           "SELECT type, COUNT(*) FROM nodes GROUP BY type "
                           "ORDER BY COUNT(id) DESC",
                           out, sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"type\":\"article\"") != NULL &&
                  strstr(out, "\"type\":\"page\"") != NULL &&
                  strstr(out, "\"type\":\"article\"") < strstr(out, "\"type\":\"page\""));
        check("EXPLAIN reports the aggregate",
              holo_sql_run(store,
                           "EXPLAIN SELECT COUNT(*) FROM nodes GROUP BY type", out,
                           sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"aggregate\":\"count\"") != NULL &&
                  strstr(out, "\"group_by\":\"type\"") != NULL &&
                  strstr(out, "\"materialized\":true") != NULL);
        check("GROUP BY without COUNT is rejected",
              holo_sql_run(store, "SELECT id FROM nodes GROUP BY type", out,
                           sizeof(out), error, sizeof(error)) != 0);
        check("ORDER BY with COUNT is rejected",
              holo_sql_run(store, "SELECT COUNT(*) FROM nodes ORDER BY id", out,
                           sizeof(out), error, sizeof(error)) != 0);
        check("COUNT on a missing column is rejected",
              holo_sql_run(store, "SELECT COUNT(mystery) FROM nodes", out,
                           sizeof(out), error, sizeof(error)) != 0);
        check("aggregation on a JOIN is rejected",
              holo_sql_run(store,
                           "SELECT COUNT(*) FROM nodes JOIN edges "
                           "ON nodes.id = edges.src",
                           out, sizeof(out), error, sizeof(error)) != 0);
        check("EXPLAIN reports materialization honestly",
              holo_sql_run(store, "EXPLAIN SELECT id FROM nodes ORDER BY id", out,
                           sizeof(out), error, sizeof(error)) == 0 &&
                  strstr(out, "\"materialized\":true") != NULL);
        {
            char row[256];
            HoloSqlCursor *cursor = holo_sql_cursor_open(
                store, NULL, "SELECT id FROM nodes ORDER BY id", error,
                sizeof(error));
            check("cursor opens", cursor != NULL);
            if (cursor != NULL) {
                check("cursor reports the row count",
                      holo_sql_cursor_row_count(cursor) == 3);
                check("cursor yields one row at a time",
                      holo_sql_cursor_next(cursor, row, sizeof(row), error,
                                           sizeof(error)) == 1 &&
                          strcmp(row, "{\"id\":\"a\"}") == 0);
                check("cursor advances",
                      holo_sql_cursor_next(cursor, row, sizeof(row), error,
                                           sizeof(error)) == 1 &&
                          strcmp(row, "{\"id\":\"b\"}") == 0);
                check("cursor exhausts",
                      holo_sql_cursor_next(cursor, row, sizeof(row), error,
                                           sizeof(error)) == 1 &&
                          holo_sql_cursor_next(cursor, row, sizeof(row), error,
                                               sizeof(error)) == 0);
                holo_sql_cursor_close(cursor);
            }
            HoloSqlCursor *paged = holo_sql_cursor_open(
                store, NULL, "SELECT id FROM nodes ORDER BY id LIMIT 1 OFFSET 1",
                error, sizeof(error));
            check("cursor honours LIMIT and OFFSET",
                  paged != NULL &&
                      holo_sql_cursor_next(paged, row, sizeof(row), error,
                                           sizeof(error)) == 1 &&
                      strcmp(row, "{\"id\":\"b\"}") == 0 &&
                      holo_sql_cursor_next(paged, row, sizeof(row), error,
                                           sizeof(error)) == 0);
            holo_sql_cursor_close(paged);
        }
        check("trailing semicolon is accepted",
              holo_sql_run(store, "SELECT id FROM nodes;", out, sizeof(out), error,
                           sizeof(error)) == 0);
        check("missing FROM is rejected",
              holo_sql_run(store, "SELECT id", out, sizeof(out), error,
                           sizeof(error)) != 0);
        check("write statements are rejected",
              holo_sql_run(store, "DELETE FROM nodes", out, sizeof(out), error,
                           sizeof(error)) != 0);
        check("unknown table is rejected",
              holo_sql_run(store, "SELECT id FROM edges", out, sizeof(out), error,
                           sizeof(error)) != 0);
        check("unterminated string is rejected",
              holo_sql_run(store, "SELECT id FROM nodes WHERE type = 'article",
                           out, sizeof(out), error, sizeof(error)) != 0);
        check("small output buffer is rejected",
              holo_sql_run(store, "SELECT id FROM nodes", out, 2, error,
                           sizeof(error)) != 0);
        holo_store_free(store);
    }

    /* Phase 0 regressions: G1 (honest EXPLAIN + real index use), G2 (MATCH
     * intersection), G3 (control-character escaping), G4 (typed props). */
    {
        char tdir[512];
        snprintf(tdir, sizeof(tdir), "holo-sql-t-%d", (int)get_pid());
        make_dir(tdir);
        char tpath[600];
        snprintf(tpath, sizeof(tpath), "%s/nodes.jsonl", tdir);
        write_file(tpath,
                   "{\"id\":\"n1\",\"type\":\"doc\",\"props\":{\"text\":\"宋 记\"}}\n"
                   "{\"id\":\"n2\",\"type\":\"doc\",\"props\":{\"text\":\"记 康\"}}\n"
                   "{\"id\":\"n3\",\"type\":\"doc\",\"props\":{\"text\":\"宋 记 康\"}}\n"
                   "{\"id\":\"r1\",\"type\":\"recipe\",\"props\":{\"name\":\"东坡肉\","
                   "\"dynasty\":\"宋\",\"rows\":4924,\"note\":\"line1\\nline2 \\\"q\\\"\"}}\n");
        char terror[512] = {0};
        char tout[2048];
        char before[2048];
        HoloStore *ts = holo_store_open(tdir, terror, sizeof(terror));
        check("typed fixture opens", ts != NULL);
        if (ts != NULL) {
            check("unindexed property query runs",
                  holo_sql_run(ts,
                               "SELECT id FROM nodes WHERE prop('dynasty') = '宋'",
                               before, sizeof(before), terror,
                               sizeof(terror)) == 0 &&
                      strstr(before, "\"r1\"") != NULL);
            check("unindexed EXPLAIN says full scan",
                  holo_sql_run(ts,
                               "EXPLAIN SELECT id FROM nodes WHERE prop('dynasty') = '宋'",
                               tout, sizeof(tout), terror, sizeof(terror)) == 0 &&
                      strstr(tout, "\"access\":\"full_scan\"") != NULL);
            check("integer prop is visible as a number",
                  holo_sql_run(
                      ts, "SELECT prop('rows') FROM nodes WHERE prop('name') = '东坡肉'",
                      tout, sizeof(tout), terror, sizeof(terror)) == 0 &&
                      strstr(tout, "\"prop:rows\":4924") != NULL);
            check("integer prop compares numerically",
                  holo_sql_run(ts,
                               "SELECT id FROM nodes WHERE prop('rows') = '4924'",
                               tout, sizeof(tout), terror, sizeof(terror)) == 0 &&
                      strstr(tout, "\"r1\"") != NULL);
            check("integer prop rejects a different number",
                  holo_sql_run(ts,
                               "SELECT id FROM nodes WHERE prop('rows') = '4925'",
                               tout, sizeof(tout), terror, sizeof(terror)) == 0 &&
                      strstr(tout, "r1") == NULL);
            check("string prop does not equal a number",
                  holo_sql_run(ts,
                               "SELECT id FROM nodes WHERE prop('name') = '4924'",
                               tout, sizeof(tout), terror, sizeof(terror)) == 0 &&
                      strstr(tout, "r1") == NULL);
            check("control characters are escaped",
                  holo_sql_run(ts,
                               "SELECT prop('note') FROM nodes WHERE prop('name') = '东坡肉'",
                               tout, sizeof(tout), terror, sizeof(terror)) == 0 &&
                      strstr(tout, "line1\\nline2") != NULL &&
                      strstr(tout, "line1\nline2") == NULL &&
                      strstr(tout, "\\\"q\\\"") != NULL);
            check("LIMIT with trailing junk is rejected",
                  holo_sql_run(ts, "SELECT id FROM nodes LIMIT 10abc", tout,
                               sizeof(tout), terror, sizeof(terror)) != 0);
            check("build the property index",
                  holo_store_build_index(tdir, terror, sizeof(terror)) == 0);
            check("build the text index on this fixture",
                  holo_store_build_text_index(tdir, "text", terror,
                                              sizeof(terror)) == 0);
            holo_store_free(ts);
            ts = holo_store_open(tdir, terror, sizeof(terror));
            check("indexed fixture reopens",
                  ts != NULL && holo_store_has_index(ts));
            if (ts != NULL) {
                check("indexed EXPLAIN reports the index",
                      holo_sql_run(
                          ts, "EXPLAIN SELECT id FROM nodes WHERE prop('dynasty') = '宋'",
                          tout, sizeof(tout), terror, sizeof(terror)) == 0 &&
                          strstr(tout, "\"access\":\"index\"") != NULL);
                check("index and scan agree",
                      holo_sql_run(
                          ts, "SELECT id FROM nodes WHERE prop('dynasty') = '宋'", tout,
                          sizeof(tout), terror, sizeof(terror)) == 0 &&
                          strcmp(tout, before) == 0);
                check("MATCH AND MATCH intersects",
                      holo_sql_run(ts,
                                   "SELECT id FROM nodes WHERE MATCH('宋') AND MATCH('康')",
                                   tout, sizeof(tout), terror, sizeof(terror)) == 0 &&
                          strstr(tout, "\"n3\"") != NULL &&
                          strstr(tout, "n1") == NULL && strstr(tout, "n2") == NULL);
                check("single MATCH still matches",
                      holo_sql_run(ts, "SELECT id FROM nodes WHERE MATCH('宋')", tout,
                                   sizeof(tout), terror, sizeof(terror)) == 0 &&
                          strstr(tout, "\"n1\"") != NULL &&
                          strstr(tout, "\"n3\"") != NULL &&
                          strstr(tout, "n2") == NULL);
                holo_store_free(ts);
            }
        }
        {
            char props_path[600];
            char text_path[600];
            char index_dir[600];
            snprintf(props_path, sizeof(props_path), "%s/index/props.jsonl", tdir);
            snprintf(text_path, sizeof(text_path), "%s/index/text.jsonl", tdir);
            snprintf(index_dir, sizeof(index_dir), "%s/index", tdir);
            remove(props_path);
            remove(text_path);
#ifdef _WIN32
            _rmdir(index_dir);
#else
            rmdir(index_dir);
#endif
        }
        remove(tpath);
#ifdef _WIN32
        _rmdir(tdir);
#else
        rmdir(tdir);
#endif
    }

    /* Item 1: table nodes via a catalog (D5: table.json is the column truth). */
    {
        char tdir[512];
        char udir[512];
        char unitdir[600];
        char payloaddir[700];
        char nodes_p[700];
        char schema_p[800];
        char csv_p[800];
        snprintf(tdir, sizeof(tdir), "holo-sql-tbl-%d", (int)get_pid());
        snprintf(udir, sizeof(udir), "holo-sql-units-%d", (int)get_pid());
        make_dir(tdir);
        make_dir(udir);
        snprintf(unitdir, sizeof(unitdir), "%s/u-recipes", udir);
        make_dir(unitdir);
        snprintf(payloaddir, sizeof(payloaddir), "%s/payload", unitdir);
        make_dir(payloaddir);
        snprintf(nodes_p, sizeof(nodes_p), "%s/nodes.jsonl", tdir);
        snprintf(schema_p, sizeof(schema_p), "%s/table.json", payloaddir);
        snprintf(csv_p, sizeof(csv_p), "%s/data.csv", payloaddir);
        write_file(nodes_p,
                   "{\"id\":\"table-recipes\",\"type\":\"table\",\"props\":"
                   "{\"unit\":\"u-recipes\",\"file\":\"data.csv\"}}\n");
        write_file(schema_p,
                   "{\"version\":1,\"name\":\"recipes\",\"delimiter\":\",\","
                   "\"columns\":[{\"name\":\"菜名\",\"type\":\"text\"},"
                   "{\"name\":\"时代\",\"type\":\"text\"},"
                   "{\"name\":\"rows\",\"type\":\"integer\"}]}\n");
        write_file(csv_p,
                   "菜名,时代,rows\n"
                   "东坡肉,宋,4924\n"
                   "宫保鸡丁,清,12\n"
                   "宋嫂鱼羹,宋,7\n");
        char terr[512] = {0};
        char tout[2048];
        HoloStore *ts = holo_store_open(tdir, terr, sizeof(terr));
        check("table fixture opens", ts != NULL);
        if (ts != NULL) {
            check("no catalog means unknown table",
                  holo_sql_run(ts,
                               "SELECT 菜名 FROM recipes WHERE 时代 = '宋'", tout,
                               sizeof(tout), terr, sizeof(terr)) != 0);
            HoloSqlTables *tables =
                holo_sql_tables_open(ts, udir, terr, sizeof(terr));
            check("table catalog opens", tables != NULL);
            if (tables != NULL) {
                check("column select with WHERE and ORDER BY",
                      holo_sql_run_with_tables(
                          ts, tables,
                          "SELECT 菜名 FROM recipes WHERE 时代 = '宋' ORDER BY 菜名",
                          tout, sizeof(tout), terr, sizeof(terr)) == 0 &&
                          strstr(tout, "东坡肉") != NULL &&
                          strstr(tout, "宋嫂鱼羹") != NULL &&
                          strstr(tout, "宫保鸡丁") == NULL &&
                          strstr(tout, "东坡肉") < strstr(tout, "宋嫂鱼羹"));
                check("prop('列名') is the same column",
                      holo_sql_run_with_tables(
                          ts, tables,
                          "SELECT prop('菜名') FROM recipes WHERE prop('时代') = '宋'",
                          tout, sizeof(tout), terr, sizeof(terr)) == 0 &&
                          strstr(tout, "\"prop:菜名\"") != NULL &&
                          strstr(tout, "东坡肉") != NULL);
                check("integer column orders numerically",
                      holo_sql_run_with_tables(
                          ts, tables,
                          "SELECT 菜名 FROM recipes ORDER BY rows DESC LIMIT 1",
                          tout, sizeof(tout), terr, sizeof(terr)) == 0 &&
                          strstr(tout, "东坡肉") != NULL);
                check("integer column compares numerically",
                      holo_sql_run_with_tables(
                          ts, tables,
                          "SELECT 菜名 FROM recipes WHERE rows = '4924'", tout,
                          sizeof(tout), terr, sizeof(terr)) == 0 &&
                          strstr(tout, "东坡肉") != NULL &&
                          strstr(tout, "宫保鸡丁") == NULL);
                check("EXPLAIN names the table",
                      holo_sql_run_with_tables(
                          ts, tables,
                          "EXPLAIN SELECT 菜名 FROM recipes WHERE 时代 = '宋'",
                          tout, sizeof(tout), terr, sizeof(terr)) == 0 &&
                          strstr(tout, "\"table\":\"recipes\"") != NULL &&
                          strstr(tout, "\"access\":\"full_scan\"") != NULL);
                check("missing column is rejected",
                      holo_sql_run_with_tables(
                          ts, tables, "SELECT 不存在 FROM recipes", tout,
                          sizeof(tout), terr, sizeof(terr)) != 0);
                check("id is not a column of the table",
                      holo_sql_run_with_tables(ts, tables,
                                               "SELECT id FROM recipes", tout,
                                               sizeof(tout), terr,
                                               sizeof(terr)) != 0);
                check("MATCH is rejected on table sources",
                      holo_sql_run_with_tables(
                          ts, tables, "SELECT 菜名 FROM recipes WHERE MATCH('宋')",
                          tout, sizeof(tout), terr, sizeof(terr)) != 0);
                check("COUNT(*) over a table",
                      holo_sql_run_with_tables(ts, tables,
                                               "SELECT COUNT(*) FROM recipes",
                                               tout, sizeof(tout), terr,
                                               sizeof(terr)) == 0 &&
                          strstr(tout, "\"count\":3") != NULL);
                check("GROUP BY a table column",
                      holo_sql_run_with_tables(
                          ts, tables,
                          "SELECT COUNT(*) FROM recipes GROUP BY 时代", tout,
                          sizeof(tout), terr, sizeof(terr)) == 0 &&
                          strstr(tout, "\"时代\":\"宋\"") != NULL &&
                          strstr(tout, "\"count\":2") != NULL &&
                          strstr(tout, "\"清\"") != NULL);
                check("nodes still work with a catalog loaded",
                      holo_sql_run_with_tables(
                          ts, tables, "SELECT id FROM nodes", tout,
                          sizeof(tout), terr, sizeof(terr)) == 0 &&
                          strstr(tout, "\"table-recipes\"") != NULL);
                holo_sql_tables_free(tables);
            }
            holo_store_free(ts);
        }
        /* A second table claiming the same name is an error, not a winner. */
        {
            char dup_nodes[700];
            char udir2[512];
            char unit2[600];
            char payload2[700];
            char schema2[800];
            snprintf(udir2, sizeof(udir2), "holo-sql-units2-%d", (int)get_pid());
            make_dir(udir2);
            snprintf(unit2, sizeof(unit2), "%s/u-dup", udir2);
            make_dir(unit2);
            snprintf(payload2, sizeof(payload2), "%s/payload", unit2);
            make_dir(payload2);
            snprintf(schema2, sizeof(schema2), "%s/table.json", payload2);
            write_file(schema2,
                       "{\"name\":\"recipes\",\"columns\":[{\"name\":\"x\"}]}\n");
            snprintf(dup_nodes, sizeof(dup_nodes), "%s/nodes.jsonl", tdir);
            write_file(dup_nodes,
                       "{\"id\":\"table-recipes\",\"type\":\"table\",\"props\":"
                       "{\"unit\":\"u-recipes\",\"file\":\"data.csv\"}}\n"
                       "{\"id\":\"table-dup\",\"type\":\"table\",\"props\":"
                       "{\"unit\":\"u-dup\",\"file\":\"data.csv\"}}\n");
            HoloStore *dup = holo_store_open(tdir, terr, sizeof(terr));
            HoloSqlTables *tables =
                dup != NULL ? holo_sql_tables_open(dup, udir, terr, sizeof(terr))
                            : NULL;
            check("duplicate table names are rejected", tables == NULL);
            if (dup != NULL) {
                holo_store_free(dup);
            }
            remove(schema2);
#ifdef _WIN32
            _rmdir(payload2);
            _rmdir(unit2);
            _rmdir(udir2);
#else
            rmdir(payload2);
            rmdir(unit2);
            rmdir(udir2);
#endif
        }
        remove(csv_p);
        remove(schema_p);
        remove(nodes_p);
#ifdef _WIN32
        _rmdir(payloaddir);
        _rmdir(unitdir);
        _rmdir(udir);
        _rmdir(tdir);
#else
        rmdir(payloaddir);
        rmdir(unitdir);
        rmdir(udir);
        rmdir(tdir);
#endif
    }

    {
        char index_props[600];
        char index_text[600];
        char index_dir[600];
        snprintf(index_props, sizeof(index_props), "%s/index/props.jsonl", dir);
        snprintf(index_text, sizeof(index_text), "%s/index/text.jsonl", dir);
        snprintf(index_dir, sizeof(index_dir), "%s/index", dir);
        remove(index_props);
        remove(index_text);
#ifdef _WIN32
        _rmdir(index_dir);
#else
        rmdir(index_dir);
#endif
    }
    remove(nodes_path);
#ifdef _WIN32
    _rmdir(dir);
#else
    rmdir(dir);
#endif
    /* PHRASE / NEAR: token positions decide what a plain AND cannot. */
    {
        char pdir[512];
        snprintf(pdir, sizeof(pdir), "holo-sql-phrase-%d", (int)get_pid());
        make_dir(pdir);
        char pnodes[600];
        snprintf(pnodes, sizeof(pnodes), "%s/nodes.jsonl", pdir);
        write_file(pnodes,
                   "{\"id\":\"p1\",\"type\":\"page\",\"props\":{\"text\":\"中國\"}}\n"
                   "{\"id\":\"p2\",\"type\":\"page\",\"props\":{\"text\":\"國中\"}}\n"
                   "{\"id\":\"p3\",\"type\":\"page\",\"props\":{\"text\":\"中 人 國\"}}\n"
                   "{\"id\":\"p4\",\"type\":\"page\",\"props\":{\"text\":\"中 國 中 國\"}}\n");
        char perror[512] = {0};
        HoloStore *ps = holo_store_open(pdir, perror, sizeof(perror));
        check("open the phrase store", ps != NULL);
        if (ps != NULL) {
            check("build the phrase index",
                  holo_store_build_text_index(pdir, "text", perror, sizeof(perror)) == 0);
            holo_store_free(ps);
            ps = holo_store_open(pdir, perror, sizeof(perror));
            check("reopen the phrase store", ps != NULL);
            if (ps != NULL) {
                char out[2048];
                check("plain AND matches both orders",
                      holo_sql_run(ps, "SELECT id FROM nodes WHERE MATCH('中國')",
                                   out, sizeof(out), perror, sizeof(perror)) == 0 &&
                          strstr(out, "\"p1\"") != NULL && strstr(out, "\"p2\"") != NULL);
                check("PHRASE is order sensitive",
                      holo_sql_run(ps, "SELECT id FROM nodes WHERE MATCH PHRASE('中國')",
                                   out, sizeof(out), perror, sizeof(perror)) == 0 &&
                          strstr(out, "\"p1\"") != NULL && strstr(out, "\"p2\"") == NULL &&
                          strstr(out, "\"p3\"") == NULL);
                check("the reversed phrase matches the other page",
                      holo_sql_run(ps, "SELECT id FROM nodes WHERE MATCH PHRASE('國中')",
                                   out, sizeof(out), perror, sizeof(perror)) == 0 &&
                          strstr(out, "\"p2\"") != NULL && strstr(out, "\"p1\"") == NULL);
                check("PHRASE skips a gap",
                      holo_sql_run(ps, "SELECT id FROM nodes WHERE MATCH PHRASE('中 國')",
                                   out, sizeof(out), perror, sizeof(perror)) == 0 &&
                          strstr(out, "\"p1\"") != NULL && strstr(out, "\"p3\"") == NULL);
                check("NEAR window of 3 includes the gapped page",
                      holo_sql_run(ps, "SELECT id FROM nodes WHERE MATCH NEAR('中 國', 3)",
                                   out, sizeof(out), perror, sizeof(perror)) == 0 &&
                          strstr(out, "\"p1\"") != NULL && strstr(out, "\"p3\"") != NULL);
                check("NEAR window of 2 excludes it",
                      holo_sql_run(ps, "SELECT id FROM nodes WHERE MATCH NEAR('中 國', 2)",
                                   out, sizeof(out), perror, sizeof(perror)) == 0 &&
                          strstr(out, "\"p1\"") != NULL && strstr(out, "\"p3\"") == NULL);
                {
                    size_t hits[8];
                    double scores[8];
                    size_t count = holo_store_match_phrase(ps, "中", (size_t)-1, hits,
                                                           NULL, scores, 8);
                    double tf_one = 0.0;
                    double tf_two = 0.0;
                    for (size_t i = 0; i < count; i++) {
                        if (hits[i] == 0) {
                            tf_one = scores[i];
                        }
                        if (hits[i] == 3) {
                            tf_two = scores[i];
                        }
                    }
                    check("score grows with term frequency", count == 4 && tf_two > tf_one);
                }
                holo_store_free(ps);
                char seg[700];
#ifdef _WIN32
                snprintf(seg, sizeof(seg), "%s\\index", pdir);
#else
                snprintf(seg, sizeof(seg), "%s/index", pdir);
#endif
                {
                    char meta[800];
                    snprintf(meta, sizeof(meta), "%s/text.meta.json", seg);
                    remove(meta);
                }
                for (int i = 0; i < 8; i++) {
                    char bin[800];
                    snprintf(bin, sizeof(bin), "%s/text-%04d.bin", seg, i);
                    remove(bin);
                    char merged[800];
                    snprintf(merged, sizeof(merged), "%s/text-merge00-%04d.bin", seg, i);
                    remove(merged);
                }
#ifdef _WIN32
                _rmdir(seg);
                _rmdir(pdir);
#else
                rmdir(seg);
                rmdir(pdir);
#endif
                remove(pnodes);
            }
        }
    }
    /* ---- F12 additive regressions: JOIN, NULL, duplicate keys, pagination, ---
     * mid-stream close/reopen and cleanup of partially consumed cursors. */
    {
        char edir[512];
        char enodes[700];
        char eedges[700];
        snprintf(edir, sizeof(edir), "holo-sql-exec-%d", (int)get_pid());
        make_dir(edir);
        snprintf(enodes, sizeof(enodes), "%s/nodes.jsonl", edir);
        snprintf(eedges, sizeof(eedges), "%s/edges.jsonl", edir);
        write_file(enodes,
                   "{\"id\":\"e1\",\"type\":\"doc\",\"props\":{\"k\":\"dup\",\"v\":10,\"text\":\"alpha\"}}\n"
                   "{\"id\":\"e2\",\"type\":\"doc\",\"props\":{\"k\":\"dup\",\"v\":20,\"text\":\"alpha\"}}\n"
                   "{\"id\":\"e3\",\"type\":\"doc\",\"props\":{\"k\":\"solo\",\"v\":30,\"text\":\"beta\"}}\n"
                   "{\"id\":\"e4\",\"type\":\"doc\",\"props\":{\"v\":5,\"text\":\"alpha\"}}\n"
                   "{\"id\":\"e5\",\"type\":\"doc\",\"props\":{\"k\":null,\"v\":7}}\n"
                   "{\"id\":\"e6\",\"type\":\"doc\",\"props\":{\"k\":\"solo\",\"v\":40}}\n");
        write_file(eedges,
                   "{\"src\":\"e1\",\"label\":\"dup\",\"dst\":\"e2\"}\n"
                   "{\"src\":\"e1\",\"label\":\"dup\",\"dst\":\"e3\"}\n"
                   "{\"src\":\"e1\",\"label\":\"other\",\"dst\":\"e2\"}\n"
                   "{\"src\":\"e2\",\"label\":\"dup\",\"dst\":\"e4\"}\n");
        char eerr[512];
        memset(eerr, 0, sizeof(eerr));
        HoloStore *es = holo_store_open(edir, eerr, sizeof(eerr));
        check("exec fixture opens", es != NULL);
        if (es != NULL) {
            char eout[4096];
            char rows_all[1024];
            check("NULL props render as null and order first",
                  holo_sql_run(es,
                               "SELECT id, prop('k') FROM nodes ORDER BY prop('v') ASC",
                               eout, sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                      strcmp(eout,
                             "[{\"id\":\"e4\",\"prop:k\":null},"
                             "{\"id\":\"e5\",\"prop:k\":null},"
                             "{\"id\":\"e1\",\"prop:k\":\"dup\"},"
                             "{\"id\":\"e2\",\"prop:k\":\"dup\"},"
                             "{\"id\":\"e3\",\"prop:k\":\"solo\"},"
                             "{\"id\":\"e6\",\"prop:k\":\"solo\"}]\n") == 0);
            check("NULL group keys are skipped, duplicate keys count twice",
                  holo_sql_run(es, "SELECT COUNT(*) FROM nodes GROUP BY prop('k')",
                               eout, sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                      strcmp(eout,
                             "[{\"prop:k\":\"dup\",\"count\":2},"
                             "{\"prop:k\":\"solo\",\"count\":2}]\n") == 0);
            check("NULL never equals a literal",
                  holo_sql_run(es,
                               "SELECT COUNT(*) FROM nodes WHERE prop('k') = 'dup'",
                               eout, sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                      strcmp(eout, "[{\"count\":2}]\n") == 0);
            check("JOIN keeps duplicate pairs (two labels e1->e2)",
                  holo_sql_run(es,
                               "SELECT nodes.id, edges.dst FROM nodes JOIN edges "
                               "ON nodes.id = edges.src ORDER BY edges.dst ASC",
                               eout, sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                      strcmp(eout,
                             "[{\"id\":\"e1\",\"dst\":\"e2\"},"
                             "{\"id\":\"e1\",\"dst\":\"e2\"},"
                             "{\"id\":\"e1\",\"dst\":\"e3\"},"
                             "{\"id\":\"e2\",\"dst\":\"e4\"}]\n") == 0);
            {
                int jp_ok =
                    holo_sql_run(
                        es,
                        "SELECT nodes.id, edges.dst FROM nodes JOIN edges "
                        "ON nodes.id = edges.src WHERE prop('k') = 'dup'",
                        eout, sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                    strstr(eout, "\"id\":\"e1\"") != NULL &&
                    strstr(eout, "\"id\":\"e2\"") != NULL &&
                    strstr(eout, "\"id\":\"e3\"") == NULL;
                int pairs = 0;
                const char *p = eout;
                while ((p = strstr(p, "\"dst\":")) != NULL) {
                    pairs++;
                    p++;
                }
                check("JOIN filters the node side by prop", jp_ok && pairs == 4);
            }
            check("JOIN filters the edge side by label",
                  holo_sql_run(es,
                               "SELECT nodes.id, edges.dst FROM nodes JOIN edges "
                               "ON nodes.id = edges.src WHERE edges.label = 'other'",
                               eout, sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                      strcmp(eout, "[{\"id\":\"e1\",\"dst\":\"e2\"}]\n") == 0);
            check("pagination: LIMIT 2 OFFSET 1 after ORDER BY",
                  holo_sql_run(es,
                               "SELECT id FROM nodes ORDER BY prop('v') ASC LIMIT 2 OFFSET 1",
                               eout, sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                      strcmp(eout, "[{\"id\":\"e5\"},{\"id\":\"e1\"}]\n") == 0);
            check("pagination: OFFSET without LIMIT",
                  holo_sql_run(es,
                               "SELECT id FROM nodes ORDER BY prop('v') ASC OFFSET 4",
                               eout, sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                      strcmp(eout, "[{\"id\":\"e3\"},{\"id\":\"e6\"}]\n") == 0);
            check("pagination: LIMIT 0 emits nothing",
                  holo_sql_run(es, "SELECT id FROM nodes LIMIT 0", eout,
                               sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                      strcmp(eout, "[]\n") == 0);
            check("pagination: OFFSET past the end emits nothing",
                  holo_sql_run(es,
                               "SELECT id FROM nodes ORDER BY id OFFSET 100", eout,
                               sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                      strcmp(eout, "[]\n") == 0);
            check("pagination: aggregate LIMIT/OFFSET applies to groups",
                  holo_sql_run(es,
                               "SELECT COUNT(*) FROM nodes GROUP BY prop('k') LIMIT 1 OFFSET 1",
                               eout, sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                      strcmp(eout, "[{\"prop:k\":\"solo\",\"count\":2}]\n") == 0);
            check("cursor reports matched row count before LIMIT/OFFSET",
                  holo_sql_run(es, "SELECT id FROM nodes ORDER BY prop('v') ASC",
                               rows_all, sizeof(rows_all), eerr,
                               sizeof(eerr)) == 0 &&
                      strcmp(rows_all,
                             "[{\"id\":\"e4\"},{\"id\":\"e5\"},{\"id\":\"e1\"},"
                             "{\"id\":\"e2\"},{\"id\":\"e3\"},{\"id\":\"e6\"}]\n") == 0);
            {
                char row[256];
                HoloSqlCursor *cur = holo_sql_cursor_open(
                    es, NULL, "SELECT id FROM nodes ORDER BY prop('v') ASC LIMIT 2 OFFSET 1",
                    eerr, sizeof(eerr));
                check("paged cursor: row count is the unpaged match count",
                      cur != NULL && holo_sql_cursor_row_count(cur) == 6);
                check("paged cursor: yields the offset window",
                      cur != NULL &&
                          holo_sql_cursor_next(cur, row, sizeof(row), eerr,
                                               sizeof(eerr)) == 1 &&
                          strcmp(row, "{\"id\":\"e5\"}") == 0 &&
                          holo_sql_cursor_next(cur, row, sizeof(row), eerr,
                                               sizeof(eerr)) == 1 &&
                          strcmp(row, "{\"id\":\"e1\"}") == 0 &&
                          holo_sql_cursor_next(cur, row, sizeof(row), eerr,
                                               sizeof(eerr)) == 0);
                holo_sql_cursor_close(cur);
                /* Close a consumer mid-stream; resources must be released and a
                 * fresh cursor must see the same rows from the beginning. */
                cur = holo_sql_cursor_open(
                    es, NULL, "SELECT id FROM nodes ORDER BY prop('v') ASC", eerr,
                    sizeof(eerr));
                check("mid-stream consumer reads its first rows",
                      cur != NULL &&
                          holo_sql_cursor_next(cur, row, sizeof(row), eerr,
                                               sizeof(eerr)) == 1 &&
                          strcmp(row, "{\"id\":\"e4\"}") == 0 &&
                          holo_sql_cursor_next(cur, row, sizeof(row), eerr,
                                               sizeof(eerr)) == 1 &&
                          strcmp(row, "{\"id\":\"e5\"}") == 0);
                holo_sql_cursor_close(cur); /* abandoned before the other 4 rows */
                cur = holo_sql_cursor_open(
                    es, NULL, "SELECT id FROM nodes ORDER BY prop('v') ASC", eerr,
                    sizeof(eerr));
                int reopen_ok = cur != NULL &&
                                holo_sql_cursor_row_count(cur) == 6;
                static const char *expected_ids[] = {
                    "{\"id\":\"e4\"}", "{\"id\":\"e5\"}", "{\"id\":\"e1\"}",
                    "{\"id\":\"e2\"}", "{\"id\":\"e3\"}", "{\"id\":\"e6\"}"};
                for (size_t r = 0; r < 6 && reopen_ok; r++) {
                    memset(row, 0, sizeof(row));
                    if (holo_sql_cursor_next(cur, row, sizeof(row), eerr,
                                             sizeof(eerr)) != 1 ||
                        strcmp(row, expected_ids[r]) != 0) {
                        reopen_ok = 0;
                    }
                }
                holo_sql_cursor_close(cur);
                check("reopened consumer reads every row in order", reopen_ok);
                check("store still serves full run after mid-stream close",
                      holo_sql_run(es,
                                   "SELECT id FROM nodes ORDER BY prop('v') ASC",
                                   eout, sizeof(eout), eerr, sizeof(eerr)) == 0 &&
                          strcmp(eout, rows_all) == 0);
                /* Repeat open -> read 2 rows -> close to exercise cleanup and
                 * check RSS does not grow across abandoned cursors. */
                int loop_ok = 1;
                for (int round = 0; round < 100 && loop_ok; round++) {
                    HoloSqlCursor *c2 = holo_sql_cursor_open(
                        es, NULL, "SELECT id FROM nodes ORDER BY prop('v') ASC",
                        eerr, sizeof(eerr));
                    if (c2 == NULL) {
                        loop_ok = 0;
                        break;
                    }
                    for (int step = 0; step < 2; step++) {
                        if (holo_sql_cursor_next(c2, row, sizeof(row), eerr,
                                                 sizeof(eerr)) != 1) {
                            loop_ok = 0;
                        }
                    }
                    holo_sql_cursor_close(c2);
                }
                size_t rss_before = process_rss_kb();
                for (int round = 0; round < 500 && loop_ok; round++) {
                    HoloSqlCursor *c2 = holo_sql_cursor_open(
                        es, NULL,
                        "SELECT COUNT(*) FROM nodes GROUP BY prop('k')", eerr,
                        sizeof(eerr));
                    if (c2 == NULL ||
                        holo_sql_cursor_next(c2, row, sizeof(row), eerr,
                                             sizeof(eerr)) != 1) {
                        loop_ok = 0;
                    }
                    holo_sql_cursor_close(c2);
                }
                size_t rss_after = process_rss_kb();
                printf("INFO cursor mid-stream close/reopen: abandoned=100 "
                       "group_abandoned=500 rss_before_kb=%lu rss_after_kb=%lu\n",
                       (unsigned long)rss_before, (unsigned long)rss_after);
                check("repeated mid-stream closes keep working", loop_ok);
                check("repeated mid-stream closes do not grow RSS",
                      rss_before == 0 || rss_after <= rss_before + 2048);
            }
            {
                HoloSqlCursor *ac = holo_sql_cursor_open(
                    es, NULL, "SELECT COUNT(*) FROM nodes GROUP BY prop('k')",
                    eerr, sizeof(eerr));
                int ac_ok =
                    ac != NULL && holo_sql_cursor_row_count(ac) == 2;
                char arow[256];
                if (ac_ok) {
                    ac_ok =
                        holo_sql_cursor_next(ac, arow, sizeof(arow), eerr,
                                             sizeof(eerr)) == 1 &&
                        strcmp(arow, "{\"prop:k\":\"dup\",\"count\":2}") == 0;
                }
                holo_sql_cursor_close(ac);
                check("aggregate cursor exposes group count and closes mid-stream",
                      ac_ok);
            }
            holo_store_free(es);
        }
        {
            char eindex_dir[700];
            char eindex_file[800];
            snprintf(eindex_dir, sizeof(eindex_dir), "%s/index", edir);
            snprintf(eindex_file, sizeof(eindex_file), "%s/edges.idx",
                     eindex_dir);
            remove(eindex_file);
#ifdef _WIN32
            _rmdir(eindex_dir);
#else
            rmdir(eindex_dir);
#endif
        }
        remove(eedges);
        remove(enodes);
#ifdef _WIN32
        _rmdir(edir);
#else
        rmdir(edir);
#endif
    }

    /* ---- F11 additive regressions: plan honesty (valid/stale/no-index/sorted) ---
     * EXPLAIN and execution share sql_plan_access(); the fixture checks the
     * reported access against actual results for no-index, text-only, valid
     * and stale-index stores, and checks sorted queries report materialized. */
    {
        char qdir[512];
        char qnodes[700];
        char qedges[700];
        snprintf(qdir, sizeof(qdir), "holo-sql-plan-%d", (int)get_pid());
        make_dir(qdir);
        snprintf(qnodes, sizeof(qnodes), "%s/nodes.jsonl", qdir);
        snprintf(qedges, sizeof(qedges), "%s/edges.jsonl", qdir);
        write_file(qnodes,
                   "{\"id\":\"p1\",\"type\":\"doc\",\"props\":{\"bucket\":\"b1\",\"num\":30,\"text\":\"alpha common\"}}\n"
                   "{\"id\":\"p2\",\"type\":\"doc\",\"props\":{\"bucket\":\"b1\",\"num\":10,\"text\":\"alpha common\"}}\n"
                   "{\"id\":\"p3\",\"type\":\"doc\",\"props\":{\"bucket\":\"b1\",\"num\":20,\"text\":\"beta common\"}}\n"
                   "{\"id\":\"p4\",\"type\":\"doc\",\"props\":{\"bucket\":\"b2\",\"num\":40,\"text\":\"alpha common\"}}\n");
        write_file(qedges,
                   "{\"src\":\"p1\",\"label\":\"link\",\"dst\":\"p2\"}\n"
                   "{\"src\":\"p2\",\"label\":\"link\",\"dst\":\"p3\"}\n");
        char qerr[512];
        memset(qerr, 0, sizeof(qerr));
        HoloStore *qs = holo_store_open(qdir, qerr, sizeof(qerr));
        check("plan fixture opens", qs != NULL);
        if (qs != NULL) {
            char qout[2048];
            char qscan_prop[2048];
            char qscan_sort[2048];
            check("no-index: prop query reports full_scan",
                  holo_sql_run(qs,
                               "EXPLAIN SELECT id FROM nodes WHERE prop('bucket') = 'b1'",
                               qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                      strstr(qout, "\"access\":\"full_scan\"") != NULL &&
                      strstr(qout, "\"table\":\"nodes\"") != NULL);
            check("no-index: prop query answers by scan",
                  holo_sql_run(qs,
                               "SELECT id FROM nodes WHERE prop('bucket') = 'b1' ORDER BY prop('num') DESC",
                               qscan_prop, sizeof(qscan_prop), qerr,
                               sizeof(qerr)) == 0 &&
                      strcmp(qscan_prop,
                             "[{\"id\":\"p1\"},{\"id\":\"p3\"},{\"id\":\"p2\"}]\n") ==
                          0);
            check("no-index: MATCH reports full_scan and degraded text",
                  holo_sql_run(qs,
                               "EXPLAIN SELECT id FROM nodes WHERE MATCH('alpha')",
                               qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                      strstr(qout, "\"access\":\"full_scan\"") != NULL &&
                      strstr(qout, "\"state\":\"degraded\"") != NULL);
            check("no-index: MATCH still answers correctly by scan",
                  holo_sql_run(qs,
                               "SELECT id FROM nodes WHERE MATCH('alpha') ORDER BY id",
                               qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                      strcmp(qout, "[{\"id\":\"p1\"},{\"id\":\"p2\"},{\"id\":\"p4\"}]\n") ==
                          0);
            check("no-index: sorted scan reports full_scan and materialized",
                  holo_sql_run(qs,
                               "EXPLAIN SELECT id FROM nodes ORDER BY prop('num') DESC LIMIT 2",
                               qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                      strstr(qout, "\"access\":\"full_scan\"") != NULL &&
                      strstr(qout, "\"materialized\":true") != NULL);
            check("no-index: sorted scan orders rows",
                  holo_sql_run(qs,
                               "SELECT id FROM nodes ORDER BY prop('num') DESC LIMIT 2",
                               qscan_sort, sizeof(qscan_sort), qerr,
                               sizeof(qerr)) == 0 &&
                      strcmp(qscan_sort, "[{\"id\":\"p4\"},{\"id\":\"p1\"}]\n") == 0);
            check("text-only: build text index",
                  holo_store_build_text_index(qdir, "text", qerr, sizeof(qerr)) ==
                      0);
            holo_store_free(qs);
            memset(qerr, 0, sizeof(qerr));
            qs = holo_store_open(qdir, qerr, sizeof(qerr));
            check("text-only: store reopens with only the text index",
                  qs != NULL && !holo_store_has_index(qs) &&
                      holo_store_has_text_index(qs));
            if (qs != NULL) {
                check("text-only: prop query stays full_scan",
                      holo_sql_run(
                          qs,
                          "EXPLAIN SELECT id FROM nodes WHERE prop('bucket') = 'b1'",
                          qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                          strstr(qout, "\"access\":\"full_scan\"") != NULL &&
                          strstr(qout, "text_index") == NULL);
                check("text-only: MATCH reports text_index valid",
                      holo_sql_run(
                          qs, "EXPLAIN SELECT id FROM nodes WHERE MATCH('alpha')",
                          qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                          strstr(qout, "\"access\":\"text_index\"") != NULL &&
                          strstr(qout, "\"state\":\"valid\"") != NULL);
                check("text-only: MATCH answers from the index",
                      holo_sql_run(
                          qs,
                          "SELECT id FROM nodes WHERE MATCH('alpha') ORDER BY id",
                          qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                          strcmp(qout,
                                 "[{\"id\":\"p1\"},{\"id\":\"p2\"},{\"id\":\"p4\"}]\n") ==
                              0);
                check("valid-index: build prop index",
                      holo_store_build_index(qdir, qerr, sizeof(qerr)) == 0);
                holo_store_free(qs);
                memset(qerr, 0, sizeof(qerr));
                qs = holo_store_open(qdir, qerr, sizeof(qerr));
                check("valid-index: store reopens with both indexes",
                      qs != NULL && holo_store_has_index(qs) &&
                          holo_store_has_text_index(qs));
                if (qs != NULL) {
                    check("valid-index: prop query reports index",
                          holo_sql_run(
                              qs,
                              "EXPLAIN SELECT id FROM nodes WHERE prop('bucket') = 'b1'",
                              qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                              strstr(qout, "\"access\":\"index\"") != NULL);
                    check("valid-index: prop results agree with scan",
                          holo_sql_run(
                              qs,
                              "SELECT id FROM nodes WHERE prop('bucket') = 'b1' ORDER BY prop('num') DESC",
                              qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                              strcmp(qout, qscan_prop) == 0);
                    check("valid-index: sorted prop query is index+materialized",
                          holo_sql_run(
                              qs,
                              "EXPLAIN SELECT id FROM nodes WHERE prop('bucket') = 'b1' ORDER BY prop('num') DESC",
                              qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                              strstr(qout, "\"access\":\"index\"") != NULL &&
                              strstr(qout, "\"materialized\":true") != NULL);
                    check("valid-index: plain ORDER BY stays full_scan+materialized",
                          holo_sql_run(
                              qs,
                              "EXPLAIN SELECT id FROM nodes ORDER BY prop('num') DESC LIMIT 2",
                              qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                              strstr(qout, "\"access\":\"full_scan\"") != NULL &&
                              strstr(qout, "\"materialized\":true") != NULL);
                    check("valid-index: plain ORDER BY agrees with scan order",
                          holo_sql_run(
                              qs,
                              "SELECT id FROM nodes ORDER BY prop('num') DESC LIMIT 2",
                              qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                              strcmp(qout, qscan_sort) == 0);
                    /* Rewriting nodes.jsonl invalidates both index digests. */
                    holo_store_free(qs);
                    qs = NULL;
                    write_file(
                        qnodes,
                        "{\"id\":\"p1\",\"type\":\"doc\",\"props\":{\"bucket\":\"b1\",\"num\":30,\"text\":\"alpha common\"}}\n"
                        "{\"id\":\"p2\",\"type\":\"doc\",\"props\":{\"bucket\":\"b1\",\"num\":10,\"text\":\"alpha common\"}}\n"
                        "{\"id\":\"p3\",\"type\":\"doc\",\"props\":{\"bucket\":\"b1\",\"num\":20,\"text\":\"beta common\"}}\n"
                        "{\"id\":\"p4\",\"type\":\"doc\",\"props\":{\"bucket\":\"b2\",\"num\":40,\"text\":\"alpha common\"}}\n"
                        "{\"id\":\"p5\",\"type\":\"doc\",\"props\":{\"bucket\":\"b1\",\"num\":50,\"text\":\"alpha common\"}}\n");
                    memset(qerr, 0, sizeof(qerr));
                    qs = holo_store_open(qdir, qerr, sizeof(qerr));
                    check("stale-index: store reopens without trusting indexes",
                          qs != NULL && !holo_store_has_index(qs) &&
                              !holo_store_has_text_index(qs) &&
                              holo_store_node_count(qs) == 5);
                    if (qs != NULL) {
                        check("stale-index: prop explain falls back to full_scan",
                              holo_sql_run(
                                  qs,
                                  "EXPLAIN SELECT id FROM nodes WHERE prop('bucket') = 'b1'",
                                  qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                                  strstr(qout, "\"access\":\"full_scan\"") != NULL &&
                                  strstr(qout, "\"access\":\"index\"") == NULL);
                        check("stale-index: prop query scans and sees the new row",
                              holo_sql_run(
                                  qs,
                                  "SELECT id FROM nodes WHERE prop('bucket') = 'b1' ORDER BY prop('num') DESC",
                                  qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                                  strstr(qout, "\"p5\"") != NULL &&
                                  strstr(qout, "\"p5\"") < strstr(qout, "\"p1\""));
                        check("stale-index: MATCH explain falls back to degraded scan",
                              holo_sql_run(
                                  qs,
                                  "EXPLAIN SELECT id FROM nodes WHERE MATCH('alpha')",
                                  qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                                  strstr(qout, "\"access\":\"full_scan\"") != NULL &&
                                  strstr(qout, "\"state\":\"degraded\"") != NULL &&
                                  strstr(qout, "text_index") == NULL);
                        check("stale-index: MATCH query scans and sees the new row",
                              holo_sql_run(
                                  qs,
                                  "SELECT id FROM nodes WHERE MATCH('alpha') ORDER BY id",
                                  qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                                  strstr(qout, "\"p5\"") != NULL &&
                                  strstr(qout, "\"p1\"") != NULL);
                        check("stale-index: sorted explain stays full_scan+materialized",
                              holo_sql_run(
                                  qs,
                                  "EXPLAIN SELECT id FROM nodes WHERE prop('bucket') = 'b1' ORDER BY prop('num') DESC",
                                  qout, sizeof(qout), qerr, sizeof(qerr)) == 0 &&
                                  strstr(qout, "\"access\":\"full_scan\"") != NULL &&
                                  strstr(qout, "\"materialized\":true") != NULL);
                    }
                }
            }
            if (qs != NULL) {
                holo_store_free(qs);
            }
            {
                char index_props[700];
                char index_text[700];
                char index_meta[700];
                char index_dir[700];
                snprintf(index_dir, sizeof(index_dir), "%s/index", qdir);
                snprintf(index_props, sizeof(index_props), "%s/props.jsonl",
                         index_dir);
                snprintf(index_text, sizeof(index_text), "%s/text.jsonl",
                         index_dir);
                snprintf(index_meta, sizeof(index_meta),
                         "%s/text.meta.json", index_dir);
                remove(index_props);
                remove(index_text);
                remove(index_meta);
                {
                    char index_edges[700];
                    char index_bin[700];
                    char index_merge[700];
                    snprintf(index_edges, sizeof(index_edges), "%s/edges.idx",
                             index_dir);
                    remove(index_edges);
                    for (int part = 0; part < 8; part++) {
                        snprintf(index_bin, sizeof(index_bin),
                                 "%s/text-%04d.bin", index_dir, part);
                        remove(index_bin);
                        snprintf(index_merge, sizeof(index_merge),
                                 "%s/text-merge00-%04d.bin", index_dir, part);
                        remove(index_merge);
                    }
                }
#ifdef _WIN32
                _rmdir(index_dir);
#else
                rmdir(index_dir);
#endif
            }
        }
        remove(qedges);
        remove(qnodes);
#ifdef _WIN32
        _rmdir(qdir);
#else
        rmdir(qdir);
#endif
    }

    /* ---- F10 additive regressions: parser boundaries and failure repeats ---
     * Exact messages (including byte positions) are pinned to the pre-split
     * baseline; a failure must not allocate. */
    {
        char pdir[512];
        char pnodes[700];
        snprintf(pdir, sizeof(pdir), "holo-sql-parse-%d", (int)get_pid());
        make_dir(pdir);
        snprintf(pnodes, sizeof(pnodes), "%s/nodes.jsonl", pdir);
        write_file(pnodes,
                   "{\"id\":\"a\",\"type\":\"article\",\"props\":{\"dynasty\":\"宋\"}}\n"
                   "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"dynasty\":\"清\"}}\n");
        char perr[512];
        memset(perr, 0, sizeof(perr));
        HoloStore *ps = holo_store_open(pdir, perr, sizeof(perr));
        check("parser fixture opens", ps != NULL);
        if (ps != NULL) {
            char pout[2048];
            check("parser valid select",
                  holo_sql_run(ps, "SELECT id FROM nodes", pout, sizeof(pout),
                               perr, sizeof(perr)) == 0 &&
                      strcmp(pout, "[{\"id\":\"a\"},{\"id\":\"b\"}]\n") == 0);
            check("parser valid order and limit",
                  holo_sql_run(ps, "SELECT id FROM nodes ORDER BY id DESC LIMIT 1",
                               pout, sizeof(pout), perr, sizeof(perr)) == 0 &&
                      strcmp(pout, "[{\"id\":\"b\"}]\n") == 0);
            check("parser valid quoted literal",
                  holo_sql_run(ps,
                               "SELECT id, prop('dynasty') FROM nodes WHERE prop('dynasty') = '宋'",
                               pout, sizeof(pout), perr, sizeof(perr)) == 0 &&
                      strcmp(pout,
                             "[{\"id\":\"a\",\"prop:dynasty\":\"宋\"}]\n") == 0);
            check("parser backslash is literal inside a string",
                  holo_sql_run(ps, "SELECT id FROM nodes WHERE type = 'a\\'", pout,
                               sizeof(pout), perr, sizeof(perr)) == 0 &&
                      strcmp(pout, "[]\n") == 0);
            static const struct {
                const char *sql;
                const char *error;
            } cases[] = {
                {"", "only SELECT is supported at byte 0"},
                {"   ", "only SELECT is supported at byte 3"},
                {"SELECT id", "expected FROM at byte 9"},
                {"SELECT id FROM", "expected a table name after FROM at byte 14"},
                {"SELECT id FROM nodes WHERE",
                 "expected type, prop('name') or a column name in WHERE at byte 26"},
                {"SELECT id FROM nodes WHERE type =",
                 "expected a quoted value at byte 33"},
                {"SELECT id FROM nodes WHERE type = 'article",
                 "unterminated value at byte 42"},
                {"SELECT id FROM nodes WHERE type = 'a\\''",
                 "unterminated value at byte 39"},
                {"SELECT id FROM nodes WHERE type = 'a\\'b'",
                 "unexpected trailing input at byte 38"},
                {"SELECT id FROM nodes WHERE type = 'a' 'b'",
                 "unexpected trailing input at byte 38"},
                {"SELECT id FROM nodes LIMIT",
                 "expected an identifier at byte 26"},
                {"SELECT id FROM nodes LIMIT 10abc",
                 "LIMIT must be a non-negative number at byte 32"},
                {"SELECT id FROM nodes OFFSET 1x",
                 "OFFSET must be a non-negative number at byte 30"},
                {"SELECT COUNT( FROM nodes",
                 "expected ')' after COUNT(...) at byte 19"},
                {"SELECT id FROM nodes; x",
                 "unexpected trailing input at byte 22"},
            };
            const size_t case_count = sizeof(cases) / sizeof(cases[0]);
            for (size_t c = 0; c < case_count; c++) {
                char err[512];
                memset(err, 0, sizeof(err));
                int rc = holo_sql_run(ps, cases[c].sql, pout, sizeof(pout), err,
                                      sizeof(err));
                if (rc != -1 || strcmp(err, cases[c].error) != 0) {
                    printf("  parser case %lu: rc=%d err=<%s> expected=<%s>\n",
                           (unsigned long)c, rc, err, cases[c].error);
                }
                check("parser error code and byte position", rc == -1 &&
                      strcmp(err, cases[c].error) == 0);
            }
            /* Warm up, then repeat every failing statement many times. */
            int repeat_ok = 1;
            for (int round = 0; round < 100 && repeat_ok; round++) {
                for (size_t c = 0; c < case_count; c++) {
                    char err[512];
                    memset(err, 0, sizeof(err));
                    if (holo_sql_run(ps, cases[c].sql, pout, sizeof(pout), err,
                                     sizeof(err)) != -1 ||
                        strcmp(err, cases[c].error) != 0) {
                        repeat_ok = 0;
                        break;
                    }
                }
            }
            size_t rss_before = process_rss_kb();
            for (int round = 0; round < 20000 && repeat_ok; round++) {
                for (size_t c = 0; c < case_count; c++) {
                    char err[512];
                    memset(err, 0, sizeof(err));
                    if (holo_sql_run(ps, cases[c].sql, pout, sizeof(pout), err,
                                     sizeof(err)) != -1 ||
                        strcmp(err, cases[c].error) != 0) {
                        repeat_ok = 0;
                        break;
                    }
                }
            }
            size_t rss_after = process_rss_kb();
            printf("INFO parser repeated failures: iterations=%d rss_before_kb=%lu "
                   "rss_after_kb=%lu\n",
                   20000, (unsigned long)rss_before, (unsigned long)rss_after);
            check("repeated parser failures keep error code and position",
                  repeat_ok);
            check("repeated parser failures do not grow RSS",
                  rss_before == 0 || rss_after <= rss_before + 2048);
            check("parser still works after repeated failures",
                  holo_sql_run(ps, "SELECT id FROM nodes", pout, sizeof(pout),
                               perr, sizeof(perr)) == 0 &&
                      strcmp(pout, "[{\"id\":\"a\"},{\"id\":\"b\"}]\n") == 0);
            holo_store_free(ps);
        }
        remove(pnodes);
#ifdef _WIN32
        _rmdir(pdir);
#else
        rmdir(pdir);
#endif
    }
    printf("sql tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
