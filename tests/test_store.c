/* SPDX-License-Identifier: Apache-2.0 */
/* holo-store 自测：节点/边加载、属性等值查找、坏行报错。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define get_pid() _getpid()
#define make_dir(path) _mkdir(path)
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_pid() getpid()
#define make_dir(path) mkdir(path, 0700)
#endif

#include "holo/store.h"

static double now_ms(void) {
    return (double)clock() * 1000.0 / CLOCKS_PER_SEC;
}

static int failures = 0;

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
    snprintf(dir, sizeof(dir), "holo-store-%d", (int)get_pid());
    make_dir(dir);

    char nodes_path[600];
    char edges_path[600];
    snprintf(nodes_path, sizeof(nodes_path), "%s/nodes.jsonl", dir);
    snprintf(edges_path, sizeof(edges_path), "%s/edges.jsonl", dir);
    const char *nodes =
        "{\"id\":\"a\",\"type\":\"article\",\"props\":{\"dynasty\":\"宋\",\"year\":1880,\"text\":\"宋代 东坡肉\"}}\r\n"
        "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"dynasty\":\"宋\",\"text\":\"宋 页\"}}\n"
        "{\"id\":\"c\",\"type\":\"table\",\"props\":{\"rows\":4924,\"text\":\"清 宫保鸡丁\"}}\n";
    const char *edges =
        "{\"src\":\"a\",\"label\":\"part_of\",\"dst\":\"b\"}\n"
        "{\"src\":\"c\",\"label\":\"row_of\",\"dst\":\"a\",\"props\":{\"row\":7,\"note\":\"x\"}}\n";
    check("write nodes", write_file(nodes_path, nodes) == 0);
    check("write edges", write_file(edges_path, edges) == 0);

    char error[512] = {0};
    HoloStore *store = holo_store_open(dir, error, sizeof(error));
    check("open the store", store != NULL);
    if (store != NULL) {
        check("three nodes", holo_store_node_count(store) == 3);
        check("two edges", holo_store_edge_count(store) == 2);
        check("node id", strcmp(holo_store_node_id(store, 0), "a") == 0);
        check("find_id finds b", holo_store_find_id(store, "b") == 1);
        check("find_id rejects a missing id", holo_store_find_id(store, "zzz") == -1);
        check("prop_string reads dynasty",
              strcmp(holo_store_prop_string(store, 0, "dynasty"), "宋") == 0);
        check("prop_string rejects a missing key",
              holo_store_prop_string(store, 0, "nope") == NULL);
        check("node type", strcmp(holo_store_node_type(store, 1), "page") == 0);
        {
            const char *neighbors[8] = {0};
            check("edge index is built", holo_store_has_edge_index(store) == 1);
            check("outgoing edge finds the target",
                  holo_store_edges_from(store, "a", "part_of", neighbors, 8) == 1 &&
                      strcmp(neighbors[0], "b") == 0);
            check("incoming edge finds the source",
                  holo_store_edges_to(store, "a", NULL, neighbors, 8) == 1 &&
                      strcmp(neighbors[0], "c") == 0);
            check("label filter rejects another label",
                  holo_store_edges_from(store, "a", "row_of", neighbors, 8) == 0);
            check("missing node has no edges",
                  holo_store_edges_from(store, "zzz", NULL, neighbors, 8) == 0);
            check("edge property reads back",
                  strcmp(holo_store_edge_prop_string(store, "c", "row_of", "a", "note"), "x") == 0);
            check("integer edge property is not a string",
                  holo_store_edge_prop_string(store, "c", "row_of", "a", "row") == NULL);
            check("missing edge property is NULL",
                  holo_store_edge_prop_string(store, "c", "row_of", "a", "nope") == NULL);
        }

        size_t found[8] = {0};
        size_t count = holo_store_find_prop(store, "dynasty", "宋", found, 8);
        check("two Song nodes", count == 2);
        check("song match ids", count == 2 &&
              strcmp(holo_store_node_id(store, found[0]), "a") == 0 &&
              strcmp(holo_store_node_id(store, found[1]), "b") == 0);
        check("integer property matches",
              holo_store_find_prop(store, "year", "1880", found, 8) == 1);
        check("integer mismatch is rejected",
              holo_store_find_prop(store, "year", "1881", found, 8) == 0);
        check("missing property matches nothing",
              holo_store_find_prop(store, "nope", "x", found, 8) == 0);
        holo_store_free(store);
    }

    /* Item 3a: nodes are parsed on demand when the file is large. The env
     * override forces the lazy path on this tiny fixture, so every answer can
     * be compared with the eager ones above (including the CRLF first line). */
#ifdef _WIN32
    _putenv_s("HOLO_STORE_LAZY_BYTES", "1");
#else
    setenv("HOLO_STORE_LAZY_BYTES", "1", 1);
#endif
    {
        HoloStore *lazy = holo_store_open(dir, error, sizeof(error));
        long long rows = 0;
        size_t lazy_found[8] = {0};
        check("lazy store opens", lazy != NULL);
        if (lazy != NULL) {
            check("lazy node count", holo_store_node_count(lazy) == 3);
            check("lazy id", strcmp(holo_store_node_id(lazy, 0), "a") == 0);
            check("lazy type",
                  strcmp(holo_store_node_type(lazy, 1), "page") == 0);
            check("lazy prop",
                  strcmp(holo_store_prop_string(lazy, 0, "dynasty"), "宋") == 0);
            check("lazy integer prop",
                  holo_store_prop_integer(lazy, 2, "rows", &rows) == 1 &&
                      rows == 4924);
            check("lazy find_prop",
                  holo_store_find_prop(lazy, "dynasty", "宋", lazy_found, 8) == 2);
            check("lazy edges still work",
                  holo_store_edges_from(lazy, "a", "part_of", NULL, 0) == 1);
            holo_store_free(lazy);
        }
    }
#ifdef _WIN32
    _putenv_s("HOLO_STORE_LAZY_BYTES", "");
#else
    unsetenv("HOLO_STORE_LAZY_BYTES");
#endif

    /* Build the property index, then reopen and query through it. */
    {
        check("build the property index",
              holo_store_build_index(dir, error, sizeof(error)) == 0);
        HoloStore *indexed = holo_store_open(dir, error, sizeof(error));
        check("indexed store opens", indexed != NULL);
        if (indexed != NULL) {
            check("an index is loaded", holo_store_has_index(indexed) == 1);
            size_t found[8] = {0};
            size_t count = holo_store_find_prop(indexed, "dynasty", "宋", found, 8);
            check("indexed string lookup finds two", count == 2);
            check("indexed integer lookup finds one",
                  holo_store_find_prop(indexed, "year", "1880", found, 8) == 1);
            check("indexed integer mismatch is rejected",
                  holo_store_find_prop(indexed, "year", "1881", found, 8) == 0);
            holo_store_free(indexed);
        }
    }

    /* Same numeric text and integer value: a valid property index must return
     * the same union as a scan, not only the integer posting. */
    {
        char mixed_dir[512], mixed_nodes[600], mixed_edges[600];
        snprintf(mixed_dir, sizeof(mixed_dir), "holo-store-mixed-%d", (int)get_pid());
        make_dir(mixed_dir);
        snprintf(mixed_nodes, sizeof(mixed_nodes), "%s/nodes.jsonl", mixed_dir);
        snprintf(mixed_edges, sizeof(mixed_edges), "%s/edges.jsonl", mixed_dir);
        write_file(mixed_nodes,
                   "{\"id\":\"m-str\",\"type\":\"doc\",\"props\":{\"v\":\"42\"}}\n"
                   "{\"id\":\"m-int\",\"type\":\"doc\",\"props\":{\"v\":42}}\n"
                   "{\"id\":\"m-other\",\"type\":\"doc\",\"props\":{\"v\":7}}\n"
                   "{\"id\":\"m-real\",\"type\":\"doc\",\"props\":{\"v\":42.0}}\n"
                   "{\"id\":\"m-frac\",\"type\":\"doc\",\"props\":{\"v\":42.5}}\n");
        write_file(mixed_edges, "");
        size_t scan_hits[8] = {0}, index_hits[8] = {0};
        size_t scan_frac_hits[8] = {0};
        HoloStore *scan = holo_store_open(mixed_dir, error, sizeof(error));
        size_t scan_count = scan ? holo_store_find_prop(scan, "v", "42", scan_hits, 8) : 0;
        size_t scan_frac_count = scan ? holo_store_find_prop(scan, "v", "42.5",
                                                             scan_frac_hits, 8) : 0;
        if (scan) holo_store_free(scan);
        check("mixed typed scan finds string, integer and real",
              scan_count == 3 && scan_hits[0] == 0 && scan_hits[1] == 1 &&
              scan_hits[2] == 3);
        check("fractional REAL scan finds one",
              scan_frac_count == 1 && scan_frac_hits[0] == 4);
        check("build index for mixed typed fixture",
              holo_store_build_index(mixed_dir, error, sizeof(error)) == 0);
        HoloStore *indexed = holo_store_open(mixed_dir, error, sizeof(error));
        size_t index_count = indexed ? holo_store_find_prop(indexed, "v", "42", index_hits, 8) : 0;
        size_t index_frac_hits[8] = {0};
        size_t index_frac_count = indexed ? holo_store_find_prop(indexed, "v", "42.5",
                                                                 index_frac_hits, 8) : 0;
        check("mixed typed indexed lookup returns the same three postings",
              index_count == scan_count && indexed != NULL &&
                  index_hits[0] == 0 && index_hits[1] == 1 && index_hits[2] == 3);
        check("fractional REAL indexed lookup matches scan",
              index_frac_count == scan_frac_count && index_frac_hits[0] == 4);
        if (indexed) holo_store_free(indexed);
        remove(mixed_nodes);
        remove(mixed_edges);
        {
            char mixed_index[700];
            snprintf(mixed_index, sizeof(mixed_index), "%s/index/props.jsonl", mixed_dir);
            remove(mixed_index);
            snprintf(mixed_index, sizeof(mixed_index), "%s/index", mixed_dir);
#ifdef _WIN32
            _rmdir(mixed_index);
            _rmdir(mixed_dir);
#else
            rmdir(mixed_index);
            rmdir(mixed_dir);
#endif
        }
    }

    /* 200 outgoing edges: exact lookup must not truncate at 64. */
    {
        char fan_dir[512];
        snprintf(fan_dir, sizeof(fan_dir), "holo-store-fan-%d", (int)get_pid());
        make_dir(fan_dir);
        char fan_nodes[600];
        char fan_edges[600];
        snprintf(fan_nodes, sizeof(fan_nodes), "%s/nodes.jsonl", fan_dir);
        snprintf(fan_edges, sizeof(fan_edges), "%s/edges.jsonl", fan_dir);
        write_file(fan_nodes, "{\"id\":\"hub\",\"type\":\"hub\"}\n");
        FILE *file = fopen(fan_edges, "wb");
        check("write 200 edges", file != NULL);
        if (file != NULL) {
            for (int i = 0; i < 200; i++) {
                fprintf(file, "{\"src\":\"hub\",\"label\":\"to\",\"dst\":\"leaf-%d\"}\n", i);
            }
            fclose(file);
        }
        HoloStore *fan = holo_store_open(fan_dir, error, sizeof(error));
        check("open the fan-out store", fan != NULL);
        if (fan != NULL) {
            check("last edge is found exactly",
                  holo_store_has_edge_from(fan, "hub", "to", "leaf-199") == 1);
            check("a missing edge is not found",
                  holo_store_has_edge_from(fan, "hub", "to", "leaf-999") == 0);
            const char *out_ids[256] = {0};
            check("all 200 edges are listed",
                  holo_store_edges_from(fan, "hub", "to", out_ids, 256) == 200);
            holo_store_free(fan);
        }
        remove(fan_edges);
        remove(fan_nodes);
#ifdef _WIN32
        _rmdir(fan_dir);
#else
        rmdir(fan_dir);
#endif
    }

    /* Text index: token lookup and AND semantics. */
    {
        check("build the text index",
              holo_store_build_text_index(dir, "text", error, sizeof(error)) == 0);
        HoloStore *text_store = holo_store_open(dir, error, sizeof(error));
        check("text store opens", text_store != NULL);
        if (text_store != NULL) {
            check("a text index is loaded", holo_store_has_text_index(text_store) == 1);
            size_t hits[8] = {0};
            size_t offsets[8] = {0};
            size_t count = holo_store_match(text_store, "宋", hits, offsets, 8);
            check("character match finds two nodes", count == 2);
            count = holo_store_match(text_store, "东坡", hits, offsets, 8);
            check("two-character match finds one node", count == 1);
            check("match reports the byte offset",
                  count == 1 && offsets[0] == 7); /* "宋代 " is 3+3+1 bytes */
            check("AND semantics require both tokens",
                  holo_store_match(text_store, "宋 东", hits, offsets, 8) == 1);
            check("AND semantics reject a missing token",
                  holo_store_match(text_store, "宋 唐", hits, offsets, 8) == 0);
            holo_store_free(text_store);
        }
    }

    /* A bad line names itself. */
    check("write a bad node line",
          write_file(nodes_path, "{\"id\":\"a\"}\nnot json\n") == 0);
    check("bad node line is rejected",
          holo_store_open(dir, error, sizeof(error)) == NULL);
    check("bad line error names the file",
          strstr(error, "nodes.jsonl") != NULL);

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
    remove(edges_path);
    remove(nodes_path);
#ifdef _WIN32
    _rmdir(dir);
#else
    rmdir(dir);
#endif

    /* 50k nodes: linear scan vs property index. */
    {
        char big_dir[512];
        snprintf(big_dir, sizeof(big_dir), "holo-store-big-%d", (int)get_pid());
        make_dir(big_dir);
        char big_nodes[600];
        snprintf(big_nodes, sizeof(big_nodes), "%s/nodes.jsonl", big_dir);
        FILE *file = fopen(big_nodes, "wb");
        check("write 50k nodes", file != NULL);
        if (file != NULL) {
            for (int i = 0; i < 50000; i++) {
                fprintf(file, "{\"id\":\"n%d\",\"type\":\"row\",\"props\":{\"k\":\"v%d\",\"u\":\"u%d\"}}\n",
                        i, i % 100, i);
            }
            fclose(file);
        }
        char big_error[512] = {0};
        HoloStore *big = holo_store_open(big_dir, big_error, sizeof(big_error));
        check("open 50k nodes", big != NULL);
        if (big != NULL) {
            size_t found[2048] = {0};
            double started = now_ms();
            size_t scanned = 0;
            for (int round = 0; round < 100; round++) {
                scanned += holo_store_find_prop(big, "u", "u12345", found, 2048);
            }
            double scan_ms = now_ms() - started;
            holo_store_free(big);
            check("build the 50k index",
                  holo_store_build_index(big_dir, big_error, sizeof(big_error)) == 0);
            HoloStore *indexed = holo_store_open(big_dir, big_error, sizeof(big_error));
            check("open the indexed 50k store", indexed != NULL);
            if (indexed != NULL) {
                started = now_ms();
                size_t matched = 0;
                for (int round = 0; round < 100; round++) {
                    matched += holo_store_find_prop(indexed, "u", "u12345", found, 2048);
                }
                double index_ms = now_ms() - started;
                printf("INFO 50k nodes (unique prop): scan %.2f ms, index %.3f ms per 100 lookups "
                       "(scanned %lu, matched %lu)\n",
                       scan_ms, index_ms, (unsigned long)scanned, (unsigned long)matched);
                check("indexed lookups stay fast", index_ms < scan_ms / 5.0);
                holo_store_free(indexed);
            }
        }
        remove(big_nodes);
        char index_file[700];
        char index_dir[700];
        snprintf(index_file, sizeof(index_file), "%s/index/props.jsonl", big_dir);
        snprintf(index_dir, sizeof(index_dir), "%s/index", big_dir);
        remove(index_file);
#ifdef _WIN32
        _rmdir(index_dir);
        _rmdir(big_dir);
#else
        rmdir(index_dir);
        rmdir(big_dir);
#endif
    }

    /* Segmented text index: a token that spans several sparse blocks (and
     * several segments) must be counted exactly. Regression: the sparse
     * lookup used to land inside the token's range and silently truncate it. */
    {
        char seg_dir[512];
        snprintf(seg_dir, sizeof(seg_dir), "holo-store-seg-%d", (int)get_pid());
        make_dir(seg_dir);
        char seg_nodes[600];
        snprintf(seg_nodes, sizeof(seg_nodes), "%s/nodes.jsonl", seg_dir);
        FILE *file = fopen(seg_nodes, "wb");
        check("write the segment fixture", file != NULL);
        if (file != NULL) {
            for (int i = 0; i < 700; i++) {
                fprintf(file,
                        "{\"id\":\"n%04d\",\"type\":\"doc\",\"props\":{\"text\":\"aaa 宋\"}}\n",
                        i);
            }
            fclose(file);
        }
        char seg_error[512] = {0};
        check("build the segmented text index",
              holo_store_build_text_index(seg_dir, "text", seg_error,
                                          sizeof(seg_error)) == 0);
        {
            HoloStore *seg = holo_store_open(seg_dir, seg_error, sizeof(seg_error));
            size_t hits[1000] = {0};
            check("segmented store opens",
                  seg != NULL && holo_store_has_text_index(seg));
            if (seg != NULL) {
                check("token across sparse blocks is counted exactly",
                      holo_store_match(seg, "宋", hits, NULL, 1000) == 700);
                check("ascii token is counted exactly",
                      holo_store_match(seg, "aaa", hits, NULL, 1000) == 700);
                check("multi-token AND in one segment",
                      holo_store_match(seg, "aaa 宋", hits, NULL, 1000) == 700);
                holo_store_free(seg);
            }
        }
        /* Force many segments through the chunk override and repeat. */
#ifdef _WIN32
        _putenv_s("HOLO_TEXT_SEGMENT_CHUNK", "10");
#else
        setenv("HOLO_TEXT_SEGMENT_CHUNK", "10", 1);
#endif
        check("rebuild with small chunks",
              holo_store_build_text_index(seg_dir, "text", seg_error,
                                          sizeof(seg_error)) == 0);
#ifdef _WIN32
        _putenv_s("HOLO_TEXT_SEGMENT_CHUNK", "");
#else
        unsetenv("HOLO_TEXT_SEGMENT_CHUNK");
#endif
        {
            HoloStore *seg = holo_store_open(seg_dir, seg_error, sizeof(seg_error));
            size_t hits[1000] = {0};
            check("multi-segment store opens", seg != NULL);
            if (seg != NULL) {
                check("multi-segment count is exact",
                      holo_store_match(seg, "宋", hits, NULL, 1000) == 700);
                check("multi-segment AND is exact",
                      holo_store_match(seg, "aaa 宋", hits, NULL, 1000) == 700);
                holo_store_free(seg);
            }
        }
        remove(seg_nodes);
        {
            char seg_index_dir[600];
            snprintf(seg_index_dir, sizeof(seg_index_dir), "%s/index", seg_dir);
            for (int i = 0; i < 16; i++) {
                char seg_path[700];
                char sparse_path[700];
                snprintf(seg_path, sizeof(seg_path), "%s/text-%04d.seg",
                         seg_index_dir, i);
                snprintf(sparse_path, sizeof(sparse_path), "%s/text-%04d.sparse",
                         seg_index_dir, i);
                remove(seg_path);
                remove(sparse_path);
            }
            {
                char meta_path[700];
                snprintf(meta_path, sizeof(meta_path), "%s/text.meta.json",
                         seg_index_dir);
                remove(meta_path);
            }
#ifdef _WIN32
            _rmdir(seg_index_dir);
            _rmdir(seg_dir);
#else
            rmdir(seg_index_dir);
            rmdir(seg_dir);
#endif
        }
    }

    /* Persisted edge index: first open builds and saves it, an edited
     * edges.jsonl invalidates it, and lookups stay consistent. */
    {
        char edir[512];
        snprintf(edir, sizeof(edir), "holo-store-edges-%d", (int)get_pid());
        make_dir(edir);
        char enodes[600];
        char eedges[600];
        snprintf(enodes, sizeof(enodes), "%s/nodes.jsonl", edir);
        snprintf(eedges, sizeof(eedges), "%s/edges.jsonl", edir);
        FILE *file = fopen(enodes, "wb");
        check("write the edge fixture nodes", file != NULL);
        if (file != NULL) {
            fputs("{\"id\":\"x\",\"type\":\"doc\",\"props\":{}}\n", file);
            fputs("{\"id\":\"y\",\"type\":\"doc\",\"props\":{}}\n", file);
            fclose(file);
        }
        file = fopen(eedges, "wb");
        check("write the edge fixture edges", file != NULL);
        if (file != NULL) {
            fputs("{\"src\":\"x\",\"label\":\"l\",\"dst\":\"y\"}\n", file);
            fclose(file);
        }
        char eerror[512] = {0};
        HoloStore *es = holo_store_open(edir, eerror, sizeof(eerror));
        check("open the edge fixture", es != NULL && holo_store_has_edge_index(es));
        if (es != NULL) {
            check("edge lookup before the edit",
                  holo_store_has_edge_from(es, "x", "l", "y") == 1);
            holo_store_free(es);
        }
        {
            char edge_idx[700];
            snprintf(edge_idx, sizeof(edge_idx), "%s/index/edges.idx", edir);
            FILE *cached = fopen(edge_idx, "rb");
            check("the edge index is persisted", cached != NULL);
            if (cached != NULL) {
                fclose(cached);
            }
        }
        file = fopen(eedges, "ab");
        if (file != NULL) {
            fputs("{\"src\":\"y\",\"label\":\"l\",\"dst\":\"x\"}\n", file);
            fclose(file);
        }
        es = holo_store_open(edir, eerror, sizeof(eerror));
        check("reopen after the edit", es != NULL);
        if (es != NULL) {
            check("the appended edge is visible (index invalidated)",
                  holo_store_has_edge_from(es, "y", "l", "x") == 1);
            holo_store_free(es);
        }
        {
            char edge_idx[700];
            char edge_dir[600];
            snprintf(edge_idx, sizeof(edge_idx), "%s/index/edges.idx", edir);
            snprintf(edge_dir, sizeof(edge_dir), "%s/index", edir);
            remove(edge_idx);
#ifdef _WIN32
            _rmdir(edge_dir);
            _rmdir(edir);
#else
            rmdir(edge_dir);
            rmdir(edir);
#endif
        }
        remove(enodes);
        remove(eedges);
    }
    printf("store tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
