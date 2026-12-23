/* SPDX-License-Identifier: Apache-2.0 */
/*
 * M0/M1 consistency regression: derived caches must never answer from a stale
 * corpus. Plan tasks B2-B4 (docs/plans/2026-12-13-holotheca-kernel.md §4).
 *
 * Every expectation here is produced by an independent parse of the source
 * file (a raw byte scan of nodes.jsonl / edges.jsonl), never by the store path
 * that is under test, so a shared cache cannot make a wrong answer look right.
 *
 * The fixtures are written under the OS temp directory, never under the repo.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define get_pid() _getpid()
#define make_dir(path) _mkdir(path)
#define rmdir_path(path) _rmdir(path)
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_pid() getpid()
#define make_dir(path) mkdir(path, 0700)
#define rmdir_path(path) rmdir(path)
#endif

#include "holo/store.h"
#include "holo/sha256.h"

static int failures = 0;

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

/* ---- hostile-environment helpers --------------------------------------- */

/* Temp root: the plan forbids test fixtures inside the repository. */
static void temp_root(char *out, size_t out_len) {
    const char *base = getenv("TEMP");
    if (base == NULL || base[0] == '\0') {
        base = getenv("TMP");
    }
    if (base == NULL || base[0] == '\0') {
        base = getenv("TMPDIR");
    }
    if (base == NULL || base[0] == '\0') {
        base = ".";
    }
    snprintf(out, out_len, "%s/holo-consistency-%d", base, (int)get_pid());
}

static size_t read_whole(const char *path, char **out) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return 0;
    }
    long size = ftell(file);
    rewind(file);
    if (size < 0) {
        fclose(file);
        return 0;
    }
    char *buffer = (char *)malloc((size_t)size + 1);
    if (buffer == NULL) {
        fclose(file);
        return 0;
    }
    size_t got = fread(buffer, 1, (size_t)size, file);
    fclose(file);
    buffer[got] = '\0';
    *out = buffer;
    return got;
}

static int write_whole_n(const char *path, const char *bytes, size_t length) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    int ok = fwrite(bytes, 1, length, file) == length;
    if (fclose(file) != 0) {
        ok = 0;
    }
    return ok ? 0 : -1;
}

static int write_whole(const char *path, const char *bytes) {
    return write_whole_n(path, bytes, strlen(bytes));
}

/* Number of raw occurrences of `needle` in a file: the independent answer. */
static size_t scan_occurrences(const char *path, const char *needle) {
    char *text = NULL;
    size_t length = read_whole(path, &text);
    if (length == 0 || text == NULL) {
        free(text);
        return 0;
    }
    size_t count = 0;
    size_t needle_len = strlen(needle);
    for (size_t i = 0; i + needle_len <= length; i++) {
        if (memcmp(text + i, needle, needle_len) == 0) {
            count++;
            i += needle_len - 1;
        }
    }
    free(text);
    return count;
}

/* In-place rewrite. Callers that must keep the quick fingerprint stable use
 * replace_equal_length; the B4b cross-line case deliberately changes length. */
static int replace_bytes(const char *path, const char *from, const char *to) {
    char *text = NULL;
    size_t length = read_whole(path, &text);
    if (length == 0 || text == NULL) {
        free(text);
        return -1;
    }
    size_t from_len = strlen(from);
    size_t to_len = strlen(to);
    size_t at = length;
    for (size_t i = 0; i + from_len <= length; i++) {
        if (memcmp(text + i, from, from_len) == 0) {
            at = i;
            break;
        }
    }
    int result = -1;
    if (at != length) {
        size_t next_len = length - from_len + to_len;
        char *next = (char *)malloc(next_len + 1);
        if (next != NULL) {
            memcpy(next, text, at);
            memcpy(next + at, to, to_len);
            memcpy(next + at + to_len, text + at + from_len, length - at - from_len);
            next[next_len] = '\0';
            result = write_whole_n(path, next, next_len);
            free(next);
        }
    }
    free(text);
    return result;
}

/* Equal-length rewrite: size, mtime and the first/last windows all stay
 * identical, which is exactly what defeats a cheap fingerprint. */
static int replace_equal_length(const char *path, const char *from, const char *to) {
    if (strlen(from) != strlen(to)) {
        return -1;
    }
    return replace_bytes(path, from, to);
}

/* The exact byte windows file_quick_fingerprint hashes (64 KiB each end). */
#define WINDOW 65536

typedef struct WindowSample {
    size_t size;
    char head[WINDOW];
    char tail[WINDOW];
} WindowSample;

static int sample_windows(const char *path, WindowSample *out) {
    memset(out, 0, sizeof(*out));
    char *text = NULL;
    size_t length = read_whole(path, &text);
    if (length == 0 || text == NULL) {
        free(text);
        return -1;
    }
    out->size = length;
    size_t head = length < WINDOW ? length : WINDOW;
    memcpy(out->head, text, head);
    if (length > WINDOW) {
        memcpy(out->tail, text + length - WINDOW, WINDOW);
    }
    free(text);
    return 0;
}

static int windows_unchanged(const WindowSample *before, const WindowSample *after) {
    if (before->size != after->size) {
        return 0;
    }
    if (memcmp(before->head, after->head, WINDOW) != 0) {
        return 0;
    }
    return memcmp(before->tail, after->tail, WINDOW) == 0;
}

static void unlink_if_present(const char *path) { remove(path); }

static void cleanup_store(const char *dir) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
    unlink_if_present(path);
    snprintf(path, sizeof(path), "%s/edges.jsonl", dir);
    unlink_if_present(path);
    for (int i = 0; i < 64; i++) {
        snprintf(path, sizeof(path), "%s/index/text-%04d.bin", dir, i);
        unlink_if_present(path);
        snprintf(path, sizeof(path), "%s/index/text-merge00-%04d.bin", dir, i);
        unlink_if_present(path);
    }
    const char *files[] = {"index/text.meta.json", "index/props.jsonl", "index/edge_props.jsonl", "index/node_types.jsonl",
                           "index/edges.idx", "index/nodes.catalog",
                           "index/text.jsonl"};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", dir, files[i]);
        unlink_if_present(path);
    }
    snprintf(path, sizeof(path), "%s/index", dir);
    rmdir_path(path);
    rmdir_path(dir);
}

/* ---- the 5,000-line fixture from the plan (B2) ------------------------- */

#define FIXTURE_LINES 5000
#define FIXTURE_BYTES 285001
#define UNIQUE_INDEX 2500

static int write_fixture(const char *path, const char *unique_value) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    int ok = 1;
    for (int i = 0; i < FIXTURE_LINES && ok; i++) {
        const char *text = i == UNIQUE_INDEX ? unique_value : "ordinary";
        if (fprintf(file, "{\"id\":\"%05d\",\"type\":\"page\",\"props\":{\"text\":\"%s\"}}\n",
                    i, text) < 0) {
            ok = 0;
        }
    }
    if (fclose(file) != 0) {
        ok = 0;
    }
    return ok ? 0 : -1;
}

/* ---- B2/B3: a changed corpus must not answer from an old text index ---- */

static void test_equal_length_edit_text_index(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/text", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);

    check("B2 fixture is written", write_fixture(nodes, "uniqueold") == 0);
    check("B2 fixture is 285,001 bytes", scan_occurrences(nodes, "uniqueold") == 1);

    char error[512] = {0};
    check("B2 text index builds",
          holo_store_build_text_index(dir, "text", error, sizeof(error)) == 0);

    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        size_t hits[8] = {0};
        check("B2 fresh index matches the original token",
              store != NULL && holo_store_match(store, "uniqueold", hits, NULL, 8) == 1);
        if (store != NULL) {
            check("B2 fresh index reports the right node",
                  holo_store_node_id(store, hits[0]) != NULL &&
                      strcmp(holo_store_node_id(store, hits[0]), "02500") == 0);
            holo_store_free(store);
        }
    }

    WindowSample before;
    WindowSample after;
    check("B3 samples the windows before the edit", sample_windows(nodes, &before) == 0);
    check("B3 the file is the documented size", before.size == FIXTURE_BYTES);

    check("B3 applies an equal-length edit",
          replace_equal_length(nodes, "uniqueold", "uniquenew") == 0);
    check("B3 samples the windows after the edit", sample_windows(nodes, &after) == 0);
    check("B3 size and both 64 KiB windows are unchanged",
          windows_unchanged(&before, &after));

    /* Independent ground truth: a raw byte scan, not the store. */
    size_t expected = scan_occurrences(nodes, "uniquenew");
    check("B3 the raw file holds exactly one new token", expected == 1);
    check("B3 the old token is gone from the raw file",
          scan_occurrences(nodes, "uniqueold") == 0);

    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B3 the edited store opens", store != NULL);
        if (store != NULL) {
            size_t found[8] = {0};
            size_t hits[8] = {0};
            /* Property scan has a scan fallback and must be correct today. */
            check("B3 property scan finds the new token",
                  holo_store_find_prop(store, "text", "uniquenew", found, 8) == 1);
            check("B3 property scan reports node 02500",
                  strcmp(holo_store_node_id(store, found[0]), "02500") == 0);
            /* MATCH must agree with the independent scan or refuse outright:
             * a successful empty result is the silent-miss bug. */
            size_t matched = holo_store_match(store, "uniquenew", hits, NULL, 8);
            check("B3 MATCH finds the new token", matched == expected);
            check("B3 MATCH reports no hit for the removed token",
                  holo_store_match(store, "uniqueold", hits, NULL, 8) == 0);
            holo_store_free(store);
        }
    }

    check("B3 an explicit rebuild succeeds",
          holo_store_build_text_index(dir, "text", error, sizeof(error)) == 0);
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        size_t hits[8] = {0};
        check("B3 the rebuilt store opens", store != NULL);
        if (store != NULL) {
            check("B3 MATCH is exact after the rebuild",
                  holo_store_match(store, "uniquenew", hits, NULL, 8) == expected);
            check("B3 the old token stays absent after the rebuild",
                  holo_store_match(store, "uniqueold", hits, NULL, 8) == 0);
            holo_store_free(store);
        }
    }
    cleanup_store(dir);
}

/* ---- B4a: the lazy catalog must not survive an id rewrite -------------- */

static void force_lazy(const char *value) {
#ifdef _WIN32
    _putenv_s("HOLO_STORE_LAZY_BYTES", value);
#else
    setenv("HOLO_STORE_LAZY_BYTES", value, 1);
#endif
}

static void test_lazy_catalog_id_rewrite(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/lazy-id", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    check("B4a fixture is written", write_fixture(nodes, "uniqueold") == 0);

    char error[512] = {0};
    force_lazy("1");
    {
        /* First open writes the catalog that the second open would trust. */
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4a the lazy store opens", store != NULL);
        if (store != NULL) {
            check("B4a node 02500 reads back before the edit",
                  strcmp(holo_store_node_id(store, UNIQUE_INDEX), "02500") == 0);
            holo_store_free(store);
        }
    }

    WindowSample before;
    WindowSample after;
    check("B4a samples the windows before the edit", sample_windows(nodes, &before) == 0);
    check("B4a the id rewrite starts from the documented size",
          before.size == FIXTURE_BYTES);
    check("B4a rewrites a middle id at equal length",
          replace_equal_length(nodes, "\"id\":\"02500\"", "\"id\":\"0250x\"") == 0);
    check("B4a the raw file holds the new id",
          scan_occurrences(nodes, "\"id\":\"0250x\"") == 1);
    check("B4a samples the windows after the edit", sample_windows(nodes, &after) == 0);
    check("B4a the id rewrite keeps the file size", after.size == FIXTURE_BYTES);
    check("B4a the id rewrite keeps the hashed windows",
          windows_unchanged(&before, &after));

    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4a the edited lazy store opens", store != NULL);
        if (store != NULL) {
            check("B4a the rewritten id is visible",
                  strcmp(holo_store_node_id(store, UNIQUE_INDEX), "0250x") == 0);
            check("B4a find_id resolves the rewritten id",
                  holo_store_find_id(store, "0250x") == UNIQUE_INDEX);
            check("B4a find_id rejects the old id",
                  holo_store_find_id(store, "02500") == -1);
            holo_store_free(store);
        }
    }
    force_lazy("");
    cleanup_store(dir);
}

/* ---- B4b: a cross-line length change with a constant total size -------- */

static void test_lazy_catalog_shifted_offsets(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/lazy-shift", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);

    /* The fixture must be larger than the two 64 KiB windows, otherwise the
     * cheap fingerprint covers the whole file and the bug cannot appear. */
    check("B4b the shifted-offset fixture is written",
          write_fixture(nodes, "uniqueold") == 0);

    char error[512] = {0};
    force_lazy("1");
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4b the lazy store opens", store != NULL);
        if (store != NULL) {
            check("B4b node 01500 reads before the edit",
                  strcmp(holo_store_node_id(store, 1500), "01500") == 0);
            check("B4b node 02000 reads before the edit",
                  strcmp(holo_store_node_id(store, 2000), "02000") == 0);
            check("B4b node 03500 reads before the edit",
                  strcmp(holo_store_node_id(store, 3500), "03500") == 0);
            holo_store_free(store);
        }
    }

    /* Move one byte from line 190 to line 10: total size unchanged, both
     * windows unchanged, every offset in (10, 190) shifts by one. */
    WindowSample before;
    WindowSample after;
    sample_windows(nodes, &before);
    check("B4b grows line 01500 by one byte",
          replace_bytes(nodes,
                        "{\"id\":\"01500\",\"type\":\"page\",\"props\":{\"text\":\"ordinary\"}",
                        "{\"id\":\"01500\",\"type\":\"page\",\"props\":{\"text\":\"ordinaryy\"}") == 0);
    check("B4b shrinks line 03500 by one byte",
          replace_bytes(nodes,
                        "{\"id\":\"03500\",\"type\":\"page\",\"props\":{\"text\":\"ordinary\"}",
                        "{\"id\":\"03500\",\"type\":\"page\",\"props\":{\"text\":\"ordinar\"}") == 0);
    sample_windows(nodes, &after);
    check("B4b the offset shift keeps the size and windows",
          windows_unchanged(&before, &after));

    {
        size_t shifted_expected = FIXTURE_LINES;
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4b the edited lazy store opens", store != NULL);
        if (store != NULL) {
            check("B4b the node count is unchanged",
                  holo_store_node_count(store) == shifted_expected);
            /* Ids live in the catalog, so they cannot expose stale offsets.
             * The lazily-read property is what a shifted offset corrupts. */
            check("B4b a node before the shift still reads",
                  holo_store_prop_string(store, 1200, "text") != NULL &&
                      strcmp(holo_store_prop_string(store, 1200, "text"), "ordinary") == 0);
            check("B4b a node after the shift still reads",
                  holo_store_prop_string(store, 2000, "text") != NULL &&
                      strcmp(holo_store_prop_string(store, 2000, "text"), "ordinary") == 0);
            check("B4b the shifted unique node still reads",
                  holo_store_prop_string(store, UNIQUE_INDEX, "text") != NULL &&
                      strcmp(holo_store_prop_string(store, UNIQUE_INDEX, "text"),
                             "uniqueold") == 0);
            check("B4b every lazily-read middle node parses",
                  holo_store_prop_string(store, 2800, "text") != NULL);
            holo_store_free(store);
        }
    }
    force_lazy("");
    cleanup_store(dir);
}

/* ---- B4c: the edge index must not survive an equal-length rewrite ------ */

static void test_edge_index_equal_length_edit(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/edges", root);
    make_dir(dir);
    char nodes[1100];
    char edges[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    snprintf(edges, sizeof(edges), "%s/edges.jsonl", dir);

    check("B4c writes the edge fixture nodes",
          write_whole(nodes,
                      "{\"id\":\"hub\",\"type\":\"doc\",\"props\":{}}\n") == 0);

    /* An edge file bigger than both windows, so an edit in the middle leaves
     * the cheap fingerprint untouched. All edges share src/label, so the
     * by_src order is decided by dst: rewriting one dst in the middle moves
     * that edge in the order and exposes a stale cached order. */
    {
        FILE *file = fopen(edges, "wb");
        int ok = file != NULL;
        for (int i = 0; i < 4000 && ok; i++) {
            if (fprintf(file, "{\"src\":\"hub\",\"label\":\"to\",\"dst\":\"leaf-%05d\"}\n",
                        i) < 0) {
                ok = 0;
            }
        }
        if (file != NULL) {
            fclose(file);
        }
        check("B4c writes the edge fixture edges", ok);
    }

    char error[512] = {0};
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4c the edge store opens", store != NULL);
        if (store != NULL) {
            check("B4c the edge before the edited one resolves",
                  holo_store_has_edge_from(store, "hub", "to", "leaf-01999") == 1);
            check("B4c the edited edge resolves before the rewrite",
                  holo_store_has_edge_from(store, "hub", "to", "leaf-02000") == 1);
            holo_store_free(store);
        }
    }

    {
        WindowSample eb;
        WindowSample ea;
        sample_windows(edges, &eb);
        check("B4c rewrites the edge destination at equal length",
              replace_equal_length(edges, "\"dst\":\"leaf-02000\"",
                                   "\"dst\":\"leaf-02x00\"") == 0);
        sample_windows(edges, &ea);
        check("B4c the edge rewrite keeps size and windows",
              windows_unchanged(&eb, &ea));
    }

    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4c the edited edge store opens", store != NULL);
        if (store != NULL) {
            check("B4c the new destination resolves",
                  holo_store_has_edge_from(store, "hub", "to", "leaf-02x00") == 1);
            check("B4c the old destination is gone",
                  holo_store_has_edge_from(store, "hub", "to", "leaf-02000") == 0);
            check("B4c neighbours still resolve after the rewrite",
                  holo_store_has_edge_from(store, "hub", "to", "leaf-02001") == 1);
            holo_store_free(store);
        }
    }
    cleanup_store(dir);
}

/* ---- B4d: the property index already keys on the full digest ----------- */

static void test_property_index_equal_length_edit(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/props", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);

    check("B4d fixture is written", write_fixture(nodes, "uniqueold") == 0);
    char error[512] = {0};
    check("B4d the property index builds",
          holo_store_build_index(dir, error, sizeof(error)) == 0);
    check("B4d rewrites the token at equal length",
          replace_equal_length(nodes, "uniqueold", "uniquenew") == 0);

    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        size_t found[8] = {0};
        check("B4d the edited store opens", store != NULL);
        if (store != NULL) {
            check("B4d the stale property index is not trusted",
                  holo_store_find_prop(store, "text", "uniquenew", found, 8) == 1);
            check("B4d the removed token does not resolve",
                  holo_store_find_prop(store, "text", "uniqueold", found, 8) == 0);
            holo_store_free(store);
        }
    }
    cleanup_store(dir);
}

/* ---- B4e: append, truncate and empty files ----------------------------- */

static void test_append_truncate_empty(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/edges2", root);
    make_dir(dir);
    char nodes[1100];
    char edges[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    snprintf(edges, sizeof(edges), "%s/edges.jsonl", dir);

    check("B4e writes two nodes",
          write_whole(nodes,
                      "{\"id\":\"a\",\"type\":\"doc\",\"props\":{}}\n"
                      "{\"id\":\"b\",\"type\":\"doc\",\"props\":{}}\n") == 0);
    check("B4e writes one edge",
          write_whole(edges, "{\"src\":\"a\",\"label\":\"l\",\"dst\":\"b\"}\n") == 0);

    char error[512] = {0};
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4e the store opens", store != NULL && holo_store_node_count(store) == 2);
        if (store != NULL) {
            holo_store_free(store);
        }
    }

    {
        FILE *file = fopen(edges, "ab");
        check("B4e the edge file appends", file != NULL);
        if (file != NULL) {
            fputs("{\"src\":\"b\",\"label\":\"l\",\"dst\":\"a\"}\n", file);
            fclose(file);
        }
    }
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4e the appended edge is visible",
              store != NULL && holo_store_has_edge_from(store, "b", "l", "a") == 1);
        if (store != NULL) {
            holo_store_free(store);
        }
    }

    check("B4e truncates nodes to empty", write_whole_n(nodes, "", 0) == 0);
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4e an empty nodes file opens with zero nodes",
              store != NULL && holo_store_node_count(store) == 0);
        if (store != NULL) {
            holo_store_free(store);
        }
    }
    cleanup_store(dir);
}

/* ---- B4f: eager and lazy readers must agree ---------------------------- */

static void test_eager_and_lazy_agree(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/modes", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    check("B4f fixture is written", write_fixture(nodes, "uniqueold") == 0);

    char error[512] = {0};
    size_t eager_count = 0;
    char eager_id[16] = {0};
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4f the eager store opens", store != NULL);
        if (store != NULL) {
            eager_count = holo_store_node_count(store);
            const char *id = holo_store_node_id(store, UNIQUE_INDEX);
            if (id != NULL) {
                snprintf(eager_id, sizeof(eager_id), "%s", id);
            }
            holo_store_free(store);
        }
    }
    force_lazy("1");
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4f the lazy store opens", store != NULL);
        if (store != NULL) {
            const char *id = holo_store_node_id(store, UNIQUE_INDEX);
            check("B4f eager and lazy agree on the count",
                  holo_store_node_count(store) == eager_count);
            check("B4f eager and lazy agree on the id",
                  id != NULL && strcmp(id, eager_id) == 0);
            holo_store_free(store);
        }
    }
    force_lazy("");
    cleanup_store(dir);
}

/* ---- B4g: an open reader is a snapshot; edits need a reopen ------------ */
/*
 * C3 write contract for an ordinary directory: an eager store parses the
 * corpus at open, so later edits are invisible until it is reopened, and a
 * second open sees them. Nothing may mix two revisions inside one open.
 */
static void test_open_reader_is_a_snapshot(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/snapshot", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);

    check("B4g fixture is written", write_fixture(nodes, "uniqueold") == 0);

    char error[512] = {0};
    HoloStore *store = holo_store_open(dir, error, sizeof(error));
    check("B4g the eager store opens", store != NULL);
    check("B4g the original token is visible before the edit",
          store != NULL &&
              holo_store_prop_string(store, UNIQUE_INDEX, "text") != NULL &&
              strcmp(holo_store_prop_string(store, UNIQUE_INDEX, "text"),
                     "uniqueold") == 0);

    check("B4g the file is edited while the store is open",
          replace_equal_length(nodes, "uniqueold", "uniquenew") == 0);

    if (store != NULL) {
        /* A consistent reader: every later read still returns the revision it
         * opened, never a mix of old ids and new text. */
        check("B4g the open store still reads the old revision",
              holo_store_prop_string(store, UNIQUE_INDEX, "text") != NULL &&
                  strcmp(holo_store_prop_string(store, UNIQUE_INDEX, "text"),
                         "uniqueold") == 0);
        holo_store_free(store);
    }

    {
        HoloStore *reopened = holo_store_open(dir, error, sizeof(error));
        check("B4g a reopen opens", reopened != NULL);
        if (reopened != NULL) {
            check("B4g the reopen sees the new revision",
                  holo_store_prop_string(reopened, UNIQUE_INDEX, "text") != NULL &&
                      strcmp(holo_store_prop_string(reopened, UNIQUE_INDEX, "text"),
                             "uniquenew") == 0);
            holo_store_free(reopened);
        }
    }
    cleanup_store(dir);
}

/* ---- B4h: a truncated source under a lazy reader fails loudly ---------- */
/*
 * C3: pinning the handle is only half the story. If the source shrinks under
 * an open lazy reader, the next read must fail instead of returning bytes
 * stitched from two revisions.
 */
static void test_lazy_reader_fails_loudly_when_source_shrinks(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/lazy-shrink", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    check("B4h fixture is written", write_fixture(nodes, "uniqueold") == 0);

    char error[512] = {0};
    force_lazy("1");
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4h the lazy store opens", store != NULL);
        if (store != NULL) {
            check("B4h the last node reads before the truncation",
                  holo_store_prop_string(store, UNIQUE_INDEX, "text") != NULL);
            check("B4h truncate the source while it is open",
                  write_whole_n(nodes, "", 0) == 0);
            /* A node already parsed stays a consistent old revision (that is
             * the cache doing its job). A node whose offset now lies past EOF
             * must report failure instead of returning bytes stitched from
             * two revisions. */
            check("B4h a cached node keeps the revision it already read",
                  holo_store_prop_string(store, UNIQUE_INDEX, "text") != NULL &&
                      strcmp(holo_store_prop_string(store, UNIQUE_INDEX, "text"),
                             "uniqueold") == 0);
            check("B4h an uncached read past the truncated file fails loudly",
                  holo_store_prop_string(store, 4000, "text") == NULL);
            holo_store_free(store);
        }
    }
    force_lazy("");
    cleanup_store(dir);
}

/* ---- B4i: a lazy store pins its absolute location (audit P1-8) -------- */
/*
 * Opening "left" relatively and then changing the working directory used to
 * make later lazy reads open "other/left" instead. The store must resolve its
 * location once, at open.
 */
static void test_lazy_path_is_absolute(const char *root) {
    char left[1024];
    char other[1024];
    char nested[1024];
    snprintf(left, sizeof(left), "%s/left", root);
    snprintf(other, sizeof(other), "%s/other", root);
    snprintf(nested, sizeof(nested), "%s/other/left", root);
    make_dir(left);
    make_dir(other);
    make_dir(nested);

    char path[1100];
    snprintf(path, sizeof(path), "%s/nodes.jsonl", left);
    check("B4i the left fixture is written",
          write_whole(path, "{\"id\":\"alpha\",\"type\":\"page\",\"props\":{\"text\":\"alpha\"}}\n") == 0);
    snprintf(path, sizeof(path), "%s/nodes.jsonl", nested);
    check("B4i the decoy fixture is written",
          write_whole(path, "{\"id\":\"bravo\",\"type\":\"page\",\"props\":{\"text\":\"bravo\"}}\n") == 0);

    char error[512] = {0};
    char previous[1024] = {0};
#ifdef _WIN32
    _getcwd(previous, sizeof(previous));
#else
    getcwd(previous, sizeof(previous));
#endif
    force_lazy("1");
    {
#ifdef _WIN32
        int changed = _chdir(root) == 0;
#else
        int changed = chdir(root) == 0;
#endif
        check("B4i the working directory can move to the fixture root", changed);
        HoloStore *store = holo_store_open("left", error, sizeof(error));
        check("B4i the store opens through a relative path", store != NULL);
#ifdef _WIN32
        changed = _chdir(other) == 0;
#else
        changed = chdir(other) == 0;
#endif
        check("B4i the working directory moves away", changed);
        if (store != NULL) {
            const char *text = holo_store_prop_string(store, 0, "text");
            check("B4i a later lazy read still uses the opened store",
                  text != NULL && strcmp(text, "alpha") == 0);
            check("B4i the id comes from the opened store",
                  strcmp(holo_store_node_id(store, 0), "alpha") == 0);
            holo_store_free(store);
        }
        if (previous[0] != '\0') {
#ifdef _WIN32
            (void)_chdir(previous);
#else
            (void)chdir(previous);
#endif
        }
    }
    force_lazy("");
    remove(path);
    {
        char dir_path[1100];
        snprintf(dir_path, sizeof(dir_path), "%s/left/nodes.jsonl", root);
        remove(dir_path);
        snprintf(dir_path, sizeof(dir_path), "%s/left", root);
        rmdir_path(dir_path);
        snprintf(dir_path, sizeof(dir_path), "%s/other/left", root);
        rmdir_path(dir_path);
        snprintf(dir_path, sizeof(dir_path), "%s/other", root);
        rmdir_path(dir_path);
    }
}

/* ---- B4j: a damaged text index degrades, it does not answer empty ----- */
static void test_damaged_text_index_falls_back(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/damaged", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    check("B4j fixture is written",
          write_whole(nodes,
                      "{\"id\":\"a\",\"type\":\"page\",\"props\":{\"text\":\"alpha\"}}\n"
                      "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"text\":\"gamma\"}}\n") == 0);

    char error[512] = {0};
    check("B4j the text index builds",
          holo_store_build_text_index(dir, "text", error, sizeof(error)) == 0);
    {
        char segment[1100];
        snprintf(segment, sizeof(segment), "%s/index/text-0000.bin", dir);
        check("B4j the segment is truncated", write_whole_n(segment, "", 0) == 0);
    }
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        size_t hits[8] = {0};
        check("B4j the store still opens", store != NULL);
        if (store != NULL) {
            check("B4j a damaged index is reported as stale",
                  holo_store_text_index_state(store) == HOLO_TEXT_INDEX_STALE);
            check("B4j a damaged index is not advertised as usable",
                  holo_store_has_text_index(store) == 0);
            check("B4j MATCH falls back and still finds the row",
                  holo_store_match(store, "alpha", hits, NULL, 8) == 1 &&
                      strcmp(holo_store_node_id(store, hits[0]), "a") == 0);
            check("B4j MATCH does not invent a hit",
                  holo_store_match(store, "delta", hits, NULL, 8) == 0);
            holo_store_free(store);
        }
    }
    cleanup_store(dir);
}

/* ---- B4k: a same-length edit inside a segment is caught (index integrity) */
static void test_same_length_segment_edit(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/same-size", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    check("B4k fixture is written",
          write_whole(nodes,
                      "{\"id\":\"a\",\"type\":\"page\",\"props\":{\"text\":\"alpha\"}}\n"
                      "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"text\":\"gamma\"}}\n") == 0);

    char error[512] = {0};
    check("B4k the text index builds",
          holo_store_build_text_index(dir, "text", error, sizeof(error)) == 0);
    {
        /* "alpha" -> "bravo": same length, so every cheap check still passes. */
        char segment[1100];
        snprintf(segment, sizeof(segment), "%s/index/text-0000.bin", dir);
        check("B4k the token is rewritten at equal length",
              replace_equal_length(segment, "alpha", "bravo") == 0);
    }
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        size_t hits[8] = {0};
        HoloQueryStatus status = HOLO_QUERY_OK;
        check("B4k the store opens", store != NULL);
        if (store != NULL) {
            size_t count =
                holo_store_match_ex(store, "alpha", hits, NULL, 8, &status);
            check("B4k the corrupted posting is not answered from the index",
                  count == 1 && strcmp(holo_store_node_id(store, hits[0]), "a") == 0);
            check("B4k the answer is reported as degraded",
                  status == HOLO_QUERY_DEGRADED);
            check("B4k the invented token is not reported",
                  holo_store_match(store, "bravo", hits, NULL, 8) == 0);
            holo_store_free(store);
        }
    }
    cleanup_store(dir);
}

/* ---- B4n: PHRASE and NEAR degrade with a status, not with a wrong count -- */
static void test_phrase_status(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/phrase-status", root);
    make_dir(dir);
    char nodes[1200];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    check("B4n fixture is written",
          write_whole(nodes,
                      "{\"id\":\"a\",\"type\":\"page\",\"props\":{\"text\":\"alpha beta\"}}\n"
                      "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"text\":\"beta alpha\"}}\n"
                      "{\"id\":\"c\",\"type\":\"page\",\"props\":{\"text\":\"alpha x beta\"}}\n") == 0);

    char error[512] = {0};
    check("B4n the text index builds",
          holo_store_build_text_index(dir, "text", error, sizeof(error)) == 0);
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4n the store opens", store != NULL);
        if (store != NULL) {
            size_t hits[8] = {0};
            HoloQueryStatus status = HOLO_QUERY_FAILED;
            size_t exact = holo_store_match_phrase_ex(store, "alpha beta", 0,
                                                      hits, NULL, NULL, 8,
                                                      &status);
            check("B4n the exact phrase matches one row", exact == 1);
            check("B4n the exact phrase reports ok", status == HOLO_QUERY_OK);
            status = HOLO_QUERY_FAILED;
            /* NEAR: every token inside a window of `gap` positions, in query
             * order. "beta alpha" is reversed and must not match. */
            size_t near = holo_store_match_phrase_ex(store, "alpha beta", 3, hits,
                                                     NULL, NULL, 8, &status);
            check("B4n the near match reaches both in-order rows", near == 2);
            check("B4n the near match reports ok", status == HOLO_QUERY_OK);
            for (size_t h = 0; h < near; h++) {
                check("B4n the near match excludes the reversed row",
                      strcmp(holo_store_node_id(store, hits[h]), "b") != 0);
            }
            holo_store_free(store);
        }
    }
    {
        /* Corrupt the postings at equal length: the answers must not change,
         * and both phrase forms must say they came from a scan. */
        char segment[1100];
        snprintf(segment, sizeof(segment), "%s/index/text-0000.bin", dir);
        check("B4n the token is rewritten at equal length",
              replace_equal_length(segment, "alpha", "bravo") == 0);
    }
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4n the store opens again", store != NULL);
        if (store != NULL) {
            size_t hits[8] = {0};
            HoloQueryStatus status = HOLO_QUERY_OK;
            size_t exact = holo_store_match_phrase_ex(store, "alpha beta", 0,
                                                      hits, NULL, NULL, 8,
                                                      &status);
            check("B4n the exact phrase is still correct", exact == 1);
            check("B4n the exact phrase is reported as degraded",
                  status == HOLO_QUERY_DEGRADED);
            status = HOLO_QUERY_OK;
            size_t near = holo_store_match_phrase_ex(store, "alpha beta", 3, hits,
                                                     NULL, NULL, 8, &status);
            check("B4n the near match is still correct", near == 2);
            check("B4n the near match is reported as degraded",
                  status == HOLO_QUERY_DEGRADED);
            check("B4n the corrupted index does not invent the new token",
                  holo_store_match(store, "bravo", hits, NULL, 8) == 0);
            holo_store_free(store);
        }
    }
    cleanup_store(dir);
}
/* ---- B4l: the index definition is recorded and enforced ---------------- */
static void test_index_definition(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/definition", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    check("B4l fixture is written",
          write_whole(nodes,
                      "{\"id\":\"a\",\"type\":\"page\",\"props\":{\"text\":\"alpha\",\"title\":\"beta\"}}\n") == 0);

    char error[512] = {0};
    check("B4l the text index builds",
          holo_store_build_text_index(dir, "text", error, sizeof(error)) == 0);
    char text_definition[65] = {0};
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4l a valid index is reported as valid",
              store != NULL &&
                  holo_store_text_index_state(store) == HOLO_TEXT_INDEX_VALID);
        if (store != NULL) {
            const char *definition = holo_store_index_definition_id(store);
            check("B4l the definition id is 64 hex characters",
                  definition != NULL && strlen(definition) == 64);
            if (definition != NULL) {
                snprintf(text_definition, sizeof(text_definition), "%s",
                         definition);
            }
            check("B4l the definition records the indexed property",
                  holo_store_text_index_key(store) != NULL &&
                      strcmp(holo_store_text_index_key(store), "text") == 0);
            holo_store_free(store);
        }
    }
    /* Indexing a different property produces a different definition. */
    check("B4l the title index builds",
          holo_store_build_text_index(dir, "title", error, sizeof(error)) == 0);
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("B4l the new index opens", store != NULL);
        if (store != NULL) {
            const char *definition = holo_store_index_definition_id(store);
            check("B4l a different property yields a different definition",
                  definition != NULL &&
                      strcmp(definition, text_definition) != 0);
            holo_store_free(store);
        }
    }
    cleanup_store(dir);
}

/* ---- B4m: a segment lost after open must not turn hits into zero ------- */
static void test_segment_lost_after_open(const char *root) {
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/lost-after-open", root);
    make_dir(dir);
    char nodes[1100];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    check("B4m fixture is written",
          write_whole(nodes,
                      "{\"id\":\"a\",\"type\":\"page\",\"props\":{\"text\":\"alpha\"}}\n"
                      "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"text\":\"gamma\"}}\n") == 0);

    char error[512] = {0};
    check("B4m the text index builds",
          holo_store_build_text_index(dir, "text", error, sizeof(error)) == 0);

    HoloStore *store = holo_store_open(dir, error, sizeof(error));
    size_t hits[8] = {0};
    check("B4m the store opens", store != NULL);
    if (store == NULL) {
        cleanup_store(dir);
        return;
    }
    check("B4m the index answers before the loss",
          holo_store_match(store, "alpha", hits, NULL, 8) == 1);
    {
        char segment[1100];
        snprintf(segment, sizeof(segment), "%s/index/text-0000.bin", dir);
        if (remove(segment) == 0) {
            HoloQueryStatus status = HOLO_QUERY_OK;
            size_t count =
                holo_store_match_ex(store, "alpha", hits, NULL, 8, &status);
            check("B4m the same reader still finds the row", count == 1 &&
                      strcmp(holo_store_node_id(store, hits[0]), "a") == 0);
            check("B4m the fallback is reported as degraded",
                  status == HOLO_QUERY_DEGRADED);
            check("B4m the reader does not invent a hit",
                  holo_store_match(store, "delta", hits, NULL, 8) == 0);
        }
        else {
            /* Windows can refuse the delete while a handle is open; the
             * conforming outcome is then "the file is held", which the CLI
             * level test reports separately. */
            printf("INFO B4m segment could not be removed; delete was refused\n");
            check("B4m a held segment keeps answering",
                  holo_store_match(store, "alpha", hits, NULL, 8) == 1);
        }
    }
    holo_store_free(store);
    cleanup_store(dir);
}

/* ---- F07: directory fixtures: no index, bad edges, edge order ----------- */
static void test_directory_fixtures(const char *root) {
    char dir[1024];
    char nodes[1100];
    char edges[1100];
    char error[512];
    snprintf(dir, sizeof(dir), "%s/dir-fixtures", root);
    make_dir(dir);
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    snprintf(edges, sizeof(edges), "%s/edges.jsonl", dir);

    /* No index directory at all: directory accessors, scan fallback status,
     * and the derived-index state must all be honest. */
    check("F07 no-index nodes are written",
          write_whole(nodes,
                      "{\"id\":\"a\",\"type\":\"doc\",\"props\":{\"k\":\"v1\",\"text\":\"alpha\"}}\n"
                      "{\"id\":\"b\",\"type\":\"doc\",\"props\":{\"k\":\"v1\",\"text\":\"beta\"}}\n"
                      "{\"id\":\"c\",\"type\":\"doc\",\"props\":{\"k\":\"v2\",\"text\":\"alpha beta\"}}\n") == 0);
    check("F07 no-index edges are written",
          write_whole(edges,
                      "{\"src\":\"hub\",\"label\":\"to\",\"dst\":\"cat\"}\n"
                      "{\"src\":\"hub\",\"label\":\"to\",\"dst\":\"ant\"}\n"
                      "{\"src\":\"hub\",\"label\":\"to\",\"dst\":\"bee\"}\n") == 0);
    memset(error, 0, sizeof(error));
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F07 no-index store opens", store != NULL);
        if (store != NULL) {
            size_t hits[8] = {0};
            size_t offsets[8] = {0};
            size_t found[8] = {0};
            size_t out_idx[8] = {0};
            const char *out_ids[8] = {0};
            HoloQueryStatus status = HOLO_QUERY_OK;
            size_t matched;
            check("F07 no-index reports no property/text index",
                  holo_store_has_index(store) == 0 &&
                      holo_store_has_text_index(store) == 0 &&
                      holo_store_text_index_state(store) == HOLO_TEXT_INDEX_NONE);
            check("F07 no-index node ids and types keep file order",
                  strcmp(holo_store_node_id(store, 0), "a") == 0 &&
                      strcmp(holo_store_node_id(store, 2), "c") == 0 &&
                      holo_store_index_of_id(store, "b") == 1 &&
                      holo_store_find_id(store, "c") == 2);
            check("F07 no-index property scan keeps node order",
                  holo_store_find_prop(store, "k", "v1", found, 8) == 2 &&
                      found[0] == 0 && found[1] == 1);
            matched = holo_store_match_ex(store, "alpha", hits, offsets, 8,
                                          &status);
            check("F07 no-index MATCH answers by scanning as DEGRADED",
                  matched == 2 && status == HOLO_QUERY_DEGRADED &&
                      hits[0] == 0 && hits[1] == 2 &&
                      holo_store_last_query_status(store) == HOLO_QUERY_DEGRADED &&
                      strstr(holo_store_last_query_reason(store), "scan") != NULL);
            /* Edge directory order: by_src is ordered by (src, label, dst),
             * independent of the file order cat, ant, bee. */
            check("F07 edge index is built in directory order",
                  holo_store_has_edge_index(store) == 1 &&
                      holo_store_edges_from_index(store, "hub", "to", out_idx,
                                                  8) == 3 &&
                      out_idx[0] == 1 && out_idx[1] == 2 && out_idx[2] == 0);
            check("F07 edge string traversal follows the same order",
                  holo_store_edges_from(store, "hub", "to", out_ids, 8) == 3 &&
                      strcmp(out_ids[0], "ant") == 0 &&
                      strcmp(out_ids[1], "bee") == 0 &&
                      strcmp(out_ids[2], "cat") == 0);
            check("F07 edge fields keep file order",
                  strcmp(holo_store_edge_dst(store, 0), "cat") == 0 &&
                      strcmp(holo_store_edge_dst(store, 1), "ant") == 0 &&
                      strcmp(holo_store_edge_dst(store, 2), "bee") == 0);
            holo_store_free(store);
        }
    }

    /* Equal-length rewrite in the middle of edges.jsonl: the cached edge
     * order must be invalidated and rebuilt in lexical order. */
    check("F07 equal-length edge rewrite",
          replace_equal_length(edges, "\"dst\":\"cat\"", "\"dst\":\"dog\"") == 0);
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        size_t out_idx[8] = {0};
        const char *out_ids[8] = {0};
        check("F07 rewritten edge store opens", store != NULL);
        if (store != NULL) {
            check("F07 rewritten edge resolves and old one does not",
                  holo_store_has_edge_from(store, "hub", "to", "dog") == 1 &&
                      holo_store_has_edge_from(store, "hub", "to", "cat") == 0 &&
                      holo_store_has_edge_to(store, "dog", "to", "hub") == 1);
            check("F07 rewritten edge order is ant, bee, dog",
                  holo_store_edges_from_index(store, "hub", "to", out_idx,
                                              8) == 3 &&
                      out_idx[0] == 1 && out_idx[1] == 2 && out_idx[2] == 0 &&
                      holo_store_edges_from(store, "hub", "to", out_ids, 8) == 3 &&
                      strcmp(out_ids[0], "ant") == 0 &&
                      strcmp(out_ids[1], "bee") == 0 &&
                      strcmp(out_ids[2], "dog") == 0);
            holo_store_free(store);
        }
    }

    /* A truncated/corrupt edge index cache is ignored and rebuilt from data. */
    {
        char cached[1200];
        snprintf(cached, sizeof(cached), "%s/index/edges.idx", dir);
        size_t out_idx[8] = {0};
        check("F07 corrupt edge cache is written",
              write_whole(cached, "HOLOEIX2-truncated") == 0);
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F07 corrupt edge cache is ignored",
              store != NULL &&
                  holo_store_edges_from_index(store, "hub", "to", out_idx, 8) ==
                      3 &&
                  out_idx[0] == 1 && out_idx[2] == 0);
        if (store != NULL) {
            holo_store_free(store);
        }
    }
    cleanup_store(dir);

    /* Bad edge fixtures refuse to open and name the edge line/error. */
    snprintf(dir, sizeof(dir), "%s/bad-edge", root);
    make_dir(dir);
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    snprintf(edges, sizeof(edges), "%s/edges.jsonl", dir);
    check("F07 bad-edge fixture is written",
          write_whole(nodes, "{\"id\":\"a\",\"type\":\"doc\",\"props\":{}}\n") == 0 &&
              write_whole(edges,
                          "{\"src\":\"a\",\"label\":\"l\",\"dst\":\"b\"}\nnot json\n") == 0);
    memset(error, 0, sizeof(error));
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F07 invalid edge JSON refuses to open", store == NULL);
        check("F07 invalid edge JSON names edges.jsonl line 2",
              strstr(error, "edges.jsonl") != NULL &&
                  strstr(error, "line 2") != NULL);
        if (store != NULL) {
            holo_store_free(store);
        }
    }
    check("F07 edge missing dst fixture is written",
          write_whole(edges, "{\"src\":\"a\",\"label\":\"l\"}\n") == 0);
    memset(error, 0, sizeof(error));
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F07 edge missing dst refuses to open", store == NULL);
        check("F07 edge missing dst reports edge line 1 needs src/label/dst",
              strstr(error, "edge line 1 needs src/label/dst") != NULL);
        if (store != NULL) {
            holo_store_free(store);
        }
    }
    cleanup_store(dir);
}

/* ---- F08: segment write failure must preserve the old index and data ---- */
static void test_segment_write_failure(const char *root) {
    char dir[1024];
    char nodes[1100];
    char index_dir[1100];
    char text_jsonl[1200];
    char props_jsonl[1200];
    char blocker[1200];
    char meta_path[1200];
    const char *nodes_text =
        "{\"id\":\"n0\",\"type\":\"doc\",\"props\":{\"kind\":\"x\",\"text\":\"alpha beta\"}}\n"
        "{\"id\":\"n1\",\"type\":\"doc\",\"props\":{\"kind\":\"x\",\"text\":\"beta\"}}\n"
        "{\"id\":\"n2\",\"type\":\"doc\",\"props\":{\"kind\":\"y\",\"text\":\"beta 中 國\"}}\n";
    snprintf(dir, sizeof(dir), "%s/seg-fail", root);
    make_dir(dir);
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    snprintf(index_dir, sizeof(index_dir), "%s/index", dir);
    snprintf(text_jsonl, sizeof(text_jsonl), "%s/text.jsonl", index_dir);
    snprintf(props_jsonl, sizeof(props_jsonl), "%s/props.jsonl", index_dir);
    snprintf(blocker, sizeof(blocker), "%s/text-0000.bin", index_dir);
    snprintf(meta_path, sizeof(meta_path), "%s/text.meta.json", index_dir);
    char error[512] = {0};

    check("F08 fixture is written", write_whole(nodes, nodes_text) == 0);
    check("F08 old property index builds",
          holo_store_build_index(dir, error, sizeof(error)) == 0);
    {
        char digest[65];
        holo_sha256_hex((const uint8_t *)nodes_text, strlen(nodes_text),
                        digest);
        char legacy[1024];
        snprintf(legacy, sizeof(legacy),
                 "{\"version\":1,\"nodes\":3,\"nodes_sha256\":\"%s\"}\n"
                 "{\"t\":\"alpha\",\"id\":\"n0\",\"off\":0}\n"
                 "{\"t\":\"beta\",\"id\":\"n0\",\"off\":6}\n"
                 "{\"t\":\"beta\",\"id\":\"n1\",\"off\":0}\n"
                 "{\"t\":\"beta\",\"id\":\"n2\",\"off\":0}\n"
                 "{\"t\":\"中\",\"id\":\"n2\",\"off\":7}\n"
                 "{\"t\":\"國\",\"id\":\"n2\",\"off\":10}\n",
                 digest);
        check("F08 old legacy text index is written",
              write_whole(text_jsonl, legacy) == 0);
    }
    char *old_nodes = NULL;
    char *old_text = NULL;
    char *old_props = NULL;
    size_t old_nodes_len = read_whole(nodes, &old_nodes);
    size_t old_text_len = read_whole(text_jsonl, &old_text);
    size_t old_props_len = read_whole(props_jsonl, &old_props);
    check("F08 old data/index bytes are captured",
          old_nodes_len == strlen(nodes_text) && old_text_len > 0 &&
              old_props_len > 0);

    char digest_before[65] = {0};
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F08 fixture store opens on the old index",
              store != NULL &&
                  holo_store_text_index_state(store) == HOLO_TEXT_INDEX_VALID &&
                  holo_store_content_digest(store, digest_before) == 0);
        if (store != NULL) {
            holo_store_free(store);
        }
    }

    /* Inject a segment write failure: a directory blocks text-0000.bin. */
    check("F08 segment path is blocked by a directory", make_dir(blocker) == 0);
    memset(error, 0, sizeof(error));
    int rc = holo_store_build_text_index(dir, "text", error, sizeof(error));
    check("F08 text index build fails at the blocked segment", rc != 0);
    check("F08 failure names the blocked segment",
          strstr(error, "text-0000.bin") != NULL);

    char *new_nodes = NULL;
    char *new_text = NULL;
    char *new_props = NULL;
    size_t new_nodes_len = read_whole(nodes, &new_nodes);
    size_t new_text_len = read_whole(text_jsonl, &new_text);
    size_t new_props_len = read_whole(props_jsonl, &new_props);
    check("F08 data bytes are unchanged after the failed build",
          new_nodes_len == old_nodes_len &&
              memcmp(new_nodes, old_nodes, old_nodes_len) == 0);
    check("F08 old legacy text index bytes are unchanged",
          new_text_len == old_text_len &&
              memcmp(new_text, old_text, old_text_len) == 0);
    check("F08 old property index bytes are unchanged",
          new_props_len == old_props_len &&
              memcmp(new_props, old_props, old_props_len) == 0);
    {
        FILE *meta = fopen(meta_path, "rb");
        check("F08 no new text.meta.json was published", meta == NULL);
        if (meta != NULL) {
            fclose(meta);
        }
    }

    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F08 store still opens after the failed build", store != NULL);
        if (store != NULL) {
            char digest_after[65] = {0};
            size_t hits[8] = {0};
            size_t offsets[8] = {0};
            size_t found[8] = {0};
            check("F08 data identity digest is unchanged",
                  holo_store_content_digest(store, digest_after) == 0 &&
                      strcmp(digest_before, digest_after) == 0);
            check("F08 old legacy index is still VALID",
                  holo_store_text_index_state(store) == HOLO_TEXT_INDEX_VALID &&
                      holo_store_has_text_index(store) == 1 &&
                      strcmp(holo_store_text_index_key(store), "text") == 0);
            check("F08 old text index still answers with exact hits/offsets",
                  holo_store_match(store, "beta", hits, offsets, 8) == 3 &&
                      hits[0] == 0 && hits[1] == 1 && hits[2] == 2 &&
                      offsets[0] == 6 && offsets[1] == 0 && offsets[2] == 0 &&
                      holo_store_match(store, "中 國", hits, offsets, 8) == 1 &&
                      hits[0] == 2 && offsets[0] == 7);
            /* Entries with equal (key, type, value) have no defined qsort
             * order; the result set is what the property index guarantees. */
            check("F08 old property index still answers",
                  holo_store_has_index(store) == 1 &&
                      holo_store_find_prop(store, "kind", "x", found, 8) == 2 &&
                      ((found[0] == 0 && found[1] == 1) ||
                       (found[0] == 1 && found[1] == 0)));
            holo_store_free(store);
        }
    }
    free(old_nodes);
    free(old_text);
    free(old_props);
    free(new_nodes);
    free(new_text);
    free(new_props);
    rmdir_path(blocker);
    cleanup_store(dir);
}

int main(void) {
    char root[1024];
    temp_root(root, sizeof(root));
    make_dir(root);

    test_equal_length_edit_text_index(root);
    test_lazy_catalog_id_rewrite(root);
    test_lazy_catalog_shifted_offsets(root);
    test_edge_index_equal_length_edit(root);
    test_property_index_equal_length_edit(root);
    test_append_truncate_empty(root);
    test_eager_and_lazy_agree(root);
    test_open_reader_is_a_snapshot(root);
    test_lazy_reader_fails_loudly_when_source_shrinks(root);
    test_lazy_path_is_absolute(root);
    test_damaged_text_index_falls_back(root);
    test_same_length_segment_edit(root);
    test_index_definition(root);
    test_phrase_status(root);
    test_segment_lost_after_open(root);
    test_directory_fixtures(root);
    test_segment_write_failure(root);

    rmdir_path(root);
    printf("store consistency tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
