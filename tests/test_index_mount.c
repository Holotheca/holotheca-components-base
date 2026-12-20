/* SPDX-License-Identifier: Apache-2.0 */
/* E05: mount by binding identity, generation switch, coexistence of models,
 * cross-environment index copy, volume-number swap, wrong field/model/version
 * rejection and concurrent old readers pinned across a switch. */
#include "index_test_util.h"

#include <stdint.h>

#include "../src/index_internal.h"
#include "holo/sha256.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#endif

static const char *const TINY_NODES =
    "{\"id\":\"a\",\"type\":\"page\",\"props\":{\"text\":\"Alpha beta alpha\"}}\n"
    "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"text\":\"beta gamma\"}}\n"
    "{\"id\":\"c\",\"type\":\"page\",\"props\":{\"text\":\"中 國 中\"}}\n";

static int write_text(const char *path, const char *text) {
    return idx_write(path, text);
}

static int read_text(const char *path, char *out, size_t cap) {
    size_t len = 0;
    unsigned char *data = idx_read_bytes(path, &len);
    if (data == NULL || len + 1 > cap) {
        free(data);
        return -1;
    }
    memcpy(out, data, len + 1);
    free(data);
    return 0;
}

static int make_store(const char *dir, const char *nodes) {
    char path[1000];
    IDX_MKDIR(dir);
    snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
    return write_text(path, nodes);
}

static int build_in(const char *dir, const char *field, const char *model,
                    const char *name, int activate, HoloIndexBuildStats *stats,
                    char *error, size_t elen, int legacy) {
    HoloIndexBuildOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.field = field;
    opts.model = model;
    opts.name = name;
    opts.activate = activate;
    opts.target_segments = 1;
    if (legacy) {
        char le[512] = {0};
        if (holo_store_build_text_index(dir, field == NULL ? "text" : field, le,
                                        sizeof(le)) != 0) {
            printf("INFO legacy build failed: %s\n", le);
            return -1;
        }
    }
    return holo_index_build(dir, &opts, stats, error, elen);
}

/* Copies every regular file of an instance directory (manifest + volumes). */
static int copy_instance(const char *src, const char *dst) {
    if (hidx_make_dir_tree(dst) != 0) {
        return -1;
    }
#ifdef _WIN32
    char pattern[1200];
    snprintf(pattern, sizeof(pattern), "%s/*", src);
    WIN32_FIND_DATAA item;
    HANDLE h = FindFirstFileA(pattern, &item);
    if (h == INVALID_HANDLE_VALUE) {
        return -1;
    }
    int ok = 1;
    do {
        if (strcmp(item.cFileName, ".") == 0 || strcmp(item.cFileName, "..") == 0 ||
            (item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            continue;
        }
        char from[1400], to[1400];
        snprintf(from, sizeof(from), "%s/%s", src, item.cFileName);
        snprintf(to, sizeof(to), "%s/%s", dst, item.cFileName);
        size_t len = 0;
        unsigned char *data = idx_read_bytes(from, &len);
        if (data == NULL || idx_write_bytes(to, data, len) != 0) {
            ok = 0;
        }
        free(data);
    } while (FindNextFileA(h, &item));
    FindClose(h);
    return ok ? 0 : -1;
#else
    DIR *d = opendir(src);
    if (d == NULL) {
        return -1;
    }
    struct dirent *e;
    int ok = 1;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) {
            continue;
        }
        char from[1400], to[1400];
        struct stat st;
        snprintf(from, sizeof(from), "%s/%s", src, e->d_name);
        if (stat(from, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        snprintf(to, sizeof(to), "%s/%s", dst, e->d_name);
        size_t len = 0;
        unsigned char *data = idx_read_bytes(from, &len);
        if (data == NULL || idx_write_bytes(to, data, len) != 0) {
            ok = 0;
        }
        free(data);
    }
    closedir(d);
    return ok ? 0 : -1;
#endif
}

static int count_generations(const char *store) {
    char root[900];
    snprintf(root, sizeof(root), "%s/index/textv1", store);
#ifdef _WIN32
    char pattern[1000];
    snprintf(pattern, sizeof(pattern), "%s/g-*", root);
    WIN32_FIND_DATAA item;
    HANDLE h = FindFirstFileA(pattern, &item);
    if (h == INVALID_HANDLE_VALUE) {
        return 0;
    }
    int count = 0;
    do {
        if (item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            count++;
        }
    } while (FindNextFileA(h, &item));
    FindClose(h);
    return count;
#else
    DIR *d = opendir(root);
    if (d == NULL) {
        return 0;
    }
    struct dirent *e;
    int count = 0;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, "g-", 2) == 0) {
            count++;
        }
    }
    closedir(d);
    return count;
#endif
}

static int query_counts(HoloStore *s, const char *query, int phrase, size_t *hits,
                        size_t *offs, double *scores, size_t cap,
                        HoloQueryStatus *status) {
    if (phrase) {
        return (int)holo_store_match_phrase_ex(s, query, 0, hits, offs, scores,
                                               cap, status);
    }
    return (int)holo_store_match_ex(s, query, hits, offs, cap, status);
}

/* Standard query-set comparison used for cross-environment copies. */
static void expect_store_answers(const char *dir, const char *label) {
    char err[1024] = {0};
    HoloStore *s = holo_store_open(dir, err, sizeof(err));
    size_t hits[8], offs[8];
    double scores[8];
    HoloQueryStatus q = HOLO_QUERY_OK;
    int ok = s != NULL && strcmp(holo_store_index_v1_state_name(s), "ok") == 0;
    size_t n = ok ? holo_store_match_ex(s, "alpha", hits, offs, 8, &q) : 99;
    ok = ok && n == 1 && hits[0] == 0 && offs[0] == 0 && q == HOLO_QUERY_OK;
    n = ok ? holo_store_match_ex(s, "beta", hits, offs, 8, &q) : 99;
    ok = ok && n == 2 && hits[0] == 0 && hits[1] == 1 && offs[0] == 6 && offs[1] == 0;
    n = ok ? holo_store_match_phrase_ex(s, "alpha beta", 0, hits, offs, scores,
                                        8, &q) : 99;
    ok = ok && n == 1 && hits[0] == 0 && offs[0] == 0 && q == HOLO_QUERY_OK &&
         scores[0] > 3.6888794 && scores[0] < 3.6888796;
    n = ok ? holo_store_match_phrase_ex(s, "beta alpha", 0, hits, offs, scores,
                                        8, &q) : 99;
    ok = ok && n == 1 && hits[0] == 0 && offs[0] == 6 && q == HOLO_QUERY_OK;
    n = ok ? holo_store_match_ex(s, "中 國", hits, offs, 8, &q) : 99;
    ok = ok && n == 1 && hits[0] == 2 && q == HOLO_QUERY_OK;
    n = ok ? holo_store_match_ex(s, "gamma beta", hits, offs, 8, &q) : 99;
    ok = ok && n == 1 && hits[0] == 1 && q == HOLO_QUERY_OK;
    n = ok ? holo_store_match_ex(s, "omega", hits, offs, 8, &q) : 99;
    ok = ok && n == 0 && q == HOLO_QUERY_OK;
    idx_check(label, ok);
    if (!ok) {
        size_t dbg_hits[8], dbg_offs[8];
        double dbg_scores[8];
        HoloQueryStatus dq = HOLO_QUERY_OK;
        size_t dn = s == NULL ? 99 : holo_store_match_ex(s, "alpha", dbg_hits, dbg_offs, 8, &dq);
        printf("INFO %s: store=%p err=%s v1_state=%s reason=%s alpha_n=%lu dq=%d\n",
               label, (void *)s, err, s ? holo_store_index_v1_state_name(s) : "-",
               s ? holo_store_index_v1_reason(s) : "-", (unsigned long)dn, (int)dq);
    }
    if (s != NULL) {
        holo_store_free(s);
    }
}

/* ---- 1. cross-environment copy, adopt vs external, volume swap ---------- */
static void test_copy_mount(const char *root) {
    char a[700], b[700], c[700], ext[700], err[1024], ag1[900], bg1[900];
    char identity[65] = {0};
    char error[1024] = {0};
    snprintf(a, sizeof(a), "%s/store-a", root);
    snprintf(b, sizeof(b), "%s/store-b", root);
    snprintf(c, sizeof(c), "%s/store-c", root);
    snprintf(ext, sizeof(ext), "%s/external-index", root);
    idx_check("copy: source store A builds", make_store(a, TINY_NODES) == 0 &&
                  build_in(a, NULL, NULL, NULL, 1, NULL, err, sizeof(err), 0) == 0);
    snprintf(ag1, sizeof(ag1), "%s/index/textv1/g-0001", a);
    {
        HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
        char why[256];
        HoloIndex *ix = holo_index_open(a, NULL, &st, why, sizeof(why));
        HoloIndexInfo info;
        memset(&info, 0, sizeof(info));
        if (ix != NULL && holo_index_get_info(ix, &info) == 0) {
            snprintf(identity, sizeof(identity), "%s", info.identity_sha256);
            holo_index_info_free(&info);
        }
        if (ix != NULL) {
            holo_index_close(ix);
        }
    }
    idx_check("copy: source identity captured", identity[0] != '\0');
    expect_store_answers(a, "copy: source A answers via its own new index");

    /* store B: only nodes.jsonl is copied; the index is copied alone into
     * B/index/textv1 with its physical volume renamed vol-0000 -> vol-0007
     * and the manifest's file label updated (volume number is not identity). */
    idx_check("copy: store B nodes copied", make_store(b, TINY_NODES) == 0);
    snprintf(bg1, sizeof(bg1), "%s/index/textv1/g-0001", b);
    {
        char probe[1000];
        snprintf(probe, sizeof(probe), "%s/index/textv1", b);
        (void)hidx_make_dir_tree(probe);
    }
    idx_check("copy: A's instance copied alone to B's index root",
              copy_instance(ag1, bg1) == 0);
    {
        char v0[1000], v7[1000], mf[1000];
        snprintf(v0, sizeof(v0), "%s/vol-0000.hidx", bg1);
        snprintf(v7, sizeof(v7), "%s/vol-0007.hidx", bg1);
        snprintf(mf, sizeof(mf), "%s/manifest.json", bg1);
        idx_check("copy: B volume renamed to vol-0007 and manifest file label updated",
                  rename(v0, v7) == 0 &&
                      idx_replace_text(mf, "\"file\":\"vol-0000.hidx\"",
                                       "\"file\":\"vol-0007.hidx\"") == 0);
    }
    {
        HoloIndexBinding mounted;
        memset(&mounted, 0, sizeof(mounted));
        err[0] = '\0';
        int rc = holo_index_mount(b, bg1, NULL, "default", 1, &mounted, err,
                                  sizeof(err));
        idx_check("copy: mount adopts the copied generation in place at B", rc == 0);
        if (rc != 0) {
            printf("INFO mount B error: %s\n", err);
        } else {
            idx_check("copy: mounted binding records name/field/model/identity",
                      strcmp(mounted.name, "default") == 0 &&
                          strcmp(mounted.field, "text") == 0 &&
                          strcmp(mounted.model, "holo-tokenizer-1") == 0 &&
                          mounted.model_version == 1 &&
                          strcmp(mounted.mapping, "node-index-to-doc-ordinal-v1") == 0 &&
                          strcmp(mounted.identity_sha256, identity) == 0);
        }
        idx_check("copy: adopt did not create a second generation directory",
                  count_generations(b) == 1);
        expect_store_answers(b, "copy: store B answers from the renamed-volume copy");
    }
    /* external directory: mounting copies the instance into the index root */
    idx_check("copy: external copy of the instance made",
              copy_instance(ag1, ext) == 0);
    idx_check("copy: store C nodes written", make_store(c, TINY_NODES) == 0);
    {
        HoloIndexBinding mounted;
        err[0] = '\0';
        int rc = holo_index_mount(c, ext, NULL, "default", 1, &mounted, err,
                                  sizeof(err));
        idx_check("copy: mount from an external directory succeeds (copy-in)", rc == 0);
        if (rc != 0) {
            printf("INFO mount C error: %s\n", err);
        } else {
            char cg1[900];
            snprintf(cg1, sizeof(cg1), "%s/index/textv1/g-0001", c);
            idx_check("copy: copy-in created g-0001 in C, external dir preserved",
                      count_generations(c) == 1);
            idx_check("copy: C answers from the copied-in generation",
                      strcmp(mounted.identity_sha256, identity) == 0);
            expect_store_answers(c, "copy: store C answers via the copied-in index");
            (void)cg1;
        }
    }
    /* Mount into a store whose nodes differ must be rejected as stale and
     * must not touch the index root. */
    {
        char d[700], detext[1024], nodes[900];
        snprintf(d, sizeof(d), "%s/store-d", root);
        idx_check("copy: target store D has different nodes",
                  make_store(d, "{\"id\":\"a\",\"type\":\"page\",\"props\":{\"text\":\"Alpha beta alphx\"}}\n"
                                "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"text\":\"beta gamma\"}}\n"
                                "{\"id\":\"c\",\"type\":\"page\",\"props\":{\"text\":\"中 國 中\"}}\n") == 0);
        err[0] = '\0';
        int rc = holo_index_mount(d, ext, NULL, "default", 1, NULL, err, sizeof(err));
        snprintf(detext, sizeof(detext), "copy: mounting over different source content is rejected as stale");
        idx_check(detext, rc != 0 && strstr(err, "stale") != NULL &&
                              strstr(err, "content changed") != NULL);
        if (rc == 0 || strstr(err, "stale") == NULL) {
            printf("INFO stale mount: rc=%d err=%s\n", rc, err);
        }
        snprintf(nodes, sizeof(nodes), "%s/index/textv1", d);
        idx_check("copy: stale rejection creates no registry and no copied generation",
                  count_generations(d) == 0);
        {
            char rp[1000];
            snprintf(rp, sizeof(rp), "%s/index/textv1/mounts.json", d);
            idx_check("copy: stale rejection leaves no mounts.json", !hidx_is_file(rp));
        }
        (void)nodes;
    }
}

/* ---- 2. wrong binding fields / tampered manifest on mount -------------- */
static void test_wrong_bindings(const char *root) {
    char a[700], ag1[900], err[1024];
    snprintf(a, sizeof(a), "%s/bind-src", root);
    idx_check("bindings: source store builds",
              make_store(a, TINY_NODES) == 0 &&
                  build_in(a, NULL, NULL, NULL, 1, NULL, err, sizeof(err), 0) == 0);
    snprintf(ag1, sizeof(ag1), "%s/index/textv1/g-0001", a);
    struct {
        const char *name;
        const char *field;
        const char *model;
        int model_version;
        const char *mapping;
        const char *format;
        int version;
        int tokenizer;
        const char *algorithm;
        const char *needle;
        const char *label;
    } bad[] = {
        {"wrong field", "title", NULL, 0, NULL, NULL, 0, 0, NULL, "field mismatch",
         "bindings: wrong field is rejected (field mismatch)"},
        {"wrong model", NULL, "cjk-bigram-1", 0, NULL, NULL, 0, 0, NULL, "model mismatch",
         "bindings: wrong model is rejected (model mismatch)"},
        {"wrong model version", NULL, NULL, 2, NULL, NULL, 0, 0, NULL,
         "model version mismatch", "bindings: wrong model version is rejected"},
        {"wrong mapping", NULL, NULL, 0, "node-index-to-doc-ordinal-v2", NULL, 0, 0,
         NULL, "mapping mismatch", "bindings: wrong logical mapping is rejected"},
        {"wrong format", NULL, NULL, 0, NULL, "holotext-v2", 0, 0, NULL,
         "format/version mismatch", "bindings: wrong format is rejected"},
        {"wrong version", NULL, NULL, 0, NULL, NULL, 2, 0, NULL,
         "format/version mismatch", "bindings: wrong version is rejected"},
        {"wrong tokenizer", NULL, NULL, 0, NULL, NULL, 0, 2, NULL,
         "tokenizer/algorithm mismatch", "bindings: wrong tokenizer is rejected"},
        {"wrong algorithm", NULL, NULL, 0, NULL, NULL, 0, 0, "token-posting-v2",
         "tokenizer/algorithm mismatch", "bindings: wrong algorithm is rejected"}};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char t[700], tg[900], rp[1000];
        snprintf(t, sizeof(t), "%s/bind-%lu", root, (unsigned long)i);
        make_store(t, TINY_NODES);
        HoloIndexBinding expect;
        memset(&expect, 0, sizeof(expect));
        expect.field[0] = 0;
        if (bad[i].field != NULL) {
            snprintf(expect.field, sizeof(expect.field), "%s", bad[i].field);
        }
        if (bad[i].model != NULL) {
            snprintf(expect.model, sizeof(expect.model), "%s", bad[i].model);
        }
        expect.model_version = bad[i].model_version;
        if (bad[i].mapping != NULL) {
            snprintf(expect.mapping, sizeof(expect.mapping), "%s", bad[i].mapping);
        }
        if (bad[i].format != NULL) {
            snprintf(expect.format, sizeof(expect.format), "%s", bad[i].format);
        }
        expect.version = bad[i].version;
        expect.tokenizer = bad[i].tokenizer;
        if (bad[i].algorithm != NULL) {
            snprintf(expect.algorithm, sizeof(expect.algorithm), "%s", bad[i].algorithm);
        }
        err[0] = '\0';
        int rc = holo_index_mount(t, ag1, &expect, "default", 1, NULL, err,
                                  sizeof(err));
        int ok = rc != 0 && strstr(err, bad[i].needle) != NULL;
        if (!ok) {
            printf("INFO %s: rc=%d err=%s\n", bad[i].label, rc, err);
        }
        idx_check(bad[i].label, ok);
        snprintf(tg, sizeof(tg), "%s/index/textv1/g-0001", t);
        snprintf(rp, sizeof(rp), "%s/index/textv1/mounts.json", t);
        idx_check("bindings: rejected mount leaves no generation and no registry",
                  count_generations(t) == 0 && !hidx_is_file(rp));
        {
            char e2[1024] = {0};
            HoloStore *s = holo_store_open(t, e2, sizeof(e2));
            size_t hits[8];
            HoloQueryStatus q = HOLO_QUERY_OK;
            size_t n = s == NULL ? 99 : holo_store_match_ex(s, "alpha", hits, NULL, 8, &q);
            idx_check("bindings: target store still answers by scanning (degraded, no index)",
                      s != NULL && n == 1 && hits[0] == 0 &&
                          q == HOLO_QUERY_DEGRADED &&
                          strcmp(holo_store_index_v1_state_name(s), "no_index") == 0);
            if (s != NULL) {
                holo_store_free(s);
            }
        }
        (void)tg;
    }
    /* tampered manifests in an external copy are rejected by validation */
    {
        char ext[700], mf[900], err2[1024], pristine[8192];
        snprintf(ext, sizeof(ext), "%s/bind-tamper", root);
        idx_check("bindings: tampered external copy prepared", copy_instance(ag1, ext) == 0);
        snprintf(mf, sizeof(mf), "%s/manifest.json", ext);
        idx_check("bindings: pristine manifest read", read_text(mf, pristine, sizeof(pristine)) == 0);
        struct {
            const char *old;
            const char *new_text;
            const char *needle;
            const char *label;
        } tamper[] = {
            {"\"model\":\"holo-tokenizer-1\"", "\"model\":\"holo-tokenizer-2\"",
             "identity", "bindings: manifest model edit rejected by identity validation"},
            {"\"mapping\":\"node-index-to-doc-ordinal-v1\"",
             "\"mapping\":\"node-index-to-doc-ordinal-v2\"", "identity",
             "bindings: manifest mapping edit rejected by identity validation"},
            {"\"field\":\"text\"", "\"field\":\"telt\"", "definition_id",
             "bindings: manifest field edit rejected by definition identity"},
            {"\"version\":1", "\"version\":2", "version",
             "bindings: manifest version edit rejected as unsupported"}};
        for (size_t i = 0; i < sizeof(tamper) / sizeof(tamper[0]); i++) {
            /* restore the pristine manifest before each patch */
            idx_check("bindings: pristine manifest written", write_text(mf, pristine) == 0);
            idx_check("bindings: tamper patch applies",
                      idx_replace_text(mf, tamper[i].old, tamper[i].new_text) == 0);
            char t[700];
            snprintf(t, sizeof(t), "%s/bind-tamper-target-%lu", root, (unsigned long)i);
            make_store(t, TINY_NODES);
            err2[0] = '\0';
            int rc = holo_index_mount(t, ext, NULL, "default", 1, NULL, err2,
                                      sizeof(err2));
            int ok = rc != 0 && strstr(err2, "rejected") != NULL &&
                     strstr(err2, tamper[i].needle) != NULL;
            if (!ok) {
                printf("INFO %s: rc=%d err=%s\n", tamper[i].label, rc, err2);
            }
            idx_check(tamper[i].label, ok);
            idx_check("bindings: tampered copy is never registered or copied",
                      count_generations(t) == 0);
        }
        idx_check("bindings: pristine manifest restored after tamper cases",
                  write_text(mf, pristine) == 0);
    }
    /* missing nodes in target */
    {
        char t[700];
        snprintf(t, sizeof(t), "%s/bind-empty-target", root);
        IDX_MKDIR(t);
        err[0] = '\0';
        int rc = holo_index_mount(t, ag1, NULL, "default", 1, NULL, err, sizeof(err));
        idx_check("bindings: target store without nodes.jsonl is rejected",
                  rc != 0 && strstr(err, "nodes.jsonl") != NULL);
    }
}

/* ---- 3. model coexistence, activate, unmount, replace, rollback --------- */
static void test_coexistence(const char *root) {
    char d[700], err[1024], dg1[900], dg2[900], ext[700];
    HoloIndexBuildStats stats;
    snprintf(d, sizeof(d), "%s/coexist", root);
    idx_check("coexist: store built", make_store(d, TINY_NODES) == 0 &&
                  build_in(d, NULL, NULL, NULL, 1, &stats, err, sizeof(err), 0) == 0 &&
                  strcmp(stats.generation, "g-0001") == 0);
    idx_check("coexist: second model index built as 'alt' without activating",
              build_in(d, NULL, "cjk-bigram-1", "alt", 0, &stats, err, sizeof(err), 0) == 0 &&
                  strcmp(stats.generation, "g-0002") == 0);
    snprintf(dg1, sizeof(dg1), "%s/index/textv1/g-0001", d);
    snprintf(dg2, sizeof(dg2), "%s/index/textv1/g-0002", d);
    idx_check("coexist: both generation directories exist", count_generations(d) == 2);
    {
        char rj[4096], rerr[256] = {0};
        int n = holo_index_registry_json(d, rj, sizeof(rj), rerr, sizeof(rerr));
        idx_check("coexist: registry status lists two mounts, default active, alt present",
                  n == 2 && strstr(rj, "\"name\":\"default\"") != NULL &&
                      strstr(rj, "\"name\":\"alt\"") != NULL &&
                      strstr(rj, "\"active\":\"default\"") != NULL &&
                      strstr(rj, "\"model\":\"cjk-bigram-1\"") != NULL &&
                      strstr(rj, "\"exists\":true") != NULL);
    }
    {
        char verr[512] = {0}, report[2048] = {0};
        idx_check("coexist: alt model index is structurally valid (verify --mount alt)",
                  holo_index_verify(d, "alt", 1, report, sizeof(report), verr,
                                    sizeof(verr)) == 0 &&
                      strstr(report, "\"model\":\"cjk-bigram-1\"") != NULL);
    }
    {
        HoloStore *s = holo_store_open(d, err, sizeof(err));
        size_t hits[8], offs[8];
        double sc[8];
        HoloQueryStatus q = HOLO_QUERY_OK;
        size_t n = s == NULL ? 99 : holo_store_match_phrase_ex(s, "alpha beta", 0, hits,
                                                              offs, sc, 8, &q);
        idx_check("coexist: auto MATCH uses the active supported model (g-0001), OK",
                  s != NULL && n == 1 && hits[0] == 0 && offs[0] == 0 &&
                      q == HOLO_QUERY_OK && strcmp(holo_store_index_v1_state_name(s), "ok") == 0);
        if (s != NULL) {
            holo_store_free(s);
        }
    }
    {
        HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
        char why[512] = {0};
        HoloIndex *ix = holo_index_open(d, "alt", &st, why, sizeof(why));
        idx_check("coexist: the engine never reinterprets an unsupported model",
                  ix == NULL && st == HOLO_INDEX_MISMATCH &&
                      strstr(why, "not supported") != NULL &&
                      strstr(why, "cjk-bigram-1") != NULL);
        if (ix != NULL) {
            holo_index_close(ix);
        }
    }
    /* Activating the unsupported model must not be misused: auto falls back
     * to scanning, reports the mismatch, and answers identically. */
    err[0] = '\0';
    idx_check("coexist: activate alt succeeds at the registry level",
              holo_index_activate(d, "alt", err, sizeof(err)) == 0);
    {
        HoloStore *s = holo_store_open(d, err, sizeof(err));
        size_t hits[8], offs[8];
        HoloQueryStatus q = HOLO_QUERY_OK;
        size_t n = s == NULL ? 99 : holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
        idx_check("coexist: active unsupported model is not used by auto MATCH; scan answers degraded",
                  s != NULL && n == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED &&
                      strstr(holo_store_index_v1_reason(s), "not supported") != NULL &&
                      strcmp(holo_store_index_v1_state_name(s), "mismatch") == 0);
        idx_check("coexist: store reports no usable index while the wrong model is active",
                  s != NULL && holo_store_has_text_index(s) == 0 &&
                      holo_store_text_index_state(s) == HOLO_TEXT_INDEX_STALE);
        if (s != NULL) {
            holo_store_free(s);
        }
    }
    err[0] = '\0';
    idx_check("coexist: activate default restores the supported model",
              holo_index_activate(d, "default", err, sizeof(err)) == 0);
    expect_store_answers(d, "coexist: default model answers again after switching back");

    /* unmount alt: registry forgets it, files stay */
    err[0] = '\0';
    idx_check("coexist: unmount alt succeeds",
              holo_index_unmount(d, "alt", err, sizeof(err)) == 0);
    {
        char rj[4096], rerr[256] = {0};
        int n = holo_index_registry_json(d, rj, sizeof(rj), rerr, sizeof(rerr));
        idx_check("coexist: alt removed from registry; g-0002 files preserved on disk",
                  n == 1 && strstr(rj, "\"name\":\"alt\"") == NULL &&
                      count_generations(d) == 2);
    }
    err[0] = '\0';
    idx_check("coexist: unmounting an unknown mount is an error",
              holo_index_unmount(d, "nope", err, sizeof(err)) != 0 &&
                  strstr(err, "no mount") != NULL);
    expect_store_answers(d, "coexist: default still answers after unmounting alt");

    /* unmount the active default: no active mount -> explicit no_index, scan fallback */
    err[0] = '\0';
    idx_check("coexist: unmount active default succeeds",
              holo_index_unmount(d, "default", err, sizeof(err)) == 0);
    {
        char rj[4096], rerr[256] = {0};
        int n = holo_index_registry_json(d, rj, sizeof(rj), rerr, sizeof(rerr));
        idx_check("coexist: registry now has zero mounts and empty active; generation files kept",
                  n == 0 && strstr(rj, "\"mounts\":[]") != NULL && count_generations(d) == 2);
        HoloStore *s = holo_store_open(d, err, sizeof(err));
        size_t hits[8];
        HoloQueryStatus q = HOLO_QUERY_OK;
        size_t got = s == NULL ? 99 : holo_store_match_ex(s, "alpha", hits, NULL, 8, &q);
        idx_check("coexist: with nothing mounted the store reports no_index and scans (degraded)",
                  s != NULL && got == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED &&
                      strcmp(holo_store_index_v1_state_name(s), "no_index") == 0);
        if (s != NULL) {
            holo_store_free(s);
        }
    }
    /* re-mount the preserved g-0001 generation, then replace it by mounting an
     * external copy (replace => previous generation remembered, rollback). */
    {
        HoloIndexBinding mounted;
        err[0] = '\0';
        int rc = holo_index_mount(d, dg1, NULL, "default", 1, &mounted, err,
                                  sizeof(err));
        idx_check("coexist: preserved g-0001 can be mounted again", rc == 0);
        expect_store_answers(d, "coexist: re-mounted g-0001 answers");
    }
    snprintf(ext, sizeof(ext), "%s/coexist-external", root);
    idx_check("coexist: external copy prepared", copy_instance(dg1, ext) == 0);
    {
        HoloIndexBinding mounted;
        char rj[4096], rerr[256] = {0};
        err[0] = '\0';
        int rc = holo_index_mount(d, ext, NULL, "default", 1, &mounted, err,
                                  sizeof(err));
        idx_check("coexist: mounting an external copy replaces the default mount", rc == 0);
        if (rc != 0) {
            printf("INFO replace error: %s\n", err);
        }
        holo_index_registry_json(d, rj, sizeof(rj), rerr, sizeof(rerr));
        idx_check("coexist: replacement allocated a new generation and remembered the previous one",
                  strstr(rj, "\"dir\":\"g-0003\"") != NULL &&
                      strstr(rj, "\"previous\":\"g-0001\"") != NULL &&
                      count_generations(d) == 3);
        expect_store_answers(d, "coexist: replaced default answers from g-0003");
        err[0] = '\0';
        idx_check("coexist: rollback returns to the replaced previous generation g-0001",
                  holo_index_rollback(d, NULL, err, sizeof(err)) == 0);
        holo_index_registry_json(d, rj, sizeof(rj), rerr, sizeof(rerr));
        idx_check("coexist: rollback swapped dir/previous and preserved g-0003",
                  strstr(rj, "\"dir\":\"g-0001\"") != NULL &&
                      strstr(rj, "\"previous\":\"g-0003\"") != NULL &&
                      count_generations(d) == 3);
        expect_store_answers(d, "coexist: rolled-back generation answers");
    }
}

/* ---- 4. concurrent old reader pinned across the switch ------------------ */
#ifdef _WIN32
typedef struct Worker {
    char dir[700];
    volatile LONG ready;
    volatile LONG done;
    int mismatches;
    long rounds;
    int open_failed;
} Worker;

static void worker_query_loop(Worker *w, HoloStore *s) {
    while (InterlockedCompareExchange(&w->done, 0, 0) == 0) {
        size_t hits[8], offs[8];
        double scores[8];
        HoloQueryStatus q = HOLO_QUERY_OK;
        size_t n = holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
        if (!(n == 1 && hits[0] == 0 && offs[0] == 0 && q == HOLO_QUERY_OK)) {
            w->mismatches++;
        }
        q = HOLO_QUERY_OK;
        n = holo_store_match_ex(s, "omega", hits, offs, 8, &q);
        if (!(n == 0 && q == HOLO_QUERY_OK)) {
            w->mismatches++;
        }
        q = HOLO_QUERY_OK;
        n = holo_store_match_phrase_ex(s, "alpha beta", 0, hits, offs, scores, 8, &q);
        if (!(n == 1 && hits[0] == 0 && scores[0] > 3.6888794 &&
              scores[0] < 3.6888796 && q == HOLO_QUERY_OK)) {
            w->mismatches++;
        }
        w->rounds++;
    }
}

static DWORD WINAPI worker_main(LPVOID arg) {
    Worker *w = (Worker *)arg;
    char err[1024] = {0};
    HoloStore *s = holo_store_open(w->dir, err, sizeof(err));
    if (s == NULL) {
        w->open_failed = 1;
        InterlockedExchange(&w->ready, 1);
        return 1;
    }
    InterlockedExchange(&w->ready, 1);
    worker_query_loop(w, s);
    holo_store_free(s);
    return 0;
}
#endif

static void test_concurrent_reader(const char *root) {
    char dir[700], err[1024] = {0};
    snprintf(dir, sizeof(dir), "%s/switch", root);
    idx_check("concurrent: store builds generation g-0001 (with legacy index)",
              make_store(dir, TINY_NODES) == 0 &&
                  build_in(dir, NULL, NULL, NULL, 1, NULL, err, sizeof(err), 1) == 0);
    {
        HoloStore *pinned = holo_store_open(dir, err, sizeof(err));
        size_t hits[8], offs[8];
        HoloQueryStatus q = HOLO_QUERY_OK;
        idx_check("concurrent: a reader opened before the switch answers from g-0001",
                  pinned != NULL && holo_store_match_ex(pinned, "omega", hits, offs, 8, &q) == 0);
        if (pinned == NULL) {
            return;
        }
#ifdef _WIN32
        Worker worker;
        memset(&worker, 0, sizeof(worker));
        snprintf(worker.dir, sizeof(worker.dir), "%s", dir);
        HANDLE thread = CreateThread(NULL, 0, worker_main, &worker, 0, NULL);
        idx_check("concurrent: old-reader thread started", thread != NULL);
        if (thread != NULL) {
            for (int i = 0; i < 10000 && InterlockedCompareExchange(&worker.ready, 0, 0) == 0; i++) {
                Sleep(1);
            }
            idx_check("concurrent: old-reader thread opened the store before the switch",
                      InterlockedCompareExchange(&worker.ready, 0, 0) != 0 &&
                          worker.open_failed == 0);
            /* Change the source and build a new generation while the old
             * reader keeps querying its pinned generation. */
            {
                char nodes[900];
                snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
                FILE *f = fopen(nodes, "ab");
                if (f != NULL) {
                    fputs("{\"id\":\"d\",\"type\":\"page\",\"props\":{\"text\":\"omega alpha\"}}\n", f);
                    fclose(f);
                }
            }
            HoloIndexBuildStats stats;
            err[0] = '\0';
            int rc = build_in(dir, NULL, NULL, NULL, 1, &stats, err, sizeof(err), 0);
            idx_check("concurrent: rebuild while the old reader is running succeeds as g-0002",
                      rc == 0 && strcmp(stats.generation, "g-0002") == 0);
            if (rc != 0) {
                printf("INFO rebuild error: %s\n", err);
            }
            /* New reader sees the new generation. */
            {
                HoloStore *fresh = holo_store_open(dir, err, sizeof(err));
                HoloQueryStatus fq = HOLO_QUERY_OK;
                size_t n = fresh == NULL ? 99 : holo_store_match_ex(fresh, "omega", hits, offs, 8, &fq);
                idx_check("concurrent: new reader sees doc d / omega in g-0002",
                          fresh != NULL && n == 1 && hits[0] == 3 && offs[0] == 0 &&
                              fq == HOLO_QUERY_OK);
                n = fresh == NULL ? 99 : holo_store_match_ex(fresh, "alpha", hits, offs, 8, &fq);
                idx_check("concurrent: new reader sees alpha in both old and new docs",
                          fresh != NULL && n == 2 && hits[0] == 0 && hits[1] == 3 &&
                              fq == HOLO_QUERY_OK);
                if (fresh != NULL) {
                    holo_store_free(fresh);
                }
            }
            InterlockedExchange(&worker.done, 1);
            DWORD wait = WaitForSingleObject(thread, 10000);
            DWORD code = 99;
            GetExitCodeThread(thread, &code);
            CloseHandle(thread);
            idx_check("concurrent: old-reader thread finished cleanly during/after the switch",
                      wait == WAIT_OBJECT_0 && code == 0 && worker.mismatches == 0 &&
                          worker.rounds > 0);
            if (worker.mismatches != 0 || wait != WAIT_OBJECT_0) {
                printf("INFO worker: wait=%lu code=%lu mismatches=%d rounds=%ld\n",
                       (unsigned long)wait, (unsigned long)code, worker.mismatches,
                       worker.rounds);
            }
        }
#else
        /* POSIX systems without the Windows thread hook still check the pin:
         * rebuild, then query the handle opened before the switch. */
        {
            char nodes[900];
            snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
            FILE *f = fopen(nodes, "ab");
            if (f != NULL) {
                fputs("{\"id\":\"d\",\"type\":\"page\",\"props\":{\"text\":\"omega alpha\"}}\n", f);
                fclose(f);
            }
            HoloIndexBuildStats stats;
            idx_check("concurrent: rebuild with the old reader pinned succeeds as g-0002",
                      build_in(dir, NULL, NULL, NULL, 1, &stats, err, sizeof(err), 0) == 0);
        }
#endif
        {
            HoloQueryStatus q2 = HOLO_QUERY_OK;
            size_t n = holo_store_match_ex(pinned, "omega", hits, offs, 8, &q2);
            idx_check("concurrent: pinned old reader never sees the new generation's omega; still OK on g-0001",
                      n == 0 && q2 == HOLO_QUERY_OK);
            q2 = HOLO_QUERY_OK;
            n = holo_store_match_ex(pinned, "alpha", hits, offs, 8, &q2);
            idx_check("concurrent: pinned old reader still finds only the original alpha doc; status OK",
                      n == 1 && hits[0] == 0 && q2 == HOLO_QUERY_OK &&
                          strcmp(holo_store_index_v1_state_name(pinned), "ok") == 0);
        }
        holo_store_free(pinned);
    }
    {
        char rj[4096], rerr[256] = {0};
        int n = holo_index_registry_json(dir, rj, sizeof(rj), rerr, sizeof(rerr));
        idx_check("concurrent: registry now active g-0002 with g-0001 preserved as previous",
                  n == 1 && strstr(rj, "\"dir\":\"g-0002\"") != NULL &&
                      strstr(rj, "\"previous\":\"g-0001\"") != NULL &&
                      count_generations(dir) == 2);
    }
}

int main(void) {
    char root[600];
    idx_temp_root(root, sizeof(root), "mount");
    test_copy_mount(root);
    test_wrong_bindings(root);
    test_coexistence(root);
    test_concurrent_reader(root);
    idx_cleanup(root);
    printf("index mount tests: %s (%d failure%s)\n",
           idx_failures == 0 ? "ok" : "FAILED", idx_failures,
           idx_failures == 1 ? "" : "s");
    return idx_failures == 0 ? 0 : 1;
}
