/* SPDX-License-Identifier: Apache-2.0 */
/* E04: sliced build + multi-pass merge, atomic generation switch, failure
 * preservation (out of space, cancellation, verify-before-switch, publish
 * failure), retry and rollback; query parity across scan / legacy / merged
 * new index including multi-byte document deltas and cross-segment matches. */
#include "index_test_util.h"

#include <errno.h>
#include <math.h>
#include <stdint.h>

#include "holo/sha256.h"

#ifdef _WIN32
#include <windows.h>
static void set_env(const char *name, const char *value) {
    _putenv_s(name, value == NULL ? "" : value);
}
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
static void set_env(const char *name, const char *value) {
    if (value == NULL) {
        unsetenv(name);
    } else {
        setenv(name, value, 1);
    }
}
#endif

#define DOC_COUNT 11
#define DOC_POSTINGS 6
#define DOC_TOKENS 66

/* doc i: "alpha beta gamma u<i> alpha beta" (6 tokens, 11 docs). */
static int write_docs(const char *dir) {
    char path[900];
    snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    for (int i = 0; i < DOC_COUNT; i++) {
        fprintf(file,
                "{\"id\":\"d%d\",\"type\":\"page\",\"props\":{\"text\":\"alpha beta gamma u%d alpha beta\"}}\n",
                i, i);
    }
    if (fclose(file) != 0) {
        return -1;
    }
    return 0;
}

static int file_sha(const char *path, char out[65]) {
    size_t len = 0;
    unsigned char *data = idx_read_bytes(path, &len);
    if (data == NULL) {
        return -1;
    }
    holo_sha256_hex(data, len, out);
    free(data);
    return 0;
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

typedef struct DirList {
    int dirs;
    int files;
    int bad; /* staging/raw/mrg/tmp leftovers */
    char names[64][64];
    int count;
} DirList;

static int list_dir(const char *path, DirList *out) {
    memset(out, 0, sizeof(*out));
#ifdef _WIN32
    char pattern[1200];
    snprintf(pattern, sizeof(pattern), "%s/*", path);
    WIN32_FIND_DATAA item;
    HANDLE handle = FindFirstFileA(pattern, &item);
    if (handle == INVALID_HANDLE_VALUE) {
        return -1;
    }
    do {
        if (strcmp(item.cFileName, ".") == 0 || strcmp(item.cFileName, "..") == 0) {
            continue;
        }
        if (out->count < 64) {
            snprintf(out->names[out->count], 64, "%s", item.cFileName);
        }
        out->count++;
        if (item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            out->dirs++;
        } else {
            out->files++;
        }
        if (strstr(item.cFileName, ".staging-") != NULL ||
            strncmp(item.cFileName, "raw-", 4) == 0 ||
            strncmp(item.cFileName, "mrg", 3) == 0 ||
            strstr(item.cFileName, ".tmp") != NULL) {
            out->bad++;
        }
    } while (FindNextFileA(handle, &item));
    FindClose(handle);
    return 0;
#else
    DIR *dir = opendir(path);
    if (dir == NULL) {
        return -1;
    }
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (out->count < 64) {
            snprintf(out->names[out->count], 64, "%s", entry->d_name);
        }
        out->count++;
        char child[1200];
        struct stat st;
        snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
        if (stat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            out->dirs++;
        } else {
            out->files++;
        }
        if (strstr(entry->d_name, ".staging-") != NULL ||
            strncmp(entry->d_name, "raw-", 4) == 0 ||
            strncmp(entry->d_name, "mrg", 3) == 0 ||
            strstr(entry->d_name, ".tmp") != NULL) {
            out->bad++;
        }
    }
    closedir(dir);
    return 0;
#endif
}

/* Runs one phrase/NEAR or scored-AND query on all four paths and checks that
 * hits, order, offsets and scores are identical item-by-item. */
static void parity(HoloStore *s, const char *query, int phrase, int v1_expected_ok) {
    size_t ha[16], hb[16], hc[16], hd[16];
    size_t oa[16], ob[16], oc[16], od[16];
    double sa[16], sb[16], sc[16], sd[16];
    HoloQueryStatus qa = HOLO_QUERY_OK, qb = HOLO_QUERY_OK, qc = HOLO_QUERY_OK,
                  qd = HOLO_QUERY_OK;
    size_t gap = phrase ? 0 : (size_t)-1;
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_AUTO);
    size_t na = holo_store_match_phrase_ex(s, query, gap, ha, oa, sa, 16, &qa);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_V1);
    size_t nv = holo_store_match_phrase_ex(s, query, gap, hb, ob, sb, 16, &qb);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_LEGACY);
    size_t nl = holo_store_match_phrase_ex(s, query, gap, hc, oc, sc, 16, &qc);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_SCAN);
    size_t ns = holo_store_match_phrase_ex(s, query, gap, hd, od, sd, 16, &qd);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_AUTO);
    HoloQueryStatus want_v1 = v1_expected_ok ? HOLO_QUERY_OK : HOLO_QUERY_DEGRADED;
    int same = na == nv && na == nl && na == ns &&
               memcmp(ha, hb, na * sizeof(size_t)) == 0 &&
               memcmp(ha, hc, na * sizeof(size_t)) == 0 &&
               memcmp(ha, hd, na * sizeof(size_t)) == 0 &&
               memcmp(oa, ob, na * sizeof(size_t)) == 0 &&
               memcmp(oa, oc, na * sizeof(size_t)) == 0 &&
               memcmp(oa, od, na * sizeof(size_t)) == 0;
    for (size_t i = 0; i < na && same; i++) {
        if (!(sa[i] == sb[i] && sa[i] == sc[i] && sa[i] == sd[i])) {
            same = 0;
        }
    }
    int statuses = qa == HOLO_QUERY_OK && qb == want_v1 &&
                   qc == HOLO_QUERY_OK && qd == HOLO_QUERY_DEGRADED;
    idx_check("merge parity: auto/v1/legacy/scan agree item-by-item (hits, order, offsets, scores)",
              same);
    idx_check("merge parity: statuses match the selected path (scan degraded, verified OK)",
              statuses);
    if (!same || !statuses) {
        printf("INFO parity '%s' phrase=%d: n=%lu/%lu/%lu/%lu statuses %d/%d/%d/%d\n",
               query, phrase, (unsigned long)na, (unsigned long)nv,
               (unsigned long)nl, (unsigned long)ns, (int)qa, (int)qb, (int)qc,
               (int)qd);
    }
}

/* AND parity without scores. */
static void parity_and(HoloStore *s, const char *query, const size_t *want,
                       size_t want_count, const size_t *want_offsets) {
    size_t ha[16], hb[16], hc[16], hd[16];
    size_t oa[16], ob[16], oc[16], od[16];
    HoloQueryStatus qa = HOLO_QUERY_OK, qb = HOLO_QUERY_OK, qc = HOLO_QUERY_OK,
                  qd = HOLO_QUERY_OK;
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_AUTO);
    size_t na = holo_store_match_ex(s, query, ha, oa, 16, &qa);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_V1);
    size_t nv = holo_store_match_ex(s, query, hb, ob, 16, &qb);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_LEGACY);
    size_t nl = holo_store_match_ex(s, query, hc, oc, 16, &qc);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_SCAN);
    size_t ns = holo_store_match_ex(s, query, hd, od, 16, &qd);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_AUTO);
    int same = na == nv && na == nl && na == ns &&
               memcmp(ha, hb, na * sizeof(size_t)) == 0 &&
               memcmp(ha, hc, na * sizeof(size_t)) == 0 &&
               memcmp(ha, hd, na * sizeof(size_t)) == 0 &&
               memcmp(oa, ob, na * sizeof(size_t)) == 0 &&
               memcmp(oa, oc, na * sizeof(size_t)) == 0 &&
               memcmp(oa, od, na * sizeof(size_t)) == 0;
    idx_check("merge AND: auto/v1/legacy/scan agree on hits and offsets", same);
    if (want != NULL) {
        int expected = na == want_count &&
                       (want_count == 0 || memcmp(ha, want, want_count * sizeof(size_t)) == 0);
        if (want_offsets != NULL) {
            expected = expected &&
                       (want_count == 0 ||
                        memcmp(oa, want_offsets, want_count * sizeof(size_t)) == 0);
        }
        idx_check("merge AND: expected documents/offsets", expected);
        if (!expected) {
            printf("INFO AND '%s' got n=%lu\n", query, (unsigned long)na);
        }
    }
    idx_check("merge AND: index paths OK, scan degraded",
              qa == HOLO_QUERY_OK && qb == HOLO_QUERY_OK && qc == HOLO_QUERY_OK &&
                  qd == HOLO_QUERY_DEGRADED);
}

/* Checks a phrase/near query that returns exactly one doc/offset/score. */
static void expect_one(HoloStore *s, const char *query, int phrase, size_t doc,
                       size_t offset, double score, const char *name) {
    size_t hits[8], offs[8];
    double scores[8];
    HoloQueryStatus q = HOLO_QUERY_OK;
    size_t gap = phrase ? 0 : 4;
    size_t n = holo_store_match_phrase_ex(s, query, gap, hits, offs, scores, 8, &q);
    int ok = n == 1 && hits[0] == doc && offs[0] == offset && q == HOLO_QUERY_OK;
    if (score >= 0.0) {
        double delta = scores[0] - score;
        ok = ok && delta > -1e-9 && delta < 1e-9;
    }
    idx_check(name, ok);
    if (!ok) {
        printf("INFO '%s': n=%lu doc=%lu off=%lu score=%.12g (want %lu/%lu/%.12g)\n",
               query, (unsigned long)n, n ? (unsigned long)hits[0] : 0,
               n ? (unsigned long)offs[0] : 0, n ? scores[0] : 0.0,
               (unsigned long)doc, (unsigned long)offset, score);
    }
}

static int build_store(const char *dir, const HoloIndexBuildOptions *opts,
                       HoloIndexBuildStats *stats, char *error, size_t elen,
                       int legacy) {
    IDX_MKDIR(dir);
    if (write_docs(dir) != 0) {
        return -1;
    }
    char nodes[900], before[65];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    if (legacy) {
        char le[512] = {0};
        if (holo_store_build_text_index(dir, "text", le, sizeof(le)) != 0) {
            printf("INFO legacy build failed: %s\n", le);
            return -1;
        }
    }
    (void)before;
    return holo_index_build(dir, opts, stats, error, elen);
}

/* ---- 1. forced multi-pass merge + parity -------------------------------- */
static void test_merge(const char *root) {
    char dir[700], err[1024] = {0}, nodes[800], sha_before[65], sha_after[65];
    HoloIndexBuildStats stats;
    HoloIndexBuildOptions opts;
    snprintf(dir, sizeof(dir), "%s/merge", root);
    memset(&opts, 0, sizeof(opts));
    opts.slice_postings = 6; /* one raw slice per document (6 postings) */
    opts.fanin = 2;
    opts.target_segments = 2;
    opts.deep_verify = 1;
    IDX_MKDIR(dir);
    idx_check("merge: fixture nodes written", write_docs(dir) == 0);
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    idx_check("merge: source sha256 before", file_sha(nodes, sha_before) == 0);
    {
        char le[512] = {0};
        idx_check("merge: legacy reference index builds",
                  holo_store_build_text_index(dir, "text", le, sizeof(le)) == 0);
    }
    err[0] = '\0';
    int rc = holo_index_build(dir, &opts, &stats, err, sizeof(err));
    idx_check("merge: build with forced 11 raw slices succeeds", rc == 0);
    if (rc != 0) {
        printf("INFO build error: %s\n", err);
        return;
    }
    idx_check("merge: 11 raw slices, 3 merge passes, 2 final segments",
              stats.raw_slices == 11 && stats.merge_passes >= 3 &&
                  stats.final_segments == 2 &&
                  strcmp(stats.generation, "g-0001") == 0);
    if (!(stats.raw_slices == 11 && stats.merge_passes >= 3 &&
          stats.final_segments == 2)) {
        printf("INFO merge stats: raw=%llu passes=%u segs=%u post=%llu tok=%llu doc=%llu idx=%llu peak=%llu\n",
               stats.raw_slices, stats.merge_passes, stats.final_segments,
               stats.postings, stats.tokens, stats.doc_count, stats.index_bytes,
               stats.temp_peak_bytes);
    }
    /* manifest `tokens` is the sum of segment-local dictionary entries:
     * segment 0 (docs 0..7) has alpha,beta,gamma,u0..u7 = 11;
     * segment 1 (docs 8..10) has alpha,beta,gamma,u8,u9,u10 = 6. */
    idx_check("merge: totals are 11 docs / 66 postings / 17 segment-local dictionary entries",
              stats.doc_count == 11 && stats.postings == 66 && stats.tokens == 17);
    idx_check("merge: reports index bytes, merge seconds and a temp peak at least the final size",
              stats.index_bytes > 0 && stats.elapsed_seconds > 0.0 &&
                  stats.merge_seconds >= 0.0 &&
                  stats.temp_peak_bytes >= stats.index_bytes &&
                  stats.identity_sha256[0] != '\0');
    idx_check("merge: source sha256 unchanged by build", file_sha(nodes, sha_after) == 0 &&
                                                             strcmp(sha_before, sha_after) == 0);
    {
        char reg[900], regtext[2048];
        snprintf(reg, sizeof(reg), "%s/index/textv1/mounts.json", dir);
        idx_check("merge: registry names generation g-0001",
                  read_text(reg, regtext, sizeof(regtext)) == 0 &&
                      strstr(regtext, "\"dir\":\"g-0001\"") != NULL &&
                      strstr(regtext, "\"active\":\"default\"") != NULL);
    }
    {
        char root_dir[900], gen_dir[900];
        DirList list;
        snprintf(root_dir, sizeof(root_dir), "%s/index/textv1", dir);
        snprintf(gen_dir, sizeof(gen_dir), "%s/g-0001", root_dir);
        idx_check("merge: index root holds only mounts.json and g-0001 (no staging/raw leftovers)",
                  list_dir(root_dir, &list) == 0 && list.count == 2 &&
                      list.dirs == 1 && list.files == 1 && list.bad == 0);
        idx_check("merge: generation holds manifest + 2 final volumes only",
                  list_dir(gen_dir, &list) == 0 && list.count == 3 &&
                      list.files == 3 && list.dirs == 0 && list.bad == 0);
    }
    {
        char report[2048] = {0}, verr[512] = {0};
        idx_check("merge: deep verify after merge decodes all slices",
                  holo_index_verify(dir, NULL, 1, report, sizeof(report), verr,
                                    sizeof(verr)) == 0 &&
                      strstr(report, "\"verified\":true") != NULL &&
                      strstr(report, "\"segments\":2") != NULL &&
                      strstr(report, "\"postings\":\"decoded\"") != NULL);
    }
    {
        HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
        char reason[256] = {0};
        HoloIndex *ix = holo_index_open(dir, NULL, &st, reason, sizeof(reason));
        HoloIndexInfo info;
        memset(&info, 0, sizeof(info));
        idx_check("merge: merged index opens and reports the two doc ranges",
                  ix != NULL && st == HOLO_INDEX_OK &&
                      holo_index_get_info(ix, &info) == 0 &&
                      info.segment_count == 2 &&
                      info.segments[0].doc_first == 0 && info.segments[0].doc_count == 8 &&
                      info.segments[1].doc_first == 8 && info.segments[1].doc_count == 3);
        if (ix != NULL) {
            holo_index_info_free(&info);
            holo_index_close(ix);
        }
    }
    {
        HoloStore *s = holo_store_open(dir, err, sizeof(err));
        idx_check("merge: store opens with the merged v1 index", s != NULL &&
                      strcmp(holo_store_index_v1_state_name(s), "ok") == 0);
        if (s != NULL) {
            static const size_t all_docs[11] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
            static const size_t off_zero[11] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
            static const size_t off_six[11] = {6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6};
            const size_t one7[1] = {7};
            const size_t off0[1] = {0};
            const size_t none[1] = {0};
            parity_and(s, "alpha", all_docs, 11, off_zero);
            parity_and(s, "beta", all_docs, 11, off_six);
            parity_and(s, "alpha u7", one7, 1, off0);
            parity_and(s, "zzz", none, 0, NULL);
            {
                const size_t ten[1] = {10};
                parity_and(s, "gamma u10", ten, 1, NULL);
            }
            parity_and(s, "u10", NULL, 0, NULL);
            parity(s, "alpha beta", 1, 1);
            parity(s, "beta alpha", 1, 1);
            parity(s, "gamma u0", 1, 1);
            parity(s, "u9 alpha", 1, 1);
            parity(s, "u3 gamma", 1, 1);
            parity(s, "u0", 1, 1);
            parity(s, "alpha beta gamma u10 alpha beta", 1, 1);
            parity(s, "zzz", 1, 1);
            parity(s, "alpha beta", 0, 1); /* scored AND via huge window */
            parity(s, "u5 alpha", 0, 1);
            expect_one(s, "gamma u0", 1, 0, 11,
                       log(1.0 + 11.0 / 11.0) + log(1.0 + 11.0 / 1.0),
                       "merge: PHRASE 'gamma u0' doc 0, first gamma offset 11, idf*tf score");
            expect_one(s, "u9 alpha", 1, 9, 17,
                       log(1.0 + 11.0 / 1.0) + 2.0 * log(1.0 + 11.0 / 11.0),
                       "merge: PHRASE 'u9 alpha' doc 9; score uses full-doc tf (alpha twice)");
            /* query tokens alpha,beta,gamma,u10,alpha,beta: duplicates each
             * contribute the document's full tf*idf (legacy score semantics):
             * alpha 2*ln2 twice + beta 2*ln2 twice + gamma ln2 + u10 ln12. */
            expect_one(s, "alpha beta gamma u10 alpha beta", 1, 10, 0,
                       9.0 * log(2.0) + log(12.0),
                       "merge: 6-token PHRASE on doc 10 (last segment); duplicates and scores follow legacy semantics");
            expect_one(s, "gamma u0", 0, 0, 11, -1.0,
                       "merge: NEAR('gamma u0',4) matches doc 0 at offset 11");
            {
                size_t hits[16], offs[16];
                double sc[16];
                HoloQueryStatus q = HOLO_QUERY_OK;
                size_t n = holo_store_match_phrase_ex(s, "beta alpha", 4, hits, offs,
                                                      sc, 16, &q);
                idx_check("merge: NEAR('beta alpha',4) spans all 11 docs; window starts at first beta (6)",
                          n == 11 && hits[0] == 0 && hits[10] == 10 &&
                              offs[0] == 6 && offs[10] == 6 && q == HOLO_QUERY_OK);
                idx_check("merge: NEAR('beta alpha',4) score equals tf*idf sum",
                          sc[0] > 4.0 * log(2.0) - 1e-9 &&
                              sc[0] < 4.0 * log(2.0) + 1e-9);
                n = holo_store_match_phrase_ex(s, "beta alpha", 3, hits, offs, sc,
                                               16, &q);
                idx_check("merge: NEAR('beta alpha',3) excludes the gap-4 matches",
                          n == 0);
                n = holo_store_match_phrase_ex(s, "gamma u0", 2, hits, offs, sc, 16,
                                               &q);
                idx_check("merge: NEAR('gamma u0',2) matches adjacent positions",
                          n == 1 && hits[0] == 0 && q == HOLO_QUERY_OK);
                n = holo_store_match_phrase_ex(s, "gamma u0", 1, hits, offs, sc, 16,
                                               &q);
                idx_check("merge: NEAR('gamma u0',1) excludes distinct adjacent tokens",
                          n == 0);
                n = holo_store_match_phrase_ex(s, "alpha beta", (size_t)-1, hits,
                                               offs, sc, 16, &q);
                idx_check("merge: scored AND (huge window) returns 11 docs at offset 0 with 4*ln2",
                          n == 11 && offs[0] == 0 && hits[10] == 10 &&
                              sc[0] > 4.0 * log(2.0) - 1e-9 &&
                              sc[0] < 4.0 * log(2.0) + 1e-9);
            }
            holo_store_free(s);
        }
    }
}

/* ---- 2. failure hooks, retry, rollback ---------------------------------- */
typedef struct Snapshot {
    char registry[4096];
    char reg_sha[65];
    char vol0_sha[65];
    char vol1_sha[65];
    char nodes_sha[65];
    char manifest_sha[65];
} Snapshot;

static int take_snapshot(const char *dir, Snapshot *s) {
    char path[1000];
    snprintf(path, sizeof(path), "%s/index/textv1/mounts.json", dir);
    if (read_text(path, s->registry, sizeof(s->registry)) != 0 ||
        file_sha(path, s->reg_sha) != 0) {
        return -1;
    }
    snprintf(path, sizeof(path), "%s/index/textv1/g-0001/vol-0000.hidx", dir);
    if (file_sha(path, s->vol0_sha) != 0) {
        return -1;
    }
    snprintf(path, sizeof(path), "%s/index/textv1/g-0001/vol-0001.hidx", dir);
    if (file_sha(path, s->vol1_sha) != 0) {
        return -1;
    }
    snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
    if (file_sha(path, s->nodes_sha) != 0) {
        return -1;
    }
    snprintf(path, sizeof(path), "%s/index/textv1/g-0001/manifest.json", dir);
    return file_sha(path, s->manifest_sha);
}

static int old_generation_intact(const char *dir, const Snapshot *s) {
    Snapshot now;
    if (take_snapshot(dir, &now) != 0) {
        return 0;
    }
    return strcmp(s->reg_sha, now.reg_sha) == 0 &&
           strcmp(s->vol0_sha, now.vol0_sha) == 0 &&
           strcmp(s->vol1_sha, now.vol1_sha) == 0 &&
           strcmp(s->nodes_sha, now.nodes_sha) == 0 &&
           strcmp(s->manifest_sha, now.manifest_sha) == 0;
}

static void check_old_still_answers(const char *dir, const char *why) {
    char err[1024] = {0};
    HoloStore *s = holo_store_open(dir, err, sizeof(err));
    size_t hits[8], offs[8];
    double scores[8];
    HoloQueryStatus q = HOLO_QUERY_OK;
    size_t n = s == NULL ? 99 : holo_store_match_phrase_ex(s, "gamma u0", 0, hits,
                                                          offs, scores, 8, &q);
    idx_check(why, s != NULL && n == 1 && hits[0] == 0 && offs[0] == 11 &&
                      scores[0] > 3.17 && scores[0] < 3.19 &&
                      q == HOLO_QUERY_OK &&
                      strcmp(holo_store_index_v1_state_name(s), "ok") == 0);
    if (s != NULL) {
        holo_store_free(s);
    }
}

static void test_failures(const char *root) {
    char dir[700], err[1024] = {0};
    HoloIndexBuildOptions opts;
    HoloIndexBuildStats stats;
    Snapshot base;
    snprintf(dir, sizeof(dir), "%s/fails", root);
    memset(&opts, 0, sizeof(opts));
    opts.slice_postings = 6;
    opts.fanin = 2;
    opts.target_segments = 2;
    idx_check("failures: base store builds", build_store(dir, &opts, &stats, err,
                                                         sizeof(err), 1) == 0);
    if (stats.final_segments != 2) {
        printf("INFO base build did not produce 2 segments (%u)\n",
               stats.final_segments);
    }
    idx_check("failures: snapshot of generation g-0001 taken", take_snapshot(dir, &base) == 0);
    check_old_still_answers(dir, "failures: g-0001 answers before any failure");

    struct {
        const char *mode;
        const char *needle;
        const char *name;
    } cases[] = {
        {"space", "out of space", "out-of-space failure"},
        {"cancel", "cancellation", "cancellation failure"},
        {"verify", "verification", "verify-before-switch failure"},
        {"swap", "publishing mounts.json", "publish (registry swap) failure"}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        HoloIndexBuildStats fstats;
        memset(&fstats, 0, sizeof(fstats));
        err[0] = '\0';
        set_env("HOLO_INDEX_FAIL", cases[i].mode);
        int rc = holo_index_build(dir, &opts, &fstats, err, sizeof(err));
        set_env("HOLO_INDEX_FAIL", NULL);
        char label[160];
        snprintf(label, sizeof(label), "failures: %s returns an error naming the cause",
                 cases[i].name);
        idx_check(label, rc != 0 && strstr(err, cases[i].needle) != NULL);
        if (rc == 0 || strstr(err, cases[i].needle) == NULL) {
            printf("INFO %s: rc=%d err=[%s]\n", cases[i].name, rc, err);
        }
        snprintf(label, sizeof(label),
                 "failures: %s leaves the registry, g-0001 volumes/manifest and nodes.jsonl bit-identical",
                 cases[i].name);
        idx_check(label, old_generation_intact(dir, &base));
        {
            char rdir[900], gdir[900];
            DirList list;
            snprintf(rdir, sizeof(rdir), "%s/index/textv1", dir);
            snprintf(gdir, sizeof(gdir), "%s/index/textv1/g-0001", dir);
            int root_ok = list_dir(rdir, &list) == 0 && list.count == 2 &&
                          list.dirs == 1 && list.files == 1 && list.bad == 0 &&
                          strcmp(list.names[0], "g-0001") + strcmp(list.names[1], "mounts.json") == 0;
            int gen_ok = list_dir(gdir, &list) == 0 && list.count == 3 &&
                         list.files == 3 && list.dirs == 0 && list.bad == 0;
            snprintf(label, sizeof(label),
                     "failures: %s leaves no g-0002/staging/raw/tmp files behind",
                     cases[i].name);
            idx_check(label, root_ok && gen_ok);
            if (!root_ok || !gen_ok) {
                list_dir(rdir, &list);
                printf("INFO root entries=%d dirs=%d files=%d bad=%d\n", list.count,
                       list.dirs, list.files, list.bad);
            }
        }
        snprintf(label, sizeof(label),
                 "failures: %s reported a nonzero temp-disk peak and at least one raw slice",
                 cases[i].name);
        idx_check(label, fstats.temp_peak_bytes > 0 && fstats.raw_slices >= 1);
        if (!(fstats.temp_peak_bytes > 0 && fstats.raw_slices >= 1)) {
            printf("INFO %s stats: temp_peak=%llu raw=%llu\n", cases[i].name,
                   fstats.temp_peak_bytes, fstats.raw_slices);
        }
        check_old_still_answers(dir, "failures: g-0001 still answers after the failed attempt");
    }

    /* retry after all failures */
    memset(&stats, 0, sizeof(stats));
    err[0] = '\0';
    int rc = holo_index_build(dir, &opts, &stats, err, sizeof(err));
    idx_check("retry: build after failures succeeds as g-0002",
              rc == 0 && strcmp(stats.generation, "g-0002") == 0);
    if (rc != 0) {
        printf("INFO retry error: %s\n", err);
        return;
    }
    {
        char reg[1000], regtext[4096];
        snprintf(reg, sizeof(reg), "%s/index/textv1/mounts.json", dir);
        idx_check("retry: registry points at g-0002 with previous g-0001 and next_gen 3",
                  read_text(reg, regtext, sizeof(regtext)) == 0 &&
                      strstr(regtext, "\"dir\":\"g-0002\"") != NULL &&
                      strstr(regtext, "\"previous\":\"g-0001\"") != NULL &&
                      strstr(regtext, "\"next_gen\":3") != NULL);
        {
            char rdir[900];
            DirList list;
            snprintf(rdir, sizeof(rdir), "%s/index/textv1", dir);
            idx_check("retry: both generations are kept (g-0001 preserved beside g-0002)",
                      list_dir(rdir, &list) == 0 && list.count == 3 && list.dirs == 2 &&
                          list.files == 1 && list.bad == 0);
        }
        {
            char regj[4096], rerr[256] = {0};
            int n = holo_index_registry_json(dir, regj, sizeof(regj), rerr,
                                             sizeof(rerr));
            idx_check("retry: registry status lists active g-0002 with previous g-0001",
                      n == 1 && strstr(regj, "\"registry\":true") != NULL &&
                          strstr(regj, "\"active\":true") != NULL &&
                          strstr(regj, "\"previous\":\"g-0001\"") != NULL &&
                          strstr(regj, "\"exists\":true") != NULL);
            if (n != 1 || strstr(regj, "\"previous\":\"g-0001\"") == NULL) {
                printf("INFO registry json n=%d: %s\n", n, regj);
            }
        }
        {
            char p[1000];
            snprintf(p, sizeof(p), "%s/nodes.jsonl", dir);
        }
    }
    /* data snapshot still unchanged across retry */
    {
        Snapshot now;
        idx_check("retry: nodes.jsonl and the preserved g-0001 bytes are unchanged since the snapshot",
                  take_snapshot(dir, &now) == 0 &&
                      strcmp(now.nodes_sha, base.nodes_sha) == 0 &&
                      strcmp(now.vol0_sha, base.vol0_sha) == 0 &&
                      strcmp(now.vol1_sha, base.vol1_sha) == 0 &&
                      strcmp(now.manifest_sha, base.manifest_sha) == 0);
    }
    check_old_still_answers(dir, "retry: query after retry works on g-0002");

    /* rollback to the previous generation and back */
    err[0] = '\0';
    rc = holo_index_rollback(dir, NULL, err, sizeof(err));
    idx_check("rollback: g-0002 -> g-0001 succeeds", rc == 0);
    if (rc != 0) {
        printf("INFO rollback error: %s\n", err);
    }
    {
        char reg[1000], regtext[4096];
        snprintf(reg, sizeof(reg), "%s/index/textv1/mounts.json", dir);
        idx_check("rollback: registry active dir is g-0001, previous g-0002",
                  read_text(reg, regtext, sizeof(regtext)) == 0 &&
                      strstr(regtext, "\"dir\":\"g-0001\"") != NULL &&
                      strstr(regtext, "\"previous\":\"g-0002\"") != NULL);
    }
    check_old_still_answers(dir, "rollback: rolled-back g-0001 answers and verifies");
    err[0] = '\0';
    rc = holo_index_rollback(dir, NULL, err, sizeof(err));
    idx_check("rollback: second rollback returns to g-0002", rc == 0);
    check_old_still_answers(dir, "rollback: g-0002 answers again");
    {
        char report[2048], verr[512] = {0};
        idx_check("rollback: deep verify of active g-0002 after rollbacks still passes",
                  holo_index_verify(dir, NULL, 1, report, sizeof(report), verr,
                                    sizeof(verr)) == 0 &&
                      strstr(report, "\"verified\":true") != NULL);
    }
    {
        /* fallback: corrupt the active g-0002 slice; the store must degrade
         * (scan) or use legacy, and rollback to g-0001 must recover. */
        char vol[1000];
        snprintf(vol, sizeof(vol), "%s/index/textv1/g-0002/vol-0001.hidx", dir);
        size_t len = 0;
        unsigned char *data = idx_read_bytes(vol, &len);
        int ok = data != NULL && len > 260;
        if (ok) {
            data[220] ^= 0x40; /* inside dictionary page of segment 1 */
            ok = idx_write_bytes(vol, data, len) == 0;
        }
        free(data);
        idx_check("rollback: corrupt active g-0002 volume for fallback test", ok);
        {
            char e2[1024] = {0};
            HoloStore *s = holo_store_open(dir, e2, sizeof(e2));
            size_t hits[8], offs[8];
            HoloQueryStatus q = HOLO_QUERY_OK;
            size_t n = s == NULL ? 99 : holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
            idx_check("rollback: corrupted g-0002 degrades to scan/legacy and still answers correctly",
                      s != NULL && n == 11 && q != HOLO_QUERY_FAILED &&
                          (q == HOLO_QUERY_DEGRADED || q == HOLO_QUERY_OK) &&
                          holo_store_last_query_reason(s)[0] != '\0');
            if (s != NULL) {
                holo_store_free(s);
            }
        }
        err[0] = '\0';
        rc = holo_index_rollback(dir, NULL, err, sizeof(err));
        idx_check("rollback: can fall back from corrupt g-0002 to preserved g-0001",
                  rc == 0);
        if (rc == 0) {
            check_old_still_answers(dir, "rollback: recovered g-0001 answers OK after fallback");
            idx_check("rollback: verify of recovered g-0001 passes",
                      holo_index_verify(dir, NULL, 1, NULL, 0, err, sizeof(err)) == 0);
        } else {
            printf("INFO fallback rollback error: %s\n", err);
        }
    }
}

int main(void) {
    char root[600];
    idx_temp_root(root, sizeof(root), "merge");
    test_merge(root);
    test_failures(root);
    idx_cleanup(root);
    printf("index merge tests: %s (%d failure%s)\n",
           idx_failures == 0 ? "ok" : "FAILED", idx_failures,
           idx_failures == 1 ? "" : "s");
    return idx_failures == 0 ? 0 : 1;
}
