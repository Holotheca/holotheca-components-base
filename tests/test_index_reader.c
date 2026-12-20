/* SPDX-License-Identifier: Apache-2.0 */
/* E03: holo-index reader, bad-segment classification and fallback status.
 *
 * Every negative case checks (a) the classified status, (b) that a corrupted
 * or missing segment never produces a successful empty result, and (c) that
 * the store's fallback either answers by scanning (degraded) or, when the
 * legacy index is valid, by the verified legacy path while still reporting the
 * new index's failure. */
#include "index_test_util.h"

#include <stdint.h>

#include "../src/index_internal.h"
#include "holo/sha256.h"

static const char *const TINY_NODES =
    "{\"id\":\"a\",\"type\":\"page\",\"props\":{\"text\":\"Alpha beta alpha\"}}\n"
    "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"text\":\"beta gamma\"}}\n"
    "{\"id\":\"c\",\"type\":\"page\",\"props\":{\"text\":\"中 國 中\"}}\n";

typedef struct Tiny {
    char store[700];
    char index_dir[800];
    char vol[900];
    char manifest[900];
    char registry[900];
} Tiny;

static void tiny_paths(Tiny *t, const char *root, const char *name) {
    snprintf(t->store, sizeof(t->store), "%s/%s", root, name);
    snprintf(t->index_dir, sizeof(t->index_dir), "%s/index/textv1/g-0001",
             t->store);
    snprintf(t->vol, sizeof(t->vol), "%s/vol-0000.hidx", t->index_dir);
    snprintf(t->manifest, sizeof(t->manifest), "%s/manifest.json", t->index_dir);
    snprintf(t->registry, sizeof(t->registry), "%s/index/textv1/mounts.json",
             t->store);
}

/* Builds a fresh tiny store. Returns 0 on ok. */
static int tiny_build(Tiny *t, const char *root, const char *name,
                      unsigned long long slice_postings,
                      unsigned int target_segments, int legacy) {
    tiny_paths(t, root, name);
    IDX_MKDIR(t->store);
    if (idx_write_nodes(t->store, TINY_NODES) != 0) {
        return -1;
    }
    char error[1024] = {0};
    if (legacy) {
        if (holo_store_build_text_index(t->store, "text", error, sizeof(error)) != 0) {
            printf("INFO legacy build failed: %s\n", error);
            return -1;
        }
    }
    HoloIndexBuildOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.slice_postings = slice_postings;
    opts.target_segments = target_segments;
    error[0] = '\0';
    if (holo_index_build(t->store, &opts, NULL, error, sizeof(error)) != 0) {
        printf("INFO build failed for %s: %s\n", name, error);
        return -1;
    }
    return 0;
}

static int tamper_flip(const char *path, size_t offset, unsigned char mask) {
    size_t len = 0;
    unsigned char *data = idx_read_bytes(path, &len);
    if (data == NULL || offset >= len) {
        free(data);
        return -1;
    }
    data[offset] ^= mask;
    int ok = idx_write_bytes(path, data, len);
    free(data);
    return ok;
}

static int tamper_truncate(const char *path, size_t keep) {
    size_t len = 0;
    unsigned char *data = idx_read_bytes(path, &len);
    if (data == NULL || keep > len) {
        free(data);
        return -1;
    }
    int ok = idx_write_bytes(path, data, keep);
    free(data);
    return ok;
}

static int tamper_patch_header_u32(const char *path, size_t off, uint32_t v) {
    size_t len = 0;
    unsigned char *data = idx_read_bytes(path, &len);
    if (data == NULL || len < 128 || off + 4 > 0x78) {
        free(data);
        return -1;
    }
    hidx_put_u32(data + off, v);
    hidx_put_u64(data + 0x78, holo_index_hash64(data, 0x78));
    int ok = idx_write_bytes(path, data, len);
    free(data);
    return ok;
}

static int tamper_patch_header_u64(const char *path, size_t off, uint64_t v) {
    size_t len = 0;
    unsigned char *data = idx_read_bytes(path, &len);
    if (data == NULL || len < 128 || off + 8 > 0x78) {
        free(data);
        return -1;
    }
    hidx_put_u64(data + off, v);
    hidx_put_u64(data + 0x78, holo_index_hash64(data, 0x78));
    int ok = idx_write_bytes(path, data, len);
    free(data);
    return ok;
}

/* Patches a field of a dictionary entry in page 0 and re-hashes the page.
 * field: 0 groups, 1 occ, 2 group_bytes, 3 offset_bytes, 4 pos_bytes,
 *        5 slice_offset (u64), 6 head_hash (u64), 7 slice_hash (u64). */
static int tamper_page_entry(const char *path, int entry, int field,
                             uint64_t value) {
    size_t len = 0;
    unsigned char *data = idx_read_bytes(path, &len);
    if (data == NULL || len < 200) {
        free(data);
        return -1;
    }
    size_t page = 128;
    uint16_t count = hidx_get_u16(data + page);
    size_t pos = page + 2;
    size_t target_base = 0;
    for (uint16_t i = 0; i < count; i++) {
        uint8_t key_len = data[pos];
        pos += 1 + key_len;
        if ((int)i == entry) {
            target_base = pos;
        }
        pos += 44;
    }
    size_t page_end = pos;
    if (target_base == 0) {
        free(data);
        return -1;
    }
    if (field >= 5) {
        hidx_put_u64(data + target_base + 20 + (size_t)(field - 5) * 8, value);
    } else {
        hidx_put_u32(data + target_base + (size_t)field * 4, (uint32_t)value);
    }
    hidx_put_u64(data + page_end, holo_index_hash64(data + page, page_end - page));
    int ok = idx_write_bytes(path, data, len);
    free(data);
    return ok;
}

/* Reads one field of page-0 dictionary entry `entry` (same field numbering). */
static uint64_t page_entry_field(const char *path, int entry, int field) {
    size_t len = 0;
    unsigned char *data = idx_read_bytes(path, &len);
    uint64_t value = 0;
    if (data != NULL && len >= 200) {
        size_t page = 128;
        uint16_t count = hidx_get_u16(data + page);
        size_t pos = page + 2;
        for (uint16_t i = 0; i < count; i++) {
            uint8_t key_len = data[pos];
            pos += 1 + key_len;
            if ((int)i == entry) {
                if (field >= 5) {
                    value = hidx_get_u64(data + pos + 20 + (size_t)(field - 5) * 8);
                } else {
                    value = hidx_get_u32(data + pos + (size_t)field * 4);
                }
                break;
            }
            pos += 44;
        }
    }
    free(data);
    return value;
}

static int query_ids(HoloIndex *ix, const char *query, HoloIndexQueryMode mode,
                     size_t gap, size_t *hits, size_t *offs, double *scores,
                     size_t cap, HoloIndexQueryStatus *qs) {
    char reason[256];
    reason[0] = '\0';
    size_t n = holo_index_query(ix, query, mode, gap, hits, offs, scores, cap,
                                qs, reason, sizeof(reason));
    if (*qs != HOLO_INDEX_QUERY_OK && n != 0) {
        printf("INFO failed query returned a non-zero count %lu (%s)\n",
               (unsigned long)n, reason);
        return -2;
    }
    return (int)n;
}

/* ---- 1. valid open + deep verify ---------------------------------------- */
static void test_valid(const char *root) {
    Tiny t;
    idx_check("valid: tiny fixture builds", tiny_build(&t, root, "valid", 0, 1, 0) == 0);
    HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
    char reason[512] = {0};
    HoloIndex *ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("valid: open reports OK", ix != NULL && st == HOLO_INDEX_OK);
    if (ix != NULL) {
        HoloIndexInfo info;
        memset(&info, 0, sizeof(info));
        int got = holo_index_get_info(ix, &info);
        idx_check("valid: info describes format/model/mapping/field/coverage",
                  got == 0 && strcmp(info.format, "holotext-v1") == 0 &&
                      info.version == 1 && strcmp(info.model, "holo-tokenizer-1") == 0 &&
                      info.model_version == 1 &&
                      strcmp(info.mapping, "node-index-to-doc-ordinal-v1") == 0 &&
                      strcmp(info.field, "text") == 0 && info.tokenizer == 1 &&
                      strcmp(info.algorithm, "token-posting-v1") == 0 &&
                      info.doc_count == 3 && info.postings == 8 &&
                      info.tokens == 5 && info.segment_count == 1 &&
                      strcmp(info.mount, "default") == 0 &&
                      strcmp(info.generation, "g-0001") == 0 &&
                      strcmp(info.segments[0].file, "vol-0000.hidx") == 0 &&
                      info.segments[0].bytes == 429);
        holo_index_info_free(&info);
        idx_check("valid: state is OK after open", holo_index_state(ix) == HOLO_INDEX_OK);
        holo_index_close(ix);
    }
    {
        char report[2048] = {0}, error[512] = {0};
        int rc = holo_index_verify(t.store, NULL, 1, report, sizeof(report), error,
                                   sizeof(error));
        idx_check("valid: deep verify succeeds and reports decoded postings",
                  rc == 0 && strstr(report, "\"verified\":true") != NULL &&
                      strstr(report, "\"deep\":true") != NULL &&
                      strstr(report, "\"postings\":\"decoded\"") != NULL &&
                      strstr(report, "\"segments\":1") != NULL);
        rc = holo_index_verify(t.store, NULL, 0, report, sizeof(report), error,
                               sizeof(error));
        idx_check("valid: shallow verify succeeds with sha256-only postings",
                  rc == 0 && strstr(report, "\"deep\":false") != NULL);
    }
    /* Missing index is a distinct, non-error state. */
    {
        char store[700], reason2[512] = {0};
        snprintf(store, sizeof(store), "%s/no-index-store", root);
        IDX_MKDIR(store);
        idx_write_nodes(store, TINY_NODES);
        HoloIndexStatus st2 = HOLO_INDEX_OK;
        HoloIndex *ix = holo_index_open(store, NULL, &st2, reason2, sizeof(reason2));
        idx_check("no index: open returns NO_INDEX (not corrupt/stale)",
                  ix == NULL && st2 == HOLO_INDEX_NO_INDEX);
        idx_check("no index: registry is absent and reason names mounts.json",
                  holo_index_registry_present(store) == 0 &&
                      strstr(reason2, "mounts.json") != NULL);
    }
}

/* ---- 2. missing / truncated / tampered volume locations ----------------- */
static void test_volume_locations(const char *root) {
    Tiny t;
    char reason[512], error[512];
    HoloIndexStatus st;
    /* missing segment */
    idx_check("missing segment: fixture builds", tiny_build(&t, root, "missing", 0, 1, 0) == 0);
    idx_check("missing segment: volume removed", remove(t.vol) == 0);
    st = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    HoloIndex *ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("missing segment: classified MISSING_SEGMENT, naming vol-0000",
              ix == NULL && st == HOLO_INDEX_MISSING_SEGMENT &&
                  strstr(reason, "vol-0000.hidx") != NULL &&
                  strstr(reason, "missing") != NULL);
    if (ix != NULL) {
        holo_index_close(ix);
    }
    idx_check("missing segment: verify fails", holo_index_verify(t.store, NULL, 0,
                                                                 NULL, 0, error,
                                                                 sizeof(error)) != 0);
    {
        HoloStore *s = holo_store_open(t.store, error, sizeof(error));
        idx_check("missing segment: store still opens and reports missing_segment",
                  s != NULL && strcmp(holo_store_index_v1_state_name(s), "missing_segment") == 0);
        if (s != NULL) {
            size_t hits[8] = {0}, offs[8] = {0};
            HoloQueryStatus qs = HOLO_QUERY_OK;
            size_t n = holo_store_match_ex(s, "alpha", hits, offs, 8, &qs);
            idx_check("missing segment: fallback scan finds the hit, reported degraded",
                      n == 1 && hits[0] == 0 && qs == HOLO_QUERY_DEGRADED &&
                          strstr(holo_store_last_query_reason(s), "missing") != NULL);
            idx_check("missing segment: store does not advertise a usable index",
                      holo_store_has_text_index(s) == 0 &&
                          holo_store_text_index_state(s) == HOLO_TEXT_INDEX_STALE);
            holo_store_free(s);
        }
    }

    /* truncated volume -> corrupt (not "missing", not empty) */
    idx_check("truncated: fixture builds", tiny_build(&t, root, "truncated", 0, 1, 0) == 0);
    idx_check("truncated: volume shortened by 10 bytes",
              tamper_truncate(t.vol, 419) == 0);
    st = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("truncated: classified CORRUPT, reason mentions size/truncation",
              ix == NULL && st == HOLO_INDEX_CORRUPT &&
                  (strstr(reason, "size") != NULL || strstr(reason, "truncat") != NULL));
    if (ix != NULL) {
        holo_index_close(ix);
    }

    /* header magic + header checksum */
    idx_check("bad magic: fixture builds", tiny_build(&t, root, "badmagic", 0, 1, 0) == 0);
    tamper_flip(t.vol, 0, 0x01);
    st = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("bad magic: classified CORRUPT", ix == NULL && st == HOLO_INDEX_CORRUPT &&
                  strstr(reason, "magic") != NULL);
    if (ix != NULL) {
        holo_index_close(ix);
    }
    idx_check("header flip: fixture builds", tiny_build(&t, root, "headerflip", 0, 1, 0) == 0);
    tamper_flip(t.vol, 0x10, 0x01); /* doc_first byte, checksum not updated */
    st = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("header flip: equal-length edit caught by header checksum",
              ix == NULL && st == HOLO_INDEX_CORRUPT &&
                  strstr(reason, "header checksum") != NULL);
    if (ix != NULL) {
        holo_index_close(ix);
    }

    /* unsupported segment version, with a valid header checksum */
    idx_check("segment version: fixture builds", tiny_build(&t, root, "segver", 0, 1, 0) == 0);
    tamper_patch_header_u32(t.vol, 0x08, 2);
    st = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("segment version: version 2 with valid checksum is UNSUPPORTED",
              ix == NULL && st == HOLO_INDEX_UNSUPPORTED &&
                  strstr(reason, "version") != NULL);
    if (ix != NULL) {
        holo_index_close(ix);
    }

    /* forged header fields with recomputed header checksum */
    struct {
        const char *name;
        size_t off;
        uint64_t value;
        int is64;
        int want;
        const char *needle;
    } bad_header[] = {
        {"bad doc_first", 0x10, 1, 0, HOLO_INDEX_CORRUPT, "header fields"},
        {"bad token_count", 0x18, 9, 0, HOLO_INDEX_CORRUPT, "header fields"},
        {"bad postings_offset", 0x58, 4096, 1, HOLO_INDEX_CORRUPT, "header fields"},
        {"bad file_bytes", 0x20, 100, 1, HOLO_INDEX_CORRUPT, "header fields"},
        {"bad groups_count", 0x70, 99, 1, HOLO_INDEX_CORRUPT, "header fields"}};
    for (size_t i = 0; i < sizeof(bad_header) / sizeof(bad_header[0]); i++) {
        char name[64];
        snprintf(name, sizeof(name), "hdr-%lu", (unsigned long)i);
        idx_check("forged header: fixture builds", tiny_build(&t, root, name, 0, 1, 0) == 0);
        if (bad_header[i].is64) {
            tamper_patch_header_u64(t.vol, bad_header[i].off, bad_header[i].value);
        } else {
            tamper_patch_header_u32(t.vol, bad_header[i].off,
                                    (uint32_t)bad_header[i].value);
        }
        st = HOLO_INDEX_NO_INDEX;
        reason[0] = '\0';
        ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
        int ok = ix == NULL && st == (HoloIndexStatus)bad_header[i].want &&
                 strstr(reason, bad_header[i].needle) != NULL;
        if (!ok) {
            printf("INFO %s: status=%s reason=%s\n", bad_header[i].name,
                   holo_index_status_name(st), reason);
        }
        idx_check(bad_header[i].name, ok);
        if (ix != NULL) {
            holo_index_close(ix);
        }
    }

    /* directory byte flip -> directory checksum at open */
    idx_check("dir flip: fixture builds", tiny_build(&t, root, "dirflip", 0, 1, 0) == 0);
    {
        size_t len = 0;
        unsigned char *data = idx_read_bytes(t.vol, &len);
        size_t dir_off = data == NULL ? 0 : (size_t)hidx_get_u64(data + 0x40);
        free(data);
        tamper_flip(t.vol, dir_off, 0x01);
    }
    st = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("dir flip: equal-length directory tamper is CORRUPT at open",
              ix == NULL && st == HOLO_INDEX_CORRUPT &&
                  strstr(reason, "directory checksum") != NULL);
    if (ix != NULL) {
        holo_index_close(ix);
    }
}

/* ---- 3. posting/dictionary tampering (open succeeds, query must fail) --- */
static void test_posting_tamper(const char *root) {
    Tiny t;
    HoloIndexStatus st;
    HoloIndexQueryStatus qs;
    char reason[512], error[512];
    size_t hits[8], offs[8];
    double scores[8];
    int n;

    /* dictionary page byte flip */
    idx_check("page flip: fixture builds", tiny_build(&t, root, "pageflip", 0, 1, 0) == 0);
    tamper_flip(t.vol, 128 + 30, 0x01);
    st = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    HoloIndex *ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("page flip: open succeeds (directory/header still valid)",
              ix != NULL && st == HOLO_INDEX_OK);
    if (ix != NULL) {
        qs = HOLO_INDEX_QUERY_OK;
        n = query_ids(ix, "alpha", HOLO_INDEX_MODE_MATCH, 0, hits, offs, NULL, 8,
                      &qs);
        idx_check("page flip: query detects dictionary page checksum, status CORRUPT, no count",
                  n == 0 && qs == HOLO_INDEX_QUERY_CORRUPT &&
                      holo_index_state(ix) == HOLO_INDEX_CORRUPT);
        qs = HOLO_INDEX_QUERY_OK;
        n = query_ids(ix, "gamma", HOLO_INDEX_MODE_MATCH, 0, hits, offs, NULL, 8,
                      &qs);
        idx_check("page flip: later queries on the same handle stay failed (no empty OK)",
                  n == 0 && qs == HOLO_INDEX_QUERY_CORRUPT);
        holo_index_close(ix);
    }
    idx_check("page flip: deep verify fails", holo_index_verify(t.store, NULL, 1,
                                                                NULL, 0, error,
                                                                sizeof(error)) != 0);
    {
        HoloStore *s = holo_store_open(t.store, error, sizeof(error));
        HoloQueryStatus q = HOLO_QUERY_OK;
        n = s == NULL ? -1 : (int)holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
        idx_check("page flip: store falls back to scan, finds the hit, reports degraded",
                  s != NULL && n == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED &&
                      strstr(holo_store_last_query_reason(s), "new index read failed") != NULL);
        if (s != NULL) {
            idx_check("page flip: store records the new index as corrupt",
                      strcmp(holo_store_index_v1_state_name(s), "corrupt") == 0 &&
                          holo_store_has_text_index(s) == 0);
            q = HOLO_QUERY_OK;
            n = (int)holo_store_match_ex(s, "gamma", hits, offs, 8, &q);
            idx_check("page flip: second query uses scan directly and still reports degraded",
                      n == 1 && hits[0] == 1 && q == HOLO_QUERY_DEGRADED);
            q = HOLO_QUERY_OK;
            n = (int)holo_store_match_ex(s, "doesnotexist", hits, offs, 8, &q);
            idx_check("page flip: an empty result after corruption is degraded, never a successful empty set",
                      n == 0 && q == HOLO_QUERY_DEGRADED &&
                          holo_store_last_query_reason(s)[0] != '\0');
            holo_store_free(s);
        }
    }

    /* posting slice byte flip (group stream of alpha) */
    idx_check("slice flip: fixture builds", tiny_build(&t, root, "sliceflip", 0, 1, 0) == 0);
    {
        size_t plen = 0;
        unsigned char *data = idx_read_bytes(t.vol, &plen);
        size_t postings_off = data == NULL ? 0 : (size_t)hidx_get_u64(data + 0x58);
        free(data);
        uint64_t alpha_slice = page_entry_field(t.vol, 0, 5); /* alpha sorts first */
        tamper_flip(t.vol, postings_off + (size_t)alpha_slice, 0x01);
    }
    st = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("slice flip: open succeeds", ix != NULL && st == HOLO_INDEX_OK);
    if (ix != NULL) {
        qs = HOLO_INDEX_QUERY_OK;
        n = query_ids(ix, "alpha", HOLO_INDEX_MODE_MATCH, 0, hits, offs, NULL, 8,
                      &qs);
        idx_check("slice flip: query detects the tampered posting slice, status CORRUPT",
                  n == 0 && qs == HOLO_INDEX_QUERY_CORRUPT);
        holo_index_close(ix);
    }
    {
        HoloStore *s = holo_store_open(t.store, error, sizeof(error));
        HoloQueryStatus q = HOLO_QUERY_OK;
        n = s == NULL ? -1 : (int)holo_store_match_phrase_ex(s, "alpha beta", 0,
                                                              hits, offs, scores,
                                                              8, &q);
        idx_check("slice flip: store PHRASE falls back to scan with identical hits/offsets/score, degraded",
                  s != NULL && n == 1 && hits[0] == 0 && offs[0] == 0 &&
                      scores[0] > 3.6888794 && scores[0] < 3.6888796 &&
                      q == HOLO_QUERY_DEGRADED &&
                      holo_store_last_query_reason(s)[0] != '\0');
        if (s != NULL) {
            holo_store_free(s);
        }
    }

    /* A position-only byte flip is outside the MATCH fast path (head hash) but
     * inside the phrase path (full slice hash). Both results are checked. */
    idx_check("pos flip: fixture builds", tiny_build(&t, root, "posflip", 0, 1, 0) == 0);
    {
        size_t plen = 0;
        unsigned char *data = idx_read_bytes(t.vol, &plen);
        size_t postings_off = data == NULL ? 0 : (size_t)hidx_get_u64(data + 0x58);
        free(data);
        uint64_t alpha_slice = page_entry_field(t.vol, 0, 5);
        uint64_t gb = page_entry_field(t.vol, 0, 2);
        uint64_t ob = page_entry_field(t.vol, 0, 3);
        tamper_flip(t.vol, postings_off + (size_t)alpha_slice + (size_t)(gb + ob),
                    0x01);
    }
    ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("pos flip: open succeeds", ix != NULL && st == HOLO_INDEX_OK);
    if (ix != NULL) {
        qs = HOLO_INDEX_QUERY_OK;
        n = query_ids(ix, "alpha", HOLO_INDEX_MODE_MATCH, 0, hits, offs, NULL, 8,
                      &qs);
        idx_check("pos flip: MATCH reads only checksummed head streams (result still exact, OK)",
                  n == 1 && hits[0] == 0 && offs[0] == 0 &&
                      qs == HOLO_INDEX_QUERY_OK);
        qs = HOLO_INDEX_QUERY_OK;
        n = query_ids(ix, "alpha", HOLO_INDEX_MODE_PHRASE, 0, hits, offs, scores,
                      8, &qs);
        idx_check("pos flip: PHRASE reads the whole slice and detects the tamper, CORRUPT",
                  n == 0 && qs == HOLO_INDEX_QUERY_CORRUPT);
        holo_index_close(ix);
    }

    /* forged dictionary lengths: each entry field is patched and the page hash
     * recomputed, so only the structural bounds can catch it. */
    struct {
        const char *name;
        int entry;
        int field;
        uint64_t value;
        int mode; /* 0 = MATCH, 1 = PHRASE */
    } forged[] = {
        {"forged pos_bytes too small", 0, 4, 1, 0},
        {"forged groups inconsistent with bytes", 0, 0, 2, 0},
        {"forged group_bytes zero", 0, 2, 0, 0},
        {"forged slice_offset past postings", 0, 5, 0xFFFFFFULL, 0},
        {"forged groups exceeds coverage", 0, 0, 0xFFFFFFFULL, 0},
        {"forged occ exceeds pos_bytes", 0, 1, 9, 0},
        {"forged head_hash", 0, 6, 0x123456789ULL, 0},
        {"forged slice_hash caught by PHRASE", 0, 7, 0x123456789ULL, 1},
        {"forged pos_bytes too large", 0, 4, 0xFFFFFFULL, 1}};
    for (size_t i = 0; i < sizeof(forged) / sizeof(forged[0]); i++) {
        char name[64];
        snprintf(name, sizeof(name), "forged-%lu", (unsigned long)i);
        idx_check("forged length: fixture builds", tiny_build(&t, root, name, 0, 1, 0) == 0);
        tamper_page_entry(t.vol, forged[i].entry, forged[i].field, forged[i].value);
        st = HOLO_INDEX_NO_INDEX;
        reason[0] = '\0';
        ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
        int ok = ix != NULL && st == HOLO_INDEX_OK;
        if (ok) {
            qs = HOLO_INDEX_QUERY_OK;
            n = query_ids(ix, "alpha",
                          forged[i].mode == 0 ? HOLO_INDEX_MODE_MATCH
                                              : HOLO_INDEX_MODE_PHRASE,
                          0, hits, offs, scores, 8, &qs);
            ok = n == 0 && qs == HOLO_INDEX_QUERY_CORRUPT;
            if (!ok) {
                printf("INFO %s: n=%d qs=%d\n", forged[i].name, n, (int)qs);
            }
            holo_index_close(ix);
        } else {
            printf("INFO %s: open failed status=%s reason=%s\n", forged[i].name,
                   holo_index_status_name(st), reason);
        }
        idx_check(forged[i].name, ok);
    }
}

/* ---- 4. source freshness states ----------------------------------------- */
static void test_source_states(const char *root) {
    Tiny t;
    HoloIndexStatus st;
    char reason[512], error[512];
    char nodes[900];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", t.store);
    idx_check("source: fixture builds", tiny_build(&t, root, "srcdel", 0, 1, 0) == 0);
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", t.store);
    idx_check("source missing: nodes.jsonl removed", remove(nodes) == 0);
    st = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    HoloIndex *ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("source missing: classified SOURCE_MISSING, not corrupt/stale",
              ix == NULL && st == HOLO_INDEX_SOURCE_MISSING &&
                  strstr(reason, "nodes.jsonl") != NULL);
    if (ix != NULL) {
        holo_index_close(ix);
    }

    /* size change */
    idx_check("source size: fixture builds", tiny_build(&t, root, "srcsize", 0, 1, 0) == 0);
    {
        char p[900];
        snprintf(p, sizeof(p), "%s/nodes.jsonl", t.store);
        FILE *f = fopen(p, "ab");
        if (f != NULL) {
            fputs("{\"id\":\"z\",\"type\":\"page\",\"props\":{\"text\":\"extra\"}}\n", f);
            fclose(f);
        }
    }
    st = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
    idx_check("source size: appended node -> STALE with size reason",
              ix == NULL && st == HOLO_INDEX_STALE &&
                  strstr(reason, "size") != NULL);
    if (ix != NULL) {
        holo_index_close(ix);
    }

    /* equal-length edit (same size) */
    idx_check("source same-size: fixture builds", tiny_build(&t, root, "srceq", 0, 1, 0) == 0);
    {
        char p[900];
        snprintf(p, sizeof(p), "%s/nodes.jsonl", t.store);
        idx_check("source same-size: equal-length edit applied",
                  idx_replace_text(p, "Alpha beta alpha", "Alpha beta alphx") == 0);
        st = HOLO_INDEX_NO_INDEX;
        reason[0] = '\0';
        ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
        idx_check("source same-size: STALE detected (sha256 differs), never trusted",
                  ix == NULL && st == HOLO_INDEX_STALE &&
                      strstr(reason, "sha256") != NULL);
        if (ix != NULL) {
            holo_index_close(ix);
        }
        /* restoring the original content makes the same index valid again
         * (mtime differs, full digest matches). */
        idx_write_nodes(t.store, TINY_NODES);
        st = HOLO_INDEX_NO_INDEX;
        reason[0] = '\0';
        ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
        idx_check("source same-size: restored content revalidates the index",
                  ix != NULL && st == HOLO_INDEX_OK);
        if (ix != NULL) {
            holo_index_close(ix);
        }
    }

    /* stale fallback via the store: the index is never used for the new text */
    idx_check("source stale: fixture builds", tiny_build(&t, root, "srcstale", 0, 1, 0) == 0);
    {
        char p[900];
        snprintf(p, sizeof(p), "%s/nodes.jsonl", t.store);
        idx_replace_text(p, "Alpha beta alpha", "Alpha beta alphx");
        HoloStore *s = holo_store_open(t.store, error, sizeof(error));
        idx_check("source stale: store opens and reports stale",
                  s != NULL && strcmp(holo_store_index_v1_state_name(s), "stale") == 0);
        if (s != NULL) {
            size_t hits[8], offs[8];
            HoloQueryStatus q = HOLO_QUERY_OK;
            size_t n = holo_store_match_ex(s, "alphx", hits, offs, 8, &q);
            idx_check("source stale: new token only the edited nodes.jsonl has is found by scan, degraded",
                      n == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED &&
                          strstr(holo_store_last_query_reason(s), "unusable (stale)") != NULL);
            idx_check("source stale: no usable index is advertised",
                      holo_store_has_text_index(s) == 0 &&
                          holo_store_text_index_state(s) == HOLO_TEXT_INDEX_STALE);
            holo_store_free(s);
        }
    }
}

/* ---- 5. manifest / registry mismatch (wrong model, mapping, field, ...) - */
static void test_manifest_mismatch(const char *root) {
    struct {
        const char *name;
        const char *file; /* "manifest" or "registry" */
        const char *old;
        const char *new_text;
        HoloIndexStatus want;
        const char *needle;
    } cases[] = {
        {"model changed", "manifest", "\"model\":\"holo-tokenizer-1\"",
         "\"model\":\"holo-tokenizer-2\"", HOLO_INDEX_MISMATCH, "identity"},
        {"model_version changed", "manifest", "\"model_version\":1",
         "\"model_version\":2", HOLO_INDEX_MISMATCH, "identity"},
        {"mapping changed", "manifest", "\"mapping\":\"node-index-to-doc-ordinal-v1\"",
         "\"mapping\":\"node-index-to-doc-ordinal-v2\"", HOLO_INDEX_MISMATCH,
         "identity"},
        {"field changed without definition", "manifest", "\"field\":\"text\"",
         "\"field\":\"telt\"", HOLO_INDEX_MISMATCH, "definition_id"},
        {"algorithm changed", "manifest", "\"algorithm\":\"token-posting-v1\"",
         "\"algorithm\":\"token-posting-v2\"", HOLO_INDEX_MISMATCH, "definition_id"},
        {"tokenizer changed", "manifest", "\"tokenizer\":1", "\"tokenizer\":2",
         HOLO_INDEX_MISMATCH, "definition_id"},
        {"format changed", "manifest", "\"format\":\"holotext-v1\"",
         "\"format\":\"holotext-v2\"", HOLO_INDEX_UNSUPPORTED, "format"},
        {"manifest version changed", "manifest", "\"version\":1", "\"version\":2",
         HOLO_INDEX_UNSUPPORTED, "version"},
        {"unknown manifest field", "manifest", "{\"format\":",
         "{\"extra\":1,\"format\":", HOLO_INDEX_MISMATCH, "unknown field"},
        {"registry model changed", "registry", "\"model\":\"holo-tokenizer-1\"",
         "\"model\":\"holo-tokenizer-2\"", HOLO_INDEX_MISMATCH, "binding"},
        {"registry identity changed", "registry", "eebabb0d020a6d8b",
         "eebabb0d020a6d8c", HOLO_INDEX_MISMATCH, "binding"},
        {"registry format changed", "registry", "\"format\":\"holotext-mounts-v1\"",
         "\"format\":\"holotext-mounts-v9\"", HOLO_INDEX_UNSUPPORTED, "registry"},
        {"registry unknown field", "registry", "{\"format\":",
         "{\"zzz\":1,\"format\":", HOLO_INDEX_CORRUPT, "unknown field"}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        Tiny t;
        char name[64];
        snprintf(name, sizeof(name), "mm-%lu", (unsigned long)i);
        if (tiny_build(&t, root, name, 0, 1, 0) != 0) {
            idx_check(cases[i].name, 0);
            continue;
        }
        const char *file = strcmp(cases[i].file, "registry") == 0 ? t.registry
                                                                  : t.manifest;
        if (idx_replace_text(file, cases[i].old, cases[i].new_text) != 0) {
            printf("INFO could not patch %s (%s)\n", cases[i].name, cases[i].file);
            idx_check(cases[i].name, 0);
            continue;
        }
        HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
        char reason[512] = {0};
        HoloIndex *ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
        int ok = ix == NULL && st == cases[i].want &&
                 strstr(reason, cases[i].needle) != NULL;
        if (!ok) {
            printf("INFO %s: status=%s reason=%s\n", cases[i].name,
                   holo_index_status_name(st), reason);
        }
        idx_check(cases[i].name, ok);
        if (ix != NULL) {
            holo_index_close(ix);
        }
    }
    /* malformed / missing manifest */
    {
        Tiny t;
        idx_check("malformed manifest: fixture builds",
                  tiny_build(&t, root, "mm-malformed", 0, 1, 0) == 0);
        idx_replace_text(t.manifest, "\"generator\":\"holotheca-index-v1\"}",
                         "\"generator\":\"holotheca-index-v1\"");
        {
            HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
            char reason[512] = {0};
            HoloIndex *ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
            idx_check("malformed manifest: truncated JSON is CORRUPT",
                      ix == NULL && st == HOLO_INDEX_CORRUPT &&
                          strstr(reason, "JSON") != NULL);
            if (ix != NULL) {
                holo_index_close(ix);
            }
        }
        remove(t.manifest);
        {
            HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
            char reason[512] = {0};
            HoloIndex *ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
            idx_check("missing manifest: CORRUPT naming manifest.json",
                      ix == NULL && st == HOLO_INDEX_CORRUPT &&
                          strstr(reason, "manifest.json") != NULL);
            if (ix != NULL) {
                holo_index_close(ix);
            }
        }
    }
    /* wrong model in the manifest must not be used by the store; MATCH scans */
    {
        Tiny t;
        char error[512];
        idx_check("mismatch store: fixture builds",
                  tiny_build(&t, root, "mm-store", 0, 1, 0) == 0);
        idx_replace_text(t.manifest, "\"model\":\"holo-tokenizer-1\"",
                         "\"model\":\"holo-tokenizer-2\"");
        HoloStore *s = holo_store_open(t.store, error, sizeof(error));
        idx_check("mismatch store: opens with v1 state mismatch",
                  s != NULL && strcmp(holo_store_index_v1_state_name(s), "mismatch") == 0);
        if (s != NULL) {
            size_t hits[8], offs[8];
            HoloQueryStatus q = HOLO_QUERY_OK;
            size_t n = holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
            idx_check("mismatch store: wrong-model index is not used; scan answers degraded",
                      n == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED &&
                          strstr(holo_store_last_query_reason(s), "unusable (mismatch)") != NULL);
            idx_check("mismatch store: index not advertised; state not valid",
                      holo_store_has_text_index(s) == 0 &&
                          holo_store_text_index_state(s) == HOLO_TEXT_INDEX_STALE);
            holo_store_free(s);
        }
    }
    /* corrupt / missing registry falls back to scan */
    {
        Tiny t;
        char error[512];
        idx_check("registry corrupt: fixture builds",
                  tiny_build(&t, root, "reg-corrupt", 0, 1, 0) == 0);
        tamper_truncate(t.registry, 10);
        HoloStore *s = holo_store_open(t.store, error, sizeof(error));
        idx_check("registry corrupt: store opens, v1 state corrupt",
                  s != NULL && strcmp(holo_store_index_v1_state_name(s), "corrupt") == 0);
        if (s != NULL) {
            size_t hits[8];
            HoloQueryStatus q = HOLO_QUERY_OK;
            size_t n = holo_store_match_ex(s, "alpha", hits, NULL, 8, &q);
            idx_check("registry corrupt: MATCH scans and reports degraded",
                      n == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED);
            holo_store_free(s);
        }
    }
}

/* ---- 6. coverage checks (before identity, on crafted manifests) --------- */
static void test_coverage(const char *root) {
    Tiny t;
    HoloIndexStatus st;
    char reason[512], error[512];
    idx_check("coverage: 2-segment fixture builds",
              tiny_build(&t, root, "cov", 3, 2, 0) == 0);
    /* valid 2-segment queries cross the segment boundary */
    {
        char manifest_text[2048] = {0};
        FILE *f = fopen(t.manifest, "rb");
        size_t got = f == NULL ? 0 : fread(manifest_text, 1, sizeof(manifest_text) - 1, f);
        if (f != NULL) {
            fclose(f);
        }
        idx_check("coverage: two segments cover 3 docs",
                  got > 0 && strstr(manifest_text, "\"doc_first\":0,\"doc_count\":1") != NULL &&
                      strstr(manifest_text, "\"doc_first\":1,\"doc_count\":2") != NULL);
        HoloIndex *ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
        idx_check("coverage: valid 2-segment index opens", ix != NULL && st == HOLO_INDEX_OK);
        if (ix != NULL) {
            size_t hits[8], offs[8];
            double scores[8];
            HoloIndexQueryStatus qs = HOLO_INDEX_QUERY_OK;
            char qr[256];
            size_t n = holo_index_query(ix, "beta", HOLO_INDEX_MODE_MATCH, 0, hits,
                                        offs, NULL, 8, &qs, qr, sizeof(qr));
            idx_check("coverage: AND 'beta' spans both segments -> docs 0,1 offsets 6,0",
                      n == 2 && hits[0] == 0 && hits[1] == 1 && offs[0] == 6 &&
                          offs[1] == 0);
            n = holo_index_query(ix, "beta gamma", HOLO_INDEX_MODE_PHRASE, 0, hits,
                                 offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("coverage: PHRASE 'beta gamma' in the second segment",
                      n == 1 && hits[0] == 1 && offs[0] == 0 && scores[0] > 2.3 &&
                          scores[0] < 2.31);
            n = holo_index_query(ix, "beta", HOLO_INDEX_MODE_MATCH, 0, hits, NULL,
                                 NULL, 1, &qs, qr, sizeof(qr));
            idx_check("coverage: output cap returns the total count (cap is not truncation)",
                      n == 2);
            holo_index_close(ix);
        }
    }
    /* The index is a deterministic 2-segment store; patch each manifest and
     * expect MISMATCH with a coverage explanation. */
    struct {
        const char *name;
        const char *old;
        const char *new_text;
        const char *needle;
    } cases[] = {
        {"coverage: doc_first gap", "\"doc_first\":0,\"doc_count\":1",
         "\"doc_first\":1,\"doc_count\":1", "coverage"},
        {"coverage: overlapping segments", "\"doc_first\":0,\"doc_count\":1",
         "\"doc_first\":0,\"doc_count\":2", "coverage"},
        {"coverage: zero doc_count with segments", "\"doc_count\":3,\"postings\":8",
         "\"doc_count\":0,\"postings\":8", "coverage"},
        {"coverage: total shorter than segment sum", "\"doc_count\":3,\"postings\":8",
         "\"doc_count\":4,\"postings\":8", "coverage"}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        HoloIndex *ix;
        st = HOLO_INDEX_NO_INDEX;
        reason[0] = '\0';
        ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
        if (ix != NULL) {
            holo_index_close(ix);
        }
        idx_check("coverage: patch applied", idx_replace_text(t.manifest, cases[i].old,
                                                              cases[i].new_text) == 0);
        st = HOLO_INDEX_NO_INDEX;
        reason[0] = '\0';
        ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
        int ok = ix == NULL && st == HOLO_INDEX_MISMATCH &&
                 strstr(reason, cases[i].needle) != NULL;
        if (!ok) {
            printf("INFO %s: status=%s reason=%s\n", cases[i].name,
                   holo_index_status_name(st), reason);
        }
        idx_check(cases[i].name, ok);
        if (ix != NULL) {
            holo_index_close(ix);
        }
        /* restore the original manifest for the next case */
        idx_replace_text(t.manifest, cases[i].new_text, cases[i].old);
    }
    (void)error;
}

/* ---- 7. physical volume names are not identity -------------------------- */
static void test_volume_names(const char *root) {
    Tiny t;
    HoloIndexStatus st;
    char reason[512];
    idx_check("volume name: fixture builds", tiny_build(&t, root, "volname", 0, 1, 0) == 0);
    char identity[65] = {0};
    {
        HoloIndex *ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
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
    idx_check("volume name: got original identity", identity[0] != '\0');
    {
        char renamed[900];
        snprintf(renamed, sizeof(renamed), "%s/vol-0007.hidx", t.index_dir);
        int ok = rename(t.vol, renamed) == 0 &&
                 idx_replace_text(t.manifest, "\"file\":\"vol-0000.hidx\"",
                                  "\"file\":\"vol-0007.hidx\"") == 0;
        idx_check("volume name: renamed vol-0000 -> vol-0007 and updated manifest", ok);
        st = HOLO_INDEX_NO_INDEX;
        reason[0] = '\0';
        HoloIndex *ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
        HoloIndexInfo info;
        memset(&info, 0, sizeof(info));
        int same_identity = 0;
        if (ix != NULL && holo_index_get_info(ix, &info) == 0) {
            same_identity = strcmp(info.identity_sha256, identity) == 0;
            holo_index_info_free(&info);
        }
        idx_check("volume name: renamed volume is accepted with the same identity",
                  ix != NULL && st == HOLO_INDEX_OK && same_identity);
        if (ix != NULL) {
            size_t hits[8], offs[8];
            HoloIndexQueryStatus qs;
            char qr[128];
            size_t n = holo_index_query(ix, "alpha", HOLO_INDEX_MODE_MATCH, 0,
                                        hits, offs, NULL, 8, &qs, qr, sizeof(qr));
            idx_check("volume name: queries still answer after renaming the volume",
                      n == 1 && hits[0] == 0 && qs == HOLO_INDEX_QUERY_OK);
            holo_index_close(ix);
        }
        idx_check("volume name: deep verify passes after renaming",
                  holo_index_verify(t.store, NULL, 1, NULL, 0, reason,
                                    sizeof(reason)) == 0);
        /* manifest names a non-existent volume: identity is unchanged, so the
         * failure is specifically MISSING_SEGMENT. */
        idx_replace_text(t.manifest, "\"file\":\"vol-0007.hidx\"",
                         "\"file\":\"vol-0009.hidx\"");
        st = HOLO_INDEX_NO_INDEX;
        reason[0] = '\0';
        ix = holo_index_open(t.store, NULL, &st, reason, sizeof(reason));
        idx_check("volume name: manifest naming an absent volume -> MISSING_SEGMENT",
                  ix == NULL && st == HOLO_INDEX_MISSING_SEGMENT &&
                      strstr(reason, "vol-0009.hidx") != NULL);
        if (ix != NULL) {
            holo_index_close(ix);
        }
    }
}

/* ---- 8. store backend selection and legacy precedence ------------------- */
static void legacy_parity(HoloStore *s, const char *query, int expect_phrase,
                          int v1_expected_ok) {
    size_t ha[8], hb[8], hc[8], hd[8];
    size_t oa[8], ob[8], oc[8], od[8];
    double sa[8], sb[8], sc[8], sd[8];
    HoloQueryStatus qa = HOLO_QUERY_OK, qb = HOLO_QUERY_OK, qc = HOLO_QUERY_OK,
                  qd = HOLO_QUERY_OK;
    size_t gap = expect_phrase ? 0 : (size_t)-1;
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_AUTO);
    size_t na = holo_store_match_phrase_ex(s, query, gap, ha, oa, sa, 8, &qa);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_V1);
    size_t nv = holo_store_match_phrase_ex(s, query, gap, hb, ob, sb, 8, &qb);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_LEGACY);
    size_t nl = holo_store_match_phrase_ex(s, query, gap, hc, oc, sc, 8, &qc);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_SCAN);
    size_t ns = holo_store_match_phrase_ex(s, query, gap, hd, od, sd, 8, &qd);
    holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_AUTO);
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
    idx_check("legacy parity: new, legacy and scan agree item-by-item (hits, order, offsets, scores)",
              same);
    if (!same) {
        printf("INFO parity '%s': auto n=%lu v1 n=%lu legacy n=%lu scan n=%lu\n",
               query, (unsigned long)na, (unsigned long)nv, (unsigned long)nl,
               (unsigned long)ns);
    }
    HoloQueryStatus want_v1 = v1_expected_ok ? HOLO_QUERY_OK : HOLO_QUERY_DEGRADED;
    if (!(qa == HOLO_QUERY_OK && qb == want_v1 && qc == HOLO_QUERY_OK &&
          qd == HOLO_QUERY_DEGRADED)) {
        printf("INFO parity '%s' statuses: auto=%d v1=%d legacy=%d scan=%d (want v1=%d)\n",
               query, (int)qa, (int)qb, (int)qc, (int)qd, (int)want_v1);
        idx_check("legacy parity: scan (and a failed v1) report degraded; verified paths report OK",
                  0);
    } else {
        idx_check("legacy parity: scan (and a failed v1) report degraded; verified paths report OK", 1);
    }
}

static void test_store_backends(const char *root) {
    Tiny t;
    char error[640];
    idx_check("store backends: valid new + legacy fixture builds",
              tiny_build(&t, root, "both", 0, 1, 1) == 0);
    {
        HoloStore *s = holo_store_open(t.store, error, sizeof(error));
        idx_check("store backends: opens with both indexes", s != NULL);
        if (s != NULL) {
            size_t hits[8], offs[8];
            double scores[8];
            HoloQueryStatus q = HOLO_QUERY_OK;
            idx_check("store backends: v1 state ok, overall valid, definition matches legacy",
                      strcmp(holo_store_index_v1_state_name(s), "ok") == 0 &&
                          holo_store_text_index_state(s) == HOLO_TEXT_INDEX_VALID &&
                          holo_store_has_text_index(s) == 1 &&
                          strcmp(holo_store_text_index_key(s), "text") == 0 &&
                          strcmp(holo_store_index_definition_id(s),
                                 "ff2ab8a3bb907ed93f916a9f67e7f5c8c3fc4faa2525228648760f3fc1a604c5") == 0);
            size_t n = holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
            idx_check("store backends: MATCH alpha via v1 (ok, count 1, offset 0)",
                      n == 1 && hits[0] == 0 && offs[0] == 0 &&
                          q == HOLO_QUERY_OK && holo_store_last_query_reason(s)[0] == '\0');
            legacy_parity(s, "alpha beta", 1, 1);
            legacy_parity(s, "alpha beta", 0, 1);
            legacy_parity(s, "中 國", 1, 1);
            legacy_parity(s, "beta", 0, 1);
            legacy_parity(s, "gamma beta", 1, 1);
            holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_SCAN);
            n = holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
            idx_check("store backends: forced scan is degraded with an explicit reason",
                      n == 1 && q == HOLO_QUERY_DEGRADED &&
                          strstr(holo_store_last_query_reason(s), "scan backend requested") != NULL);
            holo_store_free(s);
        }
    }
    /* corrupt the new index while the legacy index stays valid: the answer
     * comes from the verified legacy index (OK) and the failure is reported. */
    {
        size_t plen = 0;
        unsigned char *data = idx_read_bytes(t.vol, &plen);
        size_t postings_off = data == NULL ? 0 : (size_t)hidx_get_u64(data + 0x58);
        free(data);
        uint64_t alpha_slice = page_entry_field(t.vol, 0, 5);
        tamper_flip(t.vol, postings_off + (size_t)alpha_slice, 0x01);
        HoloStore *s = holo_store_open(t.store, error, sizeof(error));
        idx_check("store backends: corrupt new index still opens via legacy",
                  s != NULL && holo_store_text_index_state(s) == HOLO_TEXT_INDEX_VALID &&
                      holo_store_has_text_index(s) == 1);
        if (s != NULL) {
            size_t hits[8], offs[8];
            double scores[8];
            HoloQueryStatus q = HOLO_QUERY_OK;
            size_t n = holo_store_match_phrase_ex(s, "alpha beta", 0, hits, offs,
                                                  scores, 8, &q);
            idx_check("store backends: auto falls back to the verified legacy index (OK) and says why",
                      n == 1 && hits[0] == 0 && offs[0] == 0 &&
                          scores[0] > 3.6888794 && scores[0] < 3.6888796 &&
                          q == HOLO_QUERY_OK &&
                          strstr(holo_store_last_query_reason(s), "new index read failed") != NULL);
            idx_check("store backends: new index is marked corrupt; overall state still valid",
                      strcmp(holo_store_index_v1_state_name(s), "corrupt") == 0 &&
                          holo_store_text_index_state(s) == HOLO_TEXT_INDEX_VALID);
            legacy_parity(s, "alpha beta", 1, 0);
            legacy_parity(s, "alpha beta", 0, 0);
            legacy_parity(s, "中 國", 1, 0);
            holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_SCAN);
            n = holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
            idx_check("store backends: forced scan after corruption is degraded with hits",
                      n == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED);
            holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_LEGACY);
            n = holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
            idx_check("store backends: forced legacy is OK after new-index corruption",
                      n == 1 && hits[0] == 0 && q == HOLO_QUERY_OK);
            holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_V1);
            n = holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
            idx_check("store backends: forced v1 does not silently use legacy; scan degraded",
                      n == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED &&
                          strstr(holo_store_last_query_reason(s), "new index") != NULL);
            holo_store_free(s);
        }
    }
    /* new index only (no legacy): corruption => scan, degraded, never OK-empty */
    idx_check("store backends: new-only fixture builds",
              tiny_build(&t, root, "newonly", 0, 1, 0) == 0);
    {
        size_t plen = 0;
        unsigned char *data = idx_read_bytes(t.vol, &plen);
        size_t postings_off = data == NULL ? 0 : (size_t)hidx_get_u64(data + 0x58);
        free(data);
        uint64_t alpha_slice = page_entry_field(t.vol, 0, 5);
        tamper_flip(t.vol, postings_off + (size_t)alpha_slice, 0x01);
        HoloStore *s = holo_store_open(t.store, error, sizeof(error));
        size_t hits[8], offs[8];
        HoloQueryStatus q = HOLO_QUERY_OK;
        size_t n = s == NULL ? 99 : holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
        idx_check("store backends: new-only corruption -> scan answers correctly, degraded",
                  s != NULL && n == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED &&
                      strstr(holo_store_last_query_reason(s), "new index read failed") != NULL);
        if (s != NULL) {
            idx_check("store backends: state reported corrupt/stale, not usable",
                      strcmp(holo_store_index_v1_state_name(s), "corrupt") == 0 &&
                          holo_store_text_index_state(s) == HOLO_TEXT_INDEX_STALE &&
                          holo_store_has_text_index(s) == 0);
            q = HOLO_QUERY_OK;
            n = (size_t)holo_store_match_ex(s, "zzz", hits, offs, 8, &q);
            idx_check("store backends: zero hits after corruption is DEGRADED, not a successful empty answer",
                      n == 0 && q == HOLO_QUERY_DEGRADED);
            holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_LEGACY);
            q = HOLO_QUERY_OK;
            n = holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
            idx_check("store backends: forced legacy without a legacy index -> scan degraded",
                      n == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED);
            holo_store_set_text_backend(s, HOLO_TEXT_BACKEND_V1);
            q = HOLO_QUERY_OK;
            n = holo_store_match_ex(s, "alpha", hits, offs, 8, &q);
            idx_check("store backends: forced v1 after corruption -> scan degraded",
                      n == 1 && hits[0] == 0 && q == HOLO_QUERY_DEGRADED);
            holo_store_free(s);
        }
    }
}

int main(void) {
    char root[600];
    idx_temp_root(root, sizeof(root), "reader");
    test_valid(root);
    test_volume_locations(root);
    test_posting_tamper(root);
    test_source_states(root);
    test_manifest_mismatch(root);
    test_coverage(root);
    test_volume_names(root);
    test_store_backends(root);
    idx_cleanup(root);
    printf("index reader tests: %s (%d failure%s)\n",
           idx_failures == 0 ? "ok" : "FAILED", idx_failures,
           idx_failures == 1 ? "" : "s");
    return idx_failures == 0 ? 0 : 1;
}
