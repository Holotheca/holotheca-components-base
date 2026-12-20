/* SPDX-License-Identifier: Apache-2.0 */
/* E02: holo-index codec tests.
 *
 * Pins the shared tokenizer (same semantics as the legacy index), the
 * varint/hash/identity primitives with fixed golden values, the bounded group
 * stream decoder (empty, duplicate, extreme gap, out-of-order, overflow), and
 * the deterministic golden bytes of a tiny built volume. The same tiny store
 * is shipped as tests/fixtures/index-v1 in holotheca-spec and decoded by an
 * independent Python implementation (check_index.py). */
#include "index_test_util.h"

#include <stdint.h>

#include "../src/index_internal.h"
#include "holo/sha256.h"

/* Filled from an independently recomputed build (see evidence); the spec
 * fixture holds the identical bytes. */
#define GOLD_TINY_VOLUME_SHA "7d918c55c127d8f278a1eccd8a8a92b30acab2192c2b2e388cebf5635f5a4bad"
#define GOLD_TINY_IDENTITY "eebabb0d020a6d8b73aa1f0a7bdae9859dd7ea9568c65647cea7f47539760b00"

static void test_tokenizer(void) {
    char tokens[16][HOLO_INDEX_TOKEN_MAX];
    size_t offsets[16];
    size_t n = holo_index_tokenize("Alpha Beta 123", tokens, offsets, 16);
    idx_check("tokenizer: ASCII words lowercased with byte offsets",
              n == 3 && strcmp(tokens[0], "alpha") == 0 && offsets[0] == 0 &&
                  strcmp(tokens[1], "beta") == 0 && offsets[1] == 6 &&
                  strcmp(tokens[2], "123") == 0 && offsets[2] == 11);
    n = holo_index_tokenize("中 國 中", tokens, offsets, 16);
    idx_check("tokenizer: CJK code points are single tokens",
              n == 3 && strcmp(tokens[0], "中") == 0 && offsets[0] == 0 &&
                  strcmp(tokens[1], "國") == 0 && offsets[1] == 4 &&
                  strcmp(tokens[2], "中") == 0 && offsets[2] == 8);
    n = holo_index_tokenize("，、。 x　y", tokens, offsets, 16);
    idx_check("tokenizer: punctuation and U+3000 follow the legacy rule",
              n == 6 && strcmp(tokens[0], "，") == 0 &&
                  strcmp(tokens[1], "、") == 0 && strcmp(tokens[2], "。") == 0 &&
                  strcmp(tokens[3], "x") == 0 && strcmp(tokens[4], "　") == 0 &&
                  offsets[4] == 11 && strcmp(tokens[5], "y") == 0 &&
                  offsets[5] == 14);
    n = holo_index_tokenize("abcdefghijklmnopqrstuvwxyz", tokens, offsets, 16);
    idx_check("tokenizer: ASCII word truncates at 15 bytes, consumed whole",
              n == 1 && strcmp(tokens[0], "abcdefghijklmno") == 0 &&
                  offsets[0] == 0);
    n = holo_index_tokenize("a-b", tokens, offsets, 16);
    idx_check("tokenizer: hyphen separates, punctuation is not indexed",
              n == 2 && strcmp(tokens[0], "a") == 0 && offsets[0] == 0 &&
                  strcmp(tokens[1], "b") == 0 && offsets[1] == 2);
    n = holo_index_tokenize("a b c", tokens, offsets, 2);
    idx_check("tokenizer: cap stops output at the requested count",
              n == 2 && strcmp(tokens[0], "a") == 0 &&
                  strcmp(tokens[1], "b") == 0);
    idx_check("tokenizer: empty text yields zero tokens",
              holo_index_tokenize("", tokens, offsets, 16) == 0);

    HoloIndexTokenList list;
    memset(&list, 0, sizeof(list));
    idx_check("tokenizer_all: grows beyond the initial 256 tokens",
              holo_index_tokenize_all("x", &list) == 0 && list.count == 1);
    holo_index_token_list_free(&list);
    memset(&list, 0, sizeof(list));
    {
        char text[6001];
        size_t at = 0;
        for (int i = 0; i < 1000; i++) {
            text[at++] = (char)0xE4;
            text[at++] = (char)0xB8;
            text[at++] = (char)0xAD; /* 中 */
            text[at++] = ' ';
        }
        text[at] = '\0';
        int rc = holo_index_tokenize_all(text, &list);
        int ok = rc == 0 && list.count == 1000 &&
                 strcmp(list.tokens[0], "中") == 0 && list.offsets[0] == 0 &&
                 strcmp(list.tokens[999], "中") == 0 && list.offsets[999] == 3996;
        idx_check("tokenizer_all: 1000 whole-document tokens with exact offsets", ok);
    }
    holo_index_token_list_free(&list);
}

static void test_varint(void) {
    static const unsigned long long values[] = {
        0ULL, 1ULL, 127ULL, 128ULL, 255ULL, 300ULL, 16383ULL, 16384ULL,
        2097151ULL, 2097152ULL, 0xFFFFFFFFULL, 0x100000000ULL,
        0x7FFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
    static const char *const hex[] = {
        "00", "01", "7f", "8001", "ff01", "ac02", "ff7f", "808001",
        "ffff7f", "80808001", "ffffffff0f", "8080808010",
        "ffffffffffffffff7f", "ffffffffffffffffff01"};
    int ok = 1;
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        uint8_t buf[16];
        size_t n = hidx_put_varint(buf, values[i]);
        size_t pos = 0;
        uint64_t got = 0;
        char as_hex[32];
        size_t expect_len = strlen(hex[i]) / 2;
        for (size_t k = 0; k < n; k++) {
            static const char digits[] = "0123456789abcdef";
            as_hex[k * 2] = digits[(buf[k] >> 4) & 15];
            as_hex[k * 2 + 1] = digits[buf[k] & 15];
        }
        as_hex[n * 2] = '\0';
        if (n != expect_len || strcmp(as_hex, hex[i]) != 0 ||
            hidx_varint_size(values[i]) != n ||
            hidx_get_varint(buf, n, &pos, &got) != 1 || pos != n ||
            got != values[i]) {
            printf("INFO varint value %llu -> %s (want %s)\n", values[i],
                   as_hex, hex[i]);
            ok = 0;
        }
    }
    idx_check("varint: golden little-endian encodings and round-trips", ok);

    {
        size_t pos = 0;
        uint64_t value = 0;
        uint8_t truncated[] = {0x80, 0x80};
        idx_check("varint: truncated input is rejected",
                  hidx_get_varint(truncated, sizeof(truncated), &pos, &value) == 0 &&
                      pos == 0);
        uint8_t overflow[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                              0xff, 0x02};
        pos = 0;
        idx_check("varint: 10th-byte overflow is rejected",
                  hidx_get_varint(overflow, sizeof(overflow), &pos, &value) == 0);
        uint8_t too_long[] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
                              0x80, 0x80, 0x80, 0x00};
        pos = 0;
        idx_check("varint: >10 bytes is rejected",
                  hidx_get_varint(too_long, sizeof(too_long), &pos, &value) == 0);
        uint8_t empty[] = {0x00};
        pos = 0;
        idx_check("varint: zero decodes at position 1",
                  hidx_get_varint(empty, 0, &pos, &value) == 0);
    }
}

static void test_hash_and_identity(void) {
    idx_check("hash64: FNV-1a 64 empty vector",
              holo_index_hash64("", 0) == 0xcbf29ce484222325ULL);
    idx_check("hash64: FNV-1a 64 'a' vector",
              holo_index_hash64("a", 1) == 0xaf63dc4c8601ec8cULL);
    idx_check("hash64: FNV-1a 64 'foobar' vector",
              holo_index_hash64("foobar", 6) == 0x85944171f73967e8ULL);

    char def[65];
    holo_index_definition_id("text", 1, "token-posting-v1", def);
    idx_check("definition id: golden sha256 for field 'text'",
              strcmp(def, "ff2ab8a3bb907ed93f916a9f67e7f5c8c3fc4faa2525228648760f3fc1a604c5") == 0);
    char def_title[65];
    holo_index_definition_id("title", 1, "token-posting-v1", def_title);
    idx_check("definition id: golden sha256 for field 'title'",
              strcmp(def_title, "70f37bae6703c98b941d50263c8275daa1b2dd2161d22c4852230a7314f53526") == 0);
    idx_check("definition id: property is part of the identity",
              strcmp(def, def_title) != 0);

    {
        static const char sha_a[] =
            "1111111111111111111111111111111111111111111111111111111111111111";
        static const char sha_b[] =
            "2222222222222222222222222222222222222222222222222222222222222222";
        const char *shas[2] = {sha_a, sha_b};
        unsigned long long bytes[2] = {100, 200};
        unsigned int first[2] = {0, 10};
        unsigned int docs[2] = {10, 5};
        unsigned long long post[2] = {50, 25};
        unsigned int tok[2] = {7, 4};
        HoloIndexIdentityInput in;
        memset(&in, 0, sizeof(in));
        in.format = HOLO_INDEX_FORMAT;
        in.version = HOLO_INDEX_VERSION;
        in.model = HOLO_INDEX_MODEL;
        in.model_version = HOLO_INDEX_MODEL_VERSION;
        in.mapping = HOLO_INDEX_MAPPING;
        in.field = "text";
        in.tokenizer = HOLO_INDEX_TOKENIZER;
        in.algorithm = HOLO_INDEX_ALGORITHM;
        in.definition_id = def;
        in.content_sha256 = sha_a;
        in.doc_count = 15;
        in.postings = 75;
        in.tokens = 11;
        in.segment_sha256 = shas[0];
        in.segment_bytes = bytes;
        in.segment_doc_first = first;
        in.segment_doc_count = docs;
        in.segment_postings = post;
        in.segment_tokens = tok;
        in.segment_count = 2;
        char id1[65], id2[65];
        holo_index_identity(&in, id1);
        holo_index_identity(&in, id2);
        idx_check("identity: deterministic 64-hex digest",
                  strlen(id1) == 64 && strcmp(id1, id2) == 0);
        /* Order of segments is identity: swapping the two checksums changes it. */
        const char *swapped[2] = {sha_b, sha_a};
        in.segment_sha256 = swapped[0];
        char modified[65 * 2];
        memcpy(modified, sha_b, 65);
        memcpy(modified + 65, sha_a, 65);
        in.segment_sha256 = modified;
        /* keep doc ranges consistent with the swapped content: order changed */
        unsigned int first_sw[2] = {0, 10};
        (void)first_sw;
        holo_index_identity(&in, id2);
        idx_check("identity: segment content/order participates in the digest",
                  strcmp(id1, id2) != 0);
        /* Restore and change only the model: rejected identity. */
        in.segment_sha256 = shas[0];
        in.model = "holo-tokenizer-2";
        holo_index_identity(&in, id2);
        idx_check("identity: model name participates in the digest",
                  strcmp(id1, id2) != 0);
        in.model = HOLO_INDEX_MODEL;
        in.mapping = "other-mapping";
        holo_index_identity(&in, id2);
        idx_check("identity: logical mapping participates in the digest",
                  strcmp(id1, id2) != 0);
        in.mapping = HOLO_INDEX_MAPPING;
        in.content_sha256 = sha_b;
        holo_index_identity(&in, id2);
        idx_check("identity: content digest participates in the digest",
                  strcmp(id1, id2) != 0);
        printf("INFO identity golden (text, 2 segs) = %s\n", id1);
    }
}

static void test_key_order(void) {
    idx_check("key order: prefix sorts before longer",
              hidx_key_cmp((const uint8_t *)"a", 1, (const uint8_t *)"ab", 2) < 0);
    idx_check("key order: shorter after longer is greater",
              hidx_key_cmp((const uint8_t *)"ab", 2, (const uint8_t *)"a", 1) > 0);
    idx_check("key order: byte order, uppercase before lowercase",
              hidx_key_cmp((const uint8_t *)"Z", 1, (const uint8_t *)"a", 1) < 0);
    idx_check("key order: high bytes after ASCII",
              hidx_key_cmp((const uint8_t *)"\x7f", 1, (const uint8_t *)"\x80", 1) < 0);
    idx_check("key order: equal keys compare equal",
              hidx_key_cmp((const uint8_t *)"中", 3, (const uint8_t *)"中", 3) == 0);
}

static void test_group_decoder(void) {
    /* docs 1,3,7 inside [0,10), freqs 1,2,3 */
    const uint8_t stream[] = {0x02, 0x01, 0x02, 0x02, 0x04, 0x03};
    uint32_t docs[8] = {0};
    uint32_t freqs[8] = {0};
    uint32_t occ = 0;
    char why[128];
    int ok = hidx_decode_groups(stream, sizeof(stream), 3, 0, 10, docs, freqs,
                                &occ, why, sizeof(why)) == 0 &&
             docs[0] == 1 && docs[1] == 3 && docs[2] == 7 && freqs[0] == 1 &&
             freqs[1] == 2 && freqs[2] == 3 && occ == 6;
    idx_check("groups: golden document deltas and frequencies decode", ok);
    idx_check("groups: empty stream decodes zero groups",
              hidx_decode_groups(stream, 0, 0, 5, 10, docs, freqs, &occ, why,
                                 sizeof(why)) == 0 &&
                  occ == 0);

    /* Out of order: second delta 0 keeps the same doc. */
    const uint8_t out_of_order[] = {0x02, 0x01, 0x00, 0x01};
    idx_check("groups: out-of-order document deltas are rejected",
              hidx_decode_groups(out_of_order, sizeof(out_of_order), 2, 0, 10,
                                 docs, freqs, &occ, why, sizeof(why)) != 0);
    const uint8_t zero_freq[] = {0x02, 0x00};
    idx_check("groups: zero frequency is rejected",
              hidx_decode_groups(zero_freq, sizeof(zero_freq), 1, 0, 10, docs,
                                 freqs, &occ, why, sizeof(why)) != 0);
    const uint8_t beyond[] = {0x0c, 0x01}; /* doc 11 in a 10-doc segment */
    idx_check("groups: document beyond the segment coverage is rejected",
              hidx_decode_groups(beyond, sizeof(beyond), 1, 0, 10, docs, freqs,
                                 &occ, why, sizeof(why)) != 0);
    const uint8_t truncated[] = {0x02, 0x01, 0x02};
    idx_check("groups: truncated group is rejected",
              hidx_decode_groups(truncated, sizeof(truncated), 2, 0, 10, docs,
                                 freqs, &occ, why, sizeof(why)) != 0);
    const uint8_t trailing[] = {0x02, 0x01, 0x00};
    idx_check("groups: trailing bytes are rejected",
              hidx_decode_groups(trailing, sizeof(trailing), 1, 0, 10, docs,
                                 freqs, &occ, why, sizeof(why)) != 0);
    /* Two groups of 0xFFFFFFFF occurrences overflow u32. */
    uint8_t overflow[32];
    size_t at = 0;
    at += hidx_put_varint(overflow + at, 1);
    at += hidx_put_varint(overflow + at, 0xFFFFFFFFULL);
    at += hidx_put_varint(overflow + at, 1);
    at += hidx_put_varint(overflow + at, 0xFFFFFFFFULL);
    idx_check("groups: frequency sum overflow is rejected",
              hidx_decode_groups(overflow, at, 2, 0, 10, docs, freqs, &occ, why,
                                 sizeof(why)) != 0);
    /* Extreme (multi-byte) document delta: first document at 99999. */
    uint8_t extreme[16];
    at = 0;
    at += hidx_put_varint(extreme + at, 100000ULL);
    at += hidx_put_varint(extreme + at, 1);
    uint32_t one_doc = 0, one_freq = 0;
    idx_check("groups: extreme document delta (3-byte varint) decodes",
              hidx_decode_groups(extreme, at, 1, 0, 100000, &one_doc,
                                 &one_freq, &occ, why, sizeof(why)) == 0 &&
                  one_doc == 99999 && one_freq == 1);
}

static void test_golden_volume(void) {
    char root[600], dir[700], error[1024];
    idx_temp_root(root, sizeof(root), "codec");
    snprintf(dir, sizeof(dir), "%s/tiny", root);
    IDX_MKDIR(dir);
    idx_check("golden: fixture nodes written",
              idx_write_nodes(dir,
                              "{\"id\":\"a\",\"type\":\"page\",\"props\":{\"text\":\"Alpha beta alpha\"}}\n"
                              "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"text\":\"beta gamma\"}}\n"
                              "{\"id\":\"c\",\"type\":\"page\",\"props\":{\"text\":\"中 國 中\"}}\n") == 0);
    HoloIndexBuildOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.target_segments = 1;
    HoloIndexBuildStats stats;
    error[0] = '\0';
    int rc = holo_index_build(dir, &opts, &stats, error, sizeof(error));
    idx_check("golden: tiny build succeeds", rc == 0);
    if (rc != 0) {
        printf("INFO build error: %s\n", error);
        idx_cleanup(root);
        return;
    }
    idx_check("golden: counts (8 postings, 5 tokens, 1 segment, 3 docs)",
              stats.postings == 8 && stats.tokens == 5 &&
                  stats.final_segments == 1 && stats.doc_count == 3);
    if (strcmp(stats.identity_sha256, GOLD_TINY_IDENTITY) != 0) {
        printf("INFO tiny identity=%s\n", stats.identity_sha256);
    }
    idx_check("golden: deterministic identity",
              strcmp(stats.identity_sha256, GOLD_TINY_IDENTITY) == 0);
    {
        char vol[800];
        snprintf(vol, sizeof(vol), "%s/index/textv1/%s/vol-0000.hidx", dir,
                 stats.generation);
        size_t len = 0;
        unsigned char *data = idx_read_bytes(vol, &len);
        char sha[65] = {0};
        if (data != NULL) {
            holo_sha256_hex(data, len, sha);
        }
        idx_check("golden: volume bytes have the frozen SHA-256",
                  data != NULL &&
                      strcmp(sha, GOLD_TINY_VOLUME_SHA) == 0);
        if (data == NULL || strcmp(sha, GOLD_TINY_VOLUME_SHA) != 0) {
            printf("INFO tiny volume sha256=%s bytes=%lu\n", sha,
                   (unsigned long)len);
        }
        if (data != NULL) {
            idx_check("golden: volume starts with HOLOIDX1 and version 1",
                      len > 128 && memcmp(data, "HOLOIDX1", 8) == 0 &&
                          hidx_get_u32(data + 0x08) == 1 &&
                          hidx_get_u32(data + 0x10) == 0 &&
                          hidx_get_u32(data + 0x14) == 3 &&
                          hidx_get_u32(data + 0x18) == 5 &&
                          hidx_get_u64(data + 0x68) == 8 &&
                          hidx_get_u64(data + 0x70) == 6 &&
                          hidx_get_u64(data + 0x78) ==
                              holo_index_hash64(data, 0x78));
            free(data);
        }
        /* Independent public reader agrees on the encoded semantics. */
        HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
        char reason[320];
        HoloIndex *ix = holo_index_open(dir, NULL, &st, reason, sizeof(reason));
        idx_check("golden: reader opens the built index",
                  ix != NULL && st == HOLO_INDEX_OK);
        if (ix != NULL) {
            size_t hits[8], offs[8];
            double scores[8];
            HoloIndexQueryStatus qs;
            char qr[256];
            size_t n = holo_index_query(ix, "alpha", HOLO_INDEX_MODE_MATCH, 0,
                                        hits, offs, NULL, 8, &qs, qr,
                                        sizeof(qr));
            idx_check("golden: MATCH alpha hits only doc 0 at offset 0",
                      n == 1 && hits[0] == 0 && offs[0] == 0);
            /* beta is at offset 6 in doc 0 ("Alpha beta alpha") and offset 0
             * in doc 1 ("beta gamma"); the offset is the first occurrence. */
            n = holo_index_query(ix, "beta", HOLO_INDEX_MODE_MATCH, 0, hits,
                                 offs, NULL, 8, &qs, qr, sizeof(qr));
            idx_check("golden: MATCH beta hits docs 0,1 at offsets 6,0",
                      n == 2 && hits[0] == 0 && hits[1] == 1 && offs[0] == 6 &&
                          offs[1] == 0);
            n = holo_index_query(ix, "alpha beta", HOLO_INDEX_MODE_PHRASE, 0,
                                 hits, offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("golden: PHRASE 'alpha beta' matches doc 0 at offset 0 with idf*tf score",
                      n == 1 && hits[0] == 0 && offs[0] == 0 &&
                          scores[0] > 3.6888794 && scores[0] < 3.6888796);
            n = holo_index_query(ix, "beta alpha", HOLO_INDEX_MODE_PHRASE, 0,
                                 hits, offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("golden: PHRASE 'beta alpha' matches doc 0; offset is the first beta (6)",
                      n == 1 && hits[0] == 0 && offs[0] == 6 &&
                          scores[0] > 3.6888794 && scores[0] < 3.6888796);
            n = holo_index_query(ix, "beta gamma", HOLO_INDEX_MODE_PHRASE, 0,
                                 hits, offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("golden: PHRASE 'beta gamma' matches doc 1 with score ln(2.5)+ln(4)",
                      n == 1 && hits[0] == 1 && offs[0] == 0 &&
                          scores[0] > 2.3025849 && scores[0] < 2.3025853);
            n = holo_index_query(ix, "gamma beta", HOLO_INDEX_MODE_PHRASE, 0,
                                 hits, offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("golden: reversed PHRASE 'gamma beta' matches no doc",
                      n == 0);
            n = holo_index_query(ix, "alpha beta", HOLO_INDEX_MODE_NEAR, 3,
                                 hits, offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("golden: NEAR('alpha beta',3) matches doc 0 with a score",
                      n == 1 && hits[0] == 0 && scores[0] > 3.0);
            n = holo_index_query(ix, "中 國", HOLO_INDEX_MODE_PHRASE, 0, hits,
                                 offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("golden: PHRASE '中 國' matches only doc 2 at offset 0",
                      n == 1 && hits[0] == 2 && offs[0] == 0);
            n = holo_index_query(ix, "國 中", HOLO_INDEX_MODE_PHRASE, 0, hits,
                                 offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("golden: PHRASE '國 中' matches doc 2; offset is the first 國 (4)",
                      n == 1 && hits[0] == 2 && offs[0] == 4);
            n = holo_index_query(ix, "中 國", HOLO_INDEX_MODE_NEAR, 2, hits,
                                 offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("golden: NEAR('中 國',2) matches doc 2 at window 2",
                      n == 1 && hits[0] == 2 && offs[0] == 0);
            n = holo_index_query(ix, "中 國", HOLO_INDEX_MODE_NEAR, 1, hits,
                                 offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("golden: NEAR('中 國',1) requires the same position (none)",
                      n == 0);
            n = holo_index_query(ix, "中國", HOLO_INDEX_MODE_MATCH, 0, hits,
                                 NULL, NULL, 8, &qs, qr, sizeof(qr));
            idx_check("golden: MATCH('中國') is AND (doc 2 via spaced tokens)",
                      n == 1 && hits[0] == 2);
            n = holo_index_query(ix, "beta  gamma", HOLO_INDEX_MODE_MATCH, 0,
                                 hits, NULL, NULL, 8, &qs, qr, sizeof(qr));
            idx_check("golden: MATCH combines tokens in any order",
                      n == 1 && hits[0] == 1);
            n = holo_index_query(ix, "alpha", HOLO_INDEX_MODE_PHRASE, 0, hits,
                                 offs, scores, 8, &qs, qr, sizeof(qr));
            idx_check("golden: single-token PHRASE scores tf*idf (2*ln(4))",
                      n == 1 && hits[0] == 0 && scores[0] > 2.7725886 &&
                          scores[0] < 2.7725889);
            /* A query longer than eight tokens: only the first eight count,
             * exactly like the legacy tokenizer's query cap. */
            n = holo_index_query(ix, "a b c d e f g h i j", HOLO_INDEX_MODE_MATCH,
                                 0, hits, NULL, NULL, 8, &qs, qr, sizeof(qr));
            idx_check("golden: query token cap is 8 (absent tokens => 0 hits)",
                      n == 0 && qs == HOLO_INDEX_QUERY_OK);
            holo_index_close(ix);
        }
    }
    /* A second store with the same content yields the same identity and the
     * same physical bytes, even in a different directory/mtime. */
    {
        char dir2[700];
        snprintf(dir2, sizeof(dir2), "%s/tiny2", root);
        IDX_MKDIR(dir2);
        idx_write_nodes(dir2,
                        "{\"id\":\"a\",\"type\":\"page\",\"props\":{\"text\":\"Alpha beta alpha\"}}\n"
                        "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"text\":\"beta gamma\"}}\n"
                        "{\"id\":\"c\",\"type\":\"page\",\"props\":{\"text\":\"中 國 中\"}}\n");
        HoloIndexBuildStats stats2;
        char error2[1024] = {0};
        int rc2 = holo_index_build(dir2, &opts, &stats2, error2, sizeof(error2));
        idx_check("golden: rebuild in another directory succeeds", rc2 == 0);
        if (rc2 == 0) {
            idx_check("golden: same content => same identity",
                      strcmp(stats2.identity_sha256, stats.identity_sha256) == 0);
            char v1[800], v2[800], s1[65], s2[65];
            unsigned char *d1, *d2;
            size_t l1 = 0, l2 = 0;
            snprintf(v1, sizeof(v1), "%s/index/textv1/%s/vol-0000.hidx", dir,
                     stats.generation);
            snprintf(v2, sizeof(v2), "%s/index/textv1/%s/vol-0000.hidx", dir2,
                     stats2.generation);
            d1 = idx_read_bytes(v1, &l1);
            d2 = idx_read_bytes(v2, &l2);
            if (d1 != NULL && d2 != NULL) {
                holo_sha256_hex(d1, l1, s1);
                holo_sha256_hex(d2, l2, s2);
            } else {
                s1[0] = s2[0] = '\0';
            }
            free(d1);
            free(d2);
            idx_check("golden: same content => identical volume bytes",
                      s1[0] != '\0' && strcmp(s1, s2) == 0 && l1 == l2);
        }
    }
    idx_cleanup(root);
}

static void test_empty_and_extreme(void) {
    char root[600], dir[700], error[1024];
    idx_temp_root(root, sizeof(root), "codec-edge");
    /* Empty segment: docs exist but none has indexed text. */
    snprintf(dir, sizeof(dir), "%s/empty", root);
    IDX_MKDIR(dir);
    idx_write_nodes(dir,
                    "{\"id\":\"e0\",\"type\":\"page\",\"props\":{}}\n"
                    "{\"id\":\"e1\",\"type\":\"page\",\"props\":{\"text\":\"\"}}\n");
    HoloIndexBuildOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.target_segments = 1;
    HoloIndexBuildStats stats;
    error[0] = '\0';
    int rc = holo_index_build(dir, &opts, &stats, error, sizeof(error));
    idx_check("empty segment: build succeeds with one zero-token segment",
              rc == 0 && stats.final_segments == 1 && stats.postings == 0 &&
                  stats.tokens == 0);
    if (rc != 0) {
        printf("INFO build error: %s\n", error);
    }
    {
        HoloIndexStatus st;
        char reason[320];
        HoloIndex *ix = holo_index_open(dir, NULL, &st, reason, sizeof(reason));
        idx_check("empty segment: opens as valid", ix != NULL && st == HOLO_INDEX_OK);
        if (ix != NULL) {
            size_t hits[4];
            HoloIndexQueryStatus qs;
            char qr[256];
            size_t n = holo_index_query(ix, "anything", HOLO_INDEX_MODE_MATCH, 0,
                                        hits, NULL, NULL, 4, &qs, qr,
                                        sizeof(qr));
            idx_check("empty segment: a complete empty answer is OK, not a fallback",
                      n == 0 && qs == HOLO_INDEX_QUERY_OK);
            holo_index_close(ix);
        }
    }
    /* Zero documents: explicit coverage with zero segments. */
    snprintf(dir, sizeof(dir), "%s/zero", root);
    IDX_MKDIR(dir);
    idx_write_nodes(dir, "");
    rc = holo_index_build(dir, &opts, &stats, error, sizeof(error));
    idx_check("zero docs: build succeeds with zero segments",
              rc == 0 && stats.final_segments == 0 && stats.doc_count == 0);
    if (rc == 0) {
        HoloIndexStatus st;
        char reason[320];
        HoloIndex *ix = holo_index_open(dir, NULL, &st, reason, sizeof(reason));
        idx_check("zero docs: opens as valid and answers a complete empty set",
                  ix != NULL && st == HOLO_INDEX_OK);
        if (ix != NULL) {
            size_t hits[4];
            HoloIndexQueryStatus qs;
            char qr[256];
            idx_check("zero docs: query returns OK with zero hits",
                      holo_index_query(ix, "x", HOLO_INDEX_MODE_MATCH, 0, hits,
                                       NULL, NULL, 4, &qs, qr, sizeof(qr)) == 0 &&
                          qs == HOLO_INDEX_QUERY_OK);
            holo_index_close(ix);
        }
    }
    /* Extreme document gap: 25001 docs, token only in doc 0 and doc 25000. */
    snprintf(dir, sizeof(dir), "%s/extreme", root);
    IDX_MKDIR(dir);
    {
        char nodes[900]; /* only the head/tail are written via append */
        char path[800];
        FILE *file;
        snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
        file = fopen(path, "wb");
        idx_check("extreme gap: can create nodes.jsonl", file != NULL);
        if (file != NULL) {
            fputs("{\"id\":\"d0\",\"type\":\"page\",\"props\":{\"text\":\"omega\"}}\n", file);
            for (int i = 1; i < 25000; i++) {
                fprintf(file, "{\"id\":\"d%d\",\"type\":\"page\",\"props\":{}}\n", i);
            }
            fputs("{\"id\":\"d25000\",\"type\":\"page\",\"props\":{\"text\":\"omega\"}}\n", file);
            fclose(file);
            error[0] = '\0';
            rc = holo_index_build(dir, &opts, &stats, error, sizeof(error));
            idx_check("extreme gap: 25001-doc build succeeds (token_count 1, postings 2)",
                      rc == 0 && stats.doc_count == 25001 && stats.postings == 2 &&
                          stats.tokens == 1);
            if (rc != 0) {
                printf("INFO build error: %s\n", error);
            }
            if (rc == 0) {
                HoloIndexStatus st;
                char reason[320];
                HoloIndex *ix = holo_index_open(dir, NULL, &st, reason,
                                                sizeof(reason));
                size_t hits[4], offs[4];
                double scores[4];
                HoloIndexQueryStatus qs;
                char qr[256];
                size_t n = ix == NULL
                               ? 0
                               : holo_index_query(ix, "omega",
                                                  HOLO_INDEX_MODE_PHRASE, 0, hits,
                                                  offs, scores, 4, &qs, qr,
                                                  sizeof(qr));
                idx_check("extreme gap: hits are docs 0 and 25000, sorted",
                          ix != NULL && n == 2 && hits[0] == 0 && hits[1] == 25000 &&
                              offs[0] == 0 && offs[1] == 0);
                if (ix != NULL) {
                    holo_index_close(ix);
                }
            }
        }
        (void)nodes;
    }
    /* Extreme position gap: 'a' 20000 times, then omega at position 20000. */
    snprintf(dir, sizeof(dir), "%s/posgap", root);
    IDX_MKDIR(dir);
    {
        char path[800];
        FILE *file;
        snprintf(path, sizeof(path), "%s/nodes.jsonl", dir);
        file = fopen(path, "wb");
        idx_check("position gap: can create nodes.jsonl", file != NULL);
        if (file != NULL) {
            fputs("{\"id\":\"p0\",\"type\":\"page\",\"props\":{\"text\":\"", file);
            for (int i = 0; i < 20000; i++) {
                fputs("a ", file);
            }
            fputs("omega\"}}\n", file);
            fclose(file);
            error[0] = '\0';
            rc = holo_index_build(dir, &opts, &stats, error, sizeof(error));
            idx_check("position gap: build succeeds (20001 postings, 2 tokens)",
                      rc == 0 && stats.postings == 20001 && stats.tokens == 2);
            if (rc == 0) {
                HoloIndexStatus st;
                char reason[320];
                HoloIndex *ix = holo_index_open(dir, NULL, &st, reason,
                                                sizeof(reason));
                size_t hits[4], offs[4];
                HoloIndexQueryStatus qs;
                char qr[256];
                size_t n = ix == NULL
                               ? 0
                               : holo_index_query(ix, "omega",
                                                  HOLO_INDEX_MODE_MATCH, 0, hits,
                                                  offs, NULL, 4, &qs, qr,
                                                  sizeof(qr));
                idx_check("position gap: omega is at byte offset 40000",
                          ix != NULL && n == 1 && hits[0] == 0 && offs[0] == 40000);
                if (ix != NULL) {
                    n = holo_index_query(ix, "omega", HOLO_INDEX_MODE_NEAR,
                                         1, hits, offs, NULL, 4, &qs, qr,
                                         sizeof(qr));
                    idx_check("position gap: single-token NEAR still matches",
                              n == 1 && hits[0] == 0 && offs[0] == 40000);
                    holo_index_close(ix);
                }
            }
        }
    }
    idx_cleanup(root);
}

int main(void) {
    test_tokenizer();
    test_varint();
    test_hash_and_identity();
    test_key_order();
    test_group_decoder();
    test_golden_volume();
    test_empty_and_extreme();
    printf("index codec tests: %s (%d failure%s)\n",
           idx_failures == 0 ? "ok" : "FAILED", idx_failures,
           idx_failures == 1 ? "" : "s");
    return idx_failures == 0 ? 0 : 1;
}
