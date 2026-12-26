/* SPDX-License-Identifier: Apache-2.0 */
/* T03 test-only host + fixture data source (never linked into the production
 * CLI/components library): loads holo.tokens.v1 JSON fixtures, validates them
 * through hq_tokens_validate, installs a query-side HqTokenProvider and runs a
 * SQL statement with the injected word-level tokens.
 *
 * Build: zig build t03-host   (test-only artifact under .zig-cache / zig-out)
 * Usage:
 *   t03-token-host --validate <fixture.json>
 *   t03-token-host --bundle <b> --sql <SQL> --tokens <doc.json>...
 *                  --query-tokens <q.json>... --mode word|char [--evidence]
 */
#include "../src/query_internal.h"
#include "holo/json.h"
#include "holo/sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct TokenFixtureEntry {
    int role;
    unsigned char *original;
    size_t original_len;
    unsigned char *analysis;
    size_t analysis_len;
    HqRetrievalTokenInput *view;
    size_t view_count;
} TokenFixtureEntry;

typedef struct FixtureProvider {
    TokenFixtureEntry *entries;
    size_t count, cap;
    char *config_id;
    char *config_digest;
} FixtureProvider;

static char *read_file(const char *path, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (buf == NULL) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[got] = 0;
    *len_out = got;
    return buf;
}

static char *dup_cstr(const char *s) {
    size_t n = strlen(s);
    char *copy = (char *)malloc(n + 1);
    if (copy != NULL) memcpy(copy, s, n + 1);
    return copy;
}

static int json_str(const HoloJsonValue *obj, const char *key, const char **s, size_t *len) {
    const HoloJsonValue *v = holo_json_get(obj, key);
    if (v == NULL || holo_json_type(v) != HOLO_JSON_STRING) return -1;
    *s = holo_json_get_string(v, len);
    return *s == NULL ? -1 : 0;
}

static int json_int(const HoloJsonValue *obj, const char *key, long long *out) {
    const HoloJsonValue *v = holo_json_get(obj, key);
    if (v == NULL) return -1;
    return holo_json_get_integer(v, out) == 1 ? 0 : -1;
}

static int cat_from_name(const char *s, size_t len, HqTokenCategory *out) {
    static const char *names[] = {"", "word", "number", "mixed", "whitespace", "punct", "symbol", "emoji", "other"};
    for (int i = 1; i <= 8; i++) {
        if (strlen(names[i]) == len && memcmp(names[i], s, len) == 0) { *out = (HqTokenCategory)i; return 0; }
    }
    return -1;
}

/* Load and validate one fixture, appending its retrieval view to prov. */
static int load_fixture(const char *path, int role, FixtureProvider *prov,
                        char *error, size_t error_len) {
    size_t flen = 0;
    char *bytes = read_file(path, &flen);
    if (bytes == NULL) { snprintf(error, error_len, "cannot read fixture %s", path); return -1; }
    char jerr[256];
    HoloJson *doc = holo_json_parse(bytes, flen, jerr, sizeof(jerr));
    free(bytes);
    if (doc == NULL) { snprintf(error, error_len, "fixture JSON parse error: %s", jerr); return -1; }
    int rc = -1;
    HqTokenSegmentInput *segments = NULL;
    HqTokenInput *tokens = NULL;
    unsigned char *orig = NULL, *anal = NULL;
    HqRetrievalTokenInput *view = NULL;
    size_t view_count = 0;
    const HoloJsonValue *root = holo_json_root(doc);
    const char *contract = NULL, *oid = NULL, *odig = NULL;
    size_t contract_len = 0, oid_len = 0, odig_len = 0;
    if (root == NULL || holo_json_type(root) != HOLO_JSON_OBJECT) { snprintf(error, error_len, "fixture root is not an object"); goto done; }
    if (json_str(root, "contract", &contract, &contract_len) != 0 ||
        contract_len != 14 || memcmp(contract, "holo.tokens.v1", 14) != 0) {
        snprintf(error, error_len, "fixture contract is not holo.tokens.v1"); goto done;
    }
    const char *orig_text = NULL, *anal_text = NULL, *org_sha = NULL, *ana_sha = NULL;
    size_t orig_len = 0, anal_len = 0, org_sha_len = 0, ana_sha_len = 0;
    if (json_str(root, "original_text", &orig_text, &orig_len) != 0 ||
        json_str(root, "analysis_text", &anal_text, &anal_len) != 0) {
        snprintf(error, error_len, "fixture text fields are missing"); goto done;
    }
    orig = (unsigned char *)malloc(orig_len + 1);
    anal = (unsigned char *)malloc(anal_len + 1);
    if (orig == NULL || anal == NULL) { snprintf(error, error_len, "out of memory copying fixture texts"); goto done; }
    memcpy(orig, orig_text, orig_len); orig[orig_len] = 0;
    memcpy(anal, anal_text, anal_len); anal[anal_len] = 0;
    char hex[65];
    if (json_str(root, "original_sha256", &org_sha, &org_sha_len) != 0 || org_sha_len != 64) {
        snprintf(error, error_len, "original_sha256 missing"); goto done;
    }
    holo_sha256_hex(orig, orig_len, hex);
    if (memcmp(hex, org_sha, 64) != 0) { snprintf(error, error_len, "original_sha256 mismatch"); goto done; }
    if (json_str(root, "analysis_text_sha256", &ana_sha, &ana_sha_len) != 0 || ana_sha_len != 64) {
        snprintf(error, error_len, "analysis_text_sha256 missing"); goto done;
    }
    holo_sha256_hex(anal, anal_len, hex);
    if (memcmp(hex, ana_sha, 64) != 0) { snprintf(error, error_len, "analysis_text_sha256 mismatch"); goto done; }
    const HoloJsonValue *cfg = holo_json_get(root, "analysis_config");
    if (cfg == NULL || holo_json_type(cfg) != HOLO_JSON_OBJECT) { snprintf(error, error_len, "analysis_config missing"); goto done; }
    if (json_str(cfg, "id", &oid, &oid_len) != 0 || json_str(cfg, "digest", &odig, &odig_len) != 0) {
        snprintf(error, error_len, "analysis_config id/digest missing"); goto done;
    }
    const HoloJsonValue *cfg_obj = holo_json_get(cfg, "object");
    if (cfg_obj == NULL || holo_json_type(cfg_obj) != HOLO_JSON_OBJECT) { snprintf(error, error_len, "analysis_config object missing"); goto done; }
    size_t canon_len = 0;
    char *canon = holo_json_stringify(cfg_obj, &canon_len);
    if (canon == NULL) { snprintf(error, error_len, "out of memory canonicalizing analysis config"); goto done; }
    holo_sha256_hex(canon, canon_len, hex);
    free(canon);
    char want_digest[72];
    snprintf(want_digest, sizeof(want_digest), "sha256:%s", hex);
    if (odig_len != strlen(want_digest) || memcmp(odig, want_digest, odig_len) != 0) {
        snprintf(error, error_len, "analysis config digest mismatch"); goto done;
    }
    if (prov->count > 0) {
        if (strcmp(prov->config_id, oid) != 0 || strcmp(prov->config_digest, odig) != 0) {
            snprintf(error, error_len, "token fixture config mismatch between documents"); goto done;
        }
    }
    const HoloJsonValue *segs = holo_json_get(root, "segments");
    if (segs == NULL || holo_json_type(segs) != HOLO_JSON_ARRAY) { snprintf(error, error_len, "segments array missing"); goto done; }
    size_t seg_count = holo_json_size(segs);
    segments = (HqTokenSegmentInput *)calloc(seg_count ? seg_count : 1, sizeof(HqTokenSegmentInput));
    if (segments == NULL) { snprintf(error, error_len, "out of memory loading segments"); goto done; }
    /* First pass: count tokens. */
    size_t tok_total = 0;
    for (size_t si = 0; si < seg_count; si++) {
        const HoloJsonValue *sv = holo_json_at(segs, si);
        const HoloJsonValue *tv = sv != NULL ? holo_json_get(sv, "tokens") : NULL;
        if (tv == NULL || holo_json_type(tv) != HOLO_JSON_ARRAY) { snprintf(error, error_len, "segment tokens array missing"); goto done; }
        tok_total += holo_json_size(tv);
    }
    tokens = (HqTokenInput *)calloc(tok_total ? tok_total : 1, sizeof(HqTokenInput));
    if (tokens == NULL) { snprintf(error, error_len, "out of memory loading tokens"); goto done; }
    size_t ti = 0;
    for (size_t si = 0; si < seg_count; si++) {
        const HoloJsonValue *sv = holo_json_at(segs, si);
        long long v = 0;
        if (json_int(sv, "segment", &v) != 0) { snprintf(error, error_len, "segment number missing"); goto done; }
        segments[si].segment = (int)v;
        if (json_int(sv, "original_byte_start", &v) != 0) { snprintf(error, error_len, "segment original_byte_start missing"); goto done; }
        segments[si].original_start = (size_t)v;
        if (json_int(sv, "original_byte_end", &v) != 0) { snprintf(error, error_len, "segment original_byte_end missing"); goto done; }
        segments[si].original_end = (size_t)v;
        if (json_int(sv, "analysis_byte_start", &v) != 0) { snprintf(error, error_len, "segment analysis_byte_start missing"); goto done; }
        segments[si].analysis_start = (size_t)v;
        if (json_int(sv, "analysis_byte_end", &v) != 0) { snprintf(error, error_len, "segment analysis_byte_end missing"); goto done; }
        segments[si].analysis_end = (size_t)v;
        const HoloJsonValue *tv = holo_json_get(sv, "tokens");
        for (size_t k = 0; k < holo_json_size(tv); k++, ti++) {
            const HoloJsonValue *tok = holo_json_at(tv, k);
            HqTokenInput *t = &tokens[ti];
            if (json_int(tok, "segment", &v) != 0) { snprintf(error, error_len, "token segment missing"); goto done; }
            t->segment = (int)v;
            if (json_int(tok, "position", &v) != 0) { snprintf(error, error_len, "token position missing"); goto done; }
            t->position = (size_t)v;
            if (json_int(tok, "analysis_byte_start", &v) != 0) { snprintf(error, error_len, "token analysis_byte_start missing"); goto done; }
            t->analysis_start = (size_t)v;
            if (json_int(tok, "analysis_byte_end", &v) != 0) { snprintf(error, error_len, "token analysis_byte_end missing"); goto done; }
            t->analysis_end = (size_t)v;
            if (json_int(tok, "original_byte_start", &v) != 0) { snprintf(error, error_len, "token original_byte_start missing"); goto done; }
            t->original_start = (size_t)v;
            if (json_int(tok, "original_byte_end", &v) != 0) { snprintf(error, error_len, "token original_byte_end missing"); goto done; }
            t->original_end = (size_t)v;
            const char *cs = NULL, *ms = NULL; size_t cl = 0, ml = 0;
            if (json_str(tok, "category", &cs, &cl) != 0 || cat_from_name(cs, cl, &t->category) != 0) {
                snprintf(error, error_len, "token category invalid/missing"); goto done;
            }
            if (json_str(tok, "mapping", &ms, &ml) != 0) { snprintf(error, error_len, "token mapping missing"); goto done; }
            if (ml == 5 && memcmp(ms, "exact", 5) == 0) t->exact = 1;
            else if (ml == 9 && memcmp(ms, "enclosing", 9) == 0) t->exact = 0;
            else { snprintf(error, error_len, "token mapping must be exact|enclosing"); goto done; }
        }
    }
    {
        HqTokenDocumentInput doc_in;
        doc_in.original = orig; doc_in.original_len = orig_len;
        doc_in.analysis = anal; doc_in.analysis_len = anal_len;
        doc_in.config_id = oid; doc_in.config_digest = odig;
        doc_in.segments = segments; doc_in.segment_count = seg_count;
        doc_in.tokens = tokens; doc_in.token_count = ti;
        if (hq_tokens_validate(&doc_in, &view, &view_count, error, error_len) != 0) goto done;
    }
    if (prov->count == prov->cap) {
        size_t next = prov->cap ? prov->cap * 2 : 8;
        TokenFixtureEntry *grown = (TokenFixtureEntry *)realloc(prov->entries, next * sizeof(TokenFixtureEntry));
        if (grown == NULL) { snprintf(error, error_len, "out of memory growing fixture provider"); goto done; }
        prov->entries = grown; prov->cap = next;
    }
    if (prov->count == 0) {
        prov->config_id = dup_cstr(oid);
        prov->config_digest = dup_cstr(odig);
        if (prov->config_id == NULL || prov->config_digest == NULL) {
            snprintf(error, error_len, "out of memory copying fixture config identity");
            goto done;
        }
    }
    {
        TokenFixtureEntry *e = &prov->entries[prov->count];
        memset(e, 0, sizeof(*e));
        e->role = role; e->original = orig; e->original_len = orig_len;
        e->analysis = anal; e->analysis_len = anal_len;
        e->view = view; e->view_count = view_count;
        orig = NULL; anal = NULL; view = NULL;
        prov->count++;
    }
    rc = 0;
done:
    free(segments); free(tokens); free(orig); free(anal); hq_tokens_free_view(view);
    holo_json_free(doc);
    return rc;
}

static int fixture_tokenize(void *ctx, int role, const unsigned char *text, size_t len,
                            HqRetrievalTokenInput **out, size_t *count,
                            char *error, size_t error_len) {
    FixtureProvider *p = (FixtureProvider *)ctx;
    *out = NULL; *count = 0;
    for (size_t i = 0; i < p->count; i++) {
        TokenFixtureEntry *e = &p->entries[i];
        if (e->role != role || e->original_len != len) continue;
        if (len != 0 && memcmp(e->original, text, len) != 0) continue;
        HqRetrievalTokenInput *copy = (HqRetrievalTokenInput *)calloc(e->view_count ? e->view_count : 1,
                                                                     sizeof(HqRetrievalTokenInput));
        if (copy == NULL) { snprintf(error, error_len, "out of memory copying fixture tokens"); return -1; }
        if (e->view_count) memcpy(copy, e->view, e->view_count * sizeof(HqRetrievalTokenInput));
        *out = copy; *count = e->view_count;
        return 0;
    }
    snprintf(error, error_len, "token fixture has no entry for this text under analysis config %s (capability unavailable)",
             p->config_id != NULL ? p->config_id : "?");
    return -1;
}

static void fixture_release(void *ctx, HqRetrievalTokenInput *tokens, size_t count) {
    (void)ctx; (void)count;
    free(tokens);
}

static void free_provider(FixtureProvider *p) {
    for (size_t i = 0; i < p->count; i++) {
        free(p->entries[i].original);
        free(p->entries[i].analysis);
        hq_tokens_free_view(p->entries[i].view);
    }
    free(p->entries);
    free(p->config_id);
    free(p->config_digest);
    memset(p, 0, sizeof(*p));
}

int main(int argc, char **argv) {
    const char *bundle = NULL, *sql = NULL;
    const char *sql_file = NULL;
    const char *token_files[32], *query_files[32];
    int ntok = 0, nquery = 0, mode_word = 0, evidence = 0, validate = 0;
    const char *validate_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--validate") == 0 && i + 1 < argc) { validate = 1; validate_path = argv[++i]; }
        else if (strcmp(argv[i], "--bundle") == 0 && i + 1 < argc) bundle = argv[++i];
        else if (strcmp(argv[i], "--sql") == 0 && i + 1 < argc) sql = argv[++i];
        else if (strcmp(argv[i], "--sql-file") == 0 && i + 1 < argc) sql_file = argv[++i];
        else if (strcmp(argv[i], "--tokens") == 0 && i + 1 < argc && ntok < 32) token_files[ntok++] = argv[++i];
        else if (strcmp(argv[i], "--query-tokens") == 0 && i + 1 < argc && nquery < 32) query_files[nquery++] = argv[++i];
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) mode_word = strcmp(argv[++i], "word") == 0;
        else if (strcmp(argv[i], "--evidence") == 0) evidence = 1;
        else { fprintf(stderr, "t03-host: unknown/incomplete argument %s\n", argv[i]); return 2; }
    }
    char error[1024] = {0};
    if (sql_file != NULL) {
        size_t slen = 0;
        char *sbuf = read_file(sql_file, &slen);
        if (sbuf == NULL) { fprintf(stderr, "t03-host: cannot read SQL file %s\n", sql_file); return 2; }
        sql = sbuf;
    }
    FixtureProvider prov;
    memset(&prov, 0, sizeof(prov));
    if (validate) {
        int rc = load_fixture(validate_path, HQ_TOKEN_ROLE_DOC, &prov, error, sizeof(error));
        if (rc != 0) { fprintf(stderr, "INVALID: %s\n", error); free_provider(&prov); return 1; }
        printf("OK\n"); free_provider(&prov); return 0;
    }
    if (bundle == NULL || sql == NULL) { fprintf(stderr, "t03-host: --bundle and --sql are required\n"); return 2; }
    for (int i = 0; i < ntok; i++) {
        if (load_fixture(token_files[i], HQ_TOKEN_ROLE_DOC, &prov, error, sizeof(error)) != 0) {
            fprintf(stderr, "t03-host: %s\n", error); free_provider(&prov); return 1;
        }
    }
    for (int i = 0; i < nquery; i++) {
        if (load_fixture(query_files[i], HQ_TOKEN_ROLE_QUERY, &prov, error, sizeof(error)) != 0) {
            fprintf(stderr, "t03-host: %s\n", error); free_provider(&prov); return 1;
        }
    }
    int have_tokens = ntok > 0 || nquery > 0;
    HqTokenProvider provider;
    memset(&provider, 0, sizeof(provider));
    if (have_tokens) {
        /* Query fixtures are needed for query-side tokenization too. */
        if (ntok == 0 || nquery == 0) {
            fprintf(stderr, "t03-host: both --tokens and --query-tokens are required for word mode\n");
            free_provider(&prov); return 1;
        }
        provider.ctx = &prov;
        provider.config_id = prov.config_id;
        provider.config_digest = prov.config_digest;
        provider.tokenize = fixture_tokenize;
        provider.release_tokens = fixture_release;
    }
    HoloQueryCatalog *catalog = holo_query_catalog_new();
    if (catalog == NULL) { fprintf(stderr, "t03-host: out of memory\n"); free_provider(&prov); return 1; }
    if (holo_query_catalog_add_bundle(catalog, NULL, bundle, error, sizeof(error)) != 0) {
        fprintf(stderr, "t03-host: %s\n", error);
        holo_query_catalog_free(catalog); free_provider(&prov); return 1;
    }
    HoloQueryOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.flags = evidence ? HOLO_QUERY_OPEN_EVIDENCE_V2 : 0u;
    const HqTokenProvider *use_provider = (mode_word && have_tokens) ? &provider : NULL;
    int require = mode_word ? 1 : 0;
    HoloQueryCursor *cursor = hq_query_open_with_tokens(catalog, sql, &opts, use_provider, require, error, sizeof(error));
    if (cursor == NULL) {
        int code = strstr(error, "token provider unavailable") != NULL ? 3 : 1;
        fprintf(stderr, "t03-host: %s%s\n", code == 3 ? "E_CAPABILITY_UNAVAILABLE: " : "", error);
        holo_query_catalog_free(catalog); free_provider(&prov); return code;
    }
    size_t cap = 4 * 1024 * 1024;
    char *row = (char *)malloc(cap);
    if (row == NULL) { fprintf(stderr, "t03-host: out of memory\n"); holo_query_close(cursor); holo_query_catalog_free(catalog); free_provider(&prov); return 1; }
    printf("[");
    int first = 1, rc = 0;
    for (;;) {
        int step = holo_query_next(cursor, row, cap, error, sizeof(error));
        if (step < 0) { fprintf(stderr, "t03-host: %s\n", error); rc = 1; break; }
        if (step == 0) break;
        if (!first) printf(",");
        first = 0;
        printf("%s", row);
    }
    printf("]\n");
    free(row);
    holo_query_close(cursor);
    holo_query_catalog_free(catalog);
    free_provider(&prov);
    return rc;
}
