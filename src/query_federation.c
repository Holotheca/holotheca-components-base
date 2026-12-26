/* SPDX-License-Identifier: Apache-2.0 */
/* T06 federated multi-source search over explicit holo.sources.v1 manifests.
 * Each source is opened read-only, bound to expected package/catalog/file
 * identity, scanned through the normal query engine, and scored with global
 * BM25 statistics (N, dl_sum, df across all participating sources). */
#include "query_internal.h"
#ifdef _WIN32
#include <windows.h>
#include <direct.h>
static unsigned long long qf_now_ms(void) { return (unsigned long long)GetTickCount64(); }
#else
#include <time.h>
#include <sys/stat.h>
static unsigned long long qf_now_ms(void) {
    struct timespec ts; if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (unsigned long long)ts.tv_sec * 1000ULL + (unsigned long long)(ts.tv_nsec / 1000000);
}
#endif

#include "holo/sources.h"
#include "holo/json.h"
#include "holo/bundle.h"
#include "holo/sha256.h"
#include "holo/io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <math.h>
#include <errno.h>

typedef struct Src {
    char *repo, *package, *path, *full, *table, *column, *key;
    char catalog_sha[65];
    char content_sha[65];
    long long file_size;
    int ok;
    int started;
    int completed;
    int cache_state; /* -1 disabled, 0 miss, 1 hit */
    char reason[160];
    size_t docs, dl_sum;
} Src;

/* Cooperative cancellation hook used by the CLI (Ctrl+C / Ctrl+Break).
 * Zero/functions absent means no external cancellation. */
typedef int (*SourcesCancelFn)(void *ctx);
static SourcesCancelFn g_sources_cancel_fn = NULL;
static void *g_sources_cancel_ctx = NULL;
void holo_sources_set_cancel_callback(SourcesCancelFn fn, void *ctx) {
    g_sources_cancel_fn = fn; g_sources_cancel_ctx = ctx;
}
static int sources_cancel_pending(void) {
    return g_sources_cancel_fn != NULL && g_sources_cancel_fn(g_sources_cancel_ctx) != 0;
}

typedef struct Row {
    Src *src;
    int src_index;
    uint64_t row_index;
    char *key_json;
    char *text;
    size_t text_len;
    size_t dl;
    int *tf;          /* per unique query term */
    int fdist;
    int exact_original;
    double score;
} Row;

typedef struct Buf { char *p; size_t len, cap; } Buf;

static int buf_grow(Buf *b, size_t need) {
    if (b->len + need + 1 <= b->cap) return 0;
    size_t nc = b->cap ? b->cap * 2 : 1024;
    while (nc < b->len + need + 1) nc *= 2;
    char *np = (char *)realloc(b->p, nc);
    if (!np) return -1;
    b->p = np; b->cap = nc; return 0;
}
static int buf_addn(Buf *b, const char *s, size_t n) {
    if (buf_grow(b, n) != 0) return -1;
    memcpy(b->p + b->len, s, n); b->len += n; b->p[b->len] = 0; return 0;
}
static int buf_add(Buf *b, const char *s) { return buf_addn(b, s, strlen(s)); }
static int buf_printf(Buf *b, const char *fmt, ...) {
    char tmp[1024];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return -1;
    if ((size_t)n < sizeof(tmp)) return buf_addn(b, tmp, (size_t)n);
    char *big = (char *)malloc((size_t)n + 1);
    if (!big) return -1;
    va_start(ap, fmt); vsnprintf(big, (size_t)n + 1, fmt, ap); va_end(ap);
    int rc = buf_addn(b, big, (size_t)n); free(big); return rc;
}
static int buf_json(Buf *b, const char *s, size_t n) {
    if (buf_add(b, "\"") != 0) return -1;
    static const char *hex = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"') { if (buf_add(b, "\\\"") != 0) return -1; }
        else if (c == '\\') { if (buf_add(b, "\\\\") != 0) return -1; }
        else if (c == '\n') { if (buf_add(b, "\\n") != 0) return -1; }
        else if (c == '\r') { if (buf_add(b, "\\r") != 0) return -1; }
        else if (c == '\t') { if (buf_add(b, "\\t") != 0) return -1; }
        else if (c < 0x20) {
            char u[7] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15], 0};
            if (buf_addn(b, u, 6) != 0) return -1;
        } else { if (buf_addn(b, (const char *)&c, 1) != 0) return -1; }
    }
    return buf_add(b, "\"");
}

static char *dup_n(const char *s, size_t n) {
    char *p = (char *)malloc(n + 1); if (!p) return NULL;
    memcpy(p, s, n); p[n] = 0; return p;
}
static char *read_all(const char *path, size_t *len_out) {
    FILE *f = holo_fopen(path, "rb"); if (!f) return NULL;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    char *buf = (char *)malloc((size_t)sz + 1); if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, f); fclose(f); buf[got] = 0; *len_out = got; return buf;
}
static int t06_content_sha256(const char *path, char out_hex[65]) {
    if (out_hex) out_hex[0] = 0;
    FILE *f = holo_fopen(path, "rb");
    if (!f) return -1;
    HoloSha256 ctx; holo_sha256_init(&ctx);
    unsigned char buf[65536];
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), f);
        if (n > 0) holo_sha256_update(&ctx, buf, n);
        if (n < sizeof(buf)) {
            if (ferror(f)) { fclose(f); return -1; }
            break;
        }
    }
    fclose(f);
    uint8_t digest[32]; holo_sha256_final(&ctx, digest);
    if (out_hex) holo_sha256_hex_digest(digest, out_hex);
    return 0;
}
static const char *jstr(const HoloJsonValue *o, const char *k, size_t *n) {
    const HoloJsonValue *v = holo_json_get(o, k);
    if (!v || holo_json_type(v) != HOLO_JSON_STRING) return NULL;
    return holo_json_get_string(v, n);
}
static char *canon_rel_path(const char *rel) {
    size_t n = strlen(rel);
    char *out = (char *)malloc(n + 2);
    if (!out) return NULL;
    size_t olen = 0;
    size_t i = 0;
    while (i < n) {
        while (i < n && (rel[i] == '/' || rel[i] == '\\')) i++;
        size_t st = i;
        while (i < n && rel[i] != '/' && rel[i] != '\\') i++;
        size_t sl = i - st;
        if (sl == 0 || (sl == 1 && rel[st] == '.')) continue;
        if (sl == 2 && rel[st] == '.' && rel[st+1] == '.') {
            if (olen == 0) { free(out); return NULL; }
            while (olen > 0 && out[olen-1] != '/') olen--;
            if (olen > 0) olen--;
            continue;
        }
        if (olen > 0) out[olen++] = '/';
        memcpy(out + olen, rel + st, sl); olen += sl;
    }
    if (olen == 0) { free(out); return NULL; }
    out[olen] = 0;
    return out;
}

static int join_path(const char *manifest, const char *rel, char **out) {
    if (rel[0] == '/' || rel[0] == '\\' || (rel[0] && rel[1] == ':')) return -1;
    const char *p = rel;
    while (*p) {
        const char *q = p;
        while (*q && *q != '/' && *q != '\\') q++;
        if ((q - p) == 2 && p[0] == '.' && p[1] == '.') return -1;
        if (*q == 0) break;
        p = q + 1;
    }
    const char *sep = strrchr(manifest, '/');
    const char *sep2 = strrchr(manifest, '\\');
    if (sep2 && (!sep || sep2 > sep)) sep = sep2;
    size_t dlen = sep ? (size_t)(sep - manifest) : 0;
    size_t rlen = strlen(rel);
    char *full = (char *)malloc(dlen + (dlen ? 1 : 0) + rlen + 2);
    if (!full) return -1;
    if (dlen) { memcpy(full, manifest, dlen); full[dlen] = '/'; memcpy(full + dlen + 1, rel, rlen); full[dlen + 1 + rlen] = 0; }
    else { memcpy(full, rel, rlen); full[rlen] = 0; }
    *out = full; return 0;
}
static int quote_ident(Buf *b, const char *s) {
    if (buf_add(b, "\"") != 0) return -1;
    for (const char *p = s; *p; p++) {
        if (*p == '"') { if (buf_add(b, "\"\"") != 0) return -1; }
        else if (buf_addn(b, p, 1) != 0) return -1;
    }
    return buf_add(b, "\"");
}

/* token text helper (full value when available, else legacy htxt1 prefix) */
static const unsigned char *tok_bytes(const HqTok *t, size_t *n) {
    if (t->value != NULL) { *n = t->value_len; return t->value; }
    *n = t->len; return (const unsigned char *)t->bytes;
}
static int term_eq(const unsigned char *a, size_t an, const HqTok *b) {
    size_t bn = 0; const unsigned char *bb = tok_bytes(b, &bn);
    return an == bn && (an == 0 || memcmp(a, bb, an) == 0);
}

typedef struct Ctx {
    char *error;
    size_t error_len;
    int status;
} Ctx;
static int fail(Ctx *c, const char *msg) {
    if (c->status == 0) { snprintf(c->error, c->error_len, "%s", msg); c->status = -1; }
    return -1;
}

/* ---- T06 per-source token/row cache -----------------------------------
 * The cache is keyed by content identity, not a mutable file path.  A cache
 * file is one complete source-version snapshot (magic + identity + rows +
 * SHA-256 trailer).  Corrupt/partial files are misses and are recomputed. */
typedef struct T06Tok { uint32_t off, len; } T06Tok;
typedef struct T06Doc {
    uint64_t source_row; /* Cursor position before NULL/non-text rows are skipped. */
    char *key_json;
    char *text;
    size_t text_len;
    T06Tok *toks;
    size_t tok_count;
    unsigned char *tok_data;
    size_t tok_data_len;
} T06Doc;
typedef struct T06Docs { T06Doc *v; size_t n, cap; } T06Docs;
static const unsigned char T06_MAGIC[8] = {'H','T','0','6','R','0','0','2'};

static void t06_docs_free(T06Docs *d) {
    if (!d) return;
    for (size_t i = 0; i < d->n; i++) {
        free(d->v[i].key_json); free(d->v[i].text); free(d->v[i].toks); free(d->v[i].tok_data);
    }
    free(d->v); memset(d, 0, sizeof(*d));
}
static int t06_doc_copy(T06Doc *out, const char *key_json, const char *text, size_t text_len, const HqTokList *tokens) {
    memset(out, 0, sizeof(*out));
    out->key_json = dup_n(key_json, strlen(key_json));
    out->text = dup_n(text, text_len);
    out->text_len = text_len;
    out->tok_count = tokens->count;
    if (!out->key_json || !out->text) goto oom;
    out->toks = (T06Tok *)calloc(tokens->count ? tokens->count : 1, sizeof(T06Tok));
    if (!out->toks) goto oom;
    size_t total = 0;
    for (size_t i = 0; i < tokens->count; i++) {
        size_t n = 0; (void)tok_bytes(&tokens->items[i], &n);
        if (n > UINT32_MAX || total + n < total) goto oom;
        total += n;
    }
    out->tok_data = (unsigned char *)malloc(total ? total : 1);
    if (!out->tok_data) goto oom;
    out->tok_data_len = total;
    size_t off = 0;
    for (size_t i = 0; i < tokens->count; i++) {
        size_t n = 0; const unsigned char *b = tok_bytes(&tokens->items[i], &n);
        out->toks[i].off = (uint32_t)off; out->toks[i].len = (uint32_t)n;
        if (n) memcpy(out->tok_data + off, b, n);
        off += n;
    }
    return 0;
oom:
    free(out->key_json); free(out->text); free(out->toks); free(out->tok_data);
    memset(out, 0, sizeof(*out));
    return -1;
}
static int t06_docs_push(T06Docs *d, T06Doc *doc) {
    if (d->n == d->cap) {
        size_t nc = d->cap ? d->cap * 2 : 64;
        T06Doc *nv = (T06Doc *)realloc(d->v, nc * sizeof(T06Doc));
        if (!nv) return -1;
        d->v = nv; d->cap = nc;
    }
    d->v[d->n++] = *doc;
    return 0;
}
static int t06_identity_buf(Buf *id, const Src *s, int profile, const char *ts_digest) {
    return buf_printf(id, "holo.t06.source.cache.v3\nprofile=%d\ntransform=%s\npackage=%s\ncatalog=%s\ncontent_sha256=%s\nfile_size=%lld\ntable=%s\ncolumn=%s\nkey=%s\n",
                      profile, ts_digest ? ts_digest : "none", s->package, s->catalog_sha, s->content_sha, s->file_size,
                      s->table, s->column, s->key);
}
static char *t06_cache_path(const char *dir, const Buf *id) {
    char hex[65]; holo_sha256_hex(id->p ? id->p : "", id->len, hex);
    size_t n = strlen(dir) + 1 + 64 + 10 + 1;
    char *p = (char *)malloc(n);
    if (!p) return NULL;
    snprintf(p, n, "%s/%s.t06cache", dir, hex);
    return p;
}
static int t06_cache_save(const char *path, const Buf *identity, const T06Docs *docs) {
    Buf b = {0};
    if (buf_addn(&b, (const char *)T06_MAGIC, 8) != 0) return -1;
    int bad = 0;
    uint32_t v = (uint32_t)identity->len;
    if (buf_addn(&b, (const char *)&v, 4) != 0 || buf_addn(&b, identity->p ? identity->p : "", identity->len) != 0) bad = 1;
    v = (uint32_t)docs->n;
    if (!bad && buf_addn(&b, (const char *)&v, 4) != 0) bad = 1;
    for (size_t i = 0; i < docs->n && !bad; i++) {
        const T06Doc *d = &docs->v[i];
        if (buf_addn(&b, (const char *)&d->source_row, sizeof(d->source_row)) != 0) { bad = 1; break; }
        v = (uint32_t)strlen(d->key_json);
        if (buf_addn(&b, (const char *)&v, 4) != 0 || buf_addn(&b, d->key_json, v) != 0) { bad = 1; break; }
        v = (uint32_t)d->text_len;
        if (buf_addn(&b, (const char *)&v, 4) != 0 || buf_addn(&b, d->text, v) != 0) { bad = 1; break; }
        v = (uint32_t)d->tok_count;
        if (buf_addn(&b, (const char *)&v, 4) != 0) { bad = 1; break; }
        for (size_t k = 0; k < d->tok_count; k++) {
            v = d->toks[k].len;
            if (buf_addn(&b, (const char *)&v, 4) != 0 ||
                buf_addn(&b, (const char *)d->tok_data + d->toks[k].off, v) != 0) { bad = 1; break; }
        }
    }
    uint8_t digest[32];
    if (!bad) {
        holo_sha256(b.p, b.len, digest);
        if (buf_addn(&b, (const char *)digest, 32) != 0) bad = 1;
    }
    if (bad) { free(b.p); return -1; }
    size_t pn = strlen(path) + 5;
    char *tmp = (char *)malloc(pn);
    if (!tmp) { free(b.p); return -1; }
    snprintf(tmp, pn, "%s.tmp", path);
    FILE *f = holo_fopen(tmp, "wb");
    if (!f) { free(tmp); free(b.p); return -1; }
    size_t wrote = fwrite(b.p, 1, b.len, f);
    if (fclose(f) != 0 || wrote != b.len) { holo_remove(tmp); free(tmp); free(b.p); return -1; }
    char e[256]; int rc = holo_file_replace_atomic(tmp, path, e, sizeof(e));
    if (rc != 0) holo_remove(tmp);
    free(tmp); free(b.p); return rc;
}
static int t06_cache_load(const char *path, const Buf *identity, T06Docs *docs) {
    size_t len = 0; char *raw = read_all(path, &len);
    if (!raw) return 0;
    int ok = 0; size_t limit = len >= 32 ? len - 32 : 0;
    if (limit < 8 + 4 && len != 0) { free(raw); return 0; }
    if (len < 8 + 4 + 4 + 32 || memcmp(raw, T06_MAGIC, 8) != 0) goto done;
    uint8_t digest[32];
    holo_sha256(raw, limit, digest);
    if (memcmp(digest, raw + limit, 32) != 0) goto done;
    size_t off = 8;
    #define T06_GET32(dst) do { if (off + 4 > limit) goto done; uint32_t _v; memcpy(&_v, raw + off, 4); off += 4; (dst) = _v; } while (0)
    uint32_t ilen = 0; T06_GET32(ilen);
    if (ilen != identity->len || off + ilen > limit || memcmp(raw + off, identity->p ? identity->p : "", ilen) != 0) goto done;
    off += ilen;
    uint32_t count = 0; T06_GET32(count);
    if ((size_t)count > limit) goto done;
    docs->v = NULL; docs->n = docs->cap = 0;
    for (uint32_t i = 0; i < count; i++) {
        T06Doc d; memset(&d, 0, sizeof(d));
        if (limit - off < sizeof(d.source_row)) goto done;
        memcpy(&d.source_row, raw + off, sizeof(d.source_row));
        off += sizeof(d.source_row);
        if (i && d.source_row <= docs->v[i - 1].source_row) goto done;
        uint32_t kl = 0, tl = 0, tc = 0;
        T06_GET32(kl);
        if (kl == 0 || off + kl > limit) goto doc_done;
        const char *kp = raw + off; off += kl;
        T06_GET32(tl);
        if (off + tl > limit) goto doc_done;
        const char *tp = raw + off; off += tl;
        T06_GET32(tc);
        if ((size_t)tc > limit) goto doc_done;
        d.key_json = dup_n(kp, kl); d.text = dup_n(tp, tl); d.text_len = tl;
        d.toks = (T06Tok *)calloc(tc ? tc : 1, sizeof(T06Tok));
        if (!d.key_json || !d.text || !d.toks) goto doc_done;
        d.tok_count = tc;
        size_t used = 0, cap = 0;
        for (uint32_t k = 0; k < tc; k++) {
            uint32_t n = 0; T06_GET32(n);
            if (off + n > limit) goto doc_done;
            if (used + n > cap) {
                size_t nc = cap ? cap * 2 : 256;
                while (nc < used + n) nc *= 2;
                unsigned char *nb = (unsigned char *)realloc(d.tok_data, nc);
                if (!nb) goto doc_done;
                d.tok_data = nb; cap = nc;
            }
            d.toks[k].off = (uint32_t)used; d.toks[k].len = n;
            if (n) memcpy(d.tok_data + used, raw + off, n);
            used += n; off += n;
        }
        d.tok_data_len = used;
        if (t06_docs_push(docs, &d) != 0) goto doc_done;
        continue;
doc_done:
        free(d.key_json); free(d.text); free(d.toks); free(d.tok_data);
        goto done;
    }
    #undef T06_GET32
    if (off == limit) ok = 1;
done:
    free(raw);
    if (!ok) t06_docs_free(docs);
    return ok;
}

static int cmp_rows(const void *pa, const void *pb) {
    const Row *a = *(const Row *const *)pa, *b = *(const Row *const *)pb;
    if (a->fdist != b->fdist) return a->fdist < b->fdist ? -1 : 1;
    if (a->exact_original != b->exact_original) return a->exact_original > b->exact_original ? -1 : 1;
    if (a->score != b->score) return a->score > b->score ? -1 : 1;
    int rc = strcmp(a->src->repo, b->src->repo);
    if (rc) return rc;
    { char *ea=NULL,*eb=NULL; long long ka=strtoll(a->key_json,&ea,10), kb=strtoll(b->key_json,&eb,10);
      if (ea!=a->key_json && ea && *ea==0 && eb!=b->key_json && eb && *eb==0) { if (ka!=kb) return ka<kb?-1:1; } else { rc=strcmp(a->key_json,b->key_json); if(rc) return rc; } }
    if (a->src_index != b->src_index) return a->src_index < b->src_index ? -1 : 1;
    if (a->row_index != b->row_index) return a->row_index < b->row_index ? -1 : 1;
    return 0;
}

static int t06_emit_docs(Ctx *ctx, const T06Docs *docs, Src *s, int si,
                         Row **rows, size_t *nrows, size_t *caprows,
                         const unsigned char **tptr, const size_t *tlen, size_t nt,
                         const unsigned char **ftptr, const size_t *ftlen, size_t fnt,
                         int fuzzy_threshold, int text_profile, const HqTradSimp *ts,
                         long long *steps, long long max_steps,
                         unsigned long long deadline, int *timed_out,
                         int *cancelled, int *budget_exhausted,
                         const char *query, size_t qlen) {
    for (size_t i = 0; i < docs->n && ctx->status == 0 && !*timed_out; i++) {
        if (sources_cancel_pending()) { *cancelled = 1; *timed_out = 1; break; }
        if (deadline && qf_now_ms() >= deadline) { *timed_out = 1; break; }
        const T06Doc *d = &docs->v[i];
        int *tf = (int *)calloc(nt ? nt : 1, sizeof(int));
        if (!tf) { ctx->status = fail(ctx, "out of memory row term counts"); break; }
        for (size_t k = 0; k < d->tok_count; k++) {
            const unsigned char *tb = d->tok_data + d->toks[k].off;
            size_t tn = d->toks[k].len;
            for (size_t ti = 0; ti < nt; ti++)
                if (tn == tlen[ti] && (tn == 0 || memcmp(tb, tptr[ti], tn) == 0)) tf[ti]++;
        }
        int fdist = fuzzy_threshold >= 0 ? fuzzy_threshold + 1 : 0;
        if (fuzzy_threshold >= 0 && ctx->status == 0) {
            char qerr[512]; qerr[0] = 0;
            HqTokList fdoc;
            if (hq_tokenize_fuzzy_terms(text_profile, NULL, ts, HQ_TOKEN_ROLE_DOC, (const unsigned char *)d->text, d->text_len, &fdoc, qerr, sizeof(qerr)) != 0) {
                ctx->status = fail(ctx, qerr);
            } else {
                for (size_t di = 0; di < fdoc.count && ctx->status == 0 && !*timed_out; di++) {
                    size_t fdn = 0; const unsigned char *fdb = tok_bytes(&fdoc.items[di], &fdn);
                    uint32_t *dcps = NULL; size_t dn_cp = 0;
                    if (hq_utf8_to_cps(fdb, fdn, &dcps, &dn_cp, qerr, sizeof(qerr)) != 0) {
                        ctx->status = fail(ctx, qerr);
                    } else if (dn_cp > 512) {
                        ctx->status = fail(ctx, "fuzzy token exceeds length budget (512 code points)");
                    }
                    for (size_t ti = 0; ti < fnt && ctx->status == 0 && !*timed_out; ti++) {
                        uint32_t *qcp = NULL; size_t qn = 0;
                        if (hq_utf8_to_cps(ftptr[ti], ftlen[ti], &qcp, &qn, qerr, sizeof(qerr)) != 0) {
                            ctx->status = fail(ctx, qerr);
                        } else if (qn > 512) {
                            ctx->status = fail(ctx, "fuzzy query token exceeds length budget (512 code points)");
                        } else {
                            int dv = 0; size_t used = 0;
                            if (hq_levenshtein_cps(dcps, dn_cp, qcp, qn, fuzzy_threshold, 1000000, &used, &dv, qerr, sizeof(qerr)) != 0) {
                                ctx->status = fail(ctx, qerr);
                            } else {
                                steps[0] += (long long)used + 1;
                                if (dv < fdist) fdist = dv;
                                if (max_steps > 0 && steps[0] > max_steps) {
                                    *timed_out = 1; *budget_exhausted = 1;
                                }
                            }
                        }
                        free(qcp);
                    }
                    free(dcps);
                }
                hq_tok_list_free(&fdoc);
            }
        }
        if (ctx->status == 0 && !*timed_out) {
            if (*nrows == *caprows) {
                size_t nc = *caprows ? *caprows * 2 : 64;
                Row *nr = (Row *)realloc(*rows, nc * sizeof(Row));
                if (!nr) ctx->status = fail(ctx, "out of memory rows");
                else { *rows = nr; *caprows = nc; }
            }
            if (ctx->status == 0) {
                Row *r = &(*rows)[(*nrows)++];
                memset(r, 0, sizeof(*r));
                r->src = s; r->src_index = si; r->row_index = d->source_row;
                r->key_json = dup_n(d->key_json, strlen(d->key_json));
                r->text = dup_n(d->text, d->text_len); r->text_len = d->text_len;
                if (!r->key_json || !r->text) {
                    ctx->status = fail(ctx, "out of memory copying cached row");
                } else {
                    r->dl = d->tok_count; r->tf = tf; r->fdist = fdist; r->score = 0;
                    r->exact_original = 0;
                    /* Exact-spelling tie-break applies to regional transform
                     * equivalence runs, not ordinary BM25 source ordering. */
                    if (ts && query && qlen > 0 && qlen <= d->text_len) {
                        for (size_t qp = 0; qp + qlen <= d->text_len; qp++)
                            if (memcmp(d->text + qp, query, qlen) == 0) { r->exact_original = 1; break; }
                    }
                    tf = NULL; s->docs++; s->dl_sum += d->tok_count;
                }
            }
        }
        free(tf);
    }
    return ctx->status;
}

static int sources_search_impl(const char *manifest_path, const char *query,
                             int text_profile, const char *tradsimpl_dict,
                             int fuzzy_threshold, int top_k, int offset,
                             const char *page_token, int allow_partial,
                             int group_by_content, int max_handles,
                             long long max_steps, long long timeout_ms, const char *cache_dir, char **out_json,
                             char *error, size_t error_len) {
    if (error && error_len) error[0] = 0;
    if (out_json) *out_json = NULL;
    Ctx ctx = { error, error_len, 0 };
    if (!manifest_path || !query || !out_json) return fail(&ctx, "invalid federated search arguments");
    if (text_profile < 0 || text_profile > 2) return fail(&ctx, "unknown text analysis profile");
    if (fuzzy_threshold < -1 || fuzzy_threshold > 2) return fail(&ctx, "fuzzy threshold must be off or 0, 1, 2");
    if (top_k <= 0) top_k = 10;
    if (offset < 0) offset = 0;
    if (max_handles <= 0) max_handles = 64;
    const unsigned long long qf_start = qf_now_ms();
    const unsigned long long qf_deadline = timeout_ms > 0 ? qf_start + (unsigned long long)timeout_ms : 0;
    HqTradSimp *ts = NULL;
    if (tradsimpl_dict && tradsimpl_dict[0]) {
        ts = hq_tradsimpl_load(tradsimpl_dict, error, error_len);
        if (!ts) { ctx.status = -1; return -1; }
    }
    /* query tokens */
    HqTokList qtok;
    if (hq_tokenize_env_ts(text_profile, NULL, ts, HQ_TOKEN_ROLE_QUERY,
                           (const unsigned char *)query, strlen(query), &qtok,
                           error, error_len) != 0) { ctx.status = -1; hq_tradsimpl_free(ts); return -1; }
    if (qtok.count == 0) { hq_tok_list_free(&qtok); hq_tradsimpl_free(ts); return fail(&ctx, "full-text query has no tokens"); }
    size_t nt = 0;
    const unsigned char **tptr = (const unsigned char **)calloc(qtok.count, sizeof(*tptr));
    size_t *tlen = (size_t *)calloc(qtok.count, sizeof(*tlen));
    if (!tptr || !tlen) { free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts); return fail(&ctx, "out of memory"); }
    for (size_t i = 0; i < qtok.count; i++) {
        size_t n = 0; const unsigned char *p = tok_bytes(&qtok.items[i], &n);
        int dup = 0;
        for (size_t k = 0; k < nt; k++) if (tlen[k] == n && (n == 0 || memcmp(tptr[k], p, n) == 0)) { dup = 1; break; }
        if (dup) continue;
        tptr[nt] = p; tlen[nt] = n; nt++;
    }
    size_t mlen = 0; char *mbytes = read_all(manifest_path, &mlen);
    if (!mbytes) return fail(&ctx, "cannot read source manifest");
    char jerr[256];
    HoloJson *mj = holo_json_parse(mbytes, mlen, jerr, sizeof(jerr));
    free(mbytes);
    if (!mj) { free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts); return fail(&ctx, "manifest JSON parse error"); }
    const HoloJsonValue *root = holo_json_root(mj);
    long long ver = 0;
    const HoloJsonValue *vver = holo_json_get(root, "version");
    const HoloJsonValue *sources = holo_json_get(root, "sources");
    if (!root || holo_json_type(root) != HOLO_JSON_OBJECT || !vver || holo_json_get_integer(vver, &ver) != 1 || ver != 1 ||
        !sources || holo_json_type(sources) != HOLO_JSON_ARRAY || holo_json_size(sources) == 0) {
        holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
        return fail(&ctx, "manifest must be holo.sources.v1 with version 1 and non-empty sources");
    }
    size_t nsrc = holo_json_size(sources);
    Src *src = (Src *)calloc(nsrc, sizeof(Src));
    if (!src) { holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts); return fail(&ctx, "out of memory"); }
    /* Parse & deduplicate manifest entries (same repo+package+path is one logical source). */
    size_t kept = 0;
    for (size_t i = 0; i < nsrc; i++) {
        const HoloJsonValue *e = holo_json_at(sources, i);
        if (!e || holo_json_type(e) != HOLO_JSON_OBJECT) { holo_json_free(mj); return fail(&ctx, "manifest source entry is not an object"); }
        const char *repo = jstr(e, "repo", NULL), *pkg = jstr(e, "package", NULL), *path = jstr(e, "path", NULL);
        const char *tab = jstr(e, "table", NULL), *col = jstr(e, "column", NULL), *key = jstr(e, "key", NULL), *sha = jstr(e, "catalog_sha256", NULL);
        long long fsz = 0; const HoloJsonValue *f = holo_json_get(e, "file_size");
        if (!repo || !pkg || !path || !tab || !col || !key || !sha || strlen(sha) != 64 || !f || holo_json_get_integer(f, &fsz) != 1 || fsz <= 0) {
            holo_json_free(mj); return fail(&ctx, "manifest source has missing/invalid required fields");
        }
        char *cpath = canon_rel_path(path);
        if (!cpath) return fail(&ctx, "manifest path must name a file inside the manifest directory");
        char *cfull = NULL;
        if (join_path(manifest_path, path, &cfull) != 0) {
            free(cpath);
            return fail(&ctx, "manifest path must be relative and must not escape the manifest directory");
        }
        char ccontent[65];
        (void)t06_content_sha256(cfull, ccontent);
        int dup = 0, conflict = 0;
        for (size_t k = 0; k < kept; k++) {
            if (strcmp(src[k].repo, repo) != 0) continue;
            int same_loc = strcmp(src[k].path, cpath) == 0;
            int same_content = strcmp(src[k].package, pkg) == 0 && strcmp(src[k].catalog_sha, sha) == 0 && src[k].file_size == fsz;
            int same_bytes = same_loc || (ccontent[0] && src[k].content_sha[0] && strcmp(src[k].content_sha, ccontent) == 0);
            if (!same_loc && !(same_content && same_bytes)) continue;
            if (same_loc && !(strcmp(src[k].package, pkg) == 0 && same_content &&
                              strcmp(src[k].table, tab) == 0 && strcmp(src[k].column, col) == 0 && strcmp(src[k].key, key) == 0)) conflict = 1;
            else if (!same_loc && !(strcmp(src[k].table, tab) == 0 && strcmp(src[k].column, col) == 0 && strcmp(src[k].key, key) == 0)) conflict = 1;
            else dup = 1;
            break;
        }
        if (conflict) { free(cpath); free(cfull); return fail(&ctx, "conflicting manifest entries for the same logical source (repo/path/version mismatch)"); }
        if (dup) { free(cpath); free(cfull); continue; }
        Src *s = &src[kept];
        s->repo = dup_n(repo, strlen(repo)); s->package = dup_n(pkg, strlen(pkg)); s->path = cpath;
        s->table = dup_n(tab, strlen(tab)); s->column = dup_n(col, strlen(col)); s->key = dup_n(key, strlen(key));
        snprintf(s->catalog_sha, sizeof(s->catalog_sha), "%s", sha); s->file_size = fsz;
        snprintf(s->content_sha, sizeof(s->content_sha), "%s", ccontent);
        s->full = cfull;
        kept++;
    }
    nsrc = kept;
    /* Open and bind sources. */
    HoloQueryCatalog *cat = holo_query_catalog_new();
    if (!cat) return fail(&ctx, "out of memory creating catalog");
    for (size_t i = 0; i < nsrc; i++) {
        Src *s = &src[i];
        if ((int)i >= max_handles) { snprintf(s->reason, sizeof(s->reason), "handle_budget_exceeded"); continue; }
        HoloBundle *b = NULL; char berr[256];
        if (holo_bundle_open(s->full, &b, berr, sizeof(berr)) != 0 || b == NULL) {
            snprintf(s->reason, sizeof(s->reason), "offline_or_unreadable: %s", berr[0] ? berr : "bundle open failed");
            continue;
        }
        const char *pid = holo_bundle_package_id(b);
        char digest[65]; holo_bundle_catalog_digest(b, digest);
        uint64_t fsz = holo_bundle_file_size(b);
        if (!pid || strcmp(pid, s->package) != 0) { snprintf(s->reason, sizeof(s->reason), "package_id_mismatch"); holo_bundle_close(b); continue; }
        if (strcmp(digest, s->catalog_sha) != 0) { snprintf(s->reason, sizeof(s->reason), "catalog_sha256_mismatch"); holo_bundle_close(b); continue; }
        if (fsz != (uint64_t)s->file_size) { snprintf(s->reason, sizeof(s->reason), "file_size_mismatch"); holo_bundle_close(b); continue; }
        char current_content[65];
        if (t06_content_sha256(s->full, current_content) != 0) { snprintf(s->reason, sizeof(s->reason), "content_unreadable"); holo_bundle_close(b); continue; }
        snprintf(s->content_sha, sizeof(s->content_sha), "%s", current_content);
        holo_bundle_close(b);
        char alias[32]; snprintf(alias, sizeof(alias), "s%lu", (unsigned long)i);
        if (holo_query_catalog_add_bundle(cat, alias, s->full, berr, sizeof(berr)) != 0) {
            snprintf(s->reason, sizeof(s->reason), "catalog_open_failed: %s", berr);
            continue;
        }
        s->ok = 1;
    }
    /* Preflight required table/key/column: a missing column marks the source
     * unavailable before participation/partial/snapshot decisions. */
    for (size_t i = 0; i < nsrc; i++) {
        Src *s = &src[i]; if (!s->ok) continue;
        char alias[32]; snprintf(alias, sizeof(alias), "s%lu", (unsigned long)i);
        Buf psql = {0};
        buf_add(&psql, "SELECT "); quote_ident(&psql, s->key); buf_add(&psql, ", "); quote_ident(&psql, s->column);
        buf_add(&psql, " FROM "); quote_ident(&psql, alias); buf_add(&psql, "."); quote_ident(&psql, s->table);
        char *psz = dup_n(psql.p, psql.len); free(psql.p); char perr[512];
        HoloQueryCursor *pc = holo_query_open(cat, psz, perr, sizeof(perr));
        free(psz);
        if (!pc) { s->ok = 0; snprintf(s->reason, sizeof(s->reason), "missing_table_or_column_or_invalid: %s", perr); }
        else holo_query_close(pc);
    }
    size_t good = 0; for (size_t i = 0; i < nsrc; i++) {
        src[i].cache_state = -1; src[i].started = 0; src[i].completed = 0;
        if (src[i].ok) good++;
    }
    if (good == 0) {
        holo_query_catalog_free(cat); holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
        return fail(&ctx, "no valid source participating in federated search");
    }
    if (!allow_partial) {
        for (size_t i = 0; i < nsrc; i++) if (!src[i].ok) {
            char msg[512]; snprintf(msg, sizeof(msg), "required source unavailable: %s (%s)", src[i].repo, src[i].reason);
            holo_query_catalog_free(cat); holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
            return fail(&ctx, msg);
        }
    }
    /* Snapshot ID binds the participating source set, content versions, query,
     * analysis config and ordering key. */
    Buf snap = {0};
    /* v2 binds the canonical integer-key ordering contract.  Tokens minted
     * before that ordering change must be refused rather than resumed against
     * a different result sequence. */
    buf_add(&snap, "holo.sources.snapshot.v5\nordering=canonical-integer-key-v1\n");
    for (size_t i = 0; i < nsrc; i++) if (src[i].ok) {
        buf_printf(&snap, "src\t%s\t%s\t%s\t%s\t%lld\t%s\t%s\t%s\t%s\n", src[i].repo, src[i].package,
                   src[i].catalog_sha, src[i].content_sha, src[i].file_size, src[i].table, src[i].column, src[i].key, src[i].path);
    }
    buf_printf(&snap, "query\t%s\nprofile\t%d\ntransform\t%s\nfuzzy\t%d\ngroup\t%d\npartial\t%d\n",
               query, text_profile, ts ? hq_tradsimpl_digest(ts) : "none", fuzzy_threshold, group_by_content, (int)(good < nsrc));
    if (timeout_ms > 0) buf_printf(&snap, "timeout_ms\t%lld\n", timeout_ms);
    char snaphex[65]; holo_sha256_hex(snap.p ? snap.p : "", snap.len, snaphex);
    char snapshot_id[80]; snprintf(snapshot_id, sizeof(snapshot_id), "sha256:%s", snaphex);
    if (page_token && page_token[0] && strcmp(page_token, snapshot_id) != 0) {
        free(snap.p); holo_query_catalog_free(cat); holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
        return fail(&ctx, "stale page token: source set, content version, query or configuration changed");
    }
    /* Fuzzy matching must use complete token values (legacy exact tokens are 15-byte prefixes). */
    HqTokList fqtok; memset(&fqtok, 0, sizeof(fqtok));
    const unsigned char **ftptr = NULL; size_t *ftlen = NULL; size_t fnt = 0;
    if (fuzzy_threshold >= 0) {
        if (hq_tokenize_fuzzy_terms(text_profile, NULL, ts, HQ_TOKEN_ROLE_QUERY,
                                    (const unsigned char *)query, strlen(query), &fqtok, error, error_len) != 0) {
            holo_query_catalog_free(cat); holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
            return -1;
        }
        ftptr = (const unsigned char **)calloc(fqtok.count ? fqtok.count : 1, sizeof(*ftptr));
        ftlen = (size_t *)calloc(fqtok.count ? fqtok.count : 1, sizeof(*ftlen));
        if (!ftptr || !ftlen) return fail(&ctx, "out of memory fuzzy query tokens");
        for (size_t i = 0; i < fqtok.count; i++) {
            size_t n = 0; const unsigned char *p = tok_bytes(&fqtok.items[i], &n); int dup = 0;
            for (size_t k = 0; k < fnt; k++) if (ftlen[k] == n && (n == 0 || memcmp(ftptr[k], p, n) == 0)) { dup = 1; break; }
            if (!dup) { ftptr[fnt] = p; ftlen[fnt] = n; fnt++; }
        }
    }
    /* Scan sources, reusing complete content-versioned per-source caches. */
    const int cache_enabled = cache_dir != NULL && cache_dir[0] != 0;
    if (cache_enabled) {
#ifdef _WIN32
        if (_mkdir(cache_dir) != 0 && errno != EEXIST) { /* cache unavailable: compute normally */ }
#else
        if (mkdir(cache_dir, 0700) != 0 && errno != EEXIST) { }
#endif
    }
    Row *rows = NULL; size_t nrows = 0, caprows = 0;
    long long steps = 0;
    int timed_out = 0, cancelled = 0, budget_exhausted = 0;
    size_t ncompleted = 0;
    for (size_t si = 0; si < nsrc && ctx.status == 0 && !timed_out; si++) {
        Src *s = &src[si]; if (!s->ok) continue;
        if (qf_deadline && qf_now_ms() >= qf_deadline) { timed_out = 1; break; }
        if (sources_cancel_pending()) { cancelled = 1; timed_out = 1; break; }
        s->started = 1;
        if (cache_enabled) s->cache_state = 0;
        T06Docs cdocs; memset(&cdocs, 0, sizeof(cdocs));
        Buf id = {0};
        char *cpath = NULL;
        int cache_loaded = 0;
        int ready = 0;
        if (cache_enabled) {
            if (t06_identity_buf(&id, s, text_profile, ts ? hq_tradsimpl_digest(ts) : "none") != 0) {
                ctx.status = fail(&ctx, "out of memory building cache identity");
                goto source_cleanup;
            }
            cpath = t06_cache_path(cache_dir, &id);
            if (cpath && t06_cache_load(cpath, &id, &cdocs)) {
                cache_loaded = 1; ready = 1; s->cache_state = 1;
            }
        }
        if (!cache_loaded) {
            char alias[32]; snprintf(alias, sizeof(alias), "s%lu", (unsigned long)si);
            Buf sql = {0};
            buf_add(&sql, "SELECT "); quote_ident(&sql, s->key); buf_add(&sql, ", "); quote_ident(&sql, s->column);
            buf_add(&sql, " FROM "); quote_ident(&sql, alias); buf_add(&sql, "."); quote_ident(&sql, s->table);
            char qerr[512]; qerr[0] = 0; char *sqlz = dup_n(sql.p, sql.len); free(sql.p);
            HoloQueryCursor *cur = holo_query_open(cat, sqlz, qerr, sizeof(qerr));
            free(sqlz);
            if (!cur) { s->ok = 0; snprintf(s->reason, sizeof(s->reason), "missing_table_or_column_or_invalid: %s", qerr); goto source_cleanup; }
            char *rowbuf = (char *)malloc(4 * 1024 * 1024);
            if (!rowbuf) { holo_query_close(cur); ctx.status = fail(&ctx, "out of memory row buffer"); goto source_cleanup; }
            uint64_t ridx = 0; int scan_complete = 1;
            for (;;) {
                int st = holo_query_next(cur, rowbuf, 4 * 1024 * 1024, qerr, sizeof(qerr));
                if (st < 0) { ctx.status = fail(&ctx, qerr); break; }
                if (st == 0) break;
                size_t rlen = strlen(rowbuf);
                char rjerr[128];
                HoloJson *rj = holo_json_parse(rowbuf, rlen, rjerr, sizeof(rjerr));
                if (!rj) { ctx.status = fail(&ctx, "invalid row JSON from query engine"); break; }
                const HoloJsonValue *ro = holo_json_root(rj);
                const HoloJsonValue *kv = holo_json_get(ro, s->key);
                const HoloJsonValue *tv = holo_json_get(ro, s->column);
                char *key_json = NULL;
                if (kv) { size_t kl = 0; key_json = holo_json_stringify(kv, &kl); }
                if (!key_json) key_json = dup_n("null", 4);
                if (tv && holo_json_type(tv) == HOLO_JSON_STRING) {
                    size_t tl = 0; const char *txt = holo_json_get_string(tv, &tl);
                    HqTokList doc;
                    if (hq_tokenize_env_ts(text_profile, NULL, ts, HQ_TOKEN_ROLE_DOC,
                                           (const unsigned char *)txt, tl, &doc, qerr, sizeof(qerr)) != 0) {
                        ctx.status = fail(&ctx, qerr); free(key_json); holo_json_free(rj); break;
                    }
                    T06Doc cd;
                    if (t06_doc_copy(&cd, key_json, txt, tl, &doc) != 0) {
                        hq_tok_list_free(&doc); free(key_json); holo_json_free(rj);
                        ctx.status = fail(&ctx, "out of memory caching source row"); break;
                    }
                    hq_tok_list_free(&doc);
                    cd.source_row = ridx;
                    if (t06_docs_push(&cdocs, &cd) != 0) {
                        free(cd.key_json); free(cd.text); free(cd.toks); free(cd.tok_data);
                        free(key_json); holo_json_free(rj);
                        ctx.status = fail(&ctx, "out of memory growing source cache rows"); break;
                    }
                }
                free(key_json); holo_json_free(rj);
                ridx++;
                if ((ridx & 7) == 0 && sources_cancel_pending()) {
                    cancelled = 1; timed_out = 1; scan_complete = 0; break;
                }
                if ((ridx & 7) == 0 && qf_deadline && qf_now_ms() >= qf_deadline) {
                    timed_out = 1; scan_complete = 0; break;
                }
            }
            free(rowbuf); holo_query_close(cur);
            if (ctx.status == 0 && scan_complete && !timed_out) {
                ready = 1;
            }
        }
        if (ctx.status == 0 && ready && !timed_out) {
            size_t before_rows = nrows;
            (void)t06_emit_docs(&ctx, &cdocs, s, (int)si, &rows, &nrows, &caprows,
                                tptr, tlen, nt, ftptr, ftlen, fnt, fuzzy_threshold,
                                text_profile, ts, &steps, max_steps, qf_deadline, &timed_out,
                                &cancelled, &budget_exhausted, query, strlen(query));
            if (ctx.status == 0 && !timed_out) {
                s->completed = 1; ncompleted++;
                /* Publish a reusable source cache only after the complete
                 * source has also finished matching/scoring in this query. */
                if (cache_enabled && cpath && !cache_loaded) (void)t06_cache_save(cpath, &id, &cdocs);
            } else if (ctx.status == 0) {
                for (size_t r = before_rows; r < nrows; r++) {
                    free(rows[r].key_json); free(rows[r].text); free(rows[r].tf);
                }
                nrows = before_rows; s->docs = 0; s->dl_sum = 0;
                snprintf(s->reason, sizeof(s->reason), "%s",
                         cancelled ? "cancelled_before_source_complete" :
                         budget_exhausted ? "budget_exhausted_before_source_complete" :
                         "timeout_before_source_complete");
            }
        } else if (ctx.status == 0 && s->reason[0] == 0) {
            snprintf(s->reason, sizeof(s->reason), "%s",
                     timed_out ? (cancelled ? "cancelled_before_source_complete" :
                                   "timeout_before_source_complete") : "source_not_completed");
        }
source_cleanup:
        t06_docs_free(&cdocs); free(id.p); free(cpath);
        if (ctx.status != 0) break;
    }
    if (ctx.status != 0) {
        free(snap.p); holo_query_catalog_free(cat); holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
        return -1;
    }
    if (!timed_out && ncompleted < good && ((qf_deadline && qf_now_ms() >= qf_deadline) || sources_cancel_pending())) {
        timed_out = 1; if (sources_cancel_pending()) cancelled = 1;
    }
    if (timed_out && !allow_partial) {
        free(snap.p); holo_query_catalog_free(cat); holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
        if (cancelled) return fail(&ctx, "federated scan cancelled before completion; partial results require explicit --allow-partial");
        if (budget_exhausted) return fail(&ctx, "federated scan budget exhausted before completion; partial results require explicit --allow-partial");
        return fail(&ctx, "federated scan timeout exceeded (timeout-ms); partial results require --allow-partial");
    }
    if (ncompleted == 0) {
        free(snap.p); holo_query_catalog_free(cat); holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
        return fail(&ctx, timed_out ? (cancelled ? "federated scan cancelled before any source completed" :
                                       budget_exhausted ? "federated scan budget exhausted before any source completed" :
                                       "federated scan timed out before any source completed") :
                                     "no valid source completed federated search");
    }
    if (ncompleted < nsrc && (offset > 0 || (page_token && page_token[0]))) {
        free(snap.p); holo_query_catalog_free(cat); holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
        if (cancelled) return fail(&ctx, "cancelled partial results cannot be paginated/resumed (restart without --offset/--page-token)");
        if (budget_exhausted) return fail(&ctx, "budget-exhausted partial results cannot be paginated/resumed (restart without --offset/--page-token)");
        if (timed_out) return fail(&ctx, "timed-out partial results cannot be paginated/resumed (restart without --offset/--page-token)");
        return fail(&ctx, "incomplete source set partial results cannot be paginated/resumed (restart without --offset/--page-token)");
    }
    /* Global stats: N and dl_sum across all participating docs; df per term. */
    size_t N = 0; unsigned long long dl_sum = 0;
    for (size_t i = 0; i < nsrc; i++) if (src[i].completed) { N += src[i].docs; dl_sum += src[i].dl_sum; }
    if (max_steps > 0 && (long long)N > max_steps) {
        free(snap.p); holo_query_catalog_free(cat); holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
        return fail(&ctx, "federated scan budget exceeded (max-steps)");
    }
    size_t *df = (size_t *)calloc(nt ? nt : 1, sizeof(size_t));
    for (size_t i = 0; i < nrows; i++) for (size_t t = 0; t < nt; t++) if (rows[i].tf[t] > 0) df[t]++;
    double avgdl = N ? (double)dl_sum / (double)N : 0.0;
    const double k1 = 1.2, b = 0.75;
    size_t ncand = 0;
    for (size_t i = 0; i < nrows; i++) {
        Row *r = &rows[i]; double sc = 0.0;
        for (size_t t = 0; t < nt; t++) if (r->tf[t] > 0) {
            double idf = log(1.0 + ((double)N - (double)df[t] + 0.5) / ((double)df[t] + 0.5));
            double denom = (double)r->tf[t] + k1 * (1.0 - b + b * ((double)r->dl / (avgdl > 0 ? avgdl : 1.0)));
            sc += idf * ((double)r->tf[t] * (k1 + 1.0)) / denom;
        }
        r->score = sc;
        int cand = 0;
        if (fuzzy_threshold >= 0) cand = (r->fdist <= fuzzy_threshold);
        else cand = sc > 0.0;
        if (cand) rows[ncand++] = *r;
    }
    Row **ptrs = (Row **)malloc((ncand ? ncand : 1) * sizeof(Row *));
    for (size_t i = 0; i < ncand; i++) ptrs[i] = &rows[i];
    qsort(ptrs, ncand, sizeof(Row *), cmp_rows);
    /* Content grouping: keep first (best ordered) representative, gather provenance. */
    size_t *group_of = NULL; size_t ngroups = 0;
    int *is_rep = (int *)calloc(ncand ? ncand : 1, sizeof(int));
    if (group_by_content) {
        group_of = (size_t *)malloc((ncand ? ncand : 1) * sizeof(size_t));
        for (size_t i = 0; i < ncand; i++) {
            size_t g = (size_t)-1;
            for (size_t k = 0; k < ngroups; k++) {
                Row *rep = ptrs[k]; Row *r = ptrs[i];
                if (rep->text_len == r->text_len && (rep->text_len == 0 || memcmp(rep->text, r->text, r->text_len) == 0)) { g = k; break; }
            }
            if (g == (size_t)-1) { g = ngroups++; is_rep[i] = 1; }
            group_of[i] = g;
        }
    } else {
        for (size_t i = 0; i < ncand; i++) is_rep[i] = 1;
        ngroups = ncand;
    }
    size_t total_items = group_by_content ? ngroups : ncand;
    /* Output JSON. */
    Buf out = {0};
    int reusable_snapshot = !timed_out && ncompleted == nsrc;
    if (reusable_snapshot)
        buf_printf(&out, "{\"contract\":\"holo.sources.result.v1\",\"snapshot_id\":\"%s\",\"query\":", snapshot_id);
    else
        buf_add(&out, "{\"contract\":\"holo.sources.result.v1\",\"snapshot_id\":null,\"query\":");
    buf_json(&out, query, strlen(query));
    buf_printf(&out, ",\"ranking\":\"%s\",\"partial\":%s",
               fuzzy_threshold >= 0 ? "bm25_global+fuzzy" : "bm25_global",
               (ncompleted < nsrc) ? "true" : "false");
    if (timed_out && !cancelled && !budget_exhausted) buf_add(&out, ",\"timed_out\":true");
    if (cancelled) buf_add(&out, ",\"cancelled\":true");
    if (budget_exhausted) buf_add(&out, ",\"budget_exhausted\":true");
    if (ncompleted < nsrc) buf_printf(&out, ",\"completed_sources\":%lu", (unsigned long)ncompleted);
    if (cache_enabled) buf_add(&out, ",\"cache_enabled\":true");
    buf_printf(&out, ",\"total_matches\":%lu,\"offset\":%d,\"returned\":",
               (unsigned long)total_items, offset);
    size_t start = (size_t)offset < total_items ? (size_t)offset : total_items;
    size_t emitted = 0;
    for (size_t i = 0; i < ncand && emitted < (size_t)top_k; i++) {
        if (group_by_content && !is_rep[i]) continue;
        /* index among items (reps only when grouped) */
        size_t item_index = 0;
        for (size_t k = 0; k < i; k++) if (!group_by_content || is_rep[k]) item_index++;
        if (item_index < start) continue;
        emitted++;
    }
    buf_printf(&out, "%lu,\"global\":{\"N\":%lu,\"dl_sum\":%llu,\"avgdl\":%.17g,\"k1\":%.17g,\"b\":%.17g,\"log\":\"natural\",\"df\":{",
               (unsigned long)emitted, (unsigned long)N, dl_sum, avgdl, k1, b);
    for (size_t t = 0; t < nt; t++) {
        if (t) buf_add(&out, ",");
        buf_json(&out, (const char *)tptr[t], tlen[t]);
        buf_printf(&out, ":%lu", (unsigned long)df[t]);
    }
    buf_add(&out, "}},\"sources\":[");
    for (size_t i = 0; i < nsrc; i++) {
        if (i) buf_add(&out, ",");
        buf_add(&out, "{\"repo\":"); buf_json(&out, src[i].repo, strlen(src[i].repo));
        buf_add(&out, ",\"package\":"); buf_json(&out, src[i].package, strlen(src[i].package));
        buf_add(&out, ",\"path\":"); buf_json(&out, src[i].path, strlen(src[i].path));
        buf_add(&out, ",\"catalog_sha256\":\""); buf_add(&out, src[i].catalog_sha); buf_add(&out, "\",");
        const char *status = src[i].completed ? "ok" : (src[i].ok ? (src[i].started ? "interrupted" : "not_started") : "unavailable");
        buf_printf(&out, "\"file_size\":%lld,\"status\":\"%s\",\"participating\":%s", src[i].file_size,
                   status, src[i].completed ? "true" : "false");
        if (src[i].ok) { buf_add(&out, ",\"content_sha256\":"); buf_json(&out, src[i].content_sha, strlen(src[i].content_sha)); }
        if (src[i].cache_state >= 0) buf_printf(&out, ",\"cache\":\"%s\"", src[i].cache_state ? "hit" : "miss");
        if (src[i].completed) buf_printf(&out, ",\"docs\":%lu,\"dl_sum\":%lu", (unsigned long)src[i].docs, (unsigned long)src[i].dl_sum);
        else {
            const char *why = src[i].reason;
            char derived[96];
            if (src[i].ok && src[i].reason[0] == 0) {
                const char *base = !src[i].started ? "not_started" : "interrupted";
                const char *cause = cancelled ? "cancelled" : budget_exhausted ? "budget_exhausted" : timed_out ? "timeout" : "not_completed";
                snprintf(derived, sizeof(derived), "%s_due_to_%s", base, cause); why = derived;
            }
            buf_add(&out, ",\"reason\":"); buf_json(&out, why ? why : "unavailable", strlen(why ? why : "unavailable"));
        }
        buf_add(&out, "}");
    }
    buf_add(&out, "],\"results\":[");
    emitted = 0; size_t printed = 0;
    for (size_t i = 0; i < ncand && emitted < (size_t)top_k; i++) {
        if (group_by_content && !is_rep[i]) continue;
        size_t item_index = 0;
        for (size_t k = 0; k < i; k++) if (!group_by_content || is_rep[k]) item_index++;
        if (item_index < start) continue;
        Row *r = ptrs[i];
        if (printed++) buf_add(&out, ",");
        buf_add(&out, "{\"repo\":"); buf_json(&out, r->src->repo, strlen(r->src->repo));
        buf_add(&out, ",\"package\":"); buf_json(&out, r->src->package, strlen(r->src->package));
        buf_add(&out, ",\"path\":"); buf_json(&out, r->src->path, strlen(r->src->path));
        buf_printf(&out, ",\"catalog_sha256\":\"%s\",\"content_sha256\":\"%s\",\"table\":", r->src->catalog_sha, r->src->content_sha);
        buf_json(&out, r->src->table, strlen(r->src->table));
        buf_add(&out, ",\"column\":"); buf_json(&out, r->src->column, strlen(r->src->column));
        buf_add(&out, ",\"key_column\":"); buf_json(&out, r->src->key, strlen(r->src->key));
        buf_add(&out, ",\"key\":"); buf_add(&out, r->key_json);
        buf_printf(&out, ",\"row_index\":%llu,\"score\":%.17g", (unsigned long long)r->row_index, r->score);
        if (fuzzy_threshold >= 0) buf_printf(&out, ",\"fuzzy_distance\":%d", r->fdist);
        if (r->exact_original) buf_add(&out, ",\"exact_original\":true");
        buf_add(&out, ",\"text\":"); buf_json(&out, r->text, r->text_len);
        if (group_by_content) {
            buf_add(&out, ",\"sources\":[");
            int first = 1;
            size_t mygroup = group_of[i];
            for (size_t k = 0; k < ncand; k++) {
                if (group_of[k] != mygroup) continue;
                Row *g = ptrs[k];
                if (!first) buf_add(&out, ",");
                first = 0;
                buf_add(&out, "{\"repo\":"); buf_json(&out, g->src->repo, strlen(g->src->repo));
                buf_add(&out, ",\"package\":"); buf_json(&out, g->src->package, strlen(g->src->package));
                buf_add(&out, ",\"path\":"); buf_json(&out, g->src->path, strlen(g->src->path));
                buf_printf(&out, ",\"catalog_sha256\":\"%s\",\"content_sha256\":\"%s\",\"key\":", g->src->catalog_sha, g->src->content_sha);
                buf_add(&out, g->key_json);
                buf_printf(&out, ",\"row_index\":%llu}", (unsigned long long)g->row_index);
            }
            buf_add(&out, "]");
        }
        buf_add(&out, "}");
        emitted++;
    }
    buf_add(&out, "]}");
    *out_json = out.p;
    free(ptrs); free(group_of); free(is_rep); free(df); free(rows); free(src);
    free(snap.p); holo_query_catalog_free(cat); holo_json_free(mj); free(tptr); free(tlen); hq_tok_list_free(&qtok); hq_tradsimpl_free(ts);
    return 0;
}

int holo_sources_search_json(const char *manifest_path, const char *query,
                             int text_profile, const char *tradsimpl_dict,
                             int fuzzy_threshold, int top_k, int offset,
                             const char *page_token, int allow_partial,
                             int group_by_content, int max_handles,
                             long long max_steps, long long timeout_ms, char **out_json,
                             char *error, size_t error_len) {
    return sources_search_impl(manifest_path, query, text_profile, tradsimpl_dict,
                               fuzzy_threshold, top_k, offset, page_token, allow_partial,
                               group_by_content, max_handles, max_steps, timeout_ms, NULL,
                               out_json, error, error_len);
}
int holo_sources_search_cached_json(const char *manifest_path, const char *query,
                                    int text_profile, const char *tradsimpl_dict,
                                    int fuzzy_threshold, int top_k, int offset,
                                    const char *page_token, int allow_partial,
                                    int group_by_content, int max_handles,
                                    long long max_steps, long long timeout_ms,
                                    const char *cache_dir, char **out_json,
                                    char *error, size_t error_len) {
    return sources_search_impl(manifest_path, query, text_profile, tradsimpl_dict,
                               fuzzy_threshold, top_k, offset, page_token, allow_partial,
                               group_by_content, max_handles, max_steps, timeout_ms, cache_dir,
                               out_json, error, error_len);
}
void holo_sources_free(char *p) { free(p); }
