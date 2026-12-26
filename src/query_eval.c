/* SPDX-License-Identifier: Apache-2.0 */
/* holo-query value model, tokenizer, expression evaluation and aggregates. */
#include "query_internal.h"
#include "holo/json.h"
#include "holo/text_analysis.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <limits.h>

/* ---- arena ------------------------------------------------------------- */

#define HQ_ARENA_BLOCK 65536u

void hq_arena_init(HqArena *arena, size_t limit) {
    memset(arena, 0, sizeof(*arena));
    arena->limit = limit;
}

void hq_arena_free(HqArena *arena) {
    HqArenaBlock *b = arena->head;
    while (b != NULL) {
        HqArenaBlock *next = b->next;
        free(b);
        b = next;
    }
    arena->head = NULL;
    arena->total = 0;
}

void *hq_arena_alloc(HqArena *arena, size_t size) {
    if (size == 0) size = 1;
    if (size > (size_t)-1 - 64) return NULL;
    if (arena->limit != 0 && arena->total + size > arena->limit) return NULL;
    HqArenaBlock *b = arena->head;
    size_t aligned = (size + 7u) & ~(size_t)7u;
    if (b == NULL || b->cap - b->used < aligned) {
        size_t cap = size > HQ_ARENA_BLOCK ? size : HQ_ARENA_BLOCK;
        if (cap > (size_t)-1 - sizeof(HqArenaBlock)) return NULL;
        b = (HqArenaBlock *)malloc(sizeof(HqArenaBlock) + cap);
        if (b == NULL) return NULL;
        b->next = arena->head;
        b->used = 0;
        b->cap = cap;
        arena->head = b;
    }
    void *p = b->data + b->used;
    b->used += aligned;
    arena->total += size;
    return p;
}

char *hq_arena_strndup(HqArena *arena, const char *text, size_t len) {
    char *p = (char *)hq_arena_alloc(arena, len + 1);
    if (p == NULL) return NULL;
    memcpy(p, text, len);
    p[len] = '\0';
    return p;
}

char *hq_arena_strdup(HqArena *arena, const char *text) {
    return hq_arena_strndup(arena, text, strlen(text));
}

/* ---- values ------------------------------------------------------------ */

void hq_val_clear(HqVal *v) {
    if (v == NULL) return;
    if (v->owned && v->p != NULL) free((void *)v->p);
    memset(v, 0, sizeof(*v));
}

void hq_val_set_null(HqVal *v) {
    memset(v, 0, sizeof(*v));
    v->type = HQ_NULL;
}

void hq_val_set_int(HqVal *v, long long number) {
    memset(v, 0, sizeof(*v));
    v->type = HQ_INT;
    v->i = number;
}

void hq_val_set_real(HqVal *v, double number) {
    memset(v, 0, sizeof(*v));
    v->type = HQ_REAL;
    v->r = number;
}

void hq_val_set_text(HqVal *v, const char *text, size_t len) {
    memset(v, 0, sizeof(*v));
    v->type = HQ_TEXT;
    v->p = (const unsigned char *)malloc(len + 1);
    if (v->p == NULL) { v->type = HQ_NULL; return; }
    memcpy((void *)v->p, text, len);
    ((unsigned char *)v->p)[len] = '\0';
    v->n = len;
    v->owned = 1;
}

void hq_val_set_text_borrowed(HqVal *v, const char *text, size_t len) {
    memset(v, 0, sizeof(*v));
    v->type = HQ_TEXT;
    v->p = (const unsigned char *)text;
    v->n = len;
}

void hq_val_copy(HqVal *dst, const HqVal *src) {
    memset(dst, 0, sizeof(*dst));
    *dst = *src;
    dst->owned = 0;
    if ((src->type == HQ_TEXT || src->type == HQ_BLOB) && src->p != NULL) {
        unsigned char *copy = (unsigned char *)malloc(src->n == 0 ? 1 : src->n);
        if (copy == NULL) { dst->type = HQ_NULL; dst->p = NULL; dst->n = 0; return; }
        if (src->n != 0) memcpy(copy, src->p, src->n);
        dst->p = copy;
        dst->owned = 1;
    } else {
        dst->p = NULL;
        dst->n = 0;
    }
}

void hq_val_clone_arena(HqVal *dst, const HqVal *src, HqArena *arena) {
    *dst = *src;
    dst->owned = 0;
    if ((src->type == HQ_TEXT || src->type == HQ_BLOB) && src->p != NULL) {
        unsigned char *copy = (unsigned char *)hq_arena_alloc(arena, src->n == 0 ? 1 : src->n);
        if (copy == NULL) { dst->type = HQ_NULL; dst->p = NULL; dst->n = 0; return; }
        if (src->n != 0) memcpy(copy, src->p, src->n);
        dst->p = copy;
    } else {
        dst->p = NULL;
        dst->n = 0;
    }
}

int hq_val_to_double(const HqVal *v, double *out) {
    if (v == NULL) return 0;
    if (v->type == HQ_INT) { *out = (double)v->i; return 1; }
    if (v->type == HQ_REAL) { *out = v->r; return 1; }
    if (v->type == HQ_TEXT || v->type == HQ_BLOB) {
        size_t max = v->n < 200 ? v->n : 200;
        char buf[201];
        memcpy(buf, v->p, max);
        buf[max] = '\0';
        char *end = NULL;
        errno = 0;
        double d = strtod(buf, &end);
        if (end == buf) return 0;
        *out = d;
        return 1;
    }
    return 0;
}

static int parse_leading_int(const unsigned char *p, size_t n, long long *out) {
    size_t i = 0;
    while (i < n && isspace(p[i])) i++;
    size_t start = i;
    if (i < n && (p[i] == '+' || p[i] == '-')) i++;
    if (i >= n || !isdigit(p[i])) return 0;
    while (i < n && isdigit(p[i])) i++;
    if (i < n && (p[i] == '.' || p[i] == 'e' || p[i] == 'E')) return 0;
    char buf[64];
    size_t len = i - start;
    unsigned long long mag = 0;
    int neg = p[start] == '-';
    size_t k = start + ((p[start] == '+' || p[start] == '-') ? 1 : 0);
    for (; k < i; k++) {
        unsigned d = (unsigned)(p[k] - '0');
        if (mag > (ULLONG_MAX - d) / 10) return 0;
        mag = mag * 10 + d;
    }
    (void)len;
    if (neg) {
        if (mag > (unsigned long long)LLONG_MAX + 1ULL) return 0;
        *out = mag == (unsigned long long)LLONG_MAX + 1ULL ? LLONG_MIN : -(long long)mag;
    } else {
        if (mag > (unsigned long long)LLONG_MAX) return 0;
        *out = (long long)mag;
    }
    return 1;
}

int hq_val_to_int64(const HqVal *v, long long *out) {
    if (v == NULL) return 0;
    if (v->type == HQ_INT) { *out = v->i; return 1; }
    if (v->type == HQ_REAL) {
        if (!isfinite(v->r) || v->r < -9223372036854775808.0 || v->r >= 9223372036854775808.0)
            return 0;
        *out = (long long)v->r;
        return 1;
    }
    if (v->type == HQ_TEXT || v->type == HQ_BLOB) {
        /* SQLite numeric conversion accepts leading numeric text. */
        char buf[256];
        size_t n = v->n < 255 ? v->n : 255;
        memcpy(buf, v->p, n);
        buf[n] = '\0';
        char *end = NULL;
        errno = 0;
        double d = strtod(buf, &end);
        if (end == buf) return 0;
        if (d < -9223372036854775808.0 || d >= 9223372036854775808.0) return 0;
        *out = (long long)d;
        return 1;
    }
    return 0;
}

static int value_is_numeric(const HqVal *v) {
    return v->type == HQ_INT || v->type == HQ_REAL;
}

int hq_val_truth(const HqVal *v) {
    if (v == NULL || v->type == HQ_NULL) return -1;
    if (v->type == HQ_INT) return v->i != 0 ? 1 : 0;
    if (v->type == HQ_REAL) return v->r != 0.0 ? 1 : 0;
    double d = 0;
    if (hq_val_to_double(v, &d)) return d != 0.0 ? 1 : 0;
    return 0;
}

int hq_val_compare(const HqVal *a, const HqVal *b) {
    if (a->type == HQ_NULL && b->type == HQ_NULL) return 0;
    if (a->type == HQ_NULL) return -1;
    if (b->type == HQ_NULL) return 1;
    if (value_is_numeric(a) && value_is_numeric(b)) {
        if (a->type == HQ_INT && b->type == HQ_INT)
            return a->i < b->i ? -1 : (a->i > b->i ? 1 : 0);
        double x = a->type == HQ_INT ? (double)a->i : a->r;
        double y = b->type == HQ_INT ? (double)b->i : b->r;
        if (isnan(x) || isnan(y)) {
            if (isnan(x) && isnan(y)) return 0;
            return isnan(x) ? -1 : 1;
        }
        return x < y ? -1 : (x > y ? 1 : 0);
    }
    if (value_is_numeric(a)) return -1;
    if (value_is_numeric(b)) return 1;
    if (a->type == HQ_TEXT && b->type == HQ_BLOB) return -1;
    if (a->type == HQ_BLOB && b->type == HQ_TEXT) return 1;
    /* TEXT/TEXT or BLOB/BLOB: bytewise */
    size_t n = a->n < b->n ? a->n : b->n;
    int c = n == 0 ? 0 : memcmp(a->p, b->p, n);
    if (c != 0) return c < 0 ? -1 : 1;
    return a->n < b->n ? -1 : (a->n > b->n ? 1 : 0);
}

int hq_val_equals_num(const HqVal *a, const HqVal *b) {
    if (a->type == HQ_NULL || b->type == HQ_NULL) return 0;
    return hq_val_compare(a, b) == 0;
}

int hq_val_serialize(const HqVal *v, unsigned char **out, size_t *len) {
    size_t n = 0;
    unsigned char *buf = NULL;
    if (v->type == HQ_NULL) {
        buf = (unsigned char *)malloc(1);
        if (buf == NULL) return -1;
        buf[0] = 0; n = 1;
    } else if (v->type == HQ_INT) {
        buf = (unsigned char *)malloc(9);
        if (buf == NULL) return -1;
        buf[0] = 1;
        memcpy(buf + 1, &v->i, 8);
        n = 9;
    } else if (v->type == HQ_REAL) {
        /* integral reals compare equal to integers: canonicalize */
        if (isfinite(v->r) && v->r >= -9223372036854775808.0 &&
            v->r < 9223372036854775808.0 && (double)(long long)v->r == v->r) {
            long long iv = (long long)v->r;
            buf = (unsigned char *)malloc(9);
            if (buf == NULL) return -1;
            buf[0] = 1;
            memcpy(buf + 1, &iv, 8);
            n = 9;
        } else {
            double r = v->r == 0.0 ? 0.0 : v->r;
            buf = (unsigned char *)malloc(9);
            if (buf == NULL) return -1;
            buf[0] = 2;
            memcpy(buf + 1, &r, 8);
            n = 9;
        }
    } else {
        size_t total = 1 + 8 + v->n;
        buf = (unsigned char *)malloc(total);
        if (buf == NULL) return -1;
        buf[0] = v->type == HQ_TEXT ? 3 : 4;
        uint64_t ln = (uint64_t)v->n;
        memcpy(buf + 1, &ln, 8);
        if (v->n != 0) memcpy(buf + 9, v->p, v->n);
        n = total;
    }
    *out = buf;
    *len = n;
    return 0;
}

static uint64_t hash_bytes(const unsigned char *p, size_t n) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* ---- tokenizer (WP05 / htxt1 semantics, byte-length aware) ------------- */

static int tok_push(HqTokList *list, const unsigned char *bytes, size_t len,
                    size_t offset, size_t full_len) {
    if (list->count == list->cap) {
        size_t next = list->cap ? list->cap * 2 : 32;
        HqTok *grown = (HqTok *)realloc(list->items, next * sizeof(HqTok));
        if (grown == NULL) return -1;
        list->items = grown;
        list->cap = next;
    }
    HqTok *t = &list->items[list->count++];
    memset(t, 0, sizeof(*t));
    size_t copy = len < 15 ? len : 15;
    memcpy(t->bytes, bytes, copy);
    t->bytes[copy] = '\0';
    t->len = (unsigned char)copy;
    t->offset = offset;
    t->full_len = full_len;
    return 0;
}

int hq_tokenize_bytes(const unsigned char *text, size_t len, HqTokList *out) {
    memset(out, 0, sizeof(*out));
    size_t i = 0;
    while (i < len) {
        unsigned char c = text[i];
        if (c < 0x80) {
            if (!isalnum(c)) { i++; continue; }
            size_t start = i;
            while (i < len && text[i] < 0x80 && isalnum(text[i])) i++;
            char token[16];
            size_t used = 0;
            for (size_t k = start; k < i && used < 15; k++)
                token[used++] = (char)tolower(text[k]);
            if (tok_push(out, (const unsigned char *)token, used, start, i - start) != 0) {
                hq_tok_list_free(out);
                return -1;
            }
        } else {
            size_t n = 1;
            if ((c & 0xe0) == 0xc0) n = 2;
            else if ((c & 0xf0) == 0xe0) n = 3;
            else if ((c & 0xf8) == 0xf0) n = 4;
            if (i + n > len) n = len - i;
            /* Validate continuation bytes; stop before invalid bytes so
               malformed input still makes deterministic progress. */
            if (n > 1) {
                for (size_t k = 1; k < n; k++) {
                    if ((text[i + k] & 0xc0) != 0x80) { n = k; break; }
                }
            }
            if (tok_push(out, text + i, n, i, n) != 0) {
                hq_tok_list_free(out);
                return -1;
            }
            i += n;
        }
    }
    return 0;
}

static int tok_push_full(HqTokList *list, const unsigned char *bytes, size_t len,
                         size_t offset, size_t full_len) {
    if (list->count == list->cap) {
        size_t next = list->cap ? list->cap * 2 : 32;
        HqTok *grown = (HqTok *)realloc(list->items, next * sizeof(HqTok));
        if (grown == NULL) return -1;
        list->items = grown;
        list->cap = next;
    }
    HqTok *t = &list->items[list->count];
    memset(t, 0, sizeof(*t));
    unsigned char *val = (unsigned char *)malloc(len ? len : 1);
    if (val == NULL) return -1;
    if (len) memcpy(val, bytes, len);
    t->value = val;
    t->value_len = len;
    size_t copy = len < 15 ? len : 15;
    memcpy(t->bytes, bytes, copy);
    t->bytes[copy] = '\0';
    t->len = (unsigned char)copy;
    t->offset = offset;
    t->full_len = full_len;
    list->count++;
    return 0;
}

int hq_tokenize_profile(int profile, const unsigned char *text, size_t len,
                        HqTokList *out, char *error, size_t error_len) {
    if (profile == 0) return hq_tokenize_bytes(text, len, out);
    memset(out, 0, sizeof(*out));
    HoloTextAnalysis a;
    if (holo_text_analyze(text, len, (HoloTextProfile)profile, &a, error, error_len) != 0)
        return -1;
    HoloTextRange *tokens = NULL;
    size_t nt = 0;
    if (holo_text_tokenize(&a, &tokens, &nt, error, error_len) != 0) {
        holo_text_analysis_free(&a);
        return -1;
    }
    for (size_t i = 0; i < nt; i++) {
        size_t nr = 0; int flags = 0;
        if (holo_text_map_range(&a, tokens[i].start, tokens[i].end, NULL, 0, &nr,
                                &flags, error, error_len) != 0 || nr == 0) {
            free(tokens); holo_text_analysis_free(&a); hq_tok_list_free(out);
            if (nr == 0 && error != NULL && error_len > 0 && error[0] == '\0')
                snprintf(error, error_len, "token mapping produced no original range");
            return -1;
        }
        HoloTextRange *ranges = (HoloTextRange *)malloc(nr * sizeof(HoloTextRange));
        if (ranges == NULL) {
            free(tokens); holo_text_analysis_free(&a); hq_tok_list_free(out);
            if (error != NULL && error_len > 0) snprintf(error, error_len, "out of memory mapping token");
            return -1;
        }
        size_t got = 0;
        if (holo_text_map_range(&a, tokens[i].start, tokens[i].end, ranges, nr, &got,
                                &flags, error, error_len) != 0 || got == 0) {
            free(ranges); free(tokens); holo_text_analysis_free(&a); hq_tok_list_free(out);
            if (error != NULL && error_len > 0 && error[0] == '\0')
                snprintf(error, error_len, "token mapping failed");
            return -1;
        }
        size_t os = ranges[0].start, oe = ranges[got - 1].end;
        free(ranges);
        if (tok_push_full(out, a.text + tokens[i].start, tokens[i].end - tokens[i].start,
                          os, oe - os) != 0) {
            free(tokens); holo_text_analysis_free(&a); hq_tok_list_free(out);
            if (error != NULL && error_len > 0) snprintf(error, error_len, "out of memory tokenizing text");
            return -1;
        }
    }
    free(tokens);
    holo_text_analysis_free(&a);
    return 0;
}

int hq_tokenize_env(int profile, const HqTokenProvider *provider, int role,
                    const unsigned char *text, size_t len, HqTokList *out,
                    char *error, size_t error_len) {
    if (provider == NULL)
        return hq_tokenize_profile(profile, text, len, out, error, error_len);
    if (provider->tokenize == NULL || provider->release_tokens == NULL) {
        if (error != NULL) snprintf(error, error_len, "token provider is unavailable (incomplete interface)");
        return -1;
    }
    HqRetrievalTokenInput *rt = NULL;
    size_t n = 0;
    if (provider->tokenize(provider->ctx, role, text, len, &rt, &n, error, error_len) != 0)
        return -1;
    memset(out, 0, sizeof(*out));
    for (size_t i = 0; i < n; i++) {
        if (tok_push_full(out, rt[i].text, rt[i].text_len, rt[i].original_start,
                          rt[i].original_end - rt[i].original_start) != 0) {
            provider->release_tokens(provider->ctx, rt, n);
            hq_tok_list_free(out);
            if (error != NULL) snprintf(error, error_len, "out of memory copying injected tokens");
            return -1;
        }
    }
    provider->release_tokens(provider->ctx, rt, n);
    return 0;
}

/* T05 fuzzy operations compare complete tokens even when the legacy htxt1
 * profile is selected.  Legacy exact matching keeps its 15-byte prefix; fuzzy
 * uses the same token boundaries/ASCII lowercasing with full token values
 * (including CJK single code points and emoji). */
static int hq_tokenize_bytes_full(const unsigned char *text, size_t len, HqTokList *out) {
    memset(out, 0, sizeof(*out));
    size_t i = 0;
    while (i < len) {
        unsigned char c = text[i];
        if (c < 0x80) {
            if (!isalnum(c)) { i++; continue; }
            size_t start = i;
            while (i < len && text[i] < 0x80 && isalnum(text[i])) i++;
            size_t n = i - start;
            unsigned char *tmp = (unsigned char *)malloc(n ? n : 1);
            if (!tmp) { hq_tok_list_free(out); return -1; }
            for (size_t k = 0; k < n; k++) tmp[k] = (unsigned char)tolower(text[start + k]);
            int rc = tok_push_full(out, tmp, n, start, n);
            free(tmp);
            if (rc != 0) { hq_tok_list_free(out); return -1; }
        } else {
            size_t n = 1;
            if ((c & 0xe0) == 0xc0) n = 2; else if ((c & 0xf0) == 0xe0) n = 3; else if ((c & 0xf8) == 0xf0) n = 4;
            if (i + n > len) n = len - i;
            if (n > 1) for (size_t k = 1; k < n; k++) if ((text[i + k] & 0xc0) != 0x80) { n = k; break; }
            if (tok_push_full(out, text + i, n, i, n) != 0) { hq_tok_list_free(out); return -1; }
            i += n;
        }
    }
    return 0;
}
int hq_tokenize_fuzzy_terms(int profile, const HqTokenProvider *provider,
                                   const HqTradSimp *ts, int role,
                                   const unsigned char *text, size_t len,
                                   HqTokList *out, char *error, size_t error_len) {
    if (profile == 0 && provider == NULL) {
        if (ts == NULL) return hq_tokenize_bytes_full(text, len, out);
        return hq_tokenize_env_ts(1, NULL, ts, role, text, len, out, error, error_len);
    }
    return hq_tokenize_env_ts(profile, provider, ts, role, text, len, out, error, error_len);
}

int hq_tokenize_env_ts(int profile, const HqTokenProvider *provider,
                       const HqTradSimp *ts, int role,
                       const unsigned char *text, size_t len, HqTokList *out,
                       char *error, size_t error_len) {
    if (ts == NULL)
        return hq_tokenize_env(profile, provider, role, text, len, out, error, error_len);
    if (provider != NULL) {
        if (error != NULL) snprintf(error, error_len, "tradsimpl transform cannot be combined with injected tokens");
        return -1;
    }
    unsigned char *ttext = NULL; size_t tlen = 0;
    HqTradSimpMap *map = NULL; size_t mcount = 0;
    HqTradSimpHit *hits = NULL; size_t hcount = 0;
    if (hq_tradsimpl_transform(ts, text, len, &ttext, &tlen, &map, &mcount,
                               &hits, &hcount, error, error_len) != 0)
        return -1;
    HqTokList tmp;
    if (hq_tokenize_profile(profile, ttext, tlen, &tmp, error, error_len) != 0) {
        free(ttext); free(map); free(hits);
        return -1;
    }
    for (size_t i = 0; i < tmp.count; i++) {
        HqTok *t = &tmp.items[i];
        size_t ts_start = t->offset, ts_end = t->offset + t->full_len;
        size_t os = (size_t)-1, oe = 0;
        for (size_t k = 0; k < mcount; k++) {
            if (map[k].out_end <= ts_start || map[k].out_start >= ts_end) continue;
            if (os == (size_t)-1 || map[k].orig_start < os) os = map[k].orig_start;
            if (map[k].orig_end > oe) oe = map[k].orig_end;
        }
        if (os == (size_t)-1) { os = 0; oe = 0; }
        t->offset = os;
        t->full_len = oe > os ? oe - os : 0;
    }
    free(ttext); free(map); free(hits);
    *out = tmp;
    return 0;
}

void hq_tok_list_free(HqTokList *list) {
    for (size_t i = 0; i < list->count; i++) free(list->items[i].value);
    free(list->items);
    memset(list, 0, sizeof(*list));
}

/* ---- text helpers ------------------------------------------------------ */

static char *val_to_text_alloc(const HqVal *v) {
    if (v == NULL || v->type == HQ_NULL) return NULL;
    if (v->type == HQ_TEXT || v->type == HQ_BLOB) {
        char *s = (char *)malloc(v->n + 1);
        if (s == NULL) return NULL;
        if (v->n) memcpy(s, v->p, v->n);
        s[v->n] = '\0';
        return s;
    }
    char *s = (char *)malloc(64);
    if (s == NULL) return NULL;
    if (v->type == HQ_INT) snprintf(s, 64, "%lld", v->i);
    else snprintf(s, 64, "%.17g", v->r);
    return s;
}

HqAffinity hq_affinity_from_type(const char *declared) {
    if (declared == NULL) return HQ_AFF_NONE;
    char up[64];
    size_t n = strlen(declared);
    if (n >= sizeof(up)) n = sizeof(up) - 1;
    for (size_t i = 0; i < n; i++) up[i] = (char)toupper((unsigned char)declared[i]);
    up[n] = '\0';
    if (strstr(up, "CHAR") || strstr(up, "CLOB") || strstr(up, "TEXT")) return HQ_AFF_TEXT;
    if (strstr(up, "INT") || strstr(up, "REAL") || strstr(up, "FLOA") ||
        strstr(up, "DOUB") || strstr(up, "NUM") || strstr(up, "DEC") ||
        strstr(up, "BOOL")) return HQ_AFF_NUMERIC;
    return HQ_AFF_NONE;
}

int hq_apply_affinity(HqVal *v, HqAffinity affinity) {
    if (v == NULL || v->type == HQ_NULL || affinity == HQ_AFF_NONE) return 0;
    if (affinity == HQ_AFF_TEXT) {
        if (v->type == HQ_INT || v->type == HQ_REAL) {
            char buf[64];
            int n;
            if (v->type == HQ_INT) n = snprintf(buf, sizeof(buf), "%lld", v->i);
            else n = snprintf(buf, sizeof(buf), "%.17g", v->r);
            if (n < 0) return -1;
            hq_val_set_text(v, buf, (size_t)n);
        }
        return 0;
    }
    if (affinity == HQ_AFF_NUMERIC) {
        if (v->type != HQ_TEXT && v->type != HQ_BLOB) return 0;
        /* full-string numeric parse (SQLite affinity) */
        char buf[256];
        size_t n = v->n < sizeof(buf) - 1 ? v->n : sizeof(buf) - 1;
        memcpy(buf, v->p, n);
        buf[n] = '\0';
        char *end = NULL;
        while (*buf == ' ' || *buf == '\t' || *buf == '\n' || *buf == '\r') {
            memmove(buf, buf + 1, strlen(buf));
        }
        if (buf[0] == '\0') return 0;
        errno = 0;
        long long iv = strtoll(buf, &end, 10);
        if (end != buf && errno == 0) {
            char *e2 = end;
            while (*e2 == ' ' || *e2 == '\t' || *e2 == '\n' || *e2 == '\r') e2++;
            if (*e2 == '\0') {
                hq_val_clear(v);
                hq_val_set_int(v, iv);
                return 0;
            }
        }
        errno = 0;
        double dv = strtod(buf, &end);
        if (end != buf) {
            while (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r') end++;
            if (*end == '\0' && isfinite(dv)) {
                hq_val_clear(v);
                hq_val_set_real(v, dv);
            }
        }
        return 0;
    }
    return 0;
}

static HqAffinity expr_affinity(const HqExpr *e) {
    if (e == NULL) return HQ_AFF_NONE;
    if (e->kind == HQE_COLUMN) return e->affinity;
    if (e->kind == HQE_UNARY && e->op == HQOP_NEG) return expr_affinity(e->a);
    return HQ_AFF_NONE;
}

/* Apply SQLite-style comparison affinities between two operands. */
static void compare_prep(HqVal *l, HqVal *r, HqAffinity al, HqAffinity ar) {
    if (al == HQ_AFF_NONE && ar == HQ_AFF_NONE) return;
    if (al == HQ_AFF_TEXT && ar == HQ_AFF_NONE) {
        hq_apply_affinity(r, HQ_AFF_TEXT);
    } else if (ar == HQ_AFF_TEXT && al == HQ_AFF_NONE) {
        hq_apply_affinity(l, HQ_AFF_TEXT);
    } else if (al == HQ_AFF_NUMERIC && ar == HQ_AFF_NONE) {
        hq_apply_affinity(r, HQ_AFF_NUMERIC);
    } else if (ar == HQ_AFF_NUMERIC && al == HQ_AFF_NONE) {
        hq_apply_affinity(l, HQ_AFF_NUMERIC);
    } else if (al == HQ_AFF_NUMERIC && ar == HQ_AFF_TEXT) {
        hq_apply_affinity(r, HQ_AFF_NUMERIC);
    } else if (ar == HQ_AFF_NUMERIC && al == HQ_AFF_TEXT) {
        hq_apply_affinity(l, HQ_AFF_NUMERIC);
    } else if (al == HQ_AFF_TEXT && ar == HQ_AFF_TEXT) {
        /* both text columns: no conversion */
    }
}

static int compare_vals(HqVal *l, HqVal *r, HqAffinity al, HqAffinity ar, int *cmp) {
    compare_prep(l, r, al, ar);
    if (l->type == HQ_NULL || r->type == HQ_NULL) return 0;
    *cmp = hq_val_compare(l, r);
    return 1;
}

/* ---- LIKE -------------------------------------------------------------- */

static unsigned char fold_ascii(unsigned char c) {
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + 32) : c;
}

static int utf8_step(const unsigned char *s, size_t n, size_t pos) {
    if (pos >= n) return 1;
    unsigned char c = s[pos];
    int len = 1;
    if ((c & 0xe0) == 0xc0) len = 2;
    else if ((c & 0xf0) == 0xe0) len = 3;
    else if ((c & 0xf8) == 0xf0) len = 4;
    if (pos + (size_t)len > n) len = 1;
    return len;
}

static int like_match_rec(const unsigned char *pat, size_t pn, size_t pi,
                          const unsigned char *str, size_t sn, size_t si,
                          const unsigned char *esc, size_t esclen) {
    while (pi < pn) {
        unsigned char c = pat[pi];
        if (esclen > 0 && pi + esclen <= pn &&
            memcmp(pat + pi, esc, esclen) == 0) {
            pi += esclen;
            if (pi >= pn || si >= sn) return 0;
            size_t step = (size_t)utf8_step(pat, pn, pi);
            if (si + step > sn) return 0;
            for (size_t k = 0; k < step; k++)
                if (fold_ascii(pat[pi + k]) != fold_ascii(str[si + k])) return 0;
            pi += step; si += step;
            continue;
        }
        if (c == '%') {
            while (pi < pn && pat[pi] == '%') pi++;
            if (pi == pn) return 1;
            for (size_t k = si; k <= sn; k += (size_t)utf8_step(str, sn, k)) {
                if (like_match_rec(pat, pn, pi, str, sn, k, esc, esclen)) return 1;
                if (k == sn) break;
            }
            return 0;
        }
        if (si >= sn) return 0;
        if (c == '_') {
            size_t step = (size_t)utf8_step(str, sn, si);
            si += step;
            pi++;
            continue;
        }
        if (fold_ascii(c) != fold_ascii(str[si])) return 0;
        pi++; si++;
    }
    return si == sn;
}

static int like_match(const HqVal *val, const HqVal *pat,
                      const unsigned char *esc, size_t esclen) {
    char *s = val_to_text_alloc(val);
    char *p = val_to_text_alloc(pat);
    if (s == NULL || p == NULL) { free(s); free(p); return 0; }
    size_t sn = (val->type == HQ_TEXT || val->type == HQ_BLOB) ? val->n : strlen(s);
    size_t pn = (pat->type == HQ_TEXT || pat->type == HQ_BLOB) ? pat->n : strlen(p);
    int ok = like_match_rec((const unsigned char *)p, pn, 0,
                            (const unsigned char *)s, sn, 0, esc, esclen);
    free(s); free(p);
    return ok;
}

static int glob_match_rec(const unsigned char *p, size_t pn,
                          const unsigned char *s, size_t sn) {
    while (pn > 0) {
        unsigned char c = p[0];
        if (c == '*') {
            p++; pn--;
            while (pn > 0 && p[0] == '*') { p++; pn--; }
            if (pn == 0) return 1;
            for (size_t i = 0; i <= sn;) {
                if (glob_match_rec(p, pn, s + i, sn - i)) return 1;
                if (i == sn) break;
                i += utf8_step(s, sn, i);
            }
            return 0;
        }
        if (c == '?') {
            if (sn == 0) return 0;
            size_t st = utf8_step(s, sn, 0);
            if (st == 0) return 0;
            s += st; sn -= st; p++; pn--;
            continue;
        }
        if (c == '[') {
            size_t j = 1;
            int neg = 0;
            if (j < pn && (p[j] == '^' || p[j] == '!')) { neg = 1; j++; }
            int matched = 0, first = 1;
            while (j < pn && (p[j] != ']' || first)) {
                first = 0;
                if (j + 2 < pn && p[j + 1] == '-' && p[j + 2] != ']') {
                    unsigned char lo = p[j], hi = p[j + 2];
                    if (sn > 0 && s[0] >= lo && s[0] <= hi) matched = 1;
                    j += 3;
                } else {
                    if (sn > 0 && s[0] == p[j]) matched = 1;
                    j++;
                }
            }
            if (j >= pn) {
                if (sn == 0 || s[0] != '[') return 0;
                s++; sn--; p++; pn--;
                continue;
            }
            if (neg) matched = !matched;
            if (sn == 0 || !matched) return 0;
            size_t st = utf8_step(s, sn, 0);
            if (st == 0) return 0;
            s += st; sn -= st;
            p += j + 1; pn -= j + 1;
            continue;
        }
        size_t ps = (c < 0x80) ? 1 : utf8_step(p, pn, 0);
        if (ps == 0) ps = 1;
        if (sn < ps || memcmp(s, p, ps) != 0) return 0;
        s += ps; sn -= ps; p += ps; pn -= ps;
    }
    return sn == 0;
}

static int glob_match(const HqVal *val, const HqVal *pat) {
    char *s = val_to_text_alloc(val);
    char *p = val_to_text_alloc(pat);
    if (s == NULL || p == NULL) { free(s); free(p); return 0; }
    size_t sn = (val->type == HQ_TEXT || val->type == HQ_BLOB) ? val->n : strlen(s);
    size_t pn = (pat->type == HQ_TEXT || pat->type == HQ_BLOB) ? pat->n : strlen(p);
    int ok = glob_match_rec((const unsigned char *)p, pn,
                            (const unsigned char *)s, sn);
    free(s); free(p);
    return ok;
}

/* ---- full-text predicate over one value -------------------------------- */

static int tok_eq(const HqTok *a, const HqTok *b) {
    if (a->value != NULL || b->value != NULL) {
        if (a->value == NULL || b->value == NULL) return 0;
        return a->value_len == b->value_len &&
               (a->value_len == 0 || memcmp(a->value, b->value, a->value_len) == 0);
    }
    return a->len == b->len && memcmp(a->bytes, b->bytes, a->len) == 0;
}

/* Advance by one starting token so overlapping phrases remain observable.
 * Ranges always refer to the original bytes, including skipped separators. */
static int next_phrase(const HqTokList *doc, const HqTokList *q,
                       size_t *cursor, HqRange *hit) {
    if (!q->count || q->count > doc->count) return 0;
    while (*cursor <= doc->count - q->count) {
        size_t start = (*cursor)++, k = 0;
        while (k < q->count && tok_eq(&doc->items[start + k], &q->items[k])) k++;
        if (k == q->count) {
            const HqTok *last = &doc->items[start + k - 1];
            hit->start = doc->items[start].offset;
            hit->end = last->offset + last->full_len;
            return 1;
        }
    }
    return 0;
}

#define HQ_FUZZY_MAX_TOKEN_CP 512
#define HQ_FUZZY_STEP_BUDGET 1000000

static const unsigned char *fuzzy_tok_text(const HqTok *t, size_t *len) {
    if (t->value != NULL) { *len = t->value_len; return t->value; }
    *len = t->len;
    return (const unsigned char *)t->bytes;
}

static int fuzzy_token_min_distance(const HqTok *dt, const HqTokList *q,
                                    int threshold, size_t *steps_left,
                                    int *best_out, char *error, size_t error_len) {
    uint32_t *dcps = NULL; size_t dn = 0;
    size_t dtlen = 0;
    const unsigned char *dttext = fuzzy_tok_text(dt, &dtlen);
    if (hq_utf8_to_cps(dttext, dtlen, &dcps, &dn, error, error_len) != 0)
        return -1;
    if (dn > HQ_FUZZY_MAX_TOKEN_CP) {
        free(dcps);
        if (error != NULL) snprintf(error, error_len,
                                    "fuzzy token exceeds length budget (%d code points)",
                                    HQ_FUZZY_MAX_TOKEN_CP);
        return -1;
    }
    int best = threshold + 1;
    for (size_t i = 0; i < q->count; i++) {
        uint32_t *qcps = NULL; size_t qn = 0;
        size_t qtlen = 0;
        const unsigned char *qttext = fuzzy_tok_text(&q->items[i], &qtlen);
        if (hq_utf8_to_cps(qttext, qtlen, &qcps, &qn, error, error_len) != 0) { free(dcps); return -1; }
        if (qn > HQ_FUZZY_MAX_TOKEN_CP) {
            free(qcps); free(dcps);
            if (error != NULL) snprintf(error, error_len,
                                        "fuzzy query token exceeds length budget (%d code points)",
                                        HQ_FUZZY_MAX_TOKEN_CP);
            return -1;
        }
        if (*steps_left == 0) {
            free(qcps); free(dcps);
            if (error != NULL) snprintf(error, error_len, "fuzzy computation budget exhausted");
            return -1;
        }
        int d = 0; size_t used = 0;
        if (hq_levenshtein_cps(dcps, dn, qcps, qn, threshold, *steps_left, &used,
                               &d, error, error_len) != 0) {
            free(qcps); free(dcps);
            return -1;
        }
        *steps_left -= used;
        if (d < best) best = d;
        free(qcps);
        if (best == 0) break;
    }
    free(dcps);
    *best_out = best;
    return 0;
}

static int fuzzy_min_distance_tokens(const HqTokList *doc, const HqTokList *q,
                                     int threshold, int *best_out, char *error,
                                     size_t error_len) {
    int best = threshold + 1;
    size_t steps_left = HQ_FUZZY_STEP_BUDGET;
    for (size_t i = 0; i < doc->count; i++) {
        int d = threshold + 1;
        if (fuzzy_token_min_distance(&doc->items[i], q, threshold, &steps_left, &d,
                                     error, error_len) != 0) return -1;
        if (d < best) best = d;
        if (best == 0) break;
    }
    *best_out = best;
    return 0;
}

static int match_tokens_text(const HqVal *val, const HqTokList *q, int mode,
                             size_t gap, int profile, const HqTokenProvider *provider,
                             const HqTradSimp *ts,
                             int *result) {
    *result = 0;
    if (val->type == HQ_NULL) return 0; /* unknown handled by caller */
    if (val->type != HQ_TEXT) { *result = 0; return 1; }
    HqTokList doc;
    if (hq_tokenize_env_ts(profile, provider, ts, HQ_TOKEN_ROLE_DOC, val->p, val->n,
                           &doc, NULL, 0) != 0) return -1;
    if (mode == 0) {
        int all = 1;
        for (size_t t = 0; t < q->count && all; t++) {
            int found = 0;
            for (size_t i = 0; i < doc.count; i++) {
                if (tok_eq(&doc.items[i], &q->items[t])) { found = 1; break; }
            }
            if (!found) all = 0;
        }
        *result = all;
    } else if (mode == 1) {
        size_t cursor = 0;
        HqRange hit;
        *result = next_phrase(&doc, q, &cursor, &hit);
    } else if (mode == 3) {
        /* MATCH_ANY: the document contains at least one distinct query token. */
        for (size_t t = 0; t < q->count && !*result; t++) {
            for (size_t i = 0; i < doc.count; i++) {
                if (tok_eq(&doc.items[i], &q->items[t])) { *result = 1; break; }
            }
        }
    } else {
        /* Near: query tokens fit in a window of `gap` token positions. */
        if (gap == 0 || doc.count == 0 || q->count > gap) {
            *result = 0;
        } else {
            /* distinct query token list and required multiplicity */
            HqTok *uniq = (HqTok *)calloc(q->count, sizeof(HqTok));
            size_t *need = (size_t *)calloc(q->count, sizeof(size_t));
            size_t *have = (size_t *)calloc(q->count, sizeof(size_t));
            if (!uniq || !need || !have) {
                free(uniq); free(need); free(have); hq_tok_list_free(&doc); return -1;
            }
            size_t nun = 0;
            for (size_t t = 0; t < q->count; t++) {
                size_t u = 0;
                while (u < nun && !tok_eq(&uniq[u], &q->items[t])) u++;
                if (u == nun) uniq[nun++] = q->items[t];
                need[u]++;
            }
            /* map each doc token to unique query index or SIZE_MAX */
            size_t *dindex = (size_t *)malloc((doc.count ? doc.count : 1) * sizeof(size_t));
            if (!dindex) { free(uniq); free(need); free(have); hq_tok_list_free(&doc); return -1; }
            for (size_t i = 0; i < doc.count; i++) {
                size_t u = 0;
                while (u < nun && !tok_eq(&doc.items[i], &uniq[u])) u++;
                dindex[i] = u < nun ? u : (size_t)-1;
            }
            size_t covered = 0;
            size_t left = 0;
            for (size_t right = 0; right < doc.count && !*result; right++) {
                size_t u = dindex[right];
                if (u != (size_t)-1) {
                    if (have[u] < need[u]) covered++;
                    have[u]++;
                }
                while (covered == q->count) {
                    if (right - left + 1 <= gap) { *result = 1; break; }
                    size_t ul = dindex[left];
                    if (ul != (size_t)-1) {
                        if (have[ul] <= need[ul]) covered--;
                        have[ul]--;
                    }
                    left++;
                }
                if (covered == q->count && right - left + 1 <= gap) *result = 1;
            }
            free(dindex); free(uniq); free(need); free(have);
        }
    }
    hq_tok_list_free(&doc);
    return 1;
}

/* Shared range collector.  With out == NULL nothing is written and every
 * match is counted; otherwise at most cap ranges are materialised. */
static int match_ranges_impl(const HqVal *value, const unsigned char *query,
                             size_t query_len, int mode, size_t gap,
                             int profile, const HqTokenProvider *provider,
                             const HqTradSimp *ts,
                             HqRange *out, size_t cap, size_t *count) {
    if (count != NULL) *count = 0;
    if (value == NULL || value->type != HQ_TEXT || (out == NULL && cap == 0)) return 0;
    HqTokList doc, q;
    if ((mode == 4 ? hq_tokenize_fuzzy_terms(profile, provider, ts, HQ_TOKEN_ROLE_DOC, value->p, value->n,
                                              &doc, NULL, 0)
                   : hq_tokenize_env_ts(profile, provider, ts, HQ_TOKEN_ROLE_DOC, value->p, value->n,
                                        &doc, NULL, 0)) != 0) return -1;
    if ((mode == 4 ? hq_tokenize_fuzzy_terms(profile, provider, ts, HQ_TOKEN_ROLE_QUERY,
                                              query ? query : (const unsigned char *)"",
                                              query ? query_len : 0, &q, NULL, 0)
                   : hq_tokenize_env_ts(profile, provider, ts, HQ_TOKEN_ROLE_QUERY,
                                        query ? query : (const unsigned char *)"",
                                        query ? query_len : 0, &q, NULL, 0)) != 0) {
        hq_tok_list_free(&doc);
        return -1;
    }
    size_t used = 0;
    if (mode == 4) {
        size_t steps_left = HQ_FUZZY_STEP_BUDGET;
        for (size_t i = 0; i < doc.count; i++) {
            int d = (int)gap + 1;
            if (fuzzy_token_min_distance(&doc.items[i], &q, (int)gap, &steps_left, &d,
                                         NULL, 0) != 0) {
                hq_tok_list_free(&doc); hq_tok_list_free(&q);
                return -1;
            }
            if (d <= (int)gap) {
                if (out != NULL && used < cap) {
                    out[used].start = doc.items[i].offset;
                    out[used].end = doc.items[i].offset + doc.items[i].full_len;
                }
                used++;
            }
        }
        if (out != NULL && used > cap) used = cap;
    } else if (mode == 0 || mode == 3) {
        for (size_t t = 0; t < q.count && used < cap; t++) {
            int dup = 0;
            for (size_t k = 0; k < t; k++) {
                if (tok_eq(&q.items[k], &q.items[t])) { dup = 1; break; }
            }
            if (dup) continue;
            for (size_t i = 0; i < doc.count; i++) {
                if (tok_eq(&doc.items[i], &q.items[t])) {
                    if (used >= cap) break;
                    if (out != NULL) {
                        out[used].start = doc.items[i].offset;
                        out[used].end = doc.items[i].offset + doc.items[i].full_len;
                    }
                    used++;
                }
            }
        }
    } else if (mode == 1) {
        size_t cursor = 0;
        HqRange tmp;
        while (used < cap && next_phrase(&doc, &q, &cursor, used < cap && out != NULL ? &out[used] : &tmp)) used++;
    } else if (gap > 0 && doc.count > 0 && q.count <= gap) {
        HqTok *uniq = (HqTok *)calloc(q.count ? q.count : 1, sizeof(HqTok));
        size_t *need = (size_t *)calloc(q.count ? q.count : 1, sizeof(size_t));
        size_t *have = (size_t *)calloc(q.count ? q.count : 1, sizeof(size_t));
        size_t *dindex = (size_t *)malloc((doc.count ? doc.count : 1) * sizeof(size_t));
        if (uniq == NULL || need == NULL || have == NULL || dindex == NULL) {
            free(uniq); free(need); free(have); free(dindex);
            hq_tok_list_free(&doc); hq_tok_list_free(&q);
            return -1;
        }
        size_t nun = 0;
        for (size_t t = 0; t < q.count; t++) {
            size_t u = 0;
            while (u < nun && !tok_eq(&uniq[u], &q.items[t])) u++;
            if (u == nun) uniq[nun++] = q.items[t];
            need[u]++;
        }
        for (size_t i = 0; i < doc.count; i++) {
            size_t u = 0;
            while (u < nun && !tok_eq(&doc.items[i], &uniq[u])) u++;
            dindex[i] = u < nun ? u : (size_t)-1;
        }
        size_t covered = 0, left = 0;
        for (size_t right = 0; right < doc.count && used < cap; right++) {
            size_t u = dindex[right];
            if (u != (size_t)-1) {
                if (have[u] < need[u]) covered++;
                have[u]++;
            }
            while (covered == q.count) {
                if (right - left + 1 <= gap) {
                    if (out != NULL) {
                        out[used].start = doc.items[left].offset;
                        out[used].end = doc.items[right].offset + doc.items[right].full_len;
                    }
                    used++;
                    break;
                }
                size_t ul = dindex[left];
                if (ul != (size_t)-1) {
                    if (have[ul] <= need[ul]) covered--;
                    have[ul]--;
                }
                left++;
            }
        }
        free(uniq); free(need); free(have); free(dindex);
    }
    hq_tok_list_free(&doc);
    hq_tok_list_free(&q);
    if (count != NULL) *count = used;
    return 0;
}

int hq_match_ranges(const HqVal *value, const unsigned char *query,
                    size_t query_len, int mode, size_t gap, int profile,
                    const HqTokenProvider *provider, const HqTradSimp *ts,
                    HqRange *out, size_t cap, size_t *count) {
    if (count != NULL) *count = 0;
    if (out == NULL || cap == 0) return 0;
    return match_ranges_impl(value, query, query_len, mode, gap, profile, provider, ts, out, cap, count);
}

int hq_match_range_total(const HqVal *value, const unsigned char *query,
                         size_t query_len, int mode, size_t gap, int profile,
                         const HqTokenProvider *provider, const HqTradSimp *ts,
                         size_t *total) {
    if (total != NULL) *total = 0;
    size_t n = 0;
    int rc = match_ranges_impl(value, query, query_len, mode, gap, profile, provider, ts, NULL,
                               (size_t)-1, &n);
    if (total != NULL) *total = n;
    return rc;
}

/* ---- scalar functions -------------------------------------------------- */

/* Resolve a small JSON path: optional '$', then '.key' and '[index]' steps.
 * Missing keys/indices resolve to NULL rather than an error. */
static int json_walk_path(const HoloJsonValue *root, const char *path,
                          size_t path_len, const HoloJsonValue **out) {
    const HoloJsonValue *cur = root;
    size_t i = 0;
    if (path_len > 0 && path[0] == '$') i = 1;
    while (i < path_len && cur != NULL) {
        if (path[i] == '.') {
            i++;
            if (i < path_len && (path[i] == '"' || path[i] == '\'')) {
                char quote = path[i++];
                char key[256];
                size_t key_len = 0;
                int closed = 0;
                while (i < path_len) {
                    char ch = path[i++];
                    if (ch == quote) { closed = 1; break; }
                    if (ch == '\\' && i < path_len) ch = path[i++];
                    if (key_len + 1 >= sizeof(key)) return -1;
                    key[key_len++] = ch;
                }
                if (!closed) return -1;
                key[key_len] = '\0';
                if (holo_json_type(cur) == HOLO_JSON_OBJECT)
                    cur = holo_json_get(cur, key);
                else
                    cur = NULL;
            } else {
                size_t start = i;
                while (i < path_len && path[i] != '.' && path[i] != '[') i++;
                size_t key_len = i - start;
                if (key_len == 0 || key_len >= 256) return -1;
                char key[256];
                memcpy(key, path + start, key_len);
                key[key_len] = '\0';
                if (holo_json_type(cur) == HOLO_JSON_OBJECT)
                    cur = holo_json_get(cur, key);
                else
                    cur = NULL;
            }
        } else if (path[i] == '[') {
            i++;
            if (i >= path_len) return -1;
            if (path[i] == '\'' || path[i] == '"') {
                char quote = path[i++];
                char key[256];
                size_t key_len = 0;
                int closed = 0;
                while (i < path_len) {
                    char ch = path[i++];
                    if (ch == quote) { closed = 1; break; }
                    if (ch == '\\' && i < path_len) ch = path[i++];
                    if (key_len + 1 >= sizeof(key)) return -1;
                    key[key_len++] = ch;
                }
                if (!closed || i >= path_len || path[i] != ']') return -1;
                i++;
                key[key_len] = '\0';
                if (holo_json_type(cur) == HOLO_JSON_OBJECT)
                    cur = holo_json_get(cur, key);
                else
                    cur = NULL;
            } else {
                int from_end = 0;
                if (path[i] == '#') { from_end = 1; i++; }
                int negative = 0;
                if (path[i] == '-') { negative = 1; i++; }
                if (from_end && i < path_len && path[i] == ']') {
                    /* SQLite's "$[#]" denotes an out-of-range/no selected value. */
                    i++;
                    cur = NULL;
                    continue;
                }
                if (i >= path_len || path[i] < '0' || path[i] > '9') return -1;
                size_t index = 0;
                while (i < path_len && path[i] >= '0' && path[i] <= '9') {
                    if (index > ((size_t)-1 - (size_t)(path[i] - '0')) / 10) return -1;
                    index = index * 10 + (size_t)(path[i] - '0');
                    i++;
                }
                if (i >= path_len || path[i] != ']') return -1;
                i++;
                if (holo_json_type(cur) == HOLO_JSON_ARRAY) {
                    size_t size = holo_json_size(cur);
                    if (negative || from_end) {
                        if (index == 0 || index > size) cur = NULL;
                        else cur = holo_json_at(cur, size - index);
                    } else {
                        cur = holo_json_at(cur, index);
                    }
                } else {
                    cur = NULL;
                }
            }
        } else if (i == 0) {
            /* Bare "key.sub" form without a leading '$.'. */
            size_t start = i;
            while (i < path_len && path[i] != '.' && path[i] != '[') i++;
            size_t key_len = i - start;
            if (key_len == 0 || key_len >= 256) return -1;
            char key[256];
            memcpy(key, path + start, key_len);
            key[key_len] = '\0';
            if (holo_json_type(cur) == HOLO_JSON_OBJECT)
                cur = holo_json_get(cur, key);
            else
                cur = NULL;
        } else {
            return -1;
        }
    }
    *out = cur;
    return 0;
}

static int json_value_to_hq(const HoloJsonValue *value, HqVal *out,
                            char *error, size_t error_len) {
    if (value == NULL || holo_json_type(value) == HOLO_JSON_NULL) {
        hq_val_set_null(out);
        return 0;
    }
    switch (holo_json_type(value)) {
    case HOLO_JSON_BOOL: {
        int b = 0;
        if (!holo_json_get_bool(value, &b)) return -1;
        hq_val_set_int(out, b ? 1 : 0);
        return 0;
    }
    case HOLO_JSON_INTEGER: {
        long long n = 0;
        if (!holo_json_get_integer(value, &n)) return -1;
        hq_val_set_int(out, n);
        return 0;
    }
    case HOLO_JSON_REAL: {
        double d = 0;
        if (!holo_json_get_real(value, &d)) return -1;
        hq_val_set_real(out, d);
        return 0;
    }
    case HOLO_JSON_STRING: {
        size_t len = 0;
        const char *text = holo_json_get_string(value, &len);
        if (text == NULL) return -1;
        hq_val_set_text(out, text, len);
        return 0;
    }
    case HOLO_JSON_ARRAY:
    case HOLO_JSON_OBJECT: {
        size_t len = 0;
        char *text = holo_json_stringify(value, &len);
        if (text == NULL) {
            if (error != NULL && error_len > 0)
                snprintf(error, error_len, "out of memory serializing extracted JSON value");
            return -1;
        }
        hq_val_set_text(out, text, len);
        out->json = 1;
        free(text);
        return 0;
    }
    default:
        return -1;
    }
}

static int json_buf_append(char **buf, size_t *len, size_t *cap,
                           const char *text, size_t text_len) {
    if (text_len >= SIZE_MAX - *len) return -1;
    if (*len + text_len + 1 > *cap) {
        size_t next = *cap ? *cap : 64;
        while (next < *len + text_len + 1) {
            if (next > ((size_t)-1) / 2) return -1;
            next *= 2;
        }
        char *grown = (char *)realloc(*buf, next);
        if (grown == NULL) return -1;
        *buf = grown;
        *cap = next;
    }
    if (text_len) memcpy(*buf + *len, text, text_len);
    *len += text_len;
    (*buf)[*len] = '\0';
    return 0;
}

static int json_buf_append_quoted(char **buf, size_t *len, size_t *cap,
                                  const char *text) {
    if (json_buf_append(buf, len, cap, "\"", 1) != 0) return -1;
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++) {
        const char *escaped = NULL;
        char unicode[7];
        switch (*p) {
        case '"': escaped = "\\\""; break;
        case '\\': escaped = "\\\\"; break;
        case '\b': escaped = "\\b"; break;
        case '\f': escaped = "\\f"; break;
        case '\n': escaped = "\\n"; break;
        case '\r': escaped = "\\r"; break;
        case '\t': escaped = "\\t"; break;
        default:
            if (*p < 0x20) {
                snprintf(unicode, sizeof(unicode), "\\u%04x", (unsigned)*p);
                escaped = unicode;
            }
            break;
        }
        if (escaped != NULL) {
            if (json_buf_append(buf, len, cap, escaped, strlen(escaped)) != 0) return -1;
        } else if (json_buf_append(buf, len, cap, (const char *)p, 1) != 0) {
            return -1;
        }
    }
    return json_buf_append(buf, len, cap, "\"", 1);
}

static int json_object_keys_text(const HoloJsonValue *object,
                                 char **out, size_t *out_len) {
    char *buf = NULL;
    size_t len = 0, cap = 0;
    if (json_buf_append(&buf, &len, &cap, "[", 1) != 0) return -1;
    size_t count = holo_json_size(object);
    for (size_t i = 0; i < count; i++) {
        const char *key = holo_json_key(object, i);
        if (key == NULL) { free(buf); return -1; }
        if (i > 0 && json_buf_append(&buf, &len, &cap, ",", 1) != 0) {
            free(buf); return -1;
        }
        if (json_buf_append_quoted(&buf, &len, &cap, key) != 0) {
            free(buf); return -1;
        }
    }
    if (json_buf_append(&buf, &len, &cap, "]", 1) != 0) {
        free(buf); return -1;
    }
    *out = buf;
    *out_len = len;
    return 0;
}

/* Collect all children of an array/object into a compact JSON array. */
static int json_children_array_text(const HoloJsonValue *parent, int object_mode,
                                    char **out, size_t *out_len) {
    char *buf = NULL;
    size_t len = 0, cap = 0;
    if (json_buf_append(&buf, &len, &cap, "[", 1) != 0) return -1;
    size_t count = holo_json_size(parent);
    for (size_t i = 0; i < count; i++) {
        const HoloJsonValue *child = NULL;
        if (object_mode) {
            const char *key = holo_json_key(parent, i);
            if (key == NULL) { free(buf); return -1; }
            child = holo_json_get(parent, key);
        } else {
            child = holo_json_at(parent, i);
        }
        size_t child_len = 0;
        char *child_text = child != NULL ? holo_json_stringify(child, &child_len) : NULL;
        if (child != NULL && child_text == NULL) { free(buf); return -1; }
        if (i > 0 && json_buf_append(&buf, &len, &cap, ",", 1) != 0) {
            free(child_text); free(buf); return -1;
        }
        if (child != NULL &&
            json_buf_append(&buf, &len, &cap, child_text, child_len) != 0) {
            free(child_text); free(buf); return -1;
        }
        free(child_text);
    }
    if (json_buf_append(&buf, &len, &cap, "]", 1) != 0) {
        free(buf); return -1;
    }
    *out = buf;
    *out_len = len;
    return 0;
}

static int json_buf_append_hq_text(char **buf, size_t *len, size_t *cap,
                                   const unsigned char *text, size_t text_len) {
    if (json_buf_append(buf, len, cap, "\"", 1) != 0) return -1;
    for (size_t i = 0; i < text_len; i++) {
        unsigned char c = text[i];
        const char *escaped = NULL;
        char unicode[7];
        switch (c) {
        case '"': escaped = "\\\""; break;
        case '\\': escaped = "\\\\"; break;
        case '\b': escaped = "\\b"; break;
        case '\f': escaped = "\\f"; break;
        case '\n': escaped = "\\n"; break;
        case '\r': escaped = "\\r"; break;
        case '\t': escaped = "\\t"; break;
        default:
            if (c < 0x20) {
                snprintf(unicode, sizeof(unicode), "\\u%04x", (unsigned)c);
                escaped = unicode;
            }
            break;
        }
        if (escaped != NULL) {
            if (json_buf_append(buf, len, cap, escaped, strlen(escaped)) != 0)
                return -1;
        } else if (json_buf_append(buf, len, cap, (const char *)&c, 1) != 0) {
            return -1;
        }
    }
    return json_buf_append(buf, len, cap, "\"", 1);
}

static int hq_value_to_json_text(const HqVal *value, char **out, size_t *out_len) {
    char *buf = NULL;
    size_t len = 0, cap = 0;
    char number[64];
    if (value == NULL || value->type == HQ_NULL) {
        if (json_buf_append(&buf, &len, &cap, "null", 4) != 0) return -1;
    } else if (value->type == HQ_INT) {
        int n = snprintf(number, sizeof(number), "%lld", value->i);
        if (n < 0 || json_buf_append(&buf, &len, &cap, number, (size_t)n) != 0) {
            free(buf); return -1;
        }
    } else if (value->type == HQ_REAL) {
        if (!isfinite(value->r)) {
            if (json_buf_append(&buf, &len, &cap, "null", 4) != 0) {
                free(buf); return -1;
            }
        } else {
            int n = snprintf(number, sizeof(number), "%.17g", value->r);
            if (n < 0 || json_buf_append(&buf, &len, &cap, number, (size_t)n) != 0) {
                free(buf); return -1;
            }
        }
    } else if ((value->type == HQ_TEXT || value->type == HQ_BLOB) && value->json) {
        if (json_buf_append(&buf, &len, &cap, (const char *)value->p,
                            value->n) != 0) {
            free(buf);
            return -1;
        }
    } else if (value->type == HQ_TEXT || value->type == HQ_BLOB) {
        if (json_buf_append_hq_text(&buf, &len, &cap, value->p, value->n) != 0) {
            free(buf); return -1;
        }
    } else {
        if (json_buf_append(&buf, &len, &cap, "null", 4) != 0) return -1;
    }
    *out = buf;
    *out_len = len;
    return 0;
}

static int json_pretty_value(const HoloJsonValue *value, const char *indent,
                             size_t indent_len, int depth, char **buf,
                             size_t *len, size_t *cap) {
    HoloJsonType type = holo_json_type(value);
    if (type != HOLO_JSON_ARRAY && type != HOLO_JSON_OBJECT) {
        size_t text_len = 0;
        char *text = holo_json_stringify(value, &text_len);
        if (text == NULL) return -1;
        int rc = json_buf_append(buf, len, cap, text, text_len);
        free(text);
        return rc;
    }
    int object = type == HOLO_JSON_OBJECT;
    if (json_buf_append(buf, len, cap, object ? "{" : "[", 1) != 0) return -1;
    size_t count = holo_json_size(value);
    if (count > 0) {
        if (json_buf_append(buf, len, cap, "\n", 1) != 0) return -1;
        for (size_t i = 0; i < count; i++) {
            for (int d = 0; d <= depth; d++) {
                if (indent_len > 0 &&
                    json_buf_append(buf, len, cap, indent, indent_len) != 0)
                    return -1;
            }
            const HoloJsonValue *child = NULL;
            if (object) {
                const char *key = holo_json_key(value, i);
                if (key == NULL) return -1;
                if (json_buf_append_hq_text(buf, len, cap,
                                            (const unsigned char *)key,
                                            strlen(key)) != 0 ||
                    json_buf_append(buf, len, cap, ": ", 2) != 0)
                    return -1;
                child = holo_json_get(value, key);
            } else {
                child = holo_json_at(value, i);
            }
            if (child == NULL ||
                json_pretty_value(child, indent, indent_len, depth + 1,
                                  buf, len, cap) != 0)
                return -1;
            if (i + 1 < count && json_buf_append(buf, len, cap, ",", 1) != 0)
                return -1;
            if (json_buf_append(buf, len, cap, "\n", 1) != 0) return -1;
        }
        for (int d = 0; d < depth; d++) {
            if (indent_len > 0 &&
                json_buf_append(buf, len, cap, indent, indent_len) != 0)
                return -1;
        }
    }
    return json_buf_append(buf, len, cap, object ? "}" : "]", 1);
}

/* RFC 7396-style merge patch, emitted as compact JSON text.  A NULL patch
 * value removes an object member only while merging into an object. */
static int json_merge_patch_append(const HoloJsonValue *target,
                                   const HoloJsonValue *patch, char **buf,
                                   size_t *len, size_t *cap) {
    if (patch == NULL) return -1;
    if (holo_json_type(patch) != HOLO_JSON_OBJECT) {
        size_t patch_len = 0;
        char *text = holo_json_stringify(patch, &patch_len);
        if (text == NULL) return -1;
        int rc = json_buf_append(buf, len, cap, text, patch_len);
        free(text);
        return rc;
    }
    if (json_buf_append(buf, len, cap, "{", 1) != 0) return -1;
    int have_member = 0;
    size_t target_count = (target != NULL && holo_json_type(target) == HOLO_JSON_OBJECT)
        ? holo_json_size(target) : 0;
    for (size_t i = 0; i < target_count; i++) {
        const char *key = holo_json_key(target, i);
        if (key == NULL) return -1;
        const HoloJsonValue *patch_child = holo_json_get(patch, key);
        if (patch_child != NULL && holo_json_type(patch_child) == HOLO_JSON_NULL)
            continue;
        const HoloJsonValue *target_child = holo_json_get(target, key);
        const HoloJsonValue *result_child = target_child;
        if (patch_child != NULL) result_child = patch_child;
        if (have_member && json_buf_append(buf, len, cap, ",", 1) != 0) return -1;
        have_member = 1;
        if (json_buf_append_hq_text(buf, len, cap,
                                    (const unsigned char *)key, strlen(key)) != 0 ||
            json_buf_append(buf, len, cap, ":", 1) != 0)
            return -1;
        if (patch_child != NULL) {
            if (json_merge_patch_append(target_child, patch_child, buf, len, cap) != 0)
                return -1;
        } else {
            size_t child_len = 0;
            char *child = holo_json_stringify(result_child, &child_len);
            if (child == NULL) return -1;
            int rc = json_buf_append(buf, len, cap, child, child_len);
            free(child);
            if (rc != 0) return -1;
        }
    }
    size_t patch_count = holo_json_size(patch);
    for (size_t i = 0; i < patch_count; i++) {
        const char *key = holo_json_key(patch, i);
        if (key == NULL) return -1;
        if (target != NULL && holo_json_type(target) == HOLO_JSON_OBJECT &&
            holo_json_get(target, key) != NULL)
            continue;
        const HoloJsonValue *child = holo_json_at(patch, i);
        if (child == NULL || holo_json_type(child) == HOLO_JSON_NULL) continue;
        if (have_member && json_buf_append(buf, len, cap, ",", 1) != 0) return -1;
        have_member = 1;
        if (json_buf_append_hq_text(buf, len, cap,
                                    (const unsigned char *)key, strlen(key)) != 0 ||
            json_buf_append(buf, len, cap, ":", 1) != 0)
            return -1;
        if (holo_json_type(child) == HOLO_JSON_OBJECT) {
            if (json_merge_patch_append(NULL, child, buf, len, cap) != 0) return -1;
        } else {
            size_t child_len = 0;
            char *child_text = holo_json_stringify(child, &child_len);
            if (child_text == NULL) return -1;
            int rc = json_buf_append(buf, len, cap, child_text, child_len);
            free(child_text);
            if (rc != 0) return -1;
        }
    }
    return json_buf_append(buf, len, cap, "}", 1);
}

typedef struct JsonRemoveSeg {
    int is_index;
    int from_end;
    int negative;
    size_t index;
    char key[256];
} JsonRemoveSeg;

static int json_remove_parse_path(const char *path, size_t path_len,
                                  JsonRemoveSeg *segs, size_t max_segs,
                                  size_t *out_count) {
    size_t i = 0, count = 0;
    if (path_len > 0 && path[0] == '$') i = 1;
    while (i < path_len) {
        if (count >= max_segs) return -1;
        JsonRemoveSeg *seg = &segs[count];
        memset(seg, 0, sizeof(*seg));
        if (path[i] == '[') {
            i++;
            if (i >= path_len) return -1;
            if (path[i] == '\'' || path[i] == '"') {
                char quote = path[i++];
                size_t n = 0;
                int closed = 0;
                while (i < path_len) {
                    char ch = path[i++];
                    if (ch == quote) { closed = 1; break; }
                    if (ch == '\\' && i < path_len) ch = path[i++];
                    if (n + 1 >= sizeof(seg->key)) return -1;
                    seg->key[n++] = ch;
                }
                if (!closed || i >= path_len || path[i] != ']') return -1;
                i++;
                seg->key[n] = '\0';
                seg->is_index = 0;
            } else {
                if (path[i] == '#') { seg->from_end = 1; i++; }
                if (i < path_len && path[i] == '-') { seg->negative = 1; i++; }
                if (i < path_len && path[i] == ']' && seg->from_end) {
                    i++;
                    seg->is_index = 1;
                    seg->index = 0;
                } else {
                    if (i >= path_len || path[i] < '0' || path[i] > '9') return -1;
                    size_t value = 0;
                    while (i < path_len && path[i] >= '0' && path[i] <= '9') {
                        if (value > ((size_t)-1 - (size_t)(path[i] - '0')) / 10)
                            return -1;
                        value = value * 10 + (size_t)(path[i] - '0');
                        i++;
                    }
                    if (i >= path_len || path[i] != ']') return -1;
                    i++;
                    seg->is_index = 1;
                    seg->index = value;
                }
            }
        } else if (path[i] == '.' || i == 0) {
            if (path[i] == '.') i++;
            if (i >= path_len) return -1;
            size_t n = 0;
            if (path[i] == '\'' || path[i] == '"') {
                char quote = path[i++];
                int closed = 0;
                while (i < path_len) {
                    char ch = path[i++];
                    if (ch == quote) { closed = 1; break; }
                    if (ch == '\\' && i < path_len) ch = path[i++];
                    if (n + 1 >= sizeof(seg->key)) return -1;
                    seg->key[n++] = ch;
                }
                if (!closed) return -1;
            } else {
                size_t start = i;
                while (i < path_len && path[i] != '.' && path[i] != '[') i++;
                size_t key_len = i - start;
                if (key_len == 0 || key_len >= sizeof(seg->key)) return -1;
                memcpy(seg->key, path + start, key_len);
                n = key_len;
            }
            seg->key[n] = '\0';
            seg->is_index = 0;
        } else {
            return -1;
        }
        count++;
    }
    *out_count = count;
    return 0;
}

static int json_remove_segments_append(const HoloJsonValue *node,
                                       const JsonRemoveSeg *segs, size_t count,
                                       size_t depth, char **buf, size_t *len,
                                       size_t *cap) {
    HoloJsonType type = holo_json_type(node);
    if (type == HOLO_JSON_OBJECT && !segs[depth].is_index) {
        if (json_buf_append(buf, len, cap, "{", 1) != 0) return -1;
        int have = 0;
        size_t members = holo_json_size(node);
        for (size_t i = 0; i < members; i++) {
            const char *key = holo_json_key(node, i);
            if (key == NULL) return -1;
            const HoloJsonValue *child = holo_json_get(node, key);
            int matched = strcmp(key, segs[depth].key) == 0;
            if (matched && depth + 1 == count) continue;
            if (have && json_buf_append(buf, len, cap, ",", 1) != 0) return -1;
            have = 1;
            if (json_buf_append_hq_text(buf, len, cap,
                                        (const unsigned char *)key,
                                        strlen(key)) != 0 ||
                json_buf_append(buf, len, cap, ":", 1) != 0)
                return -1;
            if (matched && depth + 1 < count) {
                if (json_remove_segments_append(child, segs, count, depth + 1,
                                                buf, len, cap) != 0)
                    return -1;
            } else {
                size_t child_len = 0;
                char *text = holo_json_stringify(child, &child_len);
                if (text == NULL) return -1;
                int rc = json_buf_append(buf, len, cap, text, child_len);
                free(text);
                if (rc != 0) return -1;
            }
        }
        return json_buf_append(buf, len, cap, "}", 1);
    }
    if (type == HOLO_JSON_ARRAY && segs[depth].is_index) {
        size_t members = holo_json_size(node);
        size_t index = segs[depth].index;
        if (segs[depth].negative || segs[depth].from_end) {
            if (index == 0 || index > members) index = (size_t)-1;
            else index = members - index;
        }
        if (json_buf_append(buf, len, cap, "[", 1) != 0) return -1;
        int have = 0;
        for (size_t i = 0; i < members; i++) {
            if (i == index && depth + 1 == count) continue;
            if (have && json_buf_append(buf, len, cap, ",", 1) != 0) return -1;
            have = 1;
            const HoloJsonValue *child = holo_json_at(node, i);
            if (i == index && depth + 1 < count) {
                if (json_remove_segments_append(child, segs, count, depth + 1,
                                                buf, len, cap) != 0)
                    return -1;
            } else {
                size_t child_len = 0;
                char *text = holo_json_stringify(child, &child_len);
                if (text == NULL) return -1;
                int rc = json_buf_append(buf, len, cap, text, child_len);
                free(text);
                if (rc != 0) return -1;
            }
        }
        return json_buf_append(buf, len, cap, "]", 1);
    }
    size_t text_len = 0;
    char *text = holo_json_stringify(node, &text_len);
    if (text == NULL) return -1;
    int rc = json_buf_append(buf, len, cap, text, text_len);
    free(text);
    return rc;
}

/* Build a missing container path for JSON_SET/JSON_INSERT.  Only the final
 * value is inserted; intermediate containers are created as object/array. */
static int json_set_new_possible(const JsonRemoveSeg *segs, size_t count,
                                 size_t depth) {
    if (depth >= count) return 1;
    if (segs[depth].is_index) {
        if (segs[depth].negative || segs[depth].index != 0)
            return 0;
    }
    return json_set_new_possible(segs, count, depth + 1);
}

static int json_set_new_append(const JsonRemoveSeg *segs, size_t count,
                               size_t depth, const char *value_text,
                               size_t value_len, char **buf, size_t *len,
                               size_t *cap) {
    if (depth >= count)
        return json_buf_append(buf, len, cap, value_text, value_len);
    if (segs[depth].is_index) {
        if (json_buf_append(buf, len, cap, "[", 1) != 0) return -1;
        int insert = segs[depth].index == 0 && !segs[depth].negative;
        if (insert && depth + 1 < count) {
            if (json_set_new_append(segs, count, depth + 1, value_text,
                                    value_len, buf, len, cap) != 0)
                return -1;
        } else if (insert) {
            if (json_buf_append(buf, len, cap, value_text, value_len) != 0)
                return -1;
        }
        return json_buf_append(buf, len, cap, "]", 1);
    }
    if (json_buf_append(buf, len, cap, "{", 1) != 0 ||
        json_buf_append_hq_text(buf, len, cap,
                                (const unsigned char *)segs[depth].key,
                                strlen(segs[depth].key)) != 0 ||
        json_buf_append(buf, len, cap, ":", 1) != 0 ||
        json_set_new_append(segs, count, depth + 1, value_text, value_len,
                            buf, len, cap) != 0 ||
        json_buf_append(buf, len, cap, "}", 1) != 0)
        return -1;
    return 0;
}

static int json_set_segments_append(const HoloJsonValue *node,
                                    const JsonRemoveSeg *segs, size_t count,
                                    size_t depth, const char *value_text,
                                    size_t value_len, int allow_replace,
                                    int allow_insert, char **buf, size_t *len,
                                    size_t *cap) {
    HoloJsonType type = holo_json_type(node);
    if (type == HOLO_JSON_OBJECT && !segs[depth].is_index) {
        if (json_buf_append(buf, len, cap, "{", 1) != 0) return -1;
        int have = 0, matched = 0;
        size_t members = holo_json_size(node);
        for (size_t i = 0; i < members; i++) {
            const char *key = holo_json_key(node, i);
            if (key == NULL) return -1;
            const HoloJsonValue *child = holo_json_get(node, key);
            int hit = strcmp(key, segs[depth].key) == 0;
            if (hit) matched = 1;
            if (have && json_buf_append(buf, len, cap, ",", 1) != 0) return -1;
            have = 1;
            if (json_buf_append_hq_text(buf, len, cap,
                                        (const unsigned char *)key,
                                        strlen(key)) != 0 ||
                json_buf_append(buf, len, cap, ":", 1) != 0)
                return -1;
            if (hit && depth + 1 == count) {
                if (allow_replace) {
                    if (json_buf_append(buf, len, cap, value_text, value_len) != 0)
                        return -1;
                } else {
                    size_t child_len = 0;
                    char *text = holo_json_stringify(child, &child_len);
                    if (text == NULL) return -1;
                    int rc = json_buf_append(buf, len, cap, text, child_len);
                    free(text);
                    if (rc != 0) return -1;
                }
            } else if (hit && depth + 1 < count &&
                       (holo_json_type(child) == HOLO_JSON_OBJECT ||
                        holo_json_type(child) == HOLO_JSON_ARRAY)) {
                if (json_set_segments_append(child, segs, count, depth + 1,
                                             value_text, value_len,
                                             allow_replace, allow_insert,
                                             buf, len, cap) != 0)
                    return -1;
            } else {
                size_t child_len = 0;
                char *text = holo_json_stringify(child, &child_len);
                if (text == NULL) return -1;
                int rc = json_buf_append(buf, len, cap, text, child_len);
                free(text);
                if (rc != 0) return -1;
            }
        }
        if (!matched && allow_insert) {
            int possible = depth + 1 == count ||
                           json_set_new_possible(segs, count, depth + 1);
            if (!possible)
                return json_buf_append(buf, len, cap, "}", 1);
            if (have && json_buf_append(buf, len, cap, ",", 1) != 0) return -1;
            if (json_buf_append_hq_text(buf, len, cap,
                                        (const unsigned char *)segs[depth].key,
                                        strlen(segs[depth].key)) != 0 ||
                json_buf_append(buf, len, cap, ":", 1) != 0)
                return -1;
            if (depth + 1 == count) {
                if (json_buf_append(buf, len, cap, value_text, value_len) != 0)
                    return -1;
            } else if (json_set_new_append(segs, count, depth + 1, value_text,
                                           value_len, buf, len, cap) != 0) {
                return -1;
            }
        }
        return json_buf_append(buf, len, cap, "}", 1);
    }
    if (type == HOLO_JSON_ARRAY && segs[depth].is_index) {
        size_t members = holo_json_size(node);
        size_t index = segs[depth].index;
        if (segs[depth].negative || segs[depth].from_end) {
            if (segs[depth].negative && index == 0) index = (size_t)-1;
            else if (index > members) index = (size_t)-1;
            else index = members - index;
        }
        if (json_buf_append(buf, len, cap, "[", 1) != 0) return -1;
        int have = 0;
        for (size_t i = 0; i < members; i++) {
            if (have && json_buf_append(buf, len, cap, ",", 1) != 0) return -1;
            have = 1;
            const HoloJsonValue *child = holo_json_at(node, i);
            if (i == index && depth + 1 == count) {
                if (allow_replace) {
                    if (json_buf_append(buf, len, cap, value_text, value_len) != 0)
                        return -1;
                } else {
                    size_t child_len = 0;
                    char *text = holo_json_stringify(child, &child_len);
                    if (text == NULL) return -1;
                    int rc = json_buf_append(buf, len, cap, text, child_len);
                    free(text);
                    if (rc != 0) return -1;
                }
            } else if (i == index && depth + 1 < count &&
                       (holo_json_type(child) == HOLO_JSON_OBJECT ||
                        holo_json_type(child) == HOLO_JSON_ARRAY)) {
                if (json_set_segments_append(child, segs, count, depth + 1,
                                             value_text, value_len,
                                             allow_replace, allow_insert,
                                             buf, len, cap) != 0)
                    return -1;
            } else {
                size_t child_len = 0;
                char *text = holo_json_stringify(child, &child_len);
                if (text == NULL) return -1;
                int rc = json_buf_append(buf, len, cap, text, child_len);
                free(text);
                if (rc != 0) return -1;
            }
        }
        if (index == members && allow_insert &&
            (depth + 1 == count || json_set_new_possible(segs, count, depth + 1))) {
            if (have && json_buf_append(buf, len, cap, ",", 1) != 0) return -1;
            if (depth + 1 == count) {
                if (json_buf_append(buf, len, cap, value_text, value_len) != 0)
                    return -1;
            } else if (json_set_new_append(segs, count, depth + 1, value_text,
                                           value_len, buf, len, cap) != 0) {
                return -1;
            }
        }
        return json_buf_append(buf, len, cap, "]", 1);
    }
    size_t text_len = 0;
    char *text = holo_json_stringify(node, &text_len);
    if (text == NULL) return -1;
    int rc = json_buf_append(buf, len, cap, text, text_len);
    free(text);
    return rc;
}

static int printf_append_sized(char **buf, size_t *len, size_t *cap,
                               const char *spec, ...) {
    va_list ap;
    va_start(ap, spec);
    int need = vsnprintf(NULL, 0, spec, ap);
    va_end(ap);
    if (need < 0) return -1;
    char *tmp = (char *)malloc((size_t)need + 1);
    if (tmp == NULL) return -1;
    va_start(ap, spec);
    vsnprintf(tmp, (size_t)need + 1, spec, ap);
    va_end(ap);
    int rc = json_buf_append(buf, len, cap, tmp, (size_t)need);
    free(tmp);
    return rc;
}

static int printf_append_repeat(char **buf, size_t *len, size_t *cap,
                                char ch, size_t count) {
    char chunk[64];
    memset(chunk, ch, sizeof(chunk));
    while (count > 0) {
        size_t take = count < sizeof(chunk) ? count : sizeof(chunk);
        if (json_buf_append(buf, len, cap, chunk, take) != 0) return -1;
        count -= take;
    }
    return 0;
}

static size_t printf_utf8_step(const unsigned char *s, size_t remaining) {
    if (remaining == 0) return 0;
    size_t need = 1;
    const unsigned char c = s[0];
    if ((c & 0xE0) == 0xC0) need = 2;
    else if ((c & 0xF0) == 0xE0) need = 3;
    else if ((c & 0xF8) == 0xF0) need = 4;
    return need <= remaining ? need : 1;
}

static size_t printf_text_units(const char *s, size_t len, int chars) {
    if (!chars) return len;
    size_t at = 0;
    size_t units = 0;
    while (at < len) {
        at += printf_utf8_step((const unsigned char *)s + at, len - at);
        units++;
    }
    return units;
}

static size_t printf_text_limit(const char *s, size_t len, int precision,
                                int chars) {
    if (precision < 0) return len;
    if (!chars) return (size_t)precision < len ? (size_t)precision : len;
    size_t at = 0;
    size_t units = 0;
    while (at < len && units < (size_t)precision) {
        at += printf_utf8_step((const unsigned char *)s + at, len - at);
        units++;
    }
    return at;
}

static int printf_append_padded(char **buf, size_t *len, size_t *cap,
                                const char *text, size_t text_len, int width,
                                int minus, int chars) {
    size_t units = printf_text_units(text, text_len, chars);
    size_t padding = width > 0 && units < (size_t)width
                         ? (size_t)width - units : 0;
    if (!minus && padding > 0 &&
        printf_append_repeat(buf, len, cap, ' ', padding) != 0)
        return -1;
    if (text_len > 0 && json_buf_append(buf, len, cap, text, text_len) != 0)
        return -1;
    if (minus && padding > 0 &&
        printf_append_repeat(buf, len, cap, ' ', padding) != 0)
        return -1;
    return 0;
}

static int printf_build_text(const HqVal *v, int conv, int precision,
                             int chars, int alt, char **out,
                             size_t *out_len, size_t *out_cap) {
    int is_null = v == NULL || v->type == HQ_NULL;
    char *owned = NULL;
    const char *raw = "";
    size_t raw_len = 0;
    if (is_null) {
        if (conv == 'q' || conv == 'w') raw = "(NULL)";
        else if (conv == 'Q') raw = "NULL";
        raw_len = strlen(raw);
    } else {
        owned = val_to_text_alloc(v);
        if (owned == NULL) return -1;
        raw = owned;
        raw_len = strlen(raw);
    }
    const size_t limit = printf_text_limit(raw, raw_len, precision, chars);
    int has_control = 0;
    if (alt && (conv == 'q' || conv == 'Q')) {
        for (size_t i = 0; i < limit; i++) {
            unsigned char c = (unsigned char)raw[i];
            if (c >= 1 && c <= 31) {
                has_control = 1;
                break;
            }
        }
    }
    const int unistr = conv == 'Q' && alt && has_control;
    int failed = 0;
    if (conv == 'Q' && !is_null) {
        const char *open = unistr ? "unistr('" : "'";
        if (json_buf_append(out, out_len, out_cap, open, strlen(open)) != 0)
            failed = 1;
    }
    const char quote = conv == 'w' ? '"' : '\'';
    const int escape = (conv == 'q' || conv == 'Q' || conv == 'w') &&
                       !(conv == 'Q' && is_null);
    for (size_t i = 0; i < limit && !failed; i++) {
        const unsigned char c = (unsigned char)raw[i];
        const int escape_backslash =
            alt && ((conv == 'q') || (conv == 'Q' && unistr));
        if (escape && alt && c >= 1 && c <= 31) {
            char escaped[8];
            int got = snprintf(escaped, sizeof(escaped), "\\u%04x",
                               (unsigned)c);
            if (got < 0 ||
                json_buf_append(out, out_len, out_cap, escaped,
                                (size_t)got) != 0)
                failed = 1;
            continue;
        }
        if (escape && escape_backslash && c == '\\') {
            if (json_buf_append(out, out_len, out_cap, "\\\\", 2) != 0)
                failed = 1;
            continue;
        }
        if (escape && raw[i] == quote &&
            json_buf_append(out, out_len, out_cap, &quote, 1) != 0) {
            failed = 1;
            break;
        }
        if (json_buf_append(out, out_len, out_cap, raw + i, 1) != 0)
            failed = 1;
    }
    if (!failed && conv == 'Q' && !is_null &&
        json_buf_append(out, out_len, out_cap, unistr ? "')" : "'",
                        unistr ? 2 : 1) != 0)
        failed = 1;
    free(owned);
    return failed ? -1 : 0;
}

static char *printf_format_signed(const char *spec, long long value) {
    int need = snprintf(NULL, 0, spec, value);
    if (need < 0) return NULL;
    char *text = (char *)malloc((size_t)need + 1);
    if (text == NULL) return NULL;
    snprintf(text, (size_t)need + 1, spec, value);
    return text;
}

static char *printf_format_unsigned(const char *spec, unsigned long long value) {
    int need = snprintf(NULL, 0, spec, value);
    if (need < 0) return NULL;
    char *text = (char *)malloc((size_t)need + 1);
    if (text == NULL) return NULL;
    snprintf(text, (size_t)need + 1, spec, value);
    return text;
}

static char *printf_format_double(const char *spec, double value) {
    int need = snprintf(NULL, 0, spec, value);
    if (need < 0) return NULL;
    char *text = (char *)malloc((size_t)need + 1);
    if (text == NULL) return NULL;
    snprintf(text, (size_t)need + 1, spec, value);
    return text;
}

/* SQLite's comma flag groups digits to the left of the decimal point from the
 * right.  Exponent forms are not grouped. */
static char *printf_group_decimal(const char *source, int is_float,
                                  size_t *out_len) {
    size_t n = strlen(source);
    *out_len = n;
    if (is_float && (strchr(source, 'e') != NULL ||
                     strchr(source, 'E') != NULL))
        return strdup(source);
    size_t integer_end = n;
    if (is_float) {
        const char *dot = strchr(source, '.');
        if (dot != NULL) integer_end = (size_t)(dot - source);
    }
    size_t first = 0;
    while (first < integer_end &&
           !(source[first] >= '0' && source[first] <= '9'))
        first++;
    size_t last = first;
    while (last < integer_end && source[last] >= '0' && source[last] <= '9')
        last++;
    if (last == first) return strdup(source);
    char *out = NULL;
    size_t len = 0, cap = 0;
    if (first > 0 && json_buf_append(&out, &len, &cap, source, first) != 0) {
        free(out);
        return NULL;
    }
    for (size_t i = first; i < last; i++) {
        if (i > first && (last - i) % 3 == 0 &&
            json_buf_append(&out, &len, &cap, ",", 1) != 0) {
            free(out);
            return NULL;
        }
        if (json_buf_append(&out, &len, &cap, source + i, 1) != 0) {
            free(out);
            return NULL;
        }
    }
    if (last < n &&
        json_buf_append(&out, &len, &cap, source + last, n - last) != 0) {
        free(out);
        return NULL;
    }
    *out_len = len;
    return out;
}

/* SQLite's "!" alternate-form-2 for floats: trim trailing fractional zeros,
 * retain at least one fractional digit and an explicit decimal point, and
 * place ".0" before an exponent when the mantissa has no decimal point. */
static char *printf_alt_float(const char *source) {
    const size_t n = strlen(source);
    const char *exp = strchr(source, 'e');
    if (exp == NULL) exp = strchr(source, 'E');
    const size_t mantissa_len = exp != NULL ? (size_t)(exp - source) : n;
    const char *dot = memchr(source, '.', mantissa_len);
    size_t kept = mantissa_len;
    if (dot != NULL) {
        const size_t dot_at = (size_t)(dot - source);
        while (kept > dot_at + 2 && source[kept - 1] == '0') kept--;
    }
    const int add_point = dot == NULL;
    const size_t tail_len = n - mantissa_len;
    const size_t out_len = kept + (add_point ? 2 : 0) + tail_len;
    char *out = (char *)malloc(out_len + 1);
    if (out == NULL) return NULL;
    if (kept > 0) memcpy(out, source, kept);
    size_t at = kept;
    if (add_point) {
        out[at++] = '.';
        out[at++] = '0';
    }
    if (tail_len > 0) memcpy(out + at, source + mantissa_len, tail_len);
    out[at + tail_len] = '\0';
    return out;
}

static int printf_append_zero_padded_signed(char **buf, size_t *len,
                                            size_t *cap, const char *text,
                                            size_t text_len, int width) {
    size_t sign = (text_len > 0 &&
                   (text[0] == '+' || text[0] == '-' || text[0] == ' ')) ? 1 : 0;
    size_t zeros = text_len < (size_t)width ? (size_t)width - text_len : 0;
    if (sign > 0 && json_buf_append(buf, len, cap, text, sign) != 0) return -1;
    if (zeros > 0 &&
        printf_append_repeat(buf, len, cap, '0', zeros) != 0) return -1;
    if (text_len > sign &&
        json_buf_append(buf, len, cap, text + sign, text_len - sign) != 0)
        return -1;
    return 0;
}

static int printf_append_ordinal(char **buf, size_t *len, size_t *cap,
                                 const HqVal *v, int width, int precision,
                                 int minus, int plus, int space, int zero) {
    long long iv = 0;
    if (v != NULL) (void)hq_val_to_int64(v, &iv);
    const int negative = iv < 0;
    const unsigned long long magnitude =
        negative ? (unsigned long long)(-(iv + 1)) + 1ULL
                 : (unsigned long long)iv;
    char digits[32];
    snprintf(digits, sizeof(digits), "%llu", magnitude);
    const size_t digits_len = strlen(digits);
    const char *suffix = "th";
    const unsigned long long last_two = magnitude % 100;
    if (last_two < 11 || last_two > 13) {
        const unsigned last = (unsigned)(magnitude % 10);
        if (last == 1) suffix = "st";
        else if (last == 2) suffix = "nd";
        else if (last == 3) suffix = "rd";
    }
    const size_t suffix_len = strlen(suffix);
    size_t precision_zeros = 0;
    if (precision > 0 && (size_t)precision > digits_len + suffix_len)
        precision_zeros = (size_t)precision - digits_len - suffix_len;
    char *part = NULL;
    size_t part_len = 0, part_cap = 0;
    int failed = 0;
    if (precision_zeros > 0 &&
        printf_append_repeat(&part, &part_len, &part_cap, '0',
                             precision_zeros) != 0)
        failed = 1;
    if (!failed &&
        json_buf_append(&part, &part_len, &part_cap, digits, digits_len) != 0)
        failed = 1;
    if (!failed &&
        json_buf_append(&part, &part_len, &part_cap, suffix, suffix_len) != 0)
        failed = 1;
    const char *sign = negative ? "-" : plus ? "+" : space ? " " : "";
    const size_t sign_len = strlen(sign);
    if (!failed && zero && width > 0) {
        const size_t total = sign_len + part_len;
        const size_t zeros = total < (size_t)width ? (size_t)width - total : 0;
        if ((sign_len > 0 &&
             json_buf_append(buf, len, cap, sign, sign_len) != 0) ||
            printf_append_repeat(buf, len, cap, '0', zeros) != 0 ||
            json_buf_append(buf, len, cap, part, part_len) != 0)
            failed = 1;
    } else if (!failed) {
        char *whole = NULL;
        size_t whole_len = 0, whole_cap = 0;
        if ((sign_len > 0 &&
             json_buf_append(&whole, &whole_len, &whole_cap, sign,
                             sign_len) != 0) ||
            json_buf_append(&whole, &whole_len, &whole_cap, part,
                            part_len) != 0 ||
            printf_append_padded(buf, len, cap, whole, whole_len, width,
                                 minus, 0) != 0)
            failed = 1;
        free(whole);
    }
    free(part);
    return failed ? -1 : 0;
}

static int hq_printf_format(const HqVal *args, size_t argc,
                            char **buf, size_t *len, size_t *cap,
                            char *error, size_t error_len) {
    char *fmt = val_to_text_alloc(&args[0]);
    if (fmt == NULL) {
        snprintf(error, error_len, "out of memory formatting PRINTF");
        return -1;
    }
    size_t next_arg = 1;
    size_t i = 0;
    int failed = 0;
    while (fmt[i] != '\0' && !failed) {
        if (fmt[i] != '%') {
            if (json_buf_append(buf, len, cap, &fmt[i], 1) != 0) failed = 1;
            i++;
            continue;
        }
        i++;
        const size_t spec_begin = i;
        int flag_minus = 0, flag_plus = 0, flag_space = 0, flag_zero = 0;
        int flag_hash = 0, flag_comma = 0, flag_chars = 0;
        while (fmt[i] != '\0') {
            if (fmt[i] == '-') flag_minus = 1;
            else if (fmt[i] == '+') flag_plus = 1;
            else if (fmt[i] == ' ') flag_space = 1;
            else if (fmt[i] == '0') flag_zero = 1;
            else if (fmt[i] == '#') flag_hash = 1;
            else if (fmt[i] == ',') flag_comma = 1;
            else if (fmt[i] == '!') flag_chars = 1;
            else break;
            i++;
        }
        int width = -1;
        if (fmt[i] == '*') {
            i++;
            long long w = 0;
            if (next_arg < argc) (void)hq_val_to_int64(&args[next_arg], &w);
            next_arg++;
            if (w < 0) {
                flag_minus = 1;
                if (w == LLONG_MIN) w = LLONG_MAX;
                else w = -w;
            }
            if (w > INT_MAX) w = INT_MAX;
            width = (int)w;
        } else {
            while (fmt[i] >= '0' && fmt[i] <= '9') {
                if (width < 0) width = 0;
                if (width <= (INT_MAX - 9) / 10)
                    width = width * 10 + (fmt[i] - '0');
                i++;
            }
        }
        int precision = -1;
        if (fmt[i] == '.') {
            i++;
            precision = 0;
            if (fmt[i] == '*') {
                i++;
                long long p = 0;
                if (next_arg < argc) (void)hq_val_to_int64(&args[next_arg], &p);
                next_arg++;
                if (p < 0) precision = -1;
                else if (p > INT_MAX) precision = INT_MAX;
                else precision = (int)p;
            } else {
                while (fmt[i] >= '0' && fmt[i] <= '9') {
                    if (precision <= (INT_MAX - 9) / 10)
                        precision = precision * 10 + (fmt[i] - '0');
                    i++;
                }
            }
        }
        while (fmt[i] == 'l' || fmt[i] == 'h' || fmt[i] == 't' ||
               fmt[i] == 'j')
            i++;
        char conv = fmt[i];
        if (conv == '\0') {
            if (i == spec_begin &&
                json_buf_append(buf, len, cap, "%", 1) != 0)
                failed = 1;
            break;
        }
        i++;
        if (conv == '%') {
            if (printf_append_padded(buf, len, cap, "%", 1, width,
                                     flag_minus, 0) != 0)
                failed = 1;
            continue;
        }
        const HqVal *v = next_arg < argc ? &args[next_arg] : NULL;
        next_arg++;
        if (conv == 'n') continue;
        if (conv == 's' || conv == 'z' || conv == 'q' || conv == 'Q' ||
            conv == 'w') {
            char *part = NULL;
            size_t part_len = 0, part_cap = 0;
            if (printf_build_text(v, conv, precision, flag_chars, flag_hash,
                                  &part, &part_len, &part_cap) != 0 ||
                printf_append_padded(buf, len, cap, part, part_len, width,
                                     flag_minus, flag_chars) != 0)
                failed = 1;
            free(part);
            continue;
        }
        if (conv == 'c') {
            const char *ch = "\0";
            size_t ch_len = 1;
            char *owned = NULL;
            if (v != NULL && v->type != HQ_NULL) {
                owned = val_to_text_alloc(v);
                if (owned == NULL) {
                    failed = 1;
                    break;
                }
                if (owned[0] != '\0') {
                    ch = owned;
                    ch_len = printf_utf8_step((const unsigned char *)owned,
                                              strlen(owned));
                }
            }
            size_t repeat = precision > 1 ? (size_t)precision : 1;
            char *part = NULL;
            size_t part_len = 0, part_cap = 0;
            int part_failed = 0;
            for (size_t r = 0; r < repeat && !part_failed; r++)
                if (json_buf_append(&part, &part_len, &part_cap,
                                    ch, ch_len) != 0)
                    part_failed = 1;
            size_t padding = width > 0 && repeat < (size_t)width
                                 ? (size_t)width - repeat : 0;
            if (!part_failed && !flag_minus && padding > 0 &&
                printf_append_repeat(buf, len, cap, ' ', padding) != 0)
                part_failed = 1;
            if (!part_failed && part_len > 0 &&
                json_buf_append(buf, len, cap, part, part_len) != 0)
                part_failed = 1;
            if (!part_failed && flag_minus && padding > 0 &&
                printf_append_repeat(buf, len, cap, ' ', padding) != 0)
                part_failed = 1;
            if (part_failed)
                failed = 1;
            free(part);
            free(owned);
            continue;
        }
        if (conv == 'r') {
            if (printf_append_ordinal(buf, len, cap, v, width, precision,
                                      flag_minus, flag_plus, flag_space,
                                      flag_zero) != 0)
                failed = 1;
            continue;
        }
        int is_int = conv == 'd' || conv == 'i' || conv == 'u' ||
                     conv == 'o' || conv == 'x' || conv == 'X' || conv == 'p';
        int is_float = conv == 'f' || conv == 'e' ||
                       conv == 'E' || conv == 'g' || conv == 'G';
        if (!is_int && !is_float) {
            /* SQLite stops formatting at an unrecognized conversion and
             * keeps only the text emitted before that specification. */
            break;
        }
        long long iv = 0;
        if (v != NULL) (void)hq_val_to_int64(v, &iv);
        unsigned long long uv = (unsigned long long)iv;
        double dv = 0.0;
        if (v != NULL) (void)hq_val_to_double(v, &dv);
        int group_int = flag_comma && is_int &&
                        (conv == 'd' || conv == 'i' || conv == 'u');
        int group_float = flag_comma && is_float &&
                          (conv == 'f' || conv == 'g' || conv == 'G');
        int effective_precision = precision;
        if (is_int && precision == 0) effective_precision = 1;
        if (is_float && flag_chars) {
            const double value = dv == 0.0 ? 0.0 : dv;
            char fspec[64];
            size_t fsp = 0;
            fspec[fsp++] = '%';
            if (flag_plus) fspec[fsp++] = '+';
            else if (flag_space) fspec[fsp++] = ' ';
            if (precision >= 0)
                fsp += (size_t)snprintf(fspec + fsp, sizeof(fspec) - fsp,
                                        ".%d", precision);
            fspec[fsp++] = conv;
            fspec[fsp] = '\0';
            char *formatted = printf_format_double(fspec, value);
            char *content = NULL;
            size_t content_len = 0;
            if (formatted != NULL) {
                if (isfinite(value)) {
                    char *alt = printf_alt_float(formatted);
                    if (alt != NULL) {
                        free(formatted);
                        formatted = alt;
                    }
                }
                if (flag_comma && (conv == 'f' ||
                                   conv == 'g' || conv == 'G')) {
                    content = printf_group_decimal(formatted, 1, &content_len);
                    free(formatted);
                } else {
                    content = formatted;
                    content_len = strlen(content);
                }
            }
            if (content == NULL) {
                failed = 1;
            } else if (flag_zero && width > 0) {
                if (printf_append_zero_padded_signed(buf, len, cap, content,
                                                     content_len, width) != 0)
                    failed = 1;
            } else if (printf_append_padded(buf, len, cap, content, content_len,
                                            width, flag_minus, 0) != 0) {
                failed = 1;
            }
            free(content);
            continue;
        }
        if (conv == 'p' && flag_hash) {
            char pspec[128];
            size_t psp = 0;
            pspec[psp++] = '%';
            if (uv == 0) {
                if (flag_minus) pspec[psp++] = '-';
                if (flag_plus) pspec[psp++] = '+';
                if (flag_space) pspec[psp++] = ' ';
                if (flag_zero) pspec[psp++] = '0';
                if (width >= 0)
                    psp += (size_t)snprintf(pspec + psp, sizeof(pspec) - psp,
                                            "%d", width);
                if (effective_precision >= 0)
                    psp += (size_t)snprintf(pspec + psp,
                                            sizeof(pspec) - psp, ".%d",
                                            effective_precision);
                pspec[psp++] = 'l';
                pspec[psp++] = 'l';
                pspec[psp++] = 'X';
                pspec[psp] = '\0';
                if (printf_append_sized(buf, len, cap, pspec, uv) != 0)
                    failed = 1;
            } else {
                const int zero_used = flag_zero && width > 0;
                if (!zero_used && flag_minus) pspec[psp++] = '-';
                if (zero_used) pspec[psp++] = '0';
                if (zero_used)
                    psp += (size_t)snprintf(pspec + psp,
                                            sizeof(pspec) - psp, "%d", width);
                if (effective_precision >= 0)
                    psp += (size_t)snprintf(pspec + psp,
                                            sizeof(pspec) - psp, ".%d",
                                            effective_precision);
                pspec[psp++] = 'l';
                pspec[psp++] = 'l';
                pspec[psp++] = 'X';
                pspec[psp] = '\0';
                char *digits = printf_format_unsigned(pspec, uv);
                if (digits == NULL) {
                    failed = 1;
                } else {
                    size_t digits_len = strlen(digits);
                    char *prefixed = (char *)malloc(digits_len + 3);
                    if (prefixed == NULL) {
                        failed = 1;
                    } else {
                        prefixed[0] = '0';
                        prefixed[1] = 'x';
                        memcpy(prefixed + 2, digits, digits_len + 1);
                        if (zero_used) {
                            if (json_buf_append(buf, len, cap, prefixed,
                                                digits_len + 2) != 0)
                                failed = 1;
                        } else if (printf_append_padded(buf, len, cap,
                                                       prefixed,
                                                       digits_len + 2, width,
                                                       flag_minus, 0) != 0) {
                            failed = 1;
                        }
                        free(prefixed);
                    }
                    free(digits);
                }
            }
            continue;
        }
        if (group_int) {
            int zero_used = flag_zero && width > 0 && precision < 0;
            char spec[128];
            size_t sp = 0;
            spec[sp++] = '%';
            if (flag_minus && !zero_used) spec[sp++] = '-';
            if (flag_plus) spec[sp++] = '+';
            if (flag_space) spec[sp++] = ' ';
            if (flag_zero && zero_used) spec[sp++] = '0';
            if (flag_hash) spec[sp++] = '#';
            if (zero_used)
                sp += (size_t)snprintf(spec + sp, sizeof(spec) - sp, "%d", width);
            if (effective_precision >= 0)
                sp += (size_t)snprintf(spec + sp, sizeof(spec) - sp, ".%d", effective_precision);
            spec[sp++] = 'l';
            spec[sp++] = 'l';
            spec[sp++] = conv;
            spec[sp] = '\0';
            char *formatted = conv == 'u'
                                  ? printf_format_unsigned(spec, uv)
                                  : printf_format_signed(spec, iv);
            size_t grouped_len = 0;
            char *grouped = formatted ? printf_group_decimal(formatted, 0,
                                                             &grouped_len)
                                      : NULL;
            if (grouped == NULL) {
                failed = 1;
            } else if (zero_used) {
                if (json_buf_append(buf, len, cap, grouped, grouped_len) != 0)
                    failed = 1;
            } else if (printf_append_padded(buf, len, cap, grouped, grouped_len,
                                            width, flag_minus, 0) != 0) {
                failed = 1;
            }
            free(formatted);
            free(grouped);
            continue;
        }
        if (group_float) {
            char spec[128];
            size_t sp = 0;
            spec[sp++] = '%';
            if (flag_plus) spec[sp++] = '+';
            if (flag_space) spec[sp++] = ' ';
            if (flag_hash) spec[sp++] = '#';
            if (effective_precision >= 0)
                sp += (size_t)snprintf(spec + sp, sizeof(spec) - sp, ".%d", effective_precision);
            spec[sp++] = conv;
            spec[sp] = '\0';
            char *formatted = printf_format_double(spec, dv);
            size_t grouped_len = 0;
            char *grouped = formatted ? printf_group_decimal(formatted, 1,
                                                             &grouped_len)
                                      : NULL;
            if (grouped == NULL) {
                failed = 1;
            } else if (flag_zero && width > 0) {
                if (printf_append_zero_padded_signed(buf, len, cap, grouped,
                                                     grouped_len, width) != 0)
                    failed = 1;
            } else if (printf_append_padded(buf, len, cap, grouped, grouped_len,
                                            width, flag_minus, 0) != 0) {
                failed = 1;
            }
            free(formatted);
            free(grouped);
            continue;
        }
        char spec[128];
        size_t sp = 0;
        spec[sp++] = '%';
        if (flag_minus) spec[sp++] = '-';
        if (flag_plus) spec[sp++] = '+';
        if (flag_space) spec[sp++] = ' ';
        if (flag_zero) spec[sp++] = '0';
        if (flag_hash) spec[sp++] = '#';
        if (width >= 0)
            sp += (size_t)snprintf(spec + sp, sizeof(spec) - sp, "%d", width);
        if (effective_precision >= 0)
            sp += (size_t)snprintf(spec + sp, sizeof(spec) - sp, ".%d", effective_precision);
        if (is_int) {
            spec[sp++] = 'l';
            spec[sp++] = 'l';
            spec[sp++] = conv == 'p' ? 'X' : conv;
            spec[sp] = '\0';
            if (conv == 'd' || conv == 'i') {
                if (printf_append_sized(buf, len, cap, spec, iv) != 0) failed = 1;
            } else {
                if (conv == 'p' && flag_hash) {
                    char *formatted = printf_format_unsigned(spec, uv);
                    if (formatted == NULL) {
                        failed = 1;
                    } else {
                        for (size_t f = 1; formatted[f] != '\0'; f++) {
                            if (formatted[f - 1] == '0' && formatted[f] == 'X') {
                                formatted[f] = 'x';
                                break;
                            }
                        }
                        if (json_buf_append(buf, len, cap, formatted,
                                            strlen(formatted)) != 0)
                            failed = 1;
                        free(formatted);
                    }
                } else if (printf_append_sized(buf, len, cap, spec, uv) != 0) {
                    failed = 1;
                }
            }
        } else {
            spec[sp++] = conv;
            spec[sp] = '\0';
            if (printf_append_sized(buf, len, cap, spec, dv) != 0) failed = 1;
        }
    }
    free(fmt);
    if (failed) {
        snprintf(error, error_len, "out of memory formatting PRINTF");
        return -1;
    }
    return 0;
}

/* Display spans are separate from evidence. Never insert markers into the
 * source or use a capped evidence list for counting or highlighting. */
static int eval_phrase_display(HqEval *ctx, const HqExpr *e, const HqVal *args,
                               HqVal *out) {
    int snippet = strcasecmp(e->name, "SNIPPET") == 0;
    int count_only = strcasecmp(e->name, "PHRASE_COUNT") == 0;
    hq_val_set_null(out);
    if (e->arg_count != 2 && !(snippet && e->arg_count == 3)) {
        snprintf(ctx->error, ctx->error_len, "%s expects %s arguments", e->name,
                 snippet ? "two or three" : "two");
        return -1;
    }
    for (size_t i = 0; i < e->arg_count; i++)
        if (args[i].type == HQ_NULL) return 0;
    if (args[0].type != HQ_TEXT || args[1].type != HQ_TEXT) {
        snprintf(ctx->error, ctx->error_len, "%s expects TEXT and a TEXT phrase", e->name);
        return -1;
    }
    size_t radius = 24;
    if (e->arg_count == 3) {
        if (args[2].type != HQ_INT || args[2].i < 0 || args[2].i > 4096) {
            snprintf(ctx->error, ctx->error_len, "SNIPPET radius must be an integer from 0 to 4096");
            return -1;
        }
        radius = (size_t)args[2].i;
    }
    const unsigned char *text = args[0].p;
    size_t n = args[0].n, cursor = 0, len = 0, cap = 0;
    HqTokList doc = {0}, q = {0};
    HqRange hit;
    char *buf = NULL;
    if (hq_tokenize_env_ts(ctx->text_profile, ctx->token_provider, ctx->tradsimpl, HQ_TOKEN_ROLE_QUERY,
                        args[1].p, args[1].n, &q, NULL, 0) != 0) goto oom;
    if (!q.count) {
        hq_tok_list_free(&q);
        snprintf(ctx->error, ctx->error_len, "full-text query has no tokens");
        return -1;
    }
    if (hq_tokenize_env_ts(ctx->text_profile, ctx->token_provider, ctx->tradsimpl, HQ_TOKEN_ROLE_DOC,
                        text, n, &doc, NULL, 0) != 0) goto oom;
    if (count_only) {
        long long count = 0;
        while (next_phrase(&doc, &q, &cursor, &hit)) count++;
        hq_val_set_int(out, count);
        goto done;
    }
    int found = next_phrase(&doc, &q, &cursor, &hit);
    size_t left = 0, right = n;
    if (snippet) {
        if (!found) goto done;
        left = hit.start;
        right = hit.end;
        for (size_t i = 0; left && i < radius; i++) {
            left--;
            while (left && (text[left] & 0xc0) == 0x80) left--;
        }
        for (size_t i = 0; right < n && i < radius; i++)
            right += (size_t)utf8_step(text, n, right);
    }
    const char *s = text ? (const char *)text : "";
    const char *ellipsis = "\xe2\x80\xa6";
    if (left && json_buf_append(&buf, &len, &cap, ellipsis, 3)) goto oom;
    size_t pos = left;
    while (found) {
        HqRange span = hit;
        /* Only the first hit is marked in a snippet. Merge overlapping
         * spans in full text without nesting markers or duplicating bytes. */
        while ((found = !snippet && next_phrase(&doc, &q, &cursor, &hit))) {
            if (hit.start >= span.end) break;
            span.end = hit.end;
        }
        if (json_buf_append(&buf, &len, &cap, s + pos, span.start - pos) ||
            json_buf_append(&buf, &len, &cap, "[", 1) ||
            json_buf_append(&buf, &len, &cap, s + span.start, span.end - span.start) ||
            json_buf_append(&buf, &len, &cap, "]", 1)) goto oom;
        pos = span.end;
    }
    if (json_buf_append(&buf, &len, &cap, s + pos, right - pos) ||
        (right < n && json_buf_append(&buf, &len, &cap, ellipsis, 3))) goto oom;
    hq_val_set_text_borrowed(out, buf, len);
    out->owned = 1;
done:
    hq_tok_list_free(&doc);
    hq_tok_list_free(&q);
    return 0;
oom:
    free(buf);
    hq_tok_list_free(&doc);
    hq_tok_list_free(&q);
    snprintf(ctx->error, ctx->error_len, "out of memory evaluating %s", e->name);
    return -1;
}

/* BM25 projection: uses corpus statistics prepared by the executor over the
 * complete fixed column.  The expression's flat_column is resolved in
 * query_exec.c; this function only reads the current row value. */
static int eval_bm25(HqEval *ctx, const HqExpr *e, HqVal *out) {
    hq_val_set_null(out);
    if (ctx->bm25 == NULL || !ctx->bm25->active) {
        snprintf(ctx->error, ctx->error_len,
                 "BM25 is only supported as a single top-level projection of one single-table TEXT column");
        return -1;
    }
    if (ctx->flat == NULL || e->flat_column < 0) {
        snprintf(ctx->error, ctx->error_len, "BM25 is not available in this query shape");
        return -1;
    }
    const HqBm25 *bm = ctx->bm25;
    const HqVal *col = &ctx->flat[e->flat_column];
    if (col->type == HQ_NULL) return 0;
    if (col->type != HQ_TEXT || bm->force_empty || bm->avgdl <= 0.0 || bm->term_count == 0) {
        hq_val_set_real(out, 0.0);
        return 0;
    }
    HqTokList doc;
    if (hq_tokenize_env_ts(ctx->text_profile, ctx->token_provider, ctx->tradsimpl, HQ_TOKEN_ROLE_DOC,
                        col->p, col->n, &doc, NULL, 0) != 0) {
        snprintf(ctx->error, ctx->error_len, "out of memory tokenizing BM25 document");
        return -1;
    }
    double dl = (double)doc.count;
    double score = 0.0;
    for (size_t t = 0; t < bm->term_count; t++) {
        size_t tf = 0;
        for (size_t i = 0; i < doc.count; i++)
            if (tok_eq(&doc.items[i], &bm->terms[t])) tf++;
        if (tf == 0) continue;
        double denom = (double)tf + bm->k1 * (1.0 - bm->b + bm->b * dl / bm->avgdl);
        if (denom <= 0.0) continue;
        score += bm->idf[t] * (double)tf * (bm->k1 + 1.0) / denom;
    }
    hq_tok_list_free(&doc);
    if (!isfinite(score)) score = 0.0;
    hq_val_set_real(out, score);
    return 0;
}

static int eval_func(HqEval *ctx, const HqExpr *e, HqVal *out) {
    const char *name = e->name != NULL ? e->name : "";
    if (strcasecmp(name, "__case") == 0) {
        if (e->arg_count < 2) {
            snprintf(ctx->error, ctx->error_len, "malformed CASE expression");
            return -1;
        }
        for (size_t i = 0; i + 1 < e->arg_count; i += 2) {
            HqVal cond; memset(&cond, 0, sizeof(cond));
            if (hq_eval_expr(ctx, e->args[i], &cond) != 0) return -1;
            int truth = hq_val_truth(&cond);
            hq_val_clear(&cond);
            if (truth == 1) return hq_eval_expr(ctx, e->args[i + 1], out);
        }
        if ((e->arg_count & 1) != 0)
            return hq_eval_expr(ctx, e->args[e->arg_count - 1], out);
        hq_val_set_null(out);
        return 0;
    }
    if (strcasecmp(name, "IIF") == 0 || strcasecmp(name, "IF") == 0) {
        if (e->arg_count != 3) {
            snprintf(ctx->error, ctx->error_len, "%s expects three arguments", name);
            return -1;
        }
        HqVal cond; memset(&cond, 0, sizeof(cond));
        if (hq_eval_expr(ctx, e->args[0], &cond) != 0) return -1;
        int truth = hq_val_truth(&cond);
        hq_val_clear(&cond);
        return hq_eval_expr(ctx, e->args[truth == 1 ? 1 : 2], out);
    }
    if (strncasecmp(name, "__cast_", 7) == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "CAST expects one expression");
            return -1;
        }
        HqVal v; memset(&v, 0, sizeof(v));
        if (hq_eval_expr(ctx, e->args[0], &v) != 0) return -1;
        if (v.type == HQ_NULL) { hq_val_clear(&v); hq_val_set_null(out); return 0; }
        const char *target = name + 7;
        if (strcasecmp(target, "integer") == 0) {
            long long iv = 0;
            if (v.type != HQ_INT) (void)hq_val_to_int64(&v, &iv);
            else iv = v.i;
            hq_val_set_int(out, iv);
        } else if (strcasecmp(target, "real") == 0) {
            double dv = 0;
            if (!hq_val_to_double(&v, &dv)) dv = 0;
            hq_val_set_real(out, dv);
        } else if (strcasecmp(target, "text") == 0) {
            char *s = val_to_text_alloc(&v);
            if (s == NULL) { hq_val_clear(&v); snprintf(ctx->error, ctx->error_len, "out of memory"); return -1; }
            size_t n = (v.type == HQ_TEXT || v.type == HQ_BLOB) ? v.n : strlen(s);
            hq_val_set_text(out, s, n);
            free(s);
        } else if (strcasecmp(target, "blob") == 0) {
            char *s = val_to_text_alloc(&v);
            if (s == NULL) { hq_val_clear(&v); snprintf(ctx->error, ctx->error_len, "out of memory"); return -1; }
            size_t n = (v.type == HQ_TEXT || v.type == HQ_BLOB) ? v.n : strlen(s);
            hq_val_set_text(out, s, n);
            out->type = HQ_BLOB;
            free(s);
        } else if (strcasecmp(target, "numeric") == 0) {
            HqVal copy; memset(&copy, 0, sizeof(copy));
            hq_val_copy(&copy, &v);
            if (hq_apply_affinity(&copy, HQ_AFF_NUMERIC) != 0) {
                hq_val_clear(&copy); hq_val_clear(&v);
                snprintf(ctx->error, ctx->error_len, "out of memory casting NUMERIC");
                return -1;
            }
            *out = copy;
        } else {
            hq_val_clear(&v);
            snprintf(ctx->error, ctx->error_len, "unsupported CAST target");
            return -1;
        }
        hq_val_clear(&v);
        return 0;
    }
    if (strcasecmp(name, "GREATEST") == 0 || strcasecmp(name, "LEAST") == 0 ||
        (e->arg_count > 1 &&
         (strcasecmp(name, "MIN") == 0 || strcasecmp(name, "MAX") == 0))) {
        int greatest = strcasecmp(name, "GREATEST") == 0 || strcasecmp(name, "MAX") == 0;
        if (e->arg_count < 1) {
            snprintf(ctx->error, ctx->error_len, "%s expects at least one argument", name);
            return -1;
        } else {
            HqVal best; memset(&best, 0, sizeof(best));
            int have = 0, any_null = 0;
            for (size_t i = 0; i < e->arg_count; i++) {
                HqVal v; memset(&v, 0, sizeof(v));
                if (hq_eval_expr(ctx, e->args[i], &v) != 0) {
                    hq_val_clear(&best); return -1;
                }
                if (v.type == HQ_NULL) any_null = 1;
                else if (!have) {
                    hq_val_copy(&best, &v); have = 1;
                } else {
                    int cmp = hq_val_compare(&v, &best);
                    if ((greatest && cmp > 0) || (!greatest && cmp < 0)) {
                        hq_val_clear(&best);
                        memset(&best, 0, sizeof(best));
                        hq_val_copy(&best, &v);
                    }
                }
                hq_val_clear(&v);
            }
            if (any_null) hq_val_set_null(out);
            else if (have) { hq_val_copy(out, &best); }
            else hq_val_set_null(out);
            hq_val_clear(&best);
            return 0;
        }
    } else if (strcasecmp(name, "COALESCE") == 0 || strcasecmp(name, "IFNULL") == 0) {
        for (size_t i = 0; i < e->arg_count; i++) {
            HqVal v; memset(&v, 0, sizeof(v));
            if (hq_eval_expr(ctx, e->args[i], &v) != 0) return -1;
            if (v.type != HQ_NULL) { *out = v; return 0; }
            hq_val_clear(&v);
        }
        hq_val_set_null(out);
        return 0;
    }
    if (strcasecmp(name, "TYPEOF") == 0) {
        if (e->arg_count != 1) { snprintf(ctx->error, ctx->error_len, "TYPEOF expects one argument"); return -1; }
        HqVal v; memset(&v, 0, sizeof(v));
        if (hq_eval_expr(ctx, e->args[0], &v) != 0) return -1;
        const char *tn = v.type == HQ_NULL ? "null" : v.type == HQ_INT ? "integer" :
                         v.type == HQ_REAL ? "real" : v.type == HQ_TEXT ? "text" : "blob";
        hq_val_set_text(out, tn, strlen(tn));
        hq_val_clear(&v);
        return 0;
    }
    HqVal *args = NULL;
    if (e->arg_count > 0) {
        args = (HqVal *)calloc(e->arg_count, sizeof(HqVal));
        if (args == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); return -1; }
        for (size_t i = 0; i < e->arg_count; i++) {
            if (hq_eval_expr(ctx, e->args[i], &args[i]) != 0) {
                for (size_t k = 0; k < i; k++) hq_val_clear(&args[k]);
                free(args);
                return -1;
            }
        }
    }
    int rc = 0;
    if (strcasecmp(name, "BM25") == 0) {
        rc = eval_bm25(ctx, e, out);
    } else if (strcasecmp(name, "SNIPPET") == 0 || strcasecmp(name, "HIGHLIGHT") == 0 ||
        strcasecmp(name, "PHRASE_COUNT") == 0) {
        rc = eval_phrase_display(ctx, e, args, out);
    } else if (strcasecmp(name, "LEVENSHTEIN") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "LEVENSHTEIN expects two arguments"); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else if (args[0].type != HQ_TEXT || args[1].type != HQ_TEXT) {
            snprintf(ctx->error, ctx->error_len, "LEVENSHTEIN expects TEXT arguments"); rc = -1;
        } else {
            const unsigned char *ap = args[0].p, *bp = args[1].p;
            size_t anlen = args[0].n, bnlen = args[1].n;
            HoloTextAnalysis aa, ab;
            memset(&aa, 0, sizeof(aa)); memset(&ab, 0, sizeof(ab));
            int norm_ok = 1;
            if (ctx->text_profile != 0) {
                if (holo_text_analyze(args[0].p, args[0].n, (HoloTextProfile)ctx->text_profile,
                                      &aa, ctx->error, ctx->error_len) != 0) norm_ok = 0;
                else if (holo_text_analyze(args[1].p, args[1].n, (HoloTextProfile)ctx->text_profile,
                                           &ab, ctx->error, ctx->error_len) != 0) norm_ok = 0;
                if (norm_ok) { ap = aa.text; anlen = aa.length; bp = ab.text; bnlen = ab.length; }
            }
            uint32_t *a = NULL, *b = NULL; size_t na = 0, nb = 0;
            if (!norm_ok) {
                free(a); free(b); rc = -1;
            } else if (hq_utf8_to_cps(ap, anlen, &a, &na, ctx->error, ctx->error_len) != 0 ||
                hq_utf8_to_cps(bp, bnlen, &b, &nb, ctx->error, ctx->error_len) != 0) {
                free(a); free(b); rc = -1;
            } else if (na > 4096 || nb > 4096) {
                free(a); free(b);
                snprintf(ctx->error, ctx->error_len, "LEVENSHTEIN input exceeds length budget (4096 code points)");
                rc = -1;
            } else {
                size_t steps = 0; int d = 0;
                if (hq_levenshtein_cps(a, na, b, nb, -1, 4000000, &steps, &d,
                                       ctx->error, ctx->error_len) != 0) rc = -1;
                else hq_val_set_int(out, d);
                free(a); free(b);
            }
            holo_text_analysis_free(&aa); holo_text_analysis_free(&ab);
        }
    } else if (strcasecmp(name, "FUZZY_DISTANCE") == 0) {
        if (e->arg_count != 3) {
            snprintf(ctx->error, ctx->error_len, "FUZZY_DISTANCE expects (column, query, threshold)"); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL || args[2].type == HQ_NULL) {
            hq_val_set_null(out);
        } else if (args[1].type != HQ_TEXT) {
            snprintf(ctx->error, ctx->error_len, "FUZZY_DISTANCE query must be TEXT"); rc = -1;
        } else if (args[0].type != HQ_TEXT) {
            snprintf(ctx->error, ctx->error_len, "FUZZY_DISTANCE column value must be TEXT"); rc = -1;
        } else {
            long long g = 0;
            if (!hq_val_to_int64(&args[2], &g) || g < 0 || g > 2) {
                snprintf(ctx->error, ctx->error_len, "fuzzy threshold must be 0, 1 or 2"); rc = -1;
            } else {
                HqTokList doc, q;
                if (hq_tokenize_fuzzy_terms(ctx->text_profile, ctx->token_provider, ctx->tradsimpl,
                                            HQ_TOKEN_ROLE_DOC, args[0].p, args[0].n, &doc,
                                            ctx->error, ctx->error_len) != 0) rc = -1;
                else if (hq_tokenize_fuzzy_terms(ctx->text_profile, ctx->token_provider, ctx->tradsimpl,
                                                 HQ_TOKEN_ROLE_QUERY, args[1].p, args[1].n, &q,
                                                 ctx->error, ctx->error_len) != 0) {
                    hq_tok_list_free(&doc); rc = -1;
                } else if (q.count == 0) {
                    hq_tok_list_free(&doc); hq_tok_list_free(&q); hq_val_set_null(out);
                } else {
                    int best = (int)g + 1;
                    if (fuzzy_min_distance_tokens(&doc, &q, (int)g, &best,
                                                  ctx->error, ctx->error_len) != 0) rc = -1;
                    else if (best <= (int)g) hq_val_set_int(out, best);
                    else hq_val_set_null(out);
                    hq_tok_list_free(&doc); hq_tok_list_free(&q);
                }
            }
        }
    } else if (strcasecmp(name, "NVL2") == 0) {
        if (e->arg_count != 3) {
            snprintf(ctx->error, ctx->error_len, "NVL2 expects three arguments"); rc = -1;
        } else {
            hq_val_copy(out, args[0].type == HQ_NULL ? &args[2] : &args[1]);
        }
    } else if (strcasecmp(name, "SQUARE") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "SQUARE expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            double d = 0;
            if (!hq_val_to_double(&args[0], &d)) hq_val_set_null(out);
            else hq_val_set_real(out, d * d);
        }
    } else if (strcasecmp(name, "NVL") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "NVL expects two arguments"); rc = -1;
        } else {
            hq_val_copy(out, args[0].type == HQ_NULL ? &args[1] : &args[0]);
        }
    } else if (strcasecmp(name, "LIKELY") == 0 || strcasecmp(name, "UNLIKELY") == 0 ||
        strcasecmp(name, "LIKELIHOOD") == 0) {
        int want = strcasecmp(name, "LIKELIHOOD") == 0 ? 2 : 1;
        if (e->arg_count != want) {
            snprintf(ctx->error, ctx->error_len, "%s expects %d argument%s", name, want,
                     want == 1 ? "" : "s"); rc = -1;
        } else {
            hq_val_copy(out, &args[0]);
        }
    } else if (strcasecmp(name, "ISNULL") == 0 || strcasecmp(name, "NOTNULL") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "%s expects one argument", name); rc = -1;
        } else {
            int isnull = args[0].type == HQ_NULL;
            hq_val_set_int(out, strcasecmp(name, "ISNULL") == 0 ? isnull : !isnull);
        }
    } else if (strcasecmp(name, "RANDOM") == 0) {
        if (e->arg_count != 0) {
            snprintf(ctx->error, ctx->error_len, "RANDOM expects no arguments"); rc = -1;
        } else {
            unsigned long long r = (unsigned long long)(unsigned)rand();
            r = (r << 32) ^ ((unsigned long long)(unsigned)rand() << 16) ^
                (unsigned long long)(unsigned)rand();
            hq_val_set_int(out, (long long)r);
        }
    } else if (strcasecmp(name, "PI") == 0 || strcasecmp(name, "E") == 0) {
        if (e->arg_count != 0) {
            snprintf(ctx->error, ctx->error_len, "%s expects no arguments", name); rc = -1;
        } else {
            hq_val_set_real(out, strcasecmp(name, "PI") == 0
                ? 3.14159265358979323846 : 2.71828182845904523536);
        }
    } else if (strcasecmp(name, "NULLIF") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "NULLIF expects two arguments"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else if (args[1].type != HQ_NULL && hq_val_compare(&args[0], &args[1]) == 0) {
            hq_val_set_null(out);
        } else {
            hq_val_copy(out, &args[0]);
            if (out->type == HQ_NULL && args[0].type != HQ_NULL) {
                snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1;
            }
        }
    } else if (strcasecmp(name, "LEFT") == 0 || strcasecmp(name, "RIGHT") == 0) {
        int is_left = strcasecmp(name, "LEFT") == 0;
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "%s expects two arguments", name); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            long long n = 0;
            if (!hq_val_to_int64(&args[1], &n)) hq_val_set_null(out);
            else if (n <= 0) hq_val_set_text(out, "", 0);
            else {
                char *s = val_to_text_alloc(&args[0]);
                if (s == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                else {
                    size_t sn = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) ? args[0].n : strlen(s);
                    size_t total = 0;
                    for (size_t i = 0; i < sn; i++) if (((unsigned char)s[i] & 0xc0) != 0x80) total++;
                    if ((unsigned long long)n >= total) hq_val_set_text(out, s, sn);
                    else if (is_left) {
                        size_t bytes = 0, seen = 0;
                        while (bytes < sn && seen < (size_t)n) {
                            bytes++;
                            if (((unsigned char)s[bytes - 1] & 0xc0) != 0x80) seen++;
                        }
                        while (bytes < sn && (((unsigned char)s[bytes] & 0xc0) == 0x80)) bytes++;
                        hq_val_set_text(out, s, bytes);
                    } else {
                        size_t skip = total - (size_t)n;
                        size_t start = 0, seen = 0;
                        while (start < sn && seen < skip) {
                            start++;
                            if (((unsigned char)s[start - 1] & 0xc0) != 0x80) seen++;
                        }
                        while (start < sn && (((unsigned char)s[start] & 0xc0) == 0x80)) start++;
                        hq_val_set_text(out, s + start, sn - start);
                    }
                    free(s);
                }
            }
        }
    } else if (strcasecmp(name, "LPAD") == 0 || strcasecmp(name, "RPAD") == 0) {
        int left_pad = strcasecmp(name, "LPAD") == 0;
        if (e->arg_count != 3) {
            snprintf(ctx->error, ctx->error_len, "%s expects three arguments", name); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL ||
                   args[2].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            long long target = 0;
            if (!hq_val_to_int64(&args[1], &target) || target < 0) hq_val_set_null(out);
            else {
                char *s = val_to_text_alloc(&args[0]);
                char *pad = val_to_text_alloc(&args[2]);
                if (s == NULL || pad == NULL) {
                    free(s); free(pad); snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1;
                } else {
                    size_t sn = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) ? args[0].n : strlen(s);
                    size_t pn = (args[2].type == HQ_TEXT || args[2].type == HQ_BLOB) ? args[2].n : strlen(pad);
                    size_t sc = 0, pc = 0;
                    for (size_t i = 0; i < sn; i++) if (((unsigned char)s[i] & 0xc0) != 0x80) sc++;
                    for (size_t i = 0; i < pn; i++) if (((unsigned char)pad[i] & 0xc0) != 0x80) pc++;
                    if (target == 0) hq_val_set_text(out, "", 0);
                    else if ((unsigned long long)target <= sc) {
                        size_t bytes = 0, seen = 0;
                        while (bytes < sn && seen < (size_t)target) {
                            bytes++;
                            if (((unsigned char)s[bytes - 1] & 0xc0) != 0x80) seen++;
                        }
                        while (bytes < sn && (((unsigned char)s[bytes] & 0xc0) == 0x80)) bytes++;
                        hq_val_set_text(out, s, bytes);
                    } else if (pc == 0) {
                        hq_val_set_text(out, s, sn);
                    } else {
                        size_t need = (size_t)target - sc;
                        if ((unsigned long long)need > SIZE_MAX / (pn ? pn : 1)) {
                            snprintf(ctx->error, ctx->error_len, "%s result is too large", name); rc = -1;
                        } else {
                            size_t padbytes = need * pn;
                            if (sn > SIZE_MAX - padbytes) {
                                snprintf(ctx->error, ctx->error_len, "%s result is too large", name); rc = -1;
                            } else {
                                char *res = (char *)malloc(sn + padbytes);
                                if (res == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                                else {
                                    char *at = left_pad ? res : res + sn;
                                    size_t rem = need;
                                    size_t written = 0;
                                    while (rem > 0) {
                                        size_t take = rem < pc ? rem : pc;
                                        size_t bytes = 0, seen = 0;
                                        while (bytes < pn) {
                                            unsigned char ch = (unsigned char)pad[bytes++];
                                            if ((ch & 0xc0) != 0x80) {
                                                seen++;
                                                if (seen == take) {
                                                    while (bytes < pn &&
                                                           (((unsigned char)pad[bytes] & 0xc0) == 0x80))
                                                        bytes++;
                                                    break;
                                                }
                                            }
                                        }
                                        memcpy(at, pad, bytes);
                                        at += bytes;
                                        written += bytes;
                                        rem -= take;
                                    }
                                    if (left_pad) memcpy(res + written, s, sn);
                                    else memcpy(res, s, sn);
                                    hq_val_set_text(out, res, sn + written);
                                    free(res);
                                }
                            }
                        }
                    }
                    free(s); free(pad);
                }
            }
        }
    } else if (strcasecmp(name, "CONCAT_WS") == 0) {
        if (e->arg_count < 2) {
            snprintf(ctx->error, ctx->error_len, "CONCAT_WS expects at least two arguments"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            char *sep = val_to_text_alloc(&args[0]);
            char **parts = (char **)calloc(e->arg_count, sizeof(char *));
            size_t *lens = (size_t *)calloc(e->arg_count, sizeof(size_t));
            size_t *counts = (size_t *)calloc(e->arg_count, sizeof(size_t));
            int bad = 0;
            size_t total = 0, nonnull = 0;
            if (sep == NULL || parts == NULL || lens == NULL || counts == NULL) {
                bad = 1;
            } else {
                size_t slen = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) ? args[0].n : strlen(sep);
                for (size_t i = 1; i < e->arg_count; i++) {
                    if (args[i].type == HQ_NULL) continue;
                    parts[i] = val_to_text_alloc(&args[i]);
                    if (parts[i] == NULL) { bad = 1; break; }
                    lens[i] = (args[i].type == HQ_TEXT || args[i].type == HQ_BLOB) ? args[i].n : strlen(parts[i]);
                    counts[i] = 1;
                    if (lens[i] > SIZE_MAX - total) { bad = 1; break; }
                    total += lens[i];
                    if (nonnull > 0) {
                        if (slen > SIZE_MAX - total) { bad = 1; break; }
                        total += slen;
                    }
                    nonnull++;
                }
                if (bad) {
                    snprintf(ctx->error, ctx->error_len, "CONCAT_WS result is too large or out of memory"); rc = -1;
                } else {
                    char *res = (char *)malloc(total ? total : 1);
                    if (res == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                    else {
                        size_t wi = 0, seen = 0;
                        for (size_t i = 1; i < e->arg_count; i++) {
                            if (!counts[i]) continue;
                            if (seen++ > 0 && slen) memcpy(res + wi, sep, slen);
                            if (seen > 1) wi += slen;
                            if (lens[i]) memcpy(res + wi, parts[i], lens[i]);
                            wi += lens[i];
                        }
                        hq_val_set_text(out, res, wi);
                        free(res);
                    }
                }
                for (size_t i = 1; i < e->arg_count; i++) free(parts[i]);
            }
            free(sep); free(parts); free(lens); free(counts);
        }
    } else if (strcasecmp(name, "CONCAT") == 0) {
        if (e->arg_count < 1) {
            snprintf(ctx->error, ctx->error_len, "CONCAT expects at least one argument"); rc = -1;
        } else {
            char **parts = (char **)calloc(e->arg_count, sizeof(char *));
            size_t *lens = (size_t *)calloc(e->arg_count, sizeof(size_t));
            int bad = 0, any_null = 0;
            size_t total = 0;
            if (parts == NULL || lens == NULL) { free(parts); free(lens); snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
            else {
                for (size_t i = 0; i < e->arg_count; i++) {
                    if (args[i].type == HQ_NULL) { any_null = 1; continue; }
                    parts[i] = val_to_text_alloc(&args[i]);
                    if (parts[i] == NULL) { bad = 1; break; }
                    lens[i] = (args[i].type == HQ_TEXT || args[i].type == HQ_BLOB) ? args[i].n : strlen(parts[i]);
                    if (lens[i] > SIZE_MAX - total) { bad = 1; break; }
                    total += lens[i];
                }
                if (bad) {
                    snprintf(ctx->error, ctx->error_len, "CONCAT result is too large or out of memory"); rc = -1;
                } else if (any_null) {
                    hq_val_set_null(out);
                } else {
                    char *res = (char *)malloc(total ? total : 1);
                    if (res == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                    else {
                        size_t wi = 0;
                        for (size_t i = 0; i < e->arg_count; i++) {
                            if (lens[i]) memcpy(res + wi, parts[i], lens[i]);
                            wi += lens[i];
                        }
                        hq_val_set_text(out, res, wi);
                        free(res);
                    }
                }
                for (size_t i = 0; i < e->arg_count; i++) free(parts[i]);
                free(parts); free(lens);
            }
        }
    } else if (strcasecmp(name, "SPACE") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "SPACE expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            long long n = 0;
            if (!hq_val_to_int64(&args[0], &n) || n <= 0) hq_val_set_text(out, "", 0);
            else if ((unsigned long long)n > SIZE_MAX) {
                snprintf(ctx->error, ctx->error_len, "SPACE result is too large"); rc = -1;
            } else {
                char *res = (char *)malloc((size_t)n);
                if (res == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                else {
                    memset(res, ' ', (size_t)n);
                    hq_val_set_text(out, res, (size_t)n);
                    free(res);
                }
            }
        }
    } else if (strcasecmp(name, "REVERSE") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "REVERSE expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            char *s = val_to_text_alloc(&args[0]);
            if (s == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
            else {
                size_t n = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) ? args[0].n : strlen(s);
                char *res = (char *)malloc(n ? n : 1);
                if (res == NULL) { free(s); snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                else {
                    size_t wi = 0, i = n;
                    while (i > 0) {
                        size_t j = i - 1;
                        while (j > 0 && (((unsigned char)s[j] & 0xc0) == 0x80)) j--;
                        memcpy(res + wi, s + j, i - j);
                        wi += i - j;
                        i = j;
                    }
                    hq_val_set_text(out, res, wi);
                    free(res); free(s);
                }
            }
        }
    } else if (strcasecmp(name, "REPEAT") == 0 || strcasecmp(name, "REPLICATE") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "REPEAT expects two arguments"); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            char *s = val_to_text_alloc(&args[0]);
            long long times = 0;
            if (s == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
            else if (!hq_val_to_int64(&args[1], &times)) {
                free(s); hq_val_set_null(out);
            } else {
                size_t n = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) ? args[0].n : strlen(s);
                if (times <= 0 || n == 0) hq_val_set_text(out, "", 0);
                else if ((unsigned long long)times > (SIZE_MAX / n)) {
                    snprintf(ctx->error, ctx->error_len, "REPEAT result is too large"); rc = -1;
                } else {
                    size_t total = n * (size_t)times;
                    char *res = (char *)malloc(total ? total : 1);
                    if (res == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                    else {
                        for (size_t i = 0; i < (size_t)times; i++) memcpy(res + i * n, s, n);
                        hq_val_set_text(out, res, total);
                        free(res);
                    }
                }
                free(s);
            }
        }
    } else if (strcasecmp(name, "LOWER") == 0 || strcasecmp(name, "UPPER") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "%s expects one argument", name); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            char *s = val_to_text_alloc(&args[0]);
            if (s == NULL) {
                snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1;
            } else {
                size_t slen = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) ? args[0].n : strlen(s);
                char *res = (char *)malloc(slen ? slen : 1);
                if (res == NULL) {
                    snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1;
                } else {
                    int upper = strcasecmp(name, "UPPER") == 0;
                    for (size_t i = 0; i < slen; i++) {
                        unsigned char c = (unsigned char)s[i];
                        if (upper && c >= 'a' && c <= 'z') c = (unsigned char)(c - 32);
                        else if (!upper && c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
                        res[i] = (char)c;
                    }
                    hq_val_set_text(out, res, slen);
                    free(res);
                }
                free(s);
            }
        }
    } else if (strcasecmp(name, "REPLACE") == 0) {
        if (e->arg_count != 3) {
            snprintf(ctx->error, ctx->error_len, "REPLACE expects three arguments"); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL ||
                   args[2].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            char *s = val_to_text_alloc(&args[0]);
            char *from = val_to_text_alloc(&args[1]);
            char *to = val_to_text_alloc(&args[2]);
            if (s == NULL || from == NULL || to == NULL) {
                free(s); free(from); free(to);
                snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1;
            } else {
                size_t slen = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) ? args[0].n : strlen(s);
                size_t flen = (args[1].type == HQ_TEXT || args[1].type == HQ_BLOB) ? args[1].n : strlen(from);
                size_t tlen = (args[2].type == HQ_TEXT || args[2].type == HQ_BLOB) ? args[2].n : strlen(to);
                if (flen == 0) {
                    hq_val_set_text(out, s, slen);
                } else {
                    size_t hits = 0;
                    for (size_t i = 0; i + flen <= slen;) {
                        if (memcmp(s + i, from, flen) == 0) { hits++; i += flen; }
                        else i++;
                    }
                    size_t growth = tlen > flen ? tlen - flen : 0;
                    if (growth > 0 && hits > (SIZE_MAX - slen) / growth) {
                        snprintf(ctx->error, ctx->error_len, "REPLACE result is too large"); rc = -1;
                    } else {
                        size_t outlen = slen + hits * tlen - hits * flen;
                        char *res = (char *)malloc(outlen ? outlen : 1);
                        if (res == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                        else {
                            size_t wi = 0;
                            for (size_t i = 0; i < slen;) {
                                if (i + flen <= slen && memcmp(s + i, from, flen) == 0) {
                                    if (tlen) memcpy(res + wi, to, tlen);
                                    wi += tlen; i += flen;
                                } else res[wi++] = s[i++];
                            }
                            hq_val_set_text(out, res, wi);
                            free(res);
                        }
                    }
                }
                free(s); free(from); free(to);
            }
        }
    } else if (strcasecmp(name, "INSTR") == 0 || strcasecmp(name, "CHARINDEX") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "%s expects two arguments", name); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            HqVal *hayv = &args[0], *ndv = &args[1];
            if (strcasecmp(name, "CHARINDEX") == 0) { hayv = &args[1]; ndv = &args[0]; }
            char *s = val_to_text_alloc(hayv);
            char *needle = val_to_text_alloc(ndv);
            if (s == NULL || needle == NULL) {
                free(s); free(needle);
                snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1;
            } else {
                size_t slen = (hayv->type == HQ_TEXT || hayv->type == HQ_BLOB) ? hayv->n : strlen(s);
                size_t nlen = (ndv->type == HQ_TEXT || ndv->type == HQ_BLOB) ? ndv->n : strlen(needle);
                size_t found = slen + 1;
                for (size_t i = 0; i + nlen <= slen; i++) {
                    if (nlen == 0 || memcmp(s + i, needle, nlen) == 0) { found = i; break; }
                }
                long long pos = 0;
                if (found <= slen) {
                    pos = 1;
                    for (size_t i = 0; i < found; i++)
                        if ((s[i] & 0xc0) != 0x80) pos++;
                }
                hq_val_set_int(out, pos);
                free(s); free(needle);
            }
        }
    } else if (strcasecmp(name, "CEIL") == 0 || strcasecmp(name, "CEILING") == 0 ||
               strcasecmp(name, "FLOOR") == 0 || strcasecmp(name, "SQRT") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "%s expects one argument", name); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            double d = 0;
            if (!hq_val_to_double(&args[0], &d)) hq_val_set_null(out);
            else if (strcasecmp(name, "SQRT") == 0) {
                if (d < 0) hq_val_set_null(out); else hq_val_set_real(out, sqrt(d));
            } else if (strcasecmp(name, "FLOOR") == 0) hq_val_set_real(out, floor(d));
            else hq_val_set_real(out, ceil(d));
        }
    } else if (strcasecmp(name, "POWER") == 0 || strcasecmp(name, "POW") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "%s expects two arguments", name); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            double a = 0, b = 0;
            if (!hq_val_to_double(&args[0], &a) || !hq_val_to_double(&args[1], &b))
                hq_val_set_null(out);
            else hq_val_set_real(out, pow(a, b));
        }
    } else if (strcasecmp(name, "RANDOMBLOB") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "RANDOMBLOB expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            long long n = 0;
            if (!hq_val_to_int64(&args[0], &n) || n <= 0) hq_val_set_text(out, "", 0), out->type = HQ_BLOB;
            else if ((unsigned long long)n > SIZE_MAX) {
                snprintf(ctx->error, ctx->error_len, "RANDOMBLOB result is too large"); rc = -1;
            } else {
                char *res = (char *)malloc((size_t)n);
                if (res == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                else {
                    for (size_t i = 0; i < (size_t)n; i++) res[i] = (char)(rand() & 0xFF);
                    hq_val_set_text(out, res, (size_t)n);
                    out->type = HQ_BLOB;
                    free(res);
                }
            }
        }
    } else if (strcasecmp(name, "ZEROBLOB") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "ZEROBLOB expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            long long n = 0;
            if (!hq_val_to_int64(&args[0], &n) || n < 0) hq_val_set_null(out);
            else if ((unsigned long long)n > SIZE_MAX) {
                snprintf(ctx->error, ctx->error_len, "ZEROBLOB result is too large"); rc = -1;
            } else {
                char *res = (char *)calloc((size_t)n ? (size_t)n : 1, 1);
                if (res == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                else {
                    hq_val_set_text(out, res, (size_t)n);
                    out->type = HQ_BLOB;
                    free(res);
                }
            }
        }
    } else if (strcasecmp(name, "UNHEX") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "UNHEX expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            char *s = val_to_text_alloc(&args[0]);
            if (s == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
            else {
                size_t n = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) ? args[0].n : strlen(s);
                int bad = (n & 1) != 0;
                for (size_t i = 0; i < n && !bad; i++) {
                    unsigned char c = (unsigned char)s[i];
                    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
                        bad = 1;
                }
                if (bad) {
                    free(s);
                    snprintf(ctx->error, ctx->error_len, "UNHEX expects an even number of hexadecimal digits");
                    rc = -1;
                } else {
                    size_t nb = n / 2;
                    char *res = (char *)malloc(nb ? nb : 1);
                    if (res == NULL) { free(s); snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                    else {
                        for (size_t i = 0; i < nb; i++) {
                            unsigned char a = (unsigned char)s[i * 2], b = (unsigned char)s[i * 2 + 1];
                            int hi = a >= '0' && a <= '9' ? a - '0' : (tolower(a) - 'a' + 10);
                            int lo = b >= '0' && b <= '9' ? b - '0' : (tolower(b) - 'a' + 10);
                            res[i] = (char)((hi << 4) | lo);
                        }
                        hq_val_set_text(out, res, nb);
                        out->type = HQ_BLOB;
                        free(res); free(s);
                    }
                }
            }
        }
    } else if (strcasecmp(name, "SQLITE_VERSION") == 0) {
        if (e->arg_count != 0) {
            snprintf(ctx->error, ctx->error_len, "SQLITE_VERSION expects no arguments");
            rc = -1;
        } else {
            hq_val_set_text(out, "3.54.0", 6);
        }
    } else if (strcasecmp(name, "PRINTF") == 0 ||
               strcasecmp(name, "FORMAT") == 0) {
        if (e->arg_count < 1) {
            snprintf(ctx->error, ctx->error_len, "PRINTF expects a format argument");
            rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            char *buf = NULL;
            size_t len = 0, cap = 0;
            if (hq_printf_format(args, e->arg_count, &buf, &len, &cap,
                                 ctx->error, ctx->error_len) != 0) {
                rc = -1;
            } else {
                hq_val_set_text(out, buf != NULL ? buf : "", len);
            }
            free(buf);
        }
    } else if (strcasecmp(name, "HEX") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "HEX expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            char *s = val_to_text_alloc(&args[0]);
            if (s == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
            else {
                size_t n = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB)
                    ? args[0].n : strlen(s);
                if (n > (SIZE_MAX - 1) / 2) {
                    free(s); snprintf(ctx->error, ctx->error_len, "HEX result is too large"); rc = -1;
                } else {
                    char *res = (char *)malloc(n * 2 + 1);
                    if (res == NULL) { free(s); snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                    else {
                        static const char hx[] = "0123456789ABCDEF";
                        for (size_t i = 0; i < n; i++) {
                            unsigned char c = (unsigned char)s[i];
                            res[i * 2] = hx[c >> 4];
                            res[i * 2 + 1] = hx[c & 15];
                        }
                        hq_val_set_text(out, res, n * 2);
                        free(res); free(s);
                    }
                }
            }
        }
    } else if (strcasecmp(name, "QUOTE") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "QUOTE expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_text(out, "NULL", 4);
        } else if (args[0].type == HQ_INT) {
            char buf[32];
            int n = snprintf(buf, sizeof(buf), "%lld", args[0].i);
            hq_val_set_text(out, buf, n > 0 ? (size_t)n : 0);
        } else if (args[0].type == HQ_REAL) {
            char buf[64];
            int n = snprintf(buf, sizeof(buf), "%.17g", args[0].r);
            hq_val_set_text(out, buf, n > 0 ? (size_t)n : 0);
        } else if (args[0].type == HQ_BLOB) {
            size_t n = args[0].n;
            if (n > (SIZE_MAX - 3) / 2) {
                snprintf(ctx->error, ctx->error_len, "QUOTE result is too large"); rc = -1;
            } else {
                char *res = (char *)malloc(n * 2 + 3);
                if (res == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                else {
                    static const char hex[] = "0123456789ABCDEF";
                    res[0] = 'X'; res[1] = '\'';
                    for (size_t i = 0; i < n; i++) {
                        res[2 + i * 2] = hex[args[0].p[i] >> 4];
                        res[3 + i * 2] = hex[args[0].p[i] & 15];
                    }
                    res[2 + n * 2] = '\'';
                    hq_val_set_text(out, res, n * 2 + 3);
                    free(res);
                }
            }
        } else {
            char *s = val_to_text_alloc(&args[0]);
            if (s == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
            else {
                size_t n = args[0].type == HQ_TEXT ? args[0].n : strlen(s);
                if (n > (SIZE_MAX - 2) / 2) {
                    free(s); snprintf(ctx->error, ctx->error_len, "QUOTE result is too large"); rc = -1;
                } else {
                    char *res = (char *)malloc(n * 2 + 2);
                    if (res == NULL) { free(s); snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                    else {
                        size_t wi = 0;
                        res[wi++] = '\'';
                        for (size_t i = 0; i < n; i++) {
                            if (s[i] == '\'') res[wi++] = '\'';
                            res[wi++] = s[i];
                        }
                        res[wi++] = '\'';
                        hq_val_set_text(out, res, wi);
                        free(res); free(s);
                    }
                }
            }
        }
    } else if (strcasecmp(name, "UNICODE") == 0 || strcasecmp(name, "ASCII") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "UNICODE expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            char *s = val_to_text_alloc(&args[0]);
            if (s == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
            else {
                size_t n = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) ? args[0].n : strlen(s);
                if (n == 0) hq_val_set_null(out);
                else {
                    const unsigned char *p = (const unsigned char *)s;
                    long long cp = p[0];
                    if (p[0] >= 0xC0 && p[0] < 0xE0 && n >= 2)
                        cp = ((long long)(p[0] & 0x1F) << 6) | (p[1] & 0x3F);
                    else if (p[0] >= 0xE0 && p[0] < 0xF0 && n >= 3)
                        cp = ((long long)(p[0] & 0x0F) << 12) | ((long long)(p[1] & 0x3F) << 6) | (p[2] & 0x3F);
                    else if (p[0] >= 0xF0 && p[0] < 0xF8 && n >= 4)
                        cp = ((long long)(p[0] & 0x07) << 18) | ((long long)(p[1] & 0x3F) << 12) |
                             ((long long)(p[2] & 0x3F) << 6) | (p[3] & 0x3F);
                    hq_val_set_int(out, cp);
                }
                free(s);
            }
        }
    } else if (strcasecmp(name, "CHAR") == 0) {
        if (e->arg_count < 1) {
            snprintf(ctx->error, ctx->error_len, "CHAR expects at least one argument"); rc = -1;
        } else {
            unsigned char *res = (unsigned char *)malloc(e->arg_count * 4);
            int bad = 0, any_null = 0;
            size_t wi = 0;
            if (res == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
            else {
                for (size_t i = 0; i < e->arg_count; i++) {
                    if (args[i].type == HQ_NULL) { any_null = 1; continue; }
                    long long cp = 0;
                    if (!hq_val_to_int64(&args[i], &cp) || cp < 0 || cp > 0x10FFFF ||
                        (cp >= 0xD800 && cp <= 0xDFFF)) { bad = 1; break; }
                    if (cp < 0x80) res[wi++] = (unsigned char)cp;
                    else if (cp < 0x800) {
                        res[wi++] = (unsigned char)(0xC0 | (cp >> 6));
                        res[wi++] = (unsigned char)(0x80 | (cp & 0x3F));
                    } else if (cp < 0x10000) {
                        res[wi++] = (unsigned char)(0xE0 | (cp >> 12));
                        res[wi++] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
                        res[wi++] = (unsigned char)(0x80 | (cp & 0x3F));
                    } else {
                        res[wi++] = (unsigned char)(0xF0 | (cp >> 18));
                        res[wi++] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F));
                        res[wi++] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
                        res[wi++] = (unsigned char)(0x80 | (cp & 0x3F));
                    }
                }
                if (any_null || bad) hq_val_set_null(out);
                else hq_val_set_text(out, (const char *)res, wi);
                free(res);
            }
        }
    } else if (strcasecmp(name, "TYPEOF") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "TYPEOF expects one argument"); rc = -1;
        } else {
            const char *t = args[0].type == HQ_NULL ? "null"
                          : args[0].type == HQ_INT ? "integer"
                          : args[0].type == HQ_REAL ? "real"
                          : args[0].type == HQ_TEXT ? "text"
                          : args[0].type == HQ_BLOB ? "blob" : "unknown";
            hq_val_set_text(out, t, strlen(t));
        }
    } else if (strcasecmp(name, "MOD") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "MOD expects two arguments"); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            long long a = 0, b = 0;
            if (!hq_val_to_int64(&args[0], &a) || !hq_val_to_int64(&args[1], &b))
                hq_val_set_null(out);
            else if (b == 0) hq_val_set_null(out);
            else hq_val_set_int(out, a % b);
        }
    } else if (strcasecmp(name, "SIN") == 0 || strcasecmp(name, "COS") == 0 ||
               strcasecmp(name, "TAN") == 0 || strcasecmp(name, "ASIN") == 0 ||
               strcasecmp(name, "ACOS") == 0 || strcasecmp(name, "ATAN") == 0 ||
               strcasecmp(name, "COT") == 0 || strcasecmp(name, "SEC") == 0 ||
               strcasecmp(name, "CSC") == 0 || strcasecmp(name, "SINH") == 0 ||
               strcasecmp(name, "COSH") == 0 || strcasecmp(name, "TANH") == 0 ||
               strcasecmp(name, "ASINH") == 0 || strcasecmp(name, "ACOSH") == 0 ||
               strcasecmp(name, "ATANH") == 0 ||
               strcasecmp(name, "DEGREES") == 0 || strcasecmp(name, "RADIANS") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "%s expects one argument", name); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            double d = 0;
            if (!hq_val_to_double(&args[0], &d)) hq_val_set_null(out);
            else if ((strcasecmp(name, "ASIN") == 0 || strcasecmp(name, "ACOS") == 0) &&
                     (d < -1.0 || d > 1.0)) hq_val_set_null(out);
            else if (strcasecmp(name, "SIN") == 0) hq_val_set_real(out, sin(d));
            else if (strcasecmp(name, "COS") == 0) hq_val_set_real(out, cos(d));
            else if (strcasecmp(name, "TAN") == 0) hq_val_set_real(out, tan(d));
            else if (strcasecmp(name, "ASIN") == 0) hq_val_set_real(out, asin(d));
            else if (strcasecmp(name, "ACOS") == 0) hq_val_set_real(out, acos(d));
            else if (strcasecmp(name, "ATAN") == 0) hq_val_set_real(out, atan(d));
            else if (strcasecmp(name, "COT") == 0) {
                double s = sin(d);
                if (s == 0) hq_val_set_null(out); else hq_val_set_real(out, cos(d) / s);
            } else if (strcasecmp(name, "SEC") == 0) {
                double c = cos(d);
                if (c == 0) hq_val_set_null(out); else hq_val_set_real(out, 1.0 / c);
            } else if (strcasecmp(name, "CSC") == 0) {
                double s = sin(d);
                if (s == 0) hq_val_set_null(out); else hq_val_set_real(out, 1.0 / s);
            }
            else if (strcasecmp(name, "SINH") == 0) hq_val_set_real(out, sinh(d));
            else if (strcasecmp(name, "COSH") == 0) hq_val_set_real(out, cosh(d));
            else if (strcasecmp(name, "TANH") == 0) hq_val_set_real(out, tanh(d));
            else if (strcasecmp(name, "ASINH") == 0) hq_val_set_real(out, asinh(d));
            else if (strcasecmp(name, "ACOSH") == 0) {
                if (d < 1.0) hq_val_set_null(out); else hq_val_set_real(out, acosh(d));
            } else if (strcasecmp(name, "ATANH") == 0) {
                if (d <= -1.0 || d >= 1.0) hq_val_set_null(out); else hq_val_set_real(out, atanh(d));
            }
            else if (strcasecmp(name, "DEGREES") == 0) hq_val_set_real(out, d * (180.0 / 3.14159265358979323846));
            else hq_val_set_real(out, d * (3.14159265358979323846 / 180.0));
        }
    } else if (strcasecmp(name, "SIGN") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "SIGN expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            double d = 0;
            if (!hq_val_to_double(&args[0], &d)) hq_val_set_null(out);
            else hq_val_set_int(out, d > 0 ? 1 : (d < 0 ? -1 : 0));
        }
    } else if (strcasecmp(name, "EXP") == 0 || strcasecmp(name, "LN") == 0 ||
               strcasecmp(name, "LOG") == 0 || strcasecmp(name, "LOG10") == 0 ||
               strcasecmp(name, "LOG2") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "%s expects one argument", name); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            double d = 0;
            if (!hq_val_to_double(&args[0], &d)) hq_val_set_null(out);
            else if (strcasecmp(name, "EXP") == 0) hq_val_set_real(out, exp(d));
            else if (strcasecmp(name, "LN") == 0) {
                if (d <= 0) hq_val_set_null(out); else hq_val_set_real(out, log(d));
            } else if (strcasecmp(name, "LOG2") == 0) {
                if (d <= 0) hq_val_set_null(out); else hq_val_set_real(out, log2(d));
            } else {
                if (d <= 0) hq_val_set_null(out); else hq_val_set_real(out, log10(d));
            }
        }
    } else if (strcasecmp(name, "HYPOT") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "HYPOT expects two arguments"); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            double x = 0, y = 0;
            if (!hq_val_to_double(&args[0], &x) || !hq_val_to_double(&args[1], &y))
                hq_val_set_null(out);
            else hq_val_set_real(out, hypot(x, y));
        }
    } else if (strcasecmp(name, "ATAN2") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "ATAN2 expects two arguments"); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            double y = 0, x = 0;
            if (!hq_val_to_double(&args[0], &y) || !hq_val_to_double(&args[1], &x))
                hq_val_set_null(out);
            else hq_val_set_real(out, atan2(y, x));
        }
    } else if (strcasecmp(name, "CBRT") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "CBRT expects one argument"); rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            double d = 0;
            if (!hq_val_to_double(&args[0], &d)) hq_val_set_null(out);
            else hq_val_set_real(out, cbrt(d));
        }
    } else if (strcasecmp(name, "CONTAINS") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len, "CONTAINS expects two arguments"); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            const unsigned char *ap = args[0].p, *bp = args[1].p;
            size_t an = args[0].n, bn = args[1].n;
            char *as = NULL, *bs = NULL;
            if (args[0].type != HQ_TEXT && args[0].type != HQ_BLOB) {
                as = val_to_text_alloc(&args[0]);
                if (as == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                ap = (const unsigned char *)as; an = strlen(as);
            }
            if (rc == 0 && args[1].type != HQ_TEXT && args[1].type != HQ_BLOB) {
                bs = val_to_text_alloc(&args[1]);
                if (bs == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
                bp = (const unsigned char *)bs; bn = strlen(bs);
            }
            if (rc == 0) {
                int found = bn == 0;
                if (!found && bn <= an) {
                    for (size_t i = 0; i + bn <= an; i++) {
                        if (memcmp(ap + i, bp, bn) == 0) { found = 1; break; }
                    }
                }
                hq_val_set_int(out, found);
            }
            free(as); free(bs);
        }
    } else if (strcasecmp(name, "LOWER") == 0 || strcasecmp(name, "UPPER") == 0) {
        if (e->arg_count != 1) { snprintf(ctx->error, ctx->error_len, "%s expects one argument", name); rc = -1; }
        else if (args[0].type == HQ_NULL) hq_val_set_null(out);
        else {
            char *s = val_to_text_alloc(&args[0]);
            if (s == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
            else {
                size_t n = strlen(s);
                for (size_t i = 0; i < n; i++) {
                    if (strcasecmp(name, "LOWER") == 0) {
                        if (s[i] >= 'A' && s[i] <= 'Z') s[i] = (char)(s[i] + 32);
                    } else {
                        if (s[i] >= 'a' && s[i] <= 'z') s[i] = (char)(s[i] - 32);
                    }
                }
                hq_val_set_text(out, s, n);
                free(s);
            }
        }
    } else if (strcasecmp(name, "OCTET_LENGTH") == 0) {
        if (e->arg_count != 1) { snprintf(ctx->error, ctx->error_len, "OCTET_LENGTH expects one argument"); rc = -1; }
        else if (args[0].type == HQ_NULL) hq_val_set_null(out);
        else if (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB)
            hq_val_set_int(out, (long long)args[0].n);
        else {
            char *s = val_to_text_alloc(&args[0]);
            if (s == NULL) { snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1; }
            else { hq_val_set_int(out, (long long)strlen(s)); free(s); }
        }
    } else if (strcasecmp(name, "LENGTH") == 0 || strcasecmp(name, "LEN") == 0 ||
               strcasecmp(name, "CHAR_LENGTH") == 0 ||
               strcasecmp(name, "CHARACTER_LENGTH") == 0) {
        if (e->arg_count != 1) { snprintf(ctx->error, ctx->error_len, "LENGTH expects one argument"); rc = -1; }
        else if (args[0].type == HQ_NULL) hq_val_set_null(out);
        else if (args[0].type == HQ_BLOB) hq_val_set_int(out, (long long)args[0].n);
        else if (args[0].type == HQ_TEXT) {
            long long chars = 0;
            for (size_t i = 0; i < args[0].n; i++)
                if ((args[0].p[i] & 0xc0) != 0x80) chars++;
            hq_val_set_int(out, chars);
        } else {
            char *s = val_to_text_alloc(&args[0]);
            hq_val_set_int(out, s ? (long long)strlen(s) : 0);
            free(s);
        }
    } else if (strcasecmp(name, "ABS") == 0) {
        if (e->arg_count != 1) { snprintf(ctx->error, ctx->error_len, "ABS expects one argument"); rc = -1; }
        else if (args[0].type == HQ_NULL) hq_val_set_null(out);
        else if (args[0].type == HQ_INT) {
            if (args[0].i == LLONG_MIN) hq_val_set_real(out, 9223372036854775808.0);
            else hq_val_set_int(out, args[0].i < 0 ? -args[0].i : args[0].i);
        } else {
            double d = 0;
            if (!hq_val_to_double(&args[0], &d)) hq_val_set_null(out);
            else { if (args[0].type == HQ_INT) hq_val_set_int(out, args[0].i < 0 ? -args[0].i : args[0].i); else hq_val_set_real(out, fabs(d)); }
        }
    } else if (strcasecmp(name, "ROUND") == 0) {
        if (e->arg_count < 1 || e->arg_count > 2) { snprintf(ctx->error, ctx->error_len, "ROUND expects one or two arguments"); rc = -1; }
        else if (args[0].type == HQ_NULL) hq_val_set_null(out);
        else {
            double d = 0;
            if (!hq_val_to_double(&args[0], &d)) hq_val_set_null(out);
            else {
                long long digits = 0;
                if (e->arg_count == 2 && args[1].type != HQ_NULL)
                    (void)hq_val_to_int64(&args[1], &digits);
                if (digits < -15) digits = -15;
                if (digits > 15) digits = 15;
                double factor = pow(10.0, (double)digits);
                double scaled = d * factor;
                double rounded = isfinite(d)
                    ? (d >= 0 ? floor(scaled + 0.5) : -floor(-scaled + 0.5)) / factor
                    : d;
                hq_val_set_real(out, rounded);
            }
        }
    } else if (strcasecmp(name, "TRUNC") == 0 || strcasecmp(name, "TRUNCATE") == 0) {
        if (e->arg_count < 1 || e->arg_count > 2) {
            snprintf(ctx->error, ctx->error_len, "%s expects one or two arguments", name); rc = -1;
        } else if (args[0].type == HQ_NULL ||
                   (e->arg_count == 2 && args[1].type == HQ_NULL)) {
            hq_val_set_null(out);
        } else {
            double d = 0;
            if (!hq_val_to_double(&args[0], &d)) hq_val_set_null(out);
            else {
                long long digits = 0;
                if (e->arg_count == 2) (void)hq_val_to_int64(&args[1], &digits);
                if (digits < -15) digits = -15;
                if (digits > 15) digits = 15;
                double factor = pow(10.0, (double)digits);
                double scaled = d * factor;
                double truncated = isfinite(d)
                    ? (d >= 0 ? floor(scaled) : ceil(scaled)) / factor
                    : d;
                hq_val_set_real(out, truncated);
            }
        }
    } else if (strcasecmp(name, "TRIM") == 0 || strcasecmp(name, "LTRIM") == 0 ||
               strcasecmp(name, "RTRIM") == 0) {
        if (e->arg_count < 1 || e->arg_count > 2) {
            snprintf(ctx->error, ctx->error_len, "%s expects one or two arguments", name); rc = -1;
        } else if (args[0].type == HQ_NULL ||
                   (e->arg_count == 2 && args[1].type == HQ_NULL)) {
            hq_val_set_null(out);
        } else {
            char *s = val_to_text_alloc(&args[0]);
            char *set = e->arg_count == 2 ? val_to_text_alloc(&args[1]) : NULL;
            if (s == NULL || (e->arg_count == 2 && set == NULL)) {
                free(s); free(set);
                snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1;
            } else {
                size_t n = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) ? args[0].n : strlen(s);
                size_t clen = set != NULL
                    ? ((args[1].type == HQ_TEXT || args[1].type == HQ_BLOB) ? args[1].n : strlen(set))
                    : 1;
                const unsigned char *chars = set != NULL ? (const unsigned char *)set
                                                         : (const unsigned char *)" ";
                size_t a = 0, b = n;
                int do_left = strcasecmp(name, "RTRIM") != 0;
                int do_right = strcasecmp(name, "LTRIM") != 0;
                while (do_left && a < b) {
                    size_t step = (size_t)utf8_step((const unsigned char *)s, b, a);
                    int found = 0;
                    for (size_t ci = 0; ci < clen && !found;) {
                        size_t cs = (size_t)utf8_step(chars, clen, ci);
                        if (cs == step && memcmp(s + a, chars + ci, step) == 0) found = 1;
                        ci += cs ? cs : 1;
                    }
                    if (!found) break;
                    a += step;
                }
                while (do_right && b > a) {
                    size_t last = b - 1;
                    while (last > a && (((unsigned char)s[last] & 0xc0) == 0x80)) last--;
                    size_t step = b - last;
                    int found = 0;
                    for (size_t ci = 0; ci < clen && !found;) {
                        size_t cs = (size_t)utf8_step(chars, clen, ci);
                        if (cs == step && memcmp(s + last, chars + ci, step) == 0) found = 1;
                        ci += cs ? cs : 1;
                    }
                    if (!found) break;
                    b = last;
                }
                hq_val_set_text(out, s + a, b - a);
                free(s); free(set);
            }
        }
    } else if (strcasecmp(name, "SUBSTR") == 0 || strcasecmp(name, "SUBSTRING") == 0) {
        if (e->arg_count < 2 || e->arg_count > 3) {
            snprintf(ctx->error, ctx->error_len, "SUBSTR expects two or three arguments"); rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL ||
                   (e->arg_count == 3 && args[2].type == HQ_NULL)) {
            hq_val_set_null(out);
        } else {
            char *s = val_to_text_alloc(&args[0]);
            long long start = 0, count = 0;
            if (s == NULL || !hq_val_to_int64(&args[1], &start)) {
                free(s); snprintf(ctx->error, ctx->error_len, "invalid SUBSTR arguments"); rc = -1;
            } else {
                size_t slen = (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB)
                    ? args[0].n : strlen(s);
                if (e->arg_count == 3) { if (!hq_val_to_int64(&args[2], &count)) count = 0; }
                else count = (long long)slen + 1;
                /* Convert UTF-8 byte offset to code point index. */
                size_t nchars = 0;
                for (size_t i = 0; i < slen; i++) if ((s[i] & 0xc0) != 0x80) nchars++;
                long long st = start;
                if (st < 0) st = (long long)nchars + st + 1;
                if (st < 1) st = 1;
                if (st < 1) st = 1;
                long long idx = st - 1;
                if (count < 0) {
                    long long before = count == LLONG_MIN ? LLONG_MAX : -count;
                    long long new_idx = idx > before ? idx - before : 0;
                    long long new_count = idx - new_idx;
                    idx = new_idx;
                    count = new_count;
                }
                size_t bstart = 0, cur = 0;
                for (size_t i = 0; i < slen; i++) {
                    if ((s[i] & 0xc0) != 0x80) {
                        if ((long long)cur == idx) { bstart = i; break; }
                        cur++;
                    }
                    if (i + 1 == slen) bstart = slen;
                }
                if (idx >= (long long)nchars) bstart = slen;
                size_t bend = bstart;
                long long taken = 0;
                while (bend < slen && taken < count) {
                    bend += (size_t)utf8_step((const unsigned char *)s, slen, bend);
                    taken++;
                }
                hq_val_set_text(out, s + bstart, bend - bstart);
                free(s);
            }
        }
    } else if (strcasecmp(name, "JSON_QUOTE") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "JSON_QUOTE expects one argument");
            rc = -1;
        } else if (args[0].type == HQ_NULL) {
            /* SQLite json_quote(NULL) yields the JSON text "null", not SQL NULL. */
            hq_val_set_text(out, "null", 4);
        } else {
            char *text = NULL;
            size_t text_len = 0;
            if (args[0].type == HQ_TEXT || args[0].type == HQ_BLOB) {
                char *buf = NULL;
                size_t len = 0, cap = 0;
                if (json_buf_append_hq_text(&buf, &len, &cap, args[0].p, args[0].n) != 0) {
                    free(buf);
                    text = NULL;
                } else {
                    text = buf;
                    text_len = len;
                }
            } else if (hq_value_to_json_text(&args[0], &text, &text_len) != 0) {
                text = NULL;
            }
            if (text == NULL) {
                snprintf(ctx->error, ctx->error_len, "out of memory in JSON_QUOTE");
                rc = -1;
            } else {
                hq_val_set_text(out, text, text_len);
                free(text);
            }
        }
    } else if (strcasecmp(name, "JSON_UNQUOTE") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "JSON_UNQUOTE expects one argument");
            rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else if (args[0].type != HQ_TEXT && args[0].type != HQ_BLOB) {
            hq_val_copy(out, &args[0]);
        } else {
            char json_error[256];
            HoloJson *doc = holo_json_parse((const char *)args[0].p, args[0].n,
                                            json_error, sizeof(json_error));
            if (doc != NULL && holo_json_type(holo_json_root(doc)) == HOLO_JSON_STRING) {
                size_t text_len = 0;
                const char *text = holo_json_get_string(holo_json_root(doc), &text_len);
                if (text != NULL) hq_val_set_text(out, text, text_len);
                else hq_val_set_text(out, (const char *)args[0].p, args[0].n);
            } else {
                hq_val_set_text(out, (const char *)args[0].p, args[0].n);
            }
            if (doc != NULL) holo_json_free(doc);
        }
    } else if (strcasecmp(name, "JSON_PRETTY") == 0) {
        if (e->arg_count < 1 || e->arg_count > 2) {
            snprintf(ctx->error, ctx->error_len,
                     "JSON_PRETTY expects one or two arguments (json_text[, indent])");
            rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else if (args[0].type != HQ_TEXT && args[0].type != HQ_BLOB) {
            snprintf(ctx->error, ctx->error_len, "JSON_PRETTY expects JSON text");
            rc = -1;
        } else if (e->arg_count == 2 && args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else {
            char *indent_heap = NULL;
            const char *indent = "    ";
            size_t indent_len = 4;
            int indent_oom = 0;
            if (e->arg_count == 2) {
                indent_heap = val_to_text_alloc(&args[1]);
                if (indent_heap != NULL) {
                    indent = indent_heap;
                    indent_len = strlen(indent_heap);
                } else {
                    indent_oom = 1;
                }
            }
            if (indent_oom) {
                snprintf(ctx->error, ctx->error_len,
                         "out of memory reading JSON_PRETTY indent");
                rc = -1;
            } else {
                char json_error[256];
                HoloJson *doc = holo_json_parse((const char *)args[0].p, args[0].n,
                                                json_error, sizeof(json_error));
                if (doc == NULL) {
                    snprintf(ctx->error, ctx->error_len,
                             "JSON_PRETTY invalid JSON: %s", json_error);
                    rc = -1;
                } else {
                    char *buf = NULL;
                    size_t len = 0, cap = 0;
                    if (json_pretty_value(holo_json_root(doc), indent, indent_len,
                                          0, &buf, &len, &cap) != 0) {
                        snprintf(ctx->error, ctx->error_len,
                                 "out of memory formatting JSON_PRETTY");
                        rc = -1;
                    } else {
                        hq_val_set_text(out, buf, len);
                    }
                    free(buf);
                    holo_json_free(doc);
                }
            }
            free(indent_heap);
        }
    } else if (strcasecmp(name, "JSON_PATCH") == 0) {
        if (e->arg_count != 2) {
            snprintf(ctx->error, ctx->error_len,
                     "JSON_PATCH expects two arguments (json_text, patch_json)");
            rc = -1;
        } else if (args[0].type == HQ_NULL || args[1].type == HQ_NULL) {
            hq_val_set_null(out);
        } else if ((args[0].type != HQ_TEXT && args[0].type != HQ_BLOB) ||
                   (args[1].type != HQ_TEXT && args[1].type != HQ_BLOB)) {
            snprintf(ctx->error, ctx->error_len,
                     "JSON_PATCH expects JSON text arguments");
            rc = -1;
        } else {
            char json_error[256];
            HoloJson *target = holo_json_parse((const char *)args[0].p, args[0].n,
                                               json_error, sizeof(json_error));
            HoloJson *patch = NULL;
            if (target != NULL) {
                patch = holo_json_parse((const char *)args[1].p, args[1].n,
                                        json_error, sizeof(json_error));
            }
            if (target == NULL || patch == NULL) {
                snprintf(ctx->error, ctx->error_len,
                         "JSON_PATCH invalid JSON: %s", json_error);
                rc = -1;
            } else {
                char *buf = NULL;
                size_t len = 0, cap = 0;
                if (json_merge_patch_append(holo_json_root(target),
                                           holo_json_root(patch),
                                           &buf, &len, &cap) != 0) {
                    snprintf(ctx->error, ctx->error_len,
                             "out of memory formatting JSON_PATCH");
                    rc = -1;
                } else {
                    hq_val_set_text(out, buf, len);
                    out->json = 1;
                }
                free(buf);
            }
            if (target != NULL) holo_json_free(target);
            if (patch != NULL) holo_json_free(patch);
        }
    } else if (strcasecmp(name, "JSON_SET") == 0 ||
               strcasecmp(name, "JSON_INSERT") == 0 ||
               strcasecmp(name, "JSON_REPLACE") == 0) {
        int allow_replace = strcasecmp(name, "JSON_INSERT") != 0;
        int allow_insert = strcasecmp(name, "JSON_REPLACE") != 0;
        if (e->arg_count < 3 || e->arg_count % 2 == 0) {
            snprintf(ctx->error, ctx->error_len,
                     "%s expects json_text, path, value[, path, value...]", name);
            rc = -1;
        } else {
            int any_null = args[0].type == HQ_NULL;
            int bad_type = args[0].type != HQ_TEXT && args[0].type != HQ_BLOB;
            for (size_t i = 1; i < e->arg_count; i += 2) {
                if (args[i].type == HQ_NULL) any_null = 1;
                if (args[i].type != HQ_TEXT && args[i].type != HQ_BLOB) bad_type = 1;
            }
            if (any_null) {
                hq_val_set_null(out);
            } else if (bad_type) {
                snprintf(ctx->error, ctx->error_len,
                         "%s expects JSON text, TEXT paths and any JSON value", name);
                rc = -1;
            } else {
                size_t text_len = args[0].n;
                char *current = (char *)malloc(text_len + 1);
                if (current == NULL) {
                    snprintf(ctx->error, ctx->error_len, "out of memory in %s", name);
                    rc = -1;
                } else {
                    memcpy(current, args[0].p, text_len);
                    current[text_len] = '\0';
                    for (size_t i = 1; i < e->arg_count && current != NULL; i += 2) {
                        char json_error[256];
                        HoloJson *doc = holo_json_parse(current, strlen(current),
                                                        json_error, sizeof(json_error));
                        if (doc == NULL) {
                            snprintf(ctx->error, ctx->error_len,
                                     "%s invalid JSON: %s", name, json_error);
                            rc = -1;
                            break;
                        }
                        JsonRemoveSeg segs[64];
                        size_t seg_count = 0;
                        char *path = val_to_text_alloc(&args[i]);
                        if (path == NULL) {
                            snprintf(ctx->error, ctx->error_len,
                                     "out of memory reading %s path", name);
                            holo_json_free(doc);
                            rc = -1;
                            break;
                        }
                        int parsed = json_remove_parse_path(
                            path, strlen(path), segs, 64, &seg_count);
                        free(path);
                        if (parsed != 0) {
                            snprintf(ctx->error, ctx->error_len,
                                     "%s invalid path", name);
                            holo_json_free(doc);
                            rc = -1;
                            break;
                        }
                        char *value_text = NULL;
                        size_t value_len = 0;
                        if (hq_value_to_json_text(&args[i + 1], &value_text,
                                                  &value_len) != 0) {
                            snprintf(ctx->error, ctx->error_len,
                                     "out of memory serializing %s value", name);
                            holo_json_free(doc);
                            rc = -1;
                            break;
                        }
                        char *buf = NULL;
                        size_t len = 0, cap = 0;
                        int set_rc = 0;
                        int replace_root = seg_count == 0;
                        if (replace_root) {
                            if (allow_replace)
                                set_rc = json_buf_append(&buf, &len, &cap,
                                                         value_text, value_len);
                        } else {
                            set_rc = json_set_segments_append(
                                holo_json_root(doc), segs, seg_count, 0,
                                value_text, value_len, allow_replace, allow_insert,
                                &buf, &len, &cap);
                        }
                        free(value_text);
                        holo_json_free(doc);
                        if (set_rc != 0) {
                            free(buf);
                            snprintf(ctx->error, ctx->error_len,
                                     "out of memory formatting %s", name);
                            rc = -1;
                            break;
                        }
                        if (buf != NULL) {
                            free(current);
                            current = buf;
                        }
                    }
                    if (rc == 0) {
                        if (current == NULL) hq_val_set_null(out);
                        else {
                            hq_val_set_text(out, current, strlen(current));
                            out->json = 1;
                        }
                    }
                    free(current);
                }
            }
        }
    } else if (strcasecmp(name, "JSON_REMOVE") == 0) {
        if (e->arg_count < 2) {
            snprintf(ctx->error, ctx->error_len,
                     "JSON_REMOVE expects json_text and at least one path");
            rc = -1;
        } else {
            int any_null = args[0].type == HQ_NULL;
            int bad_type = args[0].type != HQ_TEXT && args[0].type != HQ_BLOB;
            for (size_t i = 1; i < e->arg_count; i++) {
                if (args[i].type == HQ_NULL) any_null = 1;
                if (args[i].type != HQ_TEXT && args[i].type != HQ_BLOB) bad_type = 1;
            }
            if (any_null) {
                hq_val_set_null(out);
            } else if (bad_type) {
                snprintf(ctx->error, ctx->error_len,
                         "JSON_REMOVE expects JSON text and TEXT paths");
                rc = -1;
            } else {
                size_t text_len = args[0].n;
                char *current = (char *)malloc(text_len + 1);
                if (current == NULL) {
                    snprintf(ctx->error, ctx->error_len,
                             "out of memory in JSON_REMOVE");
                    rc = -1;
                } else {
                    memcpy(current, args[0].p, text_len);
                    current[text_len] = '\0';
                    for (size_t i = 1; i < e->arg_count && current != NULL; i++) {
                        char json_error[256];
                        HoloJson *doc = holo_json_parse(current, strlen(current),
                                                        json_error, sizeof(json_error));
                        if (doc == NULL) {
                            snprintf(ctx->error, ctx->error_len,
                                     "JSON_REMOVE invalid JSON: %s", json_error);
                            rc = -1;
                            break;
                        }
                        JsonRemoveSeg segs[64];
                        size_t seg_count = 0;
                        char *path = val_to_text_alloc(&args[i]);
                        if (path == NULL) {
                            snprintf(ctx->error, ctx->error_len,
                                     "out of memory reading JSON_REMOVE path");
                            holo_json_free(doc);
                            rc = -1;
                            break;
                        }
                        int parsed = json_remove_parse_path(
                            path, strlen(path), segs, 64, &seg_count);
                        free(path);
                        if (parsed != 0) {
                            snprintf(ctx->error, ctx->error_len,
                                     "JSON_REMOVE invalid path");
                            holo_json_free(doc);
                            rc = -1;
                            break;
                        }
                        if (seg_count == 0) {
                            holo_json_free(doc);
                            free(current);
                            current = NULL;
                            break;
                        }
                        char *buf = NULL;
                        size_t len = 0, cap = 0;
                        int remove_rc = json_remove_segments_append(
                            holo_json_root(doc), segs, seg_count, 0,
                            &buf, &len, &cap);
                        holo_json_free(doc);
                        free(current);
                        current = buf;
                        if (remove_rc != 0 || current == NULL) {
                            snprintf(ctx->error, ctx->error_len,
                                     "out of memory formatting JSON_REMOVE");
                            rc = -1;
                            break;
                        }
                    }
                    if (rc == 0) {
                        if (current == NULL) hq_val_set_null(out);
                        else {
                            hq_val_set_text(out, current, strlen(current));
                            out->json = 1;
                        }
                    }
                    free(current);
                }
            }
        }
    } else if (strcasecmp(name, "JSON_ARRAY") == 0) {
        char *buf = NULL;
        size_t len = 0, cap = 0;
        int failed = json_buf_append(&buf, &len, &cap, "[", 1) != 0;
        for (size_t i = 0; !failed && i < e->arg_count; i++) {
            char *item = NULL;
            size_t item_len = 0;
            if ((i > 0 && json_buf_append(&buf, &len, &cap, ",", 1) != 0) ||
                hq_value_to_json_text(&args[i], &item, &item_len) != 0 ||
                json_buf_append(&buf, &len, &cap, item, item_len) != 0) {
                failed = 1;
            }
            free(item);
        }
        if (!failed && json_buf_append(&buf, &len, &cap, "]", 1) != 0) failed = 1;
        if (failed) {
            free(buf);
            snprintf(ctx->error, ctx->error_len, "out of memory building JSON_ARRAY");
            rc = -1;
        } else {
            hq_val_set_text(out, buf, len);
            out->json = 1;
            free(buf);
        }
    } else if (strcasecmp(name, "JSON_OBJECT") == 0) {
        if (e->arg_count % 2 != 0) {
            snprintf(ctx->error, ctx->error_len,
                     "JSON_OBJECT expects key/value pairs");
            rc = -1;
        } else {
            char *buf = NULL;
            size_t len = 0, cap = 0;
            int failed = json_buf_append(&buf, &len, &cap, "{", 1) != 0;
            for (size_t i = 0; !failed && i < e->arg_count; i += 2) {
                if (args[i].type != HQ_TEXT) {
                    snprintf(ctx->error, ctx->error_len,
                             "JSON_OBJECT keys must be TEXT");
                    rc = -1;
                    failed = 2;
                    break;
                }
                char *item = NULL;
                size_t item_len = 0;
                if ((i > 0 && json_buf_append(&buf, &len, &cap, ",", 1) != 0) ||
                    json_buf_append_hq_text(&buf, &len, &cap, args[i].p, args[i].n) != 0 ||
                    json_buf_append(&buf, &len, &cap, ":", 1) != 0 ||
                    hq_value_to_json_text(&args[i + 1], &item, &item_len) != 0 ||
                    json_buf_append(&buf, &len, &cap, item, item_len) != 0) {
                    failed = 1;
                }
                free(item);
            }
            if (!failed && json_buf_append(&buf, &len, &cap, "}", 1) != 0) failed = 1;
            if (failed == 2) {
                free(buf);
            } else if (failed) {
                free(buf);
                snprintf(ctx->error, ctx->error_len, "out of memory building JSON_OBJECT");
                rc = -1;
            } else {
                hq_val_set_text(out, buf, len);
                out->json = 1;
                free(buf);
            }
        }
    } else if (strcasecmp(name, "JSON") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "JSON expects one argument");
            rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else if (args[0].type != HQ_TEXT && args[0].type != HQ_BLOB) {
            snprintf(ctx->error, ctx->error_len, "JSON expects JSON text");
            rc = -1;
        } else {
            char json_error[256];
            HoloJson *doc = holo_json_parse((const char *)args[0].p, args[0].n,
                                            json_error, sizeof(json_error));
            if (doc == NULL) {
                snprintf(ctx->error, ctx->error_len,
                         "JSON invalid JSON: %s", json_error);
                rc = -1;
            } else {
                size_t len = 0;
                char *text = holo_json_stringify(holo_json_root(doc), &len);
                if (text == NULL) {
                    snprintf(ctx->error, ctx->error_len,
                             "out of memory in JSON()");
                    rc = -1;
                } else {
                    hq_val_set_text(out, text, len);
                    out->json = 1;
                }
                free(text);
                holo_json_free(doc);
            }
        }
    } else if (strcasecmp(name, "JSON_ERROR_POSITION") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len,
                     "JSON_ERROR_POSITION expects one argument");
            rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else if (args[0].type != HQ_TEXT && args[0].type != HQ_BLOB) {
            snprintf(ctx->error, ctx->error_len,
                     "JSON_ERROR_POSITION expects JSON text");
            rc = -1;
        } else {
            char json_error[256];
            json_error[0] = '\0';
            HoloJson *doc = holo_json_parse((const char *)args[0].p, args[0].n,
                                            json_error, sizeof(json_error));
            if (doc != NULL) {
                holo_json_free(doc);
                hq_val_set_int(out, 0);
            } else {
                size_t offset = 0;
                const char *marker = strstr(json_error, "offset ");
                if (marker != NULL) (void)sscanf(marker, "offset %zu", &offset);
                if (offset > args[0].n) offset = args[0].n;
                size_t characters = 0;
                for (size_t i = 0; i < offset; i++) {
                    if ((args[0].p[i] & 0xc0) != 0x80) characters++;
                }
                hq_val_set_int(out, (long long)(characters + 1));
            }
        }
    } else if (strcasecmp(name, "JSON_VALID") == 0) {
        if (e->arg_count != 1) {
            snprintf(ctx->error, ctx->error_len, "JSON_VALID expects one argument");
            rc = -1;
        } else if (args[0].type == HQ_NULL) {
            hq_val_set_null(out);
        } else if (args[0].type != HQ_TEXT && args[0].type != HQ_BLOB) {
            snprintf(ctx->error, ctx->error_len, "JSON_VALID expects JSON text");
            rc = -1;
        } else {
            char json_error[256];
            HoloJson *doc = holo_json_parse((const char *)args[0].p, args[0].n,
                                            json_error, sizeof(json_error));
            hq_val_set_int(out, doc != NULL ? 1 : 0);
            if (doc != NULL) holo_json_free(doc);
        }
    } else if (strcasecmp(name, "JSON_EXTRACT") == 0 ||
               strcasecmp(name, "JSON_VALUE") == 0 ||
               strcasecmp(name, "JSON_TYPE") == 0 ||
               strcasecmp(name, "JSON_ARRAY_LENGTH") == 0 ||
               strcasecmp(name, "JSON_KEYS") == 0) {
        int json_mode = (strcasecmp(name, "JSON_TYPE") == 0) ? 1 :
                        (strcasecmp(name, "JSON_ARRAY_LENGTH") == 0) ? 2 :
                        (strcasecmp(name, "JSON_KEYS") == 0) ? 3 : 0;
        int has_path = e->arg_count == 2;
        int min_args = json_mode == 0 ? 2 : 1;
        if (e->arg_count < min_args || e->arg_count > 2) {
            snprintf(ctx->error, ctx->error_len,
                     json_mode == 0
                         ? "%s expects two arguments (json_text, path)"
                         : "%s expects one or two arguments (json_text[, path])", name);
            rc = -1;
        } else if (args[0].type == HQ_NULL || (has_path && args[1].type == HQ_NULL)) {
            hq_val_set_null(out);
        } else if ((args[0].type != HQ_TEXT && args[0].type != HQ_BLOB) ||
                   (has_path && args[1].type != HQ_TEXT)) {
            snprintf(ctx->error, ctx->error_len,
                     "%s expects JSON text and a TEXT path", name);
            rc = -1;
        } else {
            char json_error[256];
            HoloJson *doc = holo_json_parse((const char *)args[0].p, args[0].n,
                                            json_error, sizeof(json_error));
            if (doc == NULL) {
                snprintf(ctx->error, ctx->error_len, "%s invalid JSON: %s", name, json_error);
                rc = -1;
            } else {
                char *path_heap = has_path ? val_to_text_alloc(&args[1]) : NULL;
                const char *path = has_path ? path_heap : "$";
                const HoloJsonValue *found = NULL;
                size_t path_len = path != NULL ? strlen(path) : 0;
                size_t walk_len = path_len;
                int wildcard = -1;
                if (json_mode == 0 && path != NULL && path_len >= 2) {
                    if (path[path_len - 2] == '.' && path[path_len - 1] == '*') {
                        wildcard = 0;
                        walk_len = path_len - 2;
                    } else if (path_len >= 3 && path[path_len - 3] == '[' &&
                               path[path_len - 2] == '*' && path[path_len - 1] == ']') {
                        wildcard = 1;
                        walk_len = path_len - 3;
                    }
                }
                if (path == NULL) {
                    snprintf(ctx->error, ctx->error_len, "out of memory reading JSON path");
                    rc = -1;
                } else if (json_walk_path(holo_json_root(doc), path, walk_len, &found) != 0) {
                    snprintf(ctx->error, ctx->error_len,
                             "%s invalid path (use $.key, [index], .key and [index])", name);
                    rc = -1;
                } else if (wildcard >= 0) {
                    if (found == NULL ||
                        (wildcard == 0 && holo_json_type(found) != HOLO_JSON_OBJECT) ||
                        (wildcard == 1 && holo_json_type(found) != HOLO_JSON_ARRAY)) {
                        hq_val_set_null(out);
                    } else {
                        char *children = NULL;
                        size_t children_len = 0;
                        if (json_children_array_text(found, wildcard == 0,
                                                     &children, &children_len) != 0) {
                            snprintf(ctx->error, ctx->error_len,
                                     "out of memory expanding JSON wildcard");
                            rc = -1;
                        } else {
                            hq_val_set_text(out, children, children_len);
                            free(children);
                        }
                    }
                } else if (json_mode == 1) {
                    if (found == NULL) {
                        hq_val_set_null(out);
                    } else {
                        const char *type_name = "null";
                        switch (holo_json_type(found)) {
                        case HOLO_JSON_NULL: type_name = "null"; break;
                        case HOLO_JSON_BOOL: {
                            int boolean_value = 0;
                            holo_json_get_bool(found, &boolean_value);
                            type_name = boolean_value ? "true" : "false";
                            break;
                        }
                        case HOLO_JSON_INTEGER: type_name = "integer"; break;
                        case HOLO_JSON_REAL: type_name = "real"; break;
                        case HOLO_JSON_STRING: type_name = "text"; break;
                        case HOLO_JSON_ARRAY: type_name = "array"; break;
                        case HOLO_JSON_OBJECT: type_name = "object"; break;
                        }
                        hq_val_set_text(out, type_name, strlen(type_name));
                    }
                } else if (json_mode == 2) {
                    if (found != NULL && holo_json_type(found) == HOLO_JSON_ARRAY)
                        hq_val_set_int(out, (long long)holo_json_size(found));
                    else if (found != NULL)
                        hq_val_set_int(out, 0);
                    else
                        hq_val_set_null(out);
                } else if (json_mode == 3) {
                    if (found != NULL && holo_json_type(found) == HOLO_JSON_OBJECT) {
                        char *keys = NULL;
                        size_t keys_len = 0;
                        if (json_object_keys_text(found, &keys, &keys_len) != 0) {
                            snprintf(ctx->error, ctx->error_len,
                                     "out of memory formatting JSON object keys");
                            rc = -1;
                        } else {
                            hq_val_set_text(out, keys, keys_len);
                            free(keys);
                        }
                    } else {
                        hq_val_set_null(out);
                    }
                } else if (json_value_to_hq(found, out, ctx->error, ctx->error_len) != 0) {
                    rc = -1;
                }
                free(path_heap);
                holo_json_free(doc);
            }
        }
    } else {
        snprintf(ctx->error, ctx->error_len, "unknown function '%s'", name);
        rc = -1;
    }
    for (size_t i = 0; i < e->arg_count; i++) hq_val_clear(&args[i]);
    free(args);
    return rc;
}

/* ---- expression evaluation --------------------------------------------- */

static int eval_columns(HqEval *ctx, const HqExpr *e, HqVal *out) {
    if (ctx->grp_rep != NULL && ctx->grp_map != NULL) {
        int idx = ctx->grp_map[e->flat_column];
        if (idx < 0) {
            hq_val_set_null(out);
            return 0;
        }
        *out = ctx->grp_rep[idx];
        out->owned = 0;
        return 0;
    }
    if (ctx->flat == NULL || e->flat_column < 0) {
        hq_val_set_null(out);
        return 0;
    }
    *out = ctx->flat[e->flat_column];
    out->owned = 0;
    return 0;
}

int hq_eval_expr(HqEval *ctx, const HqExpr *expr, HqVal *out) {
    memset(out, 0, sizeof(*out));
    if (expr == NULL) { hq_val_set_null(out); return 0; }
    switch (expr->kind) {
    case HQE_LITERAL:
        *out = expr->literal;
        out->owned = 0;
        return 0;
    case HQE_COLUMN:
        return eval_columns(ctx, expr, out);
    case HQE_STAR:
        snprintf(ctx->error, ctx->error_len, "'*' is not valid in this expression");
        return -1;
    case HQE_UNARY: {
        HqVal a;
        if (hq_eval_expr(ctx, expr->a, &a) != 0) return -1;
        if (expr->op == HQOP_NOT) {
            int t = hq_val_truth(&a);
            hq_val_clear(&a);
            if (t < 0) hq_val_set_null(out);
            else hq_val_set_int(out, t ? 0 : 1);
            return 0;
        }
        if (a.type == HQ_NULL) { hq_val_set_null(out); return 0; }
        if (expr->op == HQOP_NEG) {
            if (a.type == HQ_INT) {
                if (a.i == LLONG_MIN) hq_val_set_real(out, -(double)a.i);
                else hq_val_set_int(out, -a.i);
            } else if (a.type == HQ_REAL) hq_val_set_real(out, -a.r);
            else {
                double d = 0;
                if (!hq_val_to_double(&a, &d)) hq_val_set_null(out);
                else hq_val_set_real(out, -d);
            }
            return 0;
        }
        {
            double d = 0;
            if (a.type == HQ_INT) hq_val_set_int(out, a.i);
            else if (a.type == HQ_REAL) hq_val_set_real(out, a.r);
            else if (hq_val_to_double(&a, &d)) hq_val_set_real(out, d);
            else hq_val_set_null(out);
        }
        return 0;
    }
    case HQE_BINARY: {
        if (expr->op == HQOP_AND || expr->op == HQOP_OR) {
            HqVal l, r;
            if (hq_eval_expr(ctx, expr->a, &l) != 0) return -1;
            int lt = hq_val_truth(&l);
            hq_val_clear(&l);
            if (expr->op == HQOP_AND && lt == 0) { hq_val_set_int(out, 0); return 0; }
            if (expr->op == HQOP_OR && lt == 1) { hq_val_set_int(out, 1); return 0; }
            if (hq_eval_expr(ctx, expr->b, &r) != 0) return -1;
            int rt = hq_val_truth(&r);
            hq_val_clear(&r);
            if (expr->op == HQOP_AND) {
                if (rt == 0) hq_val_set_int(out, 0);
                else if (lt == 1 && rt == 1) hq_val_set_int(out, 1);
                else hq_val_set_null(out);
            } else {
                if (rt == 1) hq_val_set_int(out, 1);
                else if (lt == 0 && rt == 0) hq_val_set_int(out, 0);
                else hq_val_set_null(out);
            }
            return 0;
        }
        HqVal l, r;
        if (hq_eval_expr(ctx, expr->a, &l) != 0) return -1;
        if (hq_eval_expr(ctx, expr->b, &r) != 0) { hq_val_clear(&l); return -1; }
        int rc = 0;
        if (expr->op >= HQOP_EQ && expr->op <= HQOP_GE) {
            HqAffinity al = expr_affinity(expr->a), ar = expr_affinity(expr->b);
            int cmp = 0;
            if (!compare_vals(&l, &r, al, ar, &cmp)) {
                hq_val_set_null(out);
            } else {
                int truth = 0;
                if (expr->op == HQOP_EQ) truth = cmp == 0;
                else if (expr->op == HQOP_NE) truth = cmp != 0;
                else if (expr->op == HQOP_LT) truth = cmp < 0;
                else if (expr->op == HQOP_LE) truth = cmp <= 0;
                else if (expr->op == HQOP_GT) truth = cmp > 0;
                else truth = cmp >= 0;
                hq_val_set_int(out, truth);
            }
        } else if (expr->op == HQOP_CONCAT) {
            if (l.type == HQ_NULL || r.type == HQ_NULL) {
                hq_val_set_null(out);
            } else {
                char *ls = val_to_text_alloc(&l);
                char *rs = val_to_text_alloc(&r);
                if (ls == NULL || rs == NULL) {
                    free(ls); free(rs);
                    snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1;
                } else {
                    size_t ln = (l.type == HQ_TEXT || l.type == HQ_BLOB) ? l.n : strlen(ls);
                    size_t rn = (r.type == HQ_TEXT || r.type == HQ_BLOB) ? r.n : strlen(rs);
                    if (ln > SIZE_MAX - rn - 1) {
                        snprintf(ctx->error, ctx->error_len, "concatenation result is too large"); rc = -1;
                    } else {
                        char *buf = (char *)malloc(ln + rn + 1);
                        if (buf == NULL) {
                            snprintf(ctx->error, ctx->error_len, "out of memory"); rc = -1;
                        } else {
                            if (ln) memcpy(buf, ls, ln);
                            if (rn) memcpy(buf + ln, rs, rn);
                            hq_val_set_text(out, buf, ln + rn);
                            free(buf);
                        }
                    }
                    free(ls); free(rs);
                }
            }
        } else {
            /* arithmetic */
            if (l.type == HQ_NULL || r.type == HQ_NULL) {
                hq_val_set_null(out);
            } else {
                int li = 0, ri = 0;
                long long il = 0, ir = 0;
                double dl = 0, dr = 0;
                /* Determine numeric class: integer only when both operands
                   convert exactly to integers and are not REAL. */
                int l_is_int = l.type == HQ_INT;
                int r_is_int = r.type == HQ_INT;
                if (!l_is_int && l.type == HQ_REAL) { dl = l.r; }
                if (!r_is_int && r.type == HQ_REAL) { dr = r.r; }
                if (l.type == HQ_TEXT || l.type == HQ_BLOB) {
                    char *s = val_to_text_alloc(&l);
                    if (s != NULL) {
                        char *end = NULL; errno = 0;
                        double v = strtod(s, &end);
                        if (end != s) {
                            if (strchr(s, '.') == NULL && strchr(s, 'e') == NULL &&
                                strchr(s, 'E') == NULL && hq_val_to_int64(&l, &il)) {
                                l_is_int = 1;
                            } else { dl = v; l_is_int = 0; }
                        } else { il = 0; l_is_int = 1; dl = 0; }
                        free(s);
                    }
                } else if (l_is_int) il = l.i;
                if (r.type == HQ_TEXT || r.type == HQ_BLOB) {
                    char *s = val_to_text_alloc(&r);
                    if (s != NULL) {
                        char *end = NULL; errno = 0;
                        double v = strtod(s, &end);
                        if (end != s) {
                            if (strchr(s, '.') == NULL && strchr(s, 'e') == NULL &&
                                strchr(s, 'E') == NULL && hq_val_to_int64(&r, &ir)) {
                                r_is_int = 1;
                            } else { dr = v; r_is_int = 0; }
                        } else { ir = 0; r_is_int = 1; dr = 0; }
                        free(s);
                    }
                } else if (r_is_int) ir = r.i;
                (void)li; (void)ri;
                if (l_is_int && r_is_int) {
                    if (expr->op == HQOP_ADD) {
                        long long res; if (__builtin_add_overflow(il, ir, &res)) hq_val_set_real(out, (double)il + (double)ir);
                        else hq_val_set_int(out, res);
                    } else if (expr->op == HQOP_SUB) {
                        long long res; if (__builtin_sub_overflow(il, ir, &res)) hq_val_set_real(out, (double)il - (double)ir);
                        else hq_val_set_int(out, res);
                    } else if (expr->op == HQOP_MUL) {
                        long long res; if (__builtin_mul_overflow(il, ir, &res)) hq_val_set_real(out, (double)il * (double)ir);
                        else hq_val_set_int(out, res);
                    } else if (expr->op == HQOP_DIV) {
                        if (ir == 0) hq_val_set_null(out);
                        else if (il == LLONG_MIN && ir == -1) hq_val_set_real(out, -(double)LLONG_MIN);
                        else hq_val_set_int(out, il / ir);
                    } else {
                        if (ir == 0) hq_val_set_null(out);
                        else if (il == LLONG_MIN && ir == -1) hq_val_set_int(out, 0);
                        else hq_val_set_int(out, il % ir);
                    }
                } else {
                    if (!l_is_int && l.type != HQ_REAL && l.type != HQ_TEXT && l.type != HQ_BLOB) dl = (double)il;
                    if (!r_is_int && r.type != HQ_REAL && r.type != HQ_TEXT && r.type != HQ_BLOB) dr = (double)ir;
                    if (l_is_int) dl = (double)il;
                    if (r_is_int) dr = (double)ir;
                    double res = 0;
                    if (expr->op == HQOP_ADD) res = dl + dr;
                    else if (expr->op == HQOP_SUB) res = dl - dr;
                    else if (expr->op == HQOP_MUL) res = dl * dr;
                    else if (expr->op == HQOP_DIV) { if (dr == 0) { hq_val_set_null(out); rc = 0; goto done_arith; } res = dl / dr; }
                    else { if (dr == 0) { hq_val_set_null(out); rc = 0; goto done_arith; } res = fmod(dl, dr); }
                    hq_val_set_real(out, res);
                }
            }
        }
    done_arith:
        hq_val_clear(&l);
        hq_val_clear(&r);
        return rc;
    }
    case HQE_LIKE: {
        HqVal l, r;
        if (hq_eval_expr(ctx, expr->a, &l) != 0) return -1;
        if (hq_eval_expr(ctx, expr->b, &r) != 0) { hq_val_clear(&l); return -1; }
        HqVal ev; memset(&ev, 0, sizeof(ev));
        int has_esc = expr->c != NULL;
        const unsigned char *esc = NULL;
        size_t esclen = 0;
        if (has_esc && hq_eval_expr(ctx, expr->c, &ev) != 0) {
            hq_val_clear(&l); hq_val_clear(&r); return -1;
        }
        if (has_esc && ev.type == HQ_TEXT && ev.n > 0 &&
            (size_t)utf8_step(ev.p, ev.n, 0) == ev.n) {
            esc = ev.p; esclen = ev.n;
        }
        if (has_esc && ev.type != HQ_NULL &&
            (ev.type != HQ_TEXT || (ev.n > 0 && esc == NULL))) {
            hq_val_clear(&ev); hq_val_clear(&l); hq_val_clear(&r);
            snprintf(ctx->error, ctx->error_len, "ESCAPE must be a single-character string");
            return -1;
        }
        if (l.type == HQ_NULL || r.type == HQ_NULL || (has_esc && ev.type == HQ_NULL))
            hq_val_set_null(out);
        else {
            int ok = expr->op == 1 ? glob_match(&l, &r)
                                   : like_match(&l, &r, esc, esclen);
            if (expr->negated) ok = !ok;
            hq_val_set_int(out, ok);
        }
        hq_val_clear(&ev);
        hq_val_clear(&l); hq_val_clear(&r);
        return 0;
    }
    case HQE_ISNULL: {
        HqVal v;
        if (hq_eval_expr(ctx, expr->a, &v) != 0) return -1;
        int isnull = v.type == HQ_NULL;
        hq_val_clear(&v);
        if (expr->negated) isnull = !isnull;
        hq_val_set_int(out, isnull);
        return 0;
    }
    case HQE_ISBOOL: {
        HqVal v;
        if (hq_eval_expr(ctx, expr->a, &v) != 0) return -1;
        int truth = hq_val_truth(&v);
        hq_val_clear(&v);
        int expected = expr->op == 2 ? -1 : expr->op;
        int matched = truth == expected;
        if (expr->negated) matched = !matched;
        hq_val_set_int(out, matched);
        return 0;
    }
    case HQE_ISDISTINCT: {
        HqVal l, r;
        if (hq_eval_expr(ctx, expr->a, &l) != 0) return -1;
        if (hq_eval_expr(ctx, expr->b, &r) != 0) { hq_val_clear(&l); return -1; }
        int equal;
        if (l.type == HQ_NULL || r.type == HQ_NULL) equal = l.type == r.type;
        else equal = hq_val_compare(&l, &r) == 0;
        int result = expr->negated ? equal : !equal;
        hq_val_set_int(out, result);
        hq_val_clear(&l); hq_val_clear(&r);
        return 0;
    }
    case HQE_BETWEEN: {
        HqVal v, lo, hi;
        if (hq_eval_expr(ctx, expr->a, &v) != 0) return -1;
        if (hq_eval_expr(ctx, expr->b, &lo) != 0) { hq_val_clear(&v); return -1; }
        if (hq_eval_expr(ctx, expr->c, &hi) != 0) { hq_val_clear(&v); hq_val_clear(&lo); return -1; }
        HqAffinity av = expr_affinity(expr->a);
        HqVal vl = v, vh = v;
        vl.owned = 0; vh.owned = 0;
        int c1 = 0, c2 = 0;
        int ok1 = compare_vals(&vl, &lo, av, expr_affinity(expr->b), &c1);
        int ok2 = compare_vals(&vh, &hi, av, expr_affinity(expr->c), &c2);
        if (!ok1 || !ok2) hq_val_set_null(out);
        else {
            int in = c1 >= 0 && c2 <= 0;
            if (expr->negated) in = !in;
            hq_val_set_int(out, in);
        }
        hq_val_clear(&v); hq_val_clear(&lo); hq_val_clear(&hi);
        return 0;
    }
    case HQE_IN: {
        HqVal v;
        if (hq_eval_expr(ctx, expr->a, &v) != 0) return -1;
        if (v.type == HQ_NULL) {
            hq_val_set_null(out);
            hq_val_clear(&v);
            return 0;
        }
        int found = 0, saw_null = 0;
        for (size_t i = 0; i < expr->arg_count && !found; i++) {
            HqVal a;
            if (hq_eval_expr(ctx, expr->args[i], &a) != 0) { hq_val_clear(&v); return -1; }
            HqVal vl = v; vl.owned = 0;
            int cmp = 0;
            if (!compare_vals(&vl, &a, expr_affinity(expr->a), expr_affinity(expr->args[i]), &cmp)) {
                if (a.type == HQ_NULL) saw_null = 1;
            } else if (cmp == 0) found = 1;
            hq_val_clear(&a);
        }
        if (found) hq_val_set_int(out, expr->negated ? 0 : 1);
        else if (saw_null) hq_val_set_null(out);
        else hq_val_set_int(out, expr->negated ? 1 : 0);
        hq_val_clear(&v);
        return 0;
    }
    case HQE_MATCH: {
        if (expr->a == NULL || expr->a->kind != HQE_COLUMN) {
            snprintf(ctx->error, ctx->error_len, "MATCH expects a table column as its first argument");
            return -1;
        }
        HqVal col, qv, gapv;
        memset(&gapv, 0, sizeof(gapv));
        if (hq_eval_expr(ctx, expr->a, &col) != 0) return -1;
        if (hq_eval_expr(ctx, expr->b, &qv) != 0) { hq_val_clear(&col); return -1; }
        if (qv.type != HQ_TEXT) {
            snprintf(ctx->error, ctx->error_len, "MATCH query must be a text literal");
            hq_val_clear(&col); hq_val_clear(&qv);
            return -1;
        }
        size_t gap = 0;
        if (expr->match_mode == 2) {
            if (expr->c == NULL || hq_eval_expr(ctx, expr->c, &gapv) != 0) {
                hq_val_clear(&col); hq_val_clear(&qv);
                return -1;
            }
            long long g = 0;
            if (!hq_val_to_int64(&gapv, &g) || g <= 0) {
                snprintf(ctx->error, ctx->error_len, "NEAR window must be a positive integer");
                hq_val_clear(&gapv); hq_val_clear(&col); hq_val_clear(&qv);
                return -1;
            }
            gap = (size_t)g;
        } else if (expr->match_mode == 4) {
            if (expr->c == NULL || hq_eval_expr(ctx, expr->c, &gapv) != 0) {
                hq_val_clear(&col); hq_val_clear(&qv);
                return -1;
            }
            long long g = 0;
            if (!hq_val_to_int64(&gapv, &g) || g < 0 || g > 2) {
                snprintf(ctx->error, ctx->error_len, "fuzzy threshold must be 0, 1 or 2");
                hq_val_clear(&gapv); hq_val_clear(&col); hq_val_clear(&qv);
                return -1;
            }
            gap = (size_t)g;
        }
        HqTokList q;
    if ((expr->match_mode == 4 ? hq_tokenize_fuzzy_terms(ctx->text_profile, ctx->token_provider, ctx->tradsimpl, HQ_TOKEN_ROLE_QUERY,
                        qv.p, qv.n, &q, NULL, 0)
                               : hq_tokenize_env_ts(ctx->text_profile, ctx->token_provider, ctx->tradsimpl, HQ_TOKEN_ROLE_QUERY,
                        qv.p, qv.n, &q, NULL, 0)) != 0) {
            snprintf(ctx->error, ctx->error_len, "out of memory tokenizing query");
            hq_val_clear(&gapv); hq_val_clear(&col); hq_val_clear(&qv);
            return -1;
        }
        if (q.count == 0) {
            snprintf(ctx->error, ctx->error_len, "full-text query has no tokens");
            hq_tok_list_free(&q);
            hq_val_clear(&gapv); hq_val_clear(&col); hq_val_clear(&qv);
            return -1;
        }
        if (col.type == HQ_NULL) {
            hq_val_set_null(out);
        } else if (expr->match_mode == 4) {
            HqTokList doc;
            if (hq_tokenize_fuzzy_terms(ctx->text_profile, ctx->token_provider, ctx->tradsimpl,
                                        HQ_TOKEN_ROLE_DOC, col.p, col.n, &doc,
                                        ctx->error, ctx->error_len) != 0) {
                hq_tok_list_free(&q);
                hq_val_clear(&gapv); hq_val_clear(&col); hq_val_clear(&qv);
                return -1;
            }
            int best = (int)gap + 1;
            if (fuzzy_min_distance_tokens(&doc, &q, (int)gap, &best,
                                          ctx->error, ctx->error_len) != 0) {
                hq_tok_list_free(&doc); hq_tok_list_free(&q);
                hq_val_clear(&gapv); hq_val_clear(&col); hq_val_clear(&qv);
                return -1;
            }
            hq_tok_list_free(&doc);
            hq_val_set_int(out, best <= (int)gap);
        } else {
            int hit = 0;
            if (match_tokens_text(&col, &q, expr->match_mode, gap, ctx->text_profile,
                                  ctx->token_provider, ctx->tradsimpl, &hit) < 0) {
                snprintf(ctx->error, ctx->error_len, "out of memory tokenizing value");
                hq_tok_list_free(&q);
                hq_val_clear(&gapv); hq_val_clear(&col); hq_val_clear(&qv);
                return -1;
            }
            hq_val_set_int(out, hit);
        }
        hq_tok_list_free(&q);
        hq_val_clear(&gapv);
        hq_val_clear(&qv);
        return 0;
    }
    case HQE_FUNC:
        return eval_func(ctx, expr, out);
    case HQE_AGG: {
        if (ctx->grp_aggs == NULL || expr->agg_index < 0) {
            snprintf(ctx->error, ctx->error_len, "aggregate used outside an aggregate query");
            return -1;
        }
        const HqAggState *st = &ctx->grp_aggs[expr->agg_index];
        return hq_agg_finalize(expr, (HqAggState *)st, out, ctx->error, ctx->error_len);
    }
    }
    snprintf(ctx->error, ctx->error_len, "unsupported expression");
    return -1;
}

int hq_eval_truth(HqEval *ctx, const HqExpr *expr, int *out) {
    HqVal v;
    if (hq_eval_expr(ctx, expr, &v) != 0) return -1;
    int t = hq_val_truth(&v);
    hq_val_clear(&v);
    *out = t;
    return 0;
}

/* ---- aggregates -------------------------------------------------------- */

typedef struct HqDistinctSet {
    unsigned char **keys;
    size_t *lens;
    uint64_t *hashes;
    size_t cap;
    size_t count;
    size_t bytes;
    size_t limit;
} HqDistinctSet;

static uint64_t distinct_hash(const unsigned char *p, size_t n) {
    return hash_bytes(p, n);
}

static int distinct_add(HqDistinctSet *set, const HqVal *v, int *added) {
    unsigned char *key = NULL; size_t len = 0;
    if (hq_val_serialize(v, &key, &len) != 0) return -1;
    uint64_t h = distinct_hash(key, len);
    if (set->cap > 0) {
        size_t pos = h & (set->cap - 1);
        while (set->keys[pos] != NULL) {
            if (set->hashes[pos] == h && set->lens[pos] == len &&
                memcmp(set->keys[pos], key, len) == 0) {
                free(key); *added = 0; return 0;
            }
            pos = (pos + 1) & (set->cap - 1);
        }
    }
    size_t add_bytes = len + 24;
    if (set->limit > 0 &&
        (set->bytes > set->limit || add_bytes > set->limit - set->bytes)) {
        free(key);
        return -2;
    }
    if (set->cap == 0 || (set->count + 1) * 10 >= set->cap * 7) {
        size_t next = set->cap ? set->cap * 2 : 64;
        unsigned char **nk = (unsigned char **)calloc(next, sizeof(unsigned char *));
        size_t *nl = (size_t *)calloc(next, sizeof(size_t));
        uint64_t *nh = (uint64_t *)calloc(next, sizeof(uint64_t));
        if (!nk || !nl || !nh) { free(nk); free(nl); free(nh); free(key); return -1; }
        for (size_t i = 0; i < set->cap; i++) {
            if (set->keys[i] == NULL) continue;
            size_t pos = set->hashes[i] & (next - 1);
            while (nk[pos] != NULL) pos = (pos + 1) & (next - 1);
            nk[pos] = set->keys[i]; nl[pos] = set->lens[i]; nh[pos] = set->hashes[i];
        }
        free(set->keys); free(set->lens); free(set->hashes);
        set->keys = nk; set->lens = nl; set->hashes = nh; set->cap = next;
    }
    size_t pos = h & (set->cap - 1);
    while (set->keys[pos] != NULL) {
        if (set->hashes[pos] == h && set->lens[pos] == len &&
            memcmp(set->keys[pos], key, len) == 0) {
            free(key);
            *added = 0;
            return 0;
        }
        pos = (pos + 1) & (set->cap - 1);
    }
    set->keys[pos] = key;
    set->lens[pos] = len;
    set->hashes[pos] = h;
    set->count++;
    set->bytes += add_bytes;
    *added = 1;
    return 0;
}

void hq_agg_init(HqAggState *state) {
    memset(state, 0, sizeof(*state));
}

void hq_agg_clear(HqAggState *state) {
    if (state == NULL) return;
    hq_val_clear(&state->extrema);
    free(state->concat);
    free(state->concat_sep);
    HqDistinctSet *set = (HqDistinctSet *)state->distinct_set;
    if (set != NULL) {
        for (size_t i = 0; i < set->cap; i++) free(set->keys[i]);
        free(set->keys); free(set->lens); free(set->hashes);
        free(set);
    }
    memset(state, 0, sizeof(*state));
}

int hq_agg_feed(const HqExpr *agg, HqAggState *state, const HqVal *value,
                const HqVal *separator, char *error, size_t error_len) {
    const char *name = agg->name != NULL ? agg->name : "";
    int is_count = strcasecmp(name, "COUNT") == 0;
    int is_sum = strcasecmp(name, "SUM") == 0;
    int is_total = strcasecmp(name, "TOTAL") == 0;
    int is_avg = strcasecmp(name, "AVG") == 0;
    int is_min = strcasecmp(name, "MIN") == 0;
    int is_max = strcasecmp(name, "MAX") == 0;
    int is_concat = strcasecmp(name, "GROUP_CONCAT") == 0;
    int is_json_array = strcasecmp(name, "JSON_GROUP_ARRAY") == 0;
    int is_json_object = strcasecmp(name, "JSON_GROUP_OBJECT") == 0;
    if (!is_count && !is_sum && !is_total && !is_avg && !is_min && !is_max &&
        !is_concat && !is_json_array && !is_json_object) {
        snprintf(error, error_len, "unknown aggregate '%s'", name);
        return -1;
    }
    if (is_count && agg->is_star) {
        state->count++;
        return 0;
    }
    if (value == NULL) {
        if (!is_json_array || agg->distinct) return 0;
    } else if (value->type == HQ_NULL && !is_json_array) {
        return 0;
    }
    if (agg->distinct && !is_min && !is_max) {
        if (state->distinct_set == NULL) {
            state->distinct_set = calloc(1, sizeof(HqDistinctSet));
            if (state->distinct_set == NULL) { snprintf(error, error_len, "out of memory"); return -1; }
            ((HqDistinctSet *)state->distinct_set)->limit = state->distinct_limit;
        }
        int added = 0;
        int drc = distinct_add((HqDistinctSet *)state->distinct_set, value, &added);
        if (drc != 0) {
            if (drc == -2)
                snprintf(error, error_len,
                         "aggregate DISTINCT state exceeded --hash-memory-limit (%lu bytes); add a tighter filter or raise the limit",
                         (unsigned long)state->distinct_limit);
            else
                snprintf(error, error_len, "out of memory");
            return -1;
        }
        state->distinct_bytes = ((HqDistinctSet *)state->distinct_set)->bytes;
        if (!added) return 0;
    }
    if (is_count) {
        state->count++;
        return 0;
    }
    if (is_json_array) {
        char *item = NULL;
        size_t item_len = 0;
        if (hq_value_to_json_text(value, &item, &item_len) != 0) {
            snprintf(error, error_len, "out of memory serializing JSON_GROUP_ARRAY item");
            return -1;
        }
        size_t need = state->concat_len + item_len + (state->count > 0 ? 1 : 0);
        if (need > state->concat_cap) {
            size_t cap = state->concat_cap ? state->concat_cap : 64;
            while (cap < need) {
                if (cap > ((size_t)-1) / 2) { free(item); snprintf(error, error_len, "out of memory"); return -1; }
                cap *= 2;
            }
            char *grown = (char *)realloc(state->concat, cap);
            if (grown == NULL) {
                free(item);
                snprintf(error, error_len, "out of memory growing JSON_GROUP_ARRAY");
                return -1;
            }
            state->concat = grown;
            state->concat_cap = cap;
        }
        if (state->count > 0) state->concat[state->concat_len++] = ',';
        if (item_len) memcpy(state->concat + state->concat_len, item, item_len);
        state->concat_len += item_len;
        state->count++;
        free(item);
        return 0;
    }
    if (is_json_object) {
        char *key_text = val_to_text_alloc(value);
        if (key_text == NULL) {
            snprintf(error, error_len, "out of memory reading JSON_GROUP_OBJECT key");
            return -1;
        }
        size_t key_len = (value->type == HQ_TEXT || value->type == HQ_BLOB)
            ? value->n : strlen(key_text);
        char *item = NULL;
        size_t item_len = 0, item_cap = 0;
        char *json_value = NULL;
        size_t json_value_len = 0;
        int failed =
            json_buf_append_hq_text(&item, &item_len, &item_cap,
                                    (const unsigned char *)key_text, key_len) != 0 ||
            json_buf_append(&item, &item_len, &item_cap, ":", 1) != 0 ||
            hq_value_to_json_text(separator, &json_value, &json_value_len) != 0 ||
            json_buf_append(&item, &item_len, &item_cap, json_value, json_value_len) != 0;
        free(key_text);
        free(json_value);
        if (failed) {
            free(item);
            snprintf(error, error_len, "out of memory serializing JSON_GROUP_OBJECT item");
            return -1;
        }
        size_t need = state->concat_len + item_len + (state->count > 0 ? 1 : 0);
        if (need > state->concat_cap) {
            size_t cap = state->concat_cap ? state->concat_cap : 64;
            while (cap < need) {
                if (cap > ((size_t)-1) / 2) {
                    free(item);
                    snprintf(error, error_len, "out of memory");
                    return -1;
                }
                cap *= 2;
            }
            char *grown = (char *)realloc(state->concat, cap);
            if (grown == NULL) {
                free(item);
                snprintf(error, error_len, "out of memory growing JSON_GROUP_OBJECT");
                return -1;
            }
            state->concat = grown;
            state->concat_cap = cap;
        }
        if (state->count > 0) state->concat[state->concat_len++] = ',';
        if (item_len) memcpy(state->concat + state->concat_len, item, item_len);
        state->concat_len += item_len;
        state->count++;
        free(item);
        return 0;
    }
    if (is_concat) {
        if (separator != NULL && separator->type != HQ_NULL) {
            char *ss = val_to_text_alloc(separator);
            if (ss == NULL) { snprintf(error, error_len, "out of memory"); return -1; }
            size_t sn = (separator->type == HQ_TEXT || separator->type == HQ_BLOB)
                ? separator->n : strlen(ss);
            if (state->concat_sep == NULL) {
                state->concat_sep = (char *)malloc(sn ? sn : 1);
                if (state->concat_sep == NULL) { free(ss); snprintf(error, error_len, "out of memory"); return -1; }
                if (sn) memcpy(state->concat_sep, ss, sn);
                state->concat_sep_len = sn;
            }
            free(ss);
        }
        char *s = val_to_text_alloc(value);
        if (s == NULL) { snprintf(error, error_len, "out of memory"); return -1; }
        size_t n = (value->type == HQ_TEXT || value->type == HQ_BLOB) ? value->n : strlen(s);
        size_t seplen = state->concat_sep != NULL ? state->concat_sep_len : 1;
        size_t need = state->concat_len + n + (state->count > 0 ? seplen : 0);
        if (need > state->concat_cap) {
            size_t cap = state->concat_cap ? state->concat_cap : 64;
            while (cap < need) cap *= 2;
            char *grown = (char *)realloc(state->concat, cap);
            if (grown == NULL) { free(s); snprintf(error, error_len, "out of memory"); return -1; }
            state->concat = grown; state->concat_cap = cap;
        }
        if (state->count > 0) {
            if (state->concat_sep != NULL) {
                if (seplen) memcpy(state->concat + state->concat_len, state->concat_sep, seplen);
                state->concat_len += seplen;
            } else {
                state->concat[state->concat_len++] = ',';
            }
        }
        if (n) memcpy(state->concat + state->concat_len, s, n);
        state->concat_len += n;
        state->count++;
        free(s);
        return 0;
    }
    if (is_min || is_max) {
        int take = 0;
        if (!state->have) take = 1;
        else {
            int cmp = hq_val_compare(value, &state->extrema);
            take = is_min ? cmp < 0 : cmp > 0;
        }
        if (take) {
            hq_val_clear(&state->extrema);
            hq_val_copy(&state->extrema, value);
            if (state->extrema.type == HQ_NULL && value->type != HQ_NULL) {
                snprintf(error, error_len, "out of memory");
                return -1;
            }
            state->have = 1;
        }
        return 0;
    }
    /* SUM / AVG numeric accumulation */
    double d = 0;
    if (value->type == HQ_INT) {
        long long res;
        if (__builtin_add_overflow(state->isum, value->i, &res)) state->int_overflow = 1;
        else state->isum = res;
        state->dsum += (double)value->i;
        state->count++;
        state->have = 1;
    } else if (value->type == HQ_REAL) {
        state->is_real = 1;
        state->dsum += value->r;
        state->count++;
        state->have = 1;
    } else if (value->type == HQ_TEXT || value->type == HQ_BLOB) {
        (void)d;
        double parsed = 0;
        if (!hq_val_to_double(value, &parsed)) parsed = 0;
        long long iv = 0;
        int full_int = 0;
        char buf[256];
        size_t n = value->n < sizeof(buf) - 1 ? value->n : sizeof(buf) - 1;
        memcpy(buf, value->p, n); buf[n] = '\0';
        char *end = NULL; errno = 0;
        long long pv = strtoll(buf, &end, 10);
        if (end != buf && errno == 0) {
            while (*end == ' ' || *end == '\t') end++;
            if (*end == '\0') { full_int = 1; iv = pv; }
        }
        if (full_int) {
            long long res;
            if (__builtin_add_overflow(state->isum, iv, &res)) state->int_overflow = 1;
            else state->isum = res;
        } else {
            state->is_real = 1;
        }
        state->dsum += parsed;
        state->count++;
        state->have = 1;
    } else {
        state->dsum += (double)value->i;
        state->count++;
        state->have = 1;
    }
    return 0;
}

int hq_agg_finalize(const HqExpr *agg, HqAggState *state, HqVal *out,
                    char *error, size_t error_len) {
    const char *name = agg->name != NULL ? agg->name : "";
    memset(out, 0, sizeof(*out));
    if (strcasecmp(name, "COUNT") == 0) {
        hq_val_set_int(out, state->count);
        return 0;
    }
    if (strcasecmp(name, "GROUP_CONCAT") == 0) {
        if (state->count == 0) hq_val_set_null(out);
        else hq_val_set_text(out, state->concat != NULL ? state->concat : "", state->concat_len);
        return 0;
    }
    if (strcasecmp(name, "JSON_GROUP_ARRAY") == 0) {
        size_t len = state->concat_len + 2;
        char *text = (char *)malloc(len);
        if (text == NULL) {
            snprintf(error, error_len, "out of memory finalizing JSON_GROUP_ARRAY");
            return -1;
        }
        text[0] = '[';
        if (state->concat_len)
            memcpy(text + 1, state->concat != NULL ? state->concat : "", state->concat_len);
        text[len - 1] = ']';
        hq_val_set_text(out, text, len);
        out->json = 1;
        free(text);
        return 0;
    }
    if (strcasecmp(name, "JSON_GROUP_OBJECT") == 0) {
        size_t len = state->concat_len + 2;
        char *text = (char *)malloc(len);
        if (text == NULL) {
            snprintf(error, error_len, "out of memory finalizing JSON_GROUP_OBJECT");
            return -1;
        }
        text[0] = '{';
        if (state->concat_len)
            memcpy(text + 1, state->concat != NULL ? state->concat : "", state->concat_len);
        text[len - 1] = '}';
        hq_val_set_text(out, text, len);
        out->json = 1;
        free(text);
        return 0;
    }
    if (strcasecmp(name, "SUM") == 0 || strcasecmp(name, "AVG") == 0 ||
        strcasecmp(name, "TOTAL") == 0) {
        if (!state->have) {
            if (strcasecmp(name, "TOTAL") == 0) hq_val_set_real(out, 0.0);
            else hq_val_set_null(out);
            return 0;
        }
        if (state->int_overflow) {
            snprintf(error, error_len, "integer overflow in %s", name);
            return -1;
        }
        if (strcasecmp(name, "AVG") == 0) {
            if (state->count == 0) hq_val_set_null(out);
            else hq_val_set_real(out, state->dsum / (double)state->count);
            return 0;
        }
        if (strcasecmp(name, "TOTAL") == 0) {
            hq_val_set_real(out, state->dsum);
            return 0;
        }
        if (state->is_real) hq_val_set_real(out, state->dsum);
        else hq_val_set_int(out, state->isum);
        return 0;
    }
    if (strcasecmp(name, "MIN") == 0 || strcasecmp(name, "MAX") == 0) {
        if (!state->have) { hq_val_set_null(out); return 0; }
        hq_val_copy(out, &state->extrema);
        return 0;
    }
    snprintf(error, error_len, "unknown aggregate '%s'", name);
    return -1;
}
