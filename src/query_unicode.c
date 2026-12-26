/* SPDX-License-Identifier: Apache-2.0 */
/* Holotheca Unicode text analysis (T02): NFC / NFKC + full default case
 * folding + NFC with original-byte mapping.  Unicode data 16.0.0 is frozen in
 * query_unicode_tables.h generated from CPython 3.14.8 unicodedata. */
#include "holo/text_analysis.h"
#include "query_unicode_tables.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UC_SBASE 0xAC00u
#define UC_LBASE 0x1100u
#define UC_VBASE 0x1161u
#define UC_TBASE 0x11A7u
#define UC_LCOUNT 19u
#define UC_VCOUNT 21u
#define UC_TCOUNT 28u
#define UC_NCOUNT (UC_VCOUNT * UC_TCOUNT)
#define UC_SCOUNT (UC_LCOUNT * UC_NCOUNT)

typedef struct UcPoint {
    uint32_t cp;
    size_t os;
    size_t oe;
} UcPoint;

typedef struct UcBuf {
    UcPoint *items;
    size_t count;
    size_t cap;
} UcBuf;

static void uc_buf_free(UcBuf *b) {
    free(b->items);
    b->items = NULL;
    b->count = 0;
    b->cap = 0;
}

static int uc_buf_push(UcBuf *b, uint32_t cp, size_t os, size_t oe) {
    if (b->count == b->cap) {
        size_t next = b->cap ? b->cap * 2 : 64;
        UcPoint *grown = (UcPoint *)realloc(b->items, next * sizeof(UcPoint));
        if (grown == NULL) return -1;
        b->items = grown;
        b->cap = next;
    }
    b->items[b->count].cp = cp;
    b->items[b->count].os = os;
    b->items[b->count].oe = oe;
    b->count++;
    return 0;
}

/* ---- generated table lookups ------------------------------------------- */

static const HoloUcMapEntry *uc_map_lookup(const HoloUcMapEntry *table,
                                           uint32_t count, uint32_t cp) {
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (table[mid].cp == cp) return &table[mid];
        if (table[mid].cp < cp) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

static int uc_ccc(uint32_t cp) {
    size_t lo = 0, hi = holo_uc_ccc_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (holo_uc_ccc[mid].cp == cp) return (int)holo_uc_ccc[mid].ccc;
        if (holo_uc_ccc[mid].cp < cp) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

int holo_text_is_word_codepoint(uint32_t cp) {
    size_t lo = 0, hi = holo_uc_word_ranges_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cp < holo_uc_word_ranges[mid].lo) hi = mid;
        else if (cp > holo_uc_word_ranges[mid].hi) lo = mid + 1;
        else return 1;
    }
    return 0;
}

static int uc_in_ranges(const HoloUcRangeEntry *ranges, uint32_t count, uint32_t cp) {
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cp < ranges[mid].lo) hi = mid;
        else if (cp > ranges[mid].hi) lo = mid + 1;
        else return 1;
    }
    return 0;
}

static int uc_is_mark(uint32_t cp) {
    return uc_in_ranges(holo_uc_mark_ranges, holo_uc_mark_ranges_count, cp);
}

static int uc_is_breakable(uint32_t cp) {
    return uc_in_ranges(holo_uc_cjk_ranges, holo_uc_cjk_ranges_count, cp);
}

static int uc_decompose_one(UcBuf *b, uint32_t cp, size_t os, size_t oe,
                            int compat) {
    const HoloUcMapEntry *e = compat
        ? uc_map_lookup(holo_uc_nfkd, holo_uc_nfkd_count, cp)
        : uc_map_lookup(holo_uc_nfd, holo_uc_nfd_count, cp);
    if (e == NULL) return uc_buf_push(b, cp, os, oe);
    const uint32_t *pool = compat ? holo_uc_nfkd_pool : holo_uc_nfd_pool;
    for (uint16_t i = 0; i < e->len; i++) {
        if (uc_buf_push(b, pool[e->off + i], os, oe) != 0) return -1;
    }
    return 0;
}

static uint32_t uc_compose_hangul(uint32_t a, uint32_t b) {
    if (a >= UC_LBASE && a < UC_LBASE + UC_LCOUNT &&
        b >= UC_VBASE && b < UC_VBASE + UC_VCOUNT) {
        uint32_t li = a - UC_LBASE, vi = b - UC_VBASE;
        return UC_SBASE + (li * UC_VCOUNT + vi) * UC_TCOUNT;
    }
    if (a >= UC_SBASE && a < UC_SBASE + UC_SCOUNT &&
        (a - UC_SBASE) % UC_TCOUNT == 0 &&
        b > UC_TBASE && b < UC_TBASE + UC_TCOUNT) {
        return a + (b - UC_TBASE);
    }
    return 0;
}

static uint32_t uc_compose_pair(uint32_t a, uint32_t b) {
    uint32_t h = uc_compose_hangul(a, b);
    if (h != 0) return h;
    size_t lo = 0, hi = holo_uc_comp_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const HoloUcCompEntry *e = &holo_uc_comp[mid];
        if (e->a == a && e->b == b) return e->composite;
        if (e->a < a || (e->a == a && e->b < b)) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

static void uc_canonical_order(UcBuf *b) {
    /* Stable insertion sort by non-zero combining class within each starter
     * segment (UAX #15 canonical ordering). */
    for (size_t i = 1; i < b->count; i++) {
        UcPoint cur = b->items[i];
        int cc = uc_ccc(cur.cp);
        if (cc == 0) continue;
        size_t j = i;
        while (j > 0) {
            int prev = uc_ccc(b->items[j - 1].cp);
            if (prev == 0 || prev <= cc) break;
            b->items[j] = b->items[j - 1];
            j--;
        }
        b->items[j] = cur;
    }
}

static void uc_compose(UcBuf *b) {
    if (b->count == 0) return;
    size_t starter_pos = 0;
    int last_cc = 0;
    for (size_t i = 1; i < b->count;) {
        int cc = uc_ccc(b->items[i].cp);
        uint32_t composite = uc_compose_pair(b->items[starter_pos].cp, b->items[i].cp);
        if (composite != 0 && (last_cc < cc || last_cc == 0)) {
            b->items[starter_pos].cp = composite;
            if (b->items[i].os < b->items[starter_pos].os) b->items[starter_pos].os = b->items[i].os;
            if (b->items[i].oe > b->items[starter_pos].oe) b->items[starter_pos].oe = b->items[i].oe;
            memmove(&b->items[i], &b->items[i + 1],
                    (b->count - i - 1) * sizeof(UcPoint));
            b->count--;
            continue;
        }
        if (cc == 0) {
            starter_pos = i;
            last_cc = 0;
        } else {
            last_cc = cc;
        }
        i++;
    }
}

static int uc_nfd_stage(UcBuf *b) {
    uc_canonical_order(b);
    uc_compose(b);
    return 0;
}

static int uc_casefold_expand(const UcBuf *in, UcBuf *out) {
    for (size_t i = 0; i < in->count; i++) {
        uint32_t cp = in->items[i].cp;
        const HoloUcMapEntry *e = uc_map_lookup(holo_uc_casefold, holo_uc_casefold_count, cp);
        if (e == NULL) {
            if (uc_buf_push(out, cp, in->items[i].os, in->items[i].oe) != 0) return -1;
        } else {
            for (uint16_t k = 0; k < e->len; k++) {
                if (uc_buf_push(out, holo_uc_casefold_pool[e->off + k],
                                in->items[i].os, in->items[i].oe) != 0) return -1;
            }
        }
    }
    return 0;
}

/* Strict UTF-8 decode.  Returns 0 success, -1 invalid. */
static int uc_decode(const unsigned char *s, size_t len, size_t *pos,
                     uint32_t *cp_out) {
    size_t i = *pos;
    unsigned char c = s[i];
    uint32_t cp;
    size_t n;
    if (c < 0x80) {
        *cp_out = c; *pos = i + 1; return 0;
    } else if ((c & 0xe0) == 0xc0) {
        n = 2; cp = c & 0x1f;
        if (cp < 2) return -1;
    } else if ((c & 0xf0) == 0xe0) {
        n = 3; cp = c & 0x0f;
    } else if ((c & 0xf8) == 0xf0) {
        n = 4; cp = c & 0x07;
        if (cp > 4) return -1;
    } else {
        return -1;
    }
    if (i + n > len) return -1;
    for (size_t k = 1; k < n; k++) {
        unsigned char d = s[i + k];
        if ((d & 0xc0) != 0x80) return -1;
        cp = (cp << 6) | (d & 0x3f);
    }
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return -1;
    if (n == 3 && cp < 0x800) return -1;
    if (n == 4 && cp < 0x10000) return -1;
    *cp_out = cp; *pos = i + n; return 0;
}

static size_t uc_encode_len(uint32_t cp) {
    if (cp < 0x80) return 1;
    if (cp < 0x800) return 2;
    if (cp < 0x10000) return 3;
    return 4;
}

static size_t uc_encode(uint32_t cp, unsigned char *out) {
    if (cp < 0x80) { out[0] = (unsigned char)cp; return 1; }
    if (cp < 0x800) {
        out[0] = (unsigned char)(0xc0 | (cp >> 6));
        out[1] = (unsigned char)(0x80 | (cp & 0x3f));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (unsigned char)(0xe0 | (cp >> 12));
        out[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3f));
        out[2] = (unsigned char)(0x80 | (cp & 0x3f));
        return 3;
    }
    out[0] = (unsigned char)(0xf0 | (cp >> 18));
    out[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3f));
    out[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3f));
    out[3] = (unsigned char)(0x80 | (cp & 0x3f));
    return 4;
}

int holo_text_analyze(const unsigned char *input, size_t input_len,
                      HoloTextProfile profile, HoloTextAnalysis *out,
                      char *error, size_t error_len) {
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (out == NULL || (input == NULL && input_len != 0)) {
        if (error != NULL) snprintf(error, error_len, "invalid text analysis arguments");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->profile = profile;
    out->original_length = input_len;
    if (profile != HOLO_TEXT_PROFILE_ORIGINAL && profile != HOLO_TEXT_PROFILE_NFC &&
        profile != HOLO_TEXT_PROFILE_COMPAT) {
        if (error != NULL) snprintf(error, error_len, "unknown text analysis profile");
        return -1;
    }
    UcBuf stage = {0}, next = {0};
    /* Decode and decompose (or keep identity for original). */
    size_t pos = 0;
    while (pos < input_len) {
        size_t start = pos;
        uint32_t cp = 0;
        if (uc_decode(input, input_len, &pos, &cp) != 0) {
            uc_buf_free(&stage);
            if (error != NULL)
                snprintf(error, error_len, "invalid UTF-8 at byte %lu", (unsigned long)start);
            return -1;
        }
        if (profile == HOLO_TEXT_PROFILE_ORIGINAL) {
            if (uc_buf_push(&stage, cp, start, pos) != 0) goto oom;
        } else {
            if (uc_decompose_one(&stage, cp, start, pos,
                                 profile == HOLO_TEXT_PROFILE_COMPAT ? 1 : 0) != 0) goto oom;
        }
    }
    if (profile == HOLO_TEXT_PROFILE_NFC) {
        uc_canonical_order(&stage);
        uc_compose(&stage);
    } else if (profile == HOLO_TEXT_PROFILE_COMPAT) {
        uc_canonical_order(&stage);
        uc_compose(&stage);
        if (uc_casefold_expand(&stage, &next) != 0) goto oom;
        uc_buf_free(&stage);
        /* final NFC after full case folding */
        UcBuf decomposed = {0};
        for (size_t i = 0; i < next.count; i++) {
            if (uc_decompose_one(&decomposed, next.items[i].cp, next.items[i].os,
                                 next.items[i].oe, 0) != 0) {
                uc_buf_free(&decomposed); uc_buf_free(&next); goto oom;
            }
        }
        uc_buf_free(&next);
        uc_canonical_order(&decomposed);
        uc_compose(&decomposed);
        stage = decomposed;
    }
    /* Encode analysis text and fill per-code-point mapping. */
    size_t out_len = 0;
    for (size_t i = 0; i < stage.count; i++) out_len += uc_encode_len(stage.items[i].cp);
    out->text = (unsigned char *)malloc(out_len + 1);
    out->points = (HoloTextPoint *)calloc(stage.count ? stage.count : 1, sizeof(HoloTextPoint));
    if (out->text == NULL || out->points == NULL) {
        free(out->text); free(out->points); out->text = NULL; out->points = NULL;
        uc_buf_free(&stage); goto oom;
    }
    size_t at = 0;
    for (size_t i = 0; i < stage.count; i++) {
        size_t n = uc_encode(stage.items[i].cp, out->text + at);
        out->points[i].codepoint = stage.items[i].cp;
        out->points[i].analysis_start = at;
        out->points[i].analysis_end = at + n;
        out->points[i].original_start = stage.items[i].os;
        out->points[i].original_end = stage.items[i].oe;
        at += n;
    }
    out->text[out_len] = 0;
    out->length = out_len;
    out->point_count = stage.count;
    uc_buf_free(&stage);
    return 0;
oom:
    if (error != NULL && error_len > 0) snprintf(error, error_len, "out of memory analyzing text");
    holo_text_analysis_free(out);
    return -1;
}

void holo_text_analysis_free(HoloTextAnalysis *analysis) {
    if (analysis == NULL) return;
    free(analysis->text);
    free(analysis->points);
    memset(analysis, 0, sizeof(*analysis));
}

const char *holo_text_profile_name(HoloTextProfile profile) {
    switch (profile) {
    case HOLO_TEXT_PROFILE_ORIGINAL: return "original";
    case HOLO_TEXT_PROFILE_NFC: return "nfc";
    case HOLO_TEXT_PROFILE_COMPAT: return "compat";
    default: return "unknown";
    }
}

const char *holo_text_analysis_config_json(HoloTextProfile profile) {
    switch (profile) {
    case HOLO_TEXT_PROFILE_NFC:
        return "{\"casefold\":\"none\",\"normalization\":\"NFC\","
               "\"tokenizer\":\"unicode-words-v1\",\"unicode_version\":\"16.0.0\","
               "\"version\":1}";
    case HOLO_TEXT_PROFILE_COMPAT:
        return "{\"casefold\":\"default-full\",\"normalization\":\"NFKC+NFC\","
               "\"tokenizer\":\"unicode-words-v1\",\"unicode_version\":\"16.0.0\","
               "\"version\":1}";
    case HOLO_TEXT_PROFILE_ORIGINAL:
    default:
        return "{\"casefold\":\"ascii\",\"normalization\":\"none\","
               "\"tokenizer\":\"htxt1-bytes-v1\",\"unicode_version\":\"16.0.0\","
               "\"version\":1}";
    }
}

const char *holo_text_analysis_config_digest(HoloTextProfile profile) {
    switch (profile) {
    case HOLO_TEXT_PROFILE_NFC:
        return "sha256:6091a86360f14d93082a799834685bab4e1b488868e586565a867429c99d7970";
    case HOLO_TEXT_PROFILE_COMPAT:
        return "sha256:e9a40dfdcdec93476c9b5afcf32f9c31c3eefe6806e546683cc9e5b6314c14b2";
    case HOLO_TEXT_PROFILE_ORIGINAL:
    default:
        return "sha256:19b6909f84e7b15f2256ddcd35c200d3b3b4df99383fc39e430cc7ab5615d85b";
    }
}

int holo_text_map_range(const HoloTextAnalysis *a, size_t analysis_start,
                        size_t analysis_end, HoloTextRange *out, size_t cap,
                        size_t *count, int *flags, char *error,
                        size_t error_len) {
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (count != NULL) *count = 0;
    if (flags != NULL) *flags = 0;
    if (a == NULL || analysis_start > analysis_end || analysis_end > a->length) {
        if (error != NULL) snprintf(error, error_len, "invalid analysis byte range");
        return -1;
    }
    if (analysis_start == analysis_end) {
        if (flags != NULL) *flags = HOLO_TEXT_MAP_EXACT;
        return 0;
    }
    size_t first = (size_t)-1, last = (size_t)-1;
    for (size_t i = 0; i < a->point_count; i++) {
        if (a->points[i].analysis_start == analysis_start) first = i;
        if (a->points[i].analysis_end == analysis_end) last = i + 1;
    }
    if (first == (size_t)-1 || last == (size_t)-1 || first >= last) {
        if (error != NULL) snprintf(error, error_len, "analysis range is not on code-point boundaries");
        return -1;
    }
    size_t n = last - first;
    HoloTextRange *tmp = (HoloTextRange *)malloc(n * sizeof(HoloTextRange));
    if (tmp == NULL) {
        if (error != NULL) snprintf(error, error_len, "out of memory mapping analysis range");
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        tmp[i].start = a->points[first + i].original_start;
        tmp[i].end = a->points[first + i].original_end;
    }
    /* sort by start, then end */
    for (size_t i = 1; i < n; i++) {
        HoloTextRange cur = tmp[i];
        size_t j = i;
        while (j > 0 && (tmp[j - 1].start > cur.start ||
                         (tmp[j - 1].start == cur.start && tmp[j - 1].end > cur.end))) {
            tmp[j] = tmp[j - 1]; j--;
        }
        tmp[j] = cur;
    }
    size_t merged = 0;
    for (size_t i = 0; i < n; i++) {
        if (merged > 0 && tmp[i].start <= tmp[merged - 1].end) {
            if (tmp[i].end > tmp[merged - 1].end) tmp[merged - 1].end = tmp[i].end;
        } else {
            tmp[merged++] = tmp[i];
        }
    }
    int f = 0;
    if (merged > 1) f |= HOLO_TEXT_MAP_NONCONTIGUOUS;
    /* Completeness: every analysis point sharing an original byte interval
     * with an included point must itself be inside [first,last). */
    int enclosing = 0;
    for (size_t i = first; i < last && !enclosing; i++) {
        size_t os = a->points[i].original_start, oe = a->points[i].original_end;
        for (size_t j = 0; j < a->point_count; j++) {
            if (j >= first && j < last) continue;
            if (a->points[j].original_start < oe && os < a->points[j].original_end) {
                enclosing = 1; break;
            }
        }
    }
    if (enclosing) f |= HOLO_TEXT_MAP_ENCLOSING;
    if (f == 0) f = HOLO_TEXT_MAP_EXACT;
    if (flags != NULL) *flags = f;
    if (count != NULL) *count = merged;
    if (out != NULL) {
        for (size_t i = 0; i < merged && i < cap; i++) out[i] = tmp[i];
    }
    free(tmp);
    return 0;
}

int holo_text_tokenize(const HoloTextAnalysis *a, HoloTextRange **tokens_out,
                       size_t *count_out, char *error, size_t error_len) {
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (a == NULL || tokens_out == NULL || count_out == NULL) {
        if (error != NULL) snprintf(error, error_len, "invalid tokenize arguments");
        return -1;
    }
    *tokens_out = NULL;
    *count_out = 0;
    if (a->point_count == 0) return 0;
    HoloTextRange *tokens = (HoloTextRange *)calloc(a->point_count, sizeof(HoloTextRange));
    if (tokens == NULL) {
        if (error != NULL) snprintf(error, error_len, "out of memory tokenizing analysis");
        return -1;
    }
    /* unicode-words-v1: CJK/kana/hangul/bopomofo word code points are single
     * tokens (combining marks attach to them); other L/N/M code points form
     * maximal runs; other categories are separators. */
    size_t n = 0;
    int kind = 0; /* 0 none, 1 single breakable base, 2 attachable run */
    for (size_t i = 0; i < a->point_count; i++) {
        uint32_t cp = a->points[i].codepoint;
        if (!holo_text_is_word_codepoint(cp)) {
            if (kind) { n++; kind = 0; }
            continue;
        }
        int mark = uc_is_mark(cp);
        int br = uc_is_breakable(cp);
        if (kind == 0) {
            tokens[n].start = a->points[i].analysis_start;
            tokens[n].end = a->points[i].analysis_end;
            kind = (br && !mark) ? 1 : 2;
        } else if (kind == 1) {
            if (mark) {
                tokens[n].end = a->points[i].analysis_end;
            } else if (br) {
                n++;
                tokens[n].start = a->points[i].analysis_start;
                tokens[n].end = a->points[i].analysis_end;
                kind = 1;
            } else {
                n++;
                tokens[n].start = a->points[i].analysis_start;
                tokens[n].end = a->points[i].analysis_end;
                kind = 2;
            }
        } else {
            if (br && !mark) {
                n++;
                tokens[n].start = a->points[i].analysis_start;
                tokens[n].end = a->points[i].analysis_end;
                kind = 1;
            } else {
                tokens[n].end = a->points[i].analysis_end;
            }
        }
    }
    if (kind) n++;
    *tokens_out = tokens;
    *count_out = n;
    return 0;
}
