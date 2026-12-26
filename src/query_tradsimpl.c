/* SPDX-License-Identifier: Apache-2.0 */
/* T04 dictionary-driven traditional/simplified canonicalisation (t2s).
 * Longest phrase match first; single-character rules second; unmatched text
 * is copied unchanged.  The dictionary is an explicit local TSV resource;
 * no external network or full regional table is bundled. */
#include "query_internal.h"
#include "holo/sha256.h"
#include "holo/io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct TsRule {
    char *source, *target, *rule_id, *direction, *region;
    uint32_t *scp, *tcp;
    size_t slen, tlen;
} TsRule;

struct HqTradSimp {
    TsRule *rules;
    size_t count, cap;
    char digest[72];
    char config_json[256];
};

static int ts_decode(const unsigned char *s, size_t len, size_t *pos, uint32_t *cp) {
    size_t i = *pos;
    unsigned char c = s[i];
    size_t n = 1; uint32_t v = c;
    if (c >= 0x80) {
        if ((c & 0xe0) == 0xc0) { n = 2; v = c & 0x1f; }
        else if ((c & 0xf0) == 0xe0) { n = 3; v = c & 0x0f; }
        else if ((c & 0xf8) == 0xf0) { n = 4; v = c & 0x07; }
        else return -1;
        if (i + n > len) return -1;
        for (size_t k = 1; k < n; k++) {
            if ((s[i + k] & 0xc0) != 0x80) return -1;
            v = (v << 6) | (s[i + k] & 0x3f);
        }
        if ((n == 2 && v < 0x80) || (n == 3 && v < 0x800) || (n == 4 && v < 0x10000) ||
            v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return -1;
    }
    *cp = v; *pos = i + n; return 0;
}

static size_t ts_enc_len(uint32_t cp) {
    return cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
}

static size_t ts_encode(uint32_t cp, unsigned char *out) {
    if (cp < 0x80) { out[0] = (unsigned char)cp; return 1; }
    if (cp < 0x800) { out[0] = (unsigned char)(0xc0 | (cp >> 6)); out[1] = (unsigned char)(0x80 | (cp & 0x3f)); return 2; }
    if (cp < 0x10000) { out[0] = (unsigned char)(0xe0 | (cp >> 12)); out[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3f)); out[2] = (unsigned char)(0x80 | (cp & 0x3f)); return 3; }
    out[0] = (unsigned char)(0xf0 | (cp >> 18)); out[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3f));
    out[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3f)); out[3] = (unsigned char)(0x80 | (cp & 0x3f)); return 4;
}

static char *ts_dup(const char *s, size_t n) {
    char *p = (char *)malloc(n + 1);
    if (p != NULL) { memcpy(p, s, n); p[n] = 0; }
    return p;
}

static uint32_t *ts_cps(const char *s, size_t n, size_t *count) {
    uint32_t *out = (uint32_t *)malloc((n ? n : 1) * sizeof(uint32_t));
    if (out == NULL) return NULL;
    size_t i = 0, k = 0;
    while (i < n) {
        uint32_t cp;
        if (ts_decode((const unsigned char *)s, n, &i, &cp) != 0) { free(out); return NULL; }
        out[k++] = cp;
    }
    *count = k;
    return out;
}

static int ts_direction_ok(const char *d) {
    return d != NULL && (strcmp(d, "t2s") == 0 || strcmp(d, "both") == 0 || strcmp(d, "s2t") == 0 || strcmp(d, "s2tw") == 0 || strcmp(d, "s2twp") == 0 || strcmp(d, "s2hk") == 0);
}
static void ts_rule_free(TsRule *r) {
    free(r->source); free(r->target); free(r->rule_id); free(r->direction); free(r->region);
    free(r->scp); free(r->tcp);
}

HqTradSimp *hq_tradsimpl_load(const char *path, char *error, size_t error_len) {
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (path == NULL || path[0] == '\0') {
        if (error != NULL) snprintf(error, error_len, "tradsimpl dictionary resource missing");
        return NULL;
    }
    FILE *f = holo_fopen(path, "rb");
    if (f == NULL) {
        if (error != NULL) snprintf(error, error_len, "tradsimpl dictionary resource missing: %s", path);
        return NULL;
    }
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); if (error != NULL) snprintf(error, error_len, "cannot read tradsimpl dictionary"); return NULL; }
    unsigned char *bytes = (unsigned char *)malloc((size_t)sz + 1);
    if (bytes == NULL) { fclose(f); if (error != NULL) snprintf(error, error_len, "out of memory reading tradsimpl dictionary"); return NULL; }
    size_t got = fread(bytes, 1, (size_t)sz, f); fclose(f); bytes[got] = 0;
    HqTradSimp *ts = (HqTradSimp *)calloc(1, sizeof(HqTradSimp));
    if (ts == NULL) { free(bytes); if (error != NULL) snprintf(error, error_len, "out of memory loading tradsimpl dictionary"); return NULL; }
    char hex[65];
    holo_sha256_hex(bytes, got, hex);
    snprintf(ts->digest, sizeof(ts->digest), "sha256:%s", hex);
    snprintf(ts->config_json, sizeof(ts->config_json),
             "{\"rules_digest\":\"sha256:%s\",\"transform\":\"tradsimpl\",\"version\":1}", hex);
    size_t pos = 0;
    while (pos < got) {
        size_t line_start = pos;
        while (pos < got && bytes[pos] != '\n') pos++;
        size_t line_end = pos;
        if (pos < got) pos++;
        if (line_end > line_start && bytes[line_end - 1] == '\r') line_end--;
        if (line_end == line_start || bytes[line_start] == '#') continue;
        /* split into 5 tab-separated fields */
        size_t fs[5], fe[5]; int nf = 0; size_t p = line_start;
        while (nf < 5) {
            fs[nf] = p;
            while (p < line_end && bytes[p] != '\t') p++;
            fe[nf] = p; nf++;
            if (p >= line_end) break;
            p++;
        }
        if (nf != 5) {
            if (error != NULL) snprintf(error, error_len, "tradsimpl dictionary line %lu must have 5 tab-separated fields", (unsigned long)line_start);
            hq_tradsimpl_free(ts); free(bytes); return NULL;
        }
        if (ts->count == ts->cap) {
            size_t next = ts->cap ? ts->cap * 2 : 32;
            TsRule *grown = (TsRule *)realloc(ts->rules, next * sizeof(TsRule));
            if (grown == NULL) { if (error != NULL) snprintf(error, error_len, "out of memory growing tradsimpl rules"); hq_tradsimpl_free(ts); free(bytes); return NULL; }
            ts->rules = grown; ts->cap = next;
        }
        TsRule *r = &ts->rules[ts->count];
        memset(r, 0, sizeof(*r));
        r->source = ts_dup((const char *)bytes + fs[0], fe[0] - fs[0]);
        r->target = ts_dup((const char *)bytes + fs[1], fe[1] - fs[1]);
        r->direction = ts_dup((const char *)bytes + fs[2], fe[2] - fs[2]);
        r->region = ts_dup((const char *)bytes + fs[3], fe[3] - fs[3]);
        r->rule_id = ts_dup((const char *)bytes + fs[4], fe[4] - fs[4]);
        if (r->direction && !ts_direction_ok(r->direction)) {
            if (error != NULL) snprintf(error, error_len, "tradsimpl dictionary line %lu has unsupported direction: %s", (unsigned long)line_start, r->direction);
            ts_rule_free(r); hq_tradsimpl_free(ts); free(bytes); return NULL;
        }
        if (!r->source || !r->target || !r->direction || !r->region || !r->rule_id) {
            ts_rule_free(r); if (error != NULL) snprintf(error, error_len, "out of memory copying tradsimpl rule"); hq_tradsimpl_free(ts); free(bytes); return NULL;
        }
        r->scp = ts_cps(r->source, strlen(r->source), &r->slen);
        r->tcp = ts_cps(r->target, strlen(r->target), &r->tlen);
        if (!r->scp || !r->tcp || r->slen == 0) {
            ts_rule_free(r); if (error != NULL) snprintf(error, error_len, "invalid UTF-8 or empty source in tradsimpl dictionary"); hq_tradsimpl_free(ts); free(bytes); return NULL;
        }
        ts->count++;
    }
    free(bytes);
    if (ts->count == 0) {
        if (error != NULL) snprintf(error, error_len, "tradsimpl dictionary has no rules");
        hq_tradsimpl_free(ts); return NULL;
    }
    return ts;
}

void hq_tradsimpl_free(HqTradSimp *ts) {
    if (ts == NULL) return;
    for (size_t i = 0; i < ts->count; i++) ts_rule_free(&ts->rules[i]);
    free(ts->rules); free(ts);
}

const char *hq_tradsimpl_digest(const HqTradSimp *ts) { return ts != NULL ? ts->digest : ""; }
const char *hq_tradsimpl_config_json(const HqTradSimp *ts) { return ts != NULL ? ts->config_json : ""; }

int hq_tradsimpl_transform(const HqTradSimp *ts, const unsigned char *text, size_t len,
                           unsigned char **out_text, size_t *out_len,
                           HqTradSimpMap **out_map, size_t *out_map_count,
                           HqTradSimpHit **out_hits, size_t *out_hit_count,
                           char *error, size_t error_len) {
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (out_text != NULL) *out_text = NULL;
    if (out_len != NULL) *out_len = 0;
    if (out_map != NULL) *out_map = NULL;
    if (out_map_count != NULL) *out_map_count = 0;
    if (out_hits != NULL) *out_hits = NULL;
    if (out_hit_count != NULL) *out_hit_count = 0;
    if (ts == NULL || out_text == NULL || out_len == NULL || out_map == NULL ||
        out_map_count == NULL || out_hits == NULL || out_hit_count == NULL) {
        if (error != NULL) snprintf(error, error_len, "invalid tradsimpl transform arguments");
        return -1;
    }
    /* decode input into codepoints + byte offsets */
    uint32_t *cps = (uint32_t *)malloc((len ? len : 1) * sizeof(uint32_t));
    size_t *offs = (size_t *)malloc((len + 1) * sizeof(size_t));
    if (!cps || !offs) { free(cps); free(offs); if (error != NULL) snprintf(error, error_len, "out of memory transforming text"); return -1; }
    size_t ncp = 0, p = 0;
    while (p < len) {
        offs[ncp] = p; uint32_t cp;
        if (ts_decode(text, len, &p, &cp) != 0) { free(cps); free(offs); if (error != NULL) snprintf(error, error_len, "invalid UTF-8 at byte %lu in tradsimpl input", (unsigned long)offs[ncp]); return -1; }
        cps[ncp++] = cp;
    }
    offs[ncp] = len;
    size_t out_cap = len * 4 + 16;
    unsigned char *out = (unsigned char *)malloc(out_cap);
    HqTradSimpMap *map = (HqTradSimpMap *)calloc(len + 1, sizeof(HqTradSimpMap));
    HqTradSimpHit *hits = (HqTradSimpHit *)calloc(len + 1, sizeof(HqTradSimpHit));
    if (!out || !map || !hits) { free(cps); free(offs); free(out); free(map); free(hits); if (error != NULL) snprintf(error, error_len, "out of memory transforming text"); return -1; }
    size_t olen = 0, mcount = 0, hcount = 0, i = 0;
    while (i < ncp) {
        const TsRule *best = NULL;
        for (size_t r = 0; r < ts->count; r++) {
            const TsRule *rule = &ts->rules[r];
            if (strcmp(rule->direction, "t2s") != 0 && strcmp(rule->direction, "both") != 0 && strcmp(rule->direction, "s2t") != 0 && strcmp(rule->direction, "s2tw") != 0 && strcmp(rule->direction, "s2twp") != 0 && strcmp(rule->direction, "s2hk") != 0) continue;
            if (rule->slen > ncp - i) continue;
            int match = 1;
            for (size_t k = 0; k < rule->slen; k++) if (rule->scp[k] != cps[i + k]) { match = 0; break; }
            if (!match) continue;
            if (best == NULL || rule->slen > best->slen) best = rule;
        }
        size_t consume = best ? best->slen : 1;
        size_t os = offs[i], oe = offs[i + consume];
        if (best != NULL) {
            HqTradSimpHit *h = &hits[hcount++];
            h->orig_start = os; h->orig_end = oe; h->source = best->source; h->target = best->target;
            snprintf(h->rule_id, sizeof(h->rule_id), "%s", best->rule_id);
            h->changed = strcmp(best->source, best->target) != 0;
            for (size_t k = 0; k < best->tlen; k++) {
                size_t need = ts_enc_len(best->tcp[k]);
                if (olen + need + 1 > out_cap) {
                    out_cap = (olen + need + 1) * 2;
                    unsigned char *grown = (unsigned char *)realloc(out, out_cap);
                    if (grown == NULL) { free(cps); free(offs); free(out); free(map); free(hits); if (error != NULL) snprintf(error, error_len, "out of memory transforming text"); return -1; }
                    out = grown;
                }
                size_t w = ts_encode(best->tcp[k], out + olen);
                HqTradSimpMap *m = &map[mcount++];
                m->out_start = olen; m->out_end = olen + w; m->orig_start = os; m->orig_end = oe;
                snprintf(m->rule_id, sizeof(m->rule_id), "%s", best->rule_id);
                m->changed = h->changed;
                olen += w;
            }
        } else {
            size_t w = oe - os;
            if (olen + w + 1 > out_cap) {
                out_cap = (olen + w + 1) * 2;
                unsigned char *grown = (unsigned char *)realloc(out, out_cap);
                if (grown == NULL) { free(cps); free(offs); free(out); free(map); free(hits); if (error != NULL) snprintf(error, error_len, "out of memory transforming text"); return -1; }
                out = grown;
            }
            memcpy(out + olen, text + os, w);
            HqTradSimpMap *m = &map[mcount++];
            m->out_start = olen; m->out_end = olen + w; m->orig_start = os; m->orig_end = oe;
            m->rule_id[0] = 0; m->changed = 0;
            olen += w;
        }
        i += consume;
    }
    out[olen] = 0;
    free(cps); free(offs);
    *out_text = out; *out_len = olen; *out_map = map; *out_map_count = mcount;
    *out_hits = hits; *out_hit_count = hcount;
    return 0;
}
