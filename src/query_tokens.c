/* SPDX-License-Identifier: Apache-2.0 */
/* T03 generic injected-token contract validation and retrieval view.
 * Query-side internal only: no plugin ABI, lock, exports or capability ids. */
#include "query_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int t03_utf8_boundaries(const unsigned char *s, size_t len,
                               unsigned char **marks, char *error,
                               size_t error_len) {
    unsigned char *m = (unsigned char *)calloc(len + 1, 1);
    if (m == NULL) {
        if (error != NULL) snprintf(error, error_len, "out of memory checking UTF-8");
        return -1;
    }
    m[0] = 1;
    size_t i = 0;
    while (i < len) {
        unsigned char c = s[i];
        size_t n = 1;
        if (c < 0x80) n = 1;
        else if ((c & 0xe0) == 0xc0) n = 2;
        else if ((c & 0xf0) == 0xe0) n = 3;
        else if ((c & 0xf8) == 0xf0) n = 4;
        else { free(m); if (error != NULL) snprintf(error, error_len, "invalid UTF-8 at byte %lu", (unsigned long)i); return -1; }
        if (i + n > len) { free(m); if (error != NULL) snprintf(error, error_len, "truncated UTF-8 at byte %lu", (unsigned long)i); return -1; }
        for (size_t k = 1; k < n; k++) {
            if ((s[i + k] & 0xc0) != 0x80) { free(m); if (error != NULL) snprintf(error, error_len, "invalid UTF-8 at byte %lu", (unsigned long)i); return -1; }
        }
        if (n == 2 && c < 0xc2) goto invalid;
        if (n == 3 && ((c == 0xe0 && s[i + 1] < 0xa0) || (c == 0xed && s[i + 1] >= 0xa0))) goto invalid;
        if (n == 4 && ((c == 0xf0 && s[i + 1] < 0x90) || c > 0xf4 || (c == 0xf4 && s[i + 1] >= 0x90))) goto invalid;
        i += n;
        m[i] = 1;
    }
    *marks = m;
    return 0;
invalid:
    free(m);
    if (error != NULL) snprintf(error, error_len, "invalid UTF-8 at byte %lu", (unsigned long)i);
    return -1;
}

int hq_tokens_validate(const HqTokenDocumentInput *in,
                       HqRetrievalTokenInput **view_out, size_t *view_count,
                       char *error, size_t error_len) {
    if (error != NULL && error_len > 0) error[0] = '\0';
    if (view_out != NULL) *view_out = NULL;
    if (view_count != NULL) *view_count = 0;
    if (in == NULL || view_out == NULL || view_count == NULL) {
        if (error != NULL) snprintf(error, error_len, "invalid token validation arguments");
        return -1;
    }
    if (in->config_id == NULL || in->config_id[0] == '\0' ||
        in->config_digest == NULL || in->config_digest[0] == '\0') {
        if (error != NULL) snprintf(error, error_len, "token analysis config id/digest is missing");
        return -1;
    }
    if ((in->original == NULL && in->original_len != 0) ||
        (in->analysis == NULL && in->analysis_len != 0)) {
        if (error != NULL) snprintf(error, error_len, "token text pointer is missing");
        return -1;
    }
    unsigned char *om = NULL, *am = NULL;
    if (t03_utf8_boundaries(in->original, in->original_len, &om, error, error_len) != 0) return -1;
    if (in->original_len != in->analysis_len ||
        (in->original_len != 0 && memcmp(in->original, in->analysis, in->original_len) != 0)) {
        /* analysis text may differ after T02 transforms; boundaries are still
         * validated independently below. */
    }
    if (t03_utf8_boundaries(in->analysis, in->analysis_len, &am, error, error_len) != 0) {
        free(om);
        return -1;
    }
    if ((in->segment_count > 0 && in->segments == NULL) ||
        (in->token_count > 0 && in->tokens == NULL)) {
        free(om); free(am);
        if (error != NULL) snprintf(error, error_len, "token/segment array is missing");
        return -1;
    }
    if (in->original_len == 0 && in->analysis_len == 0 && in->segment_count == 0) {
        /* empty input is a valid document with no segments and no tokens */
        if (in->token_count != 0) {
            free(om); free(am);
            if (error != NULL) snprintf(error, error_len, "tokens without segments");
            return -1;
        }
    }
    size_t o_cursor = 0, a_cursor = 0, ti = 0;
    for (size_t si = 0; si < in->segment_count; si++) {
        const HqTokenSegmentInput *s = &in->segments[si];
        if (s->segment != (int)si) { free(om); free(am); if (error != NULL) snprintf(error, error_len, "segment number is not dense/ordered at %lu", (unsigned long)si); return -1; }
        if (s->original_start != o_cursor || s->original_end < s->original_start ||
            s->original_end > in->original_len || !om[s->original_start] || !om[s->original_end]) {
            free(om); free(am); if (error != NULL) snprintf(error, error_len, "segment %lu original range gap/overlap/out-of-range", (unsigned long)si); return -1;
        }
        if (s->analysis_start != a_cursor || s->analysis_end < s->analysis_start ||
            s->analysis_end > in->analysis_len || !am[s->analysis_start] || !am[s->analysis_end]) {
            free(om); free(am); if (error != NULL) snprintf(error, error_len, "segment %lu analysis range gap/overlap/out-of-range", (unsigned long)si); return -1;
        }
        o_cursor = s->original_end;
        a_cursor = s->analysis_end;
        size_t seg_tokens = 0;
        size_t a_pos = s->analysis_start;
        size_t prev_orig_end = s->original_start;
        while (ti < in->token_count && in->tokens[ti].segment == (int)si) {
            const HqTokenInput *t = &in->tokens[ti];
            if (t->position != seg_tokens) { free(om); free(am); if (error != NULL) snprintf(error, error_len, "segment %lu token position is not dense/reset (got %lu, want %lu)", (unsigned long)si, (unsigned long)t->position, (unsigned long)seg_tokens); return -1; }
            if (t->category < HQ_TCAT_WORD || t->category > HQ_TCAT_OTHER) { free(om); free(am); if (error != NULL) snprintf(error, error_len, "token category is invalid"); return -1; }
            if (t->exact != 0 && t->exact != 1) { free(om); free(am); if (error != NULL) snprintf(error, error_len, "token mapping precision flag is invalid"); return -1; }
            if (t->analysis_start != a_pos || t->analysis_end <= t->analysis_start ||
                t->analysis_end > s->analysis_end || !am[t->analysis_start] || !am[t->analysis_end]) {
                free(om); free(am); if (error != NULL) snprintf(error, error_len, "segment %lu token %lu analysis range is not contiguous UTF-8 coverage", (unsigned long)si, (unsigned long)seg_tokens); return -1;
            }
            if (t->original_start < s->original_start || t->original_end > s->original_end ||
                t->original_start >= t->original_end || t->original_start < prev_orig_end ||
                !om[t->original_start] || !om[t->original_end]) {
                free(om); free(am); if (error != NULL) snprintf(error, error_len, "segment %lu token %lu original mapping is out of range/overlapping/not monotonic", (unsigned long)si, (unsigned long)seg_tokens); return -1;
            }
            prev_orig_end = t->original_end;
            a_pos = t->analysis_end;
            seg_tokens++;
            ti++;
        }
        if (a_pos != s->analysis_end) { free(om); free(am); if (error != NULL) snprintf(error, error_len, "segment %lu token stream does not cover the segment (omission at analysis byte %lu)", (unsigned long)si, (unsigned long)a_pos); return -1; }
        if (s->analysis_start == s->analysis_end && seg_tokens != 0) { free(om); free(am); if (error != NULL) snprintf(error, error_len, "empty segment %lu must have zero tokens", (unsigned long)si); return -1; }
    }
    if (ti != in->token_count) {
        free(om); free(am);
        if (error != NULL) snprintf(error, error_len, "token segment number out of range or tokens after last segment");
        return -1;
    }
    if (o_cursor != in->original_len || a_cursor != in->analysis_len) {
        free(om); free(am);
        if (error != NULL) snprintf(error, error_len, "segments do not cover the whole original/analysis text");
        return -1;
    }
    /* Retrieval view: whitespace/punct are transparent; all other categories
     * are searchable and numbered consecutively. */
    size_t n = 0;
    for (size_t i = 0; i < in->token_count; i++) {
        HqTokenCategory c = in->tokens[i].category;
        if (c != HQ_TCAT_WHITESPACE && c != HQ_TCAT_PUNCT) n++;
    }
    HqRetrievalTokenInput *view = (HqRetrievalTokenInput *)calloc(n ? n : 1, sizeof(HqRetrievalTokenInput));
    if (view == NULL) { free(om); free(am); if (error != NULL) snprintf(error, error_len, "out of memory building token view"); return -1; }
    size_t at = 0;
    for (size_t i = 0; i < in->token_count; i++) {
        HqTokenCategory c = in->tokens[i].category;
        if (c == HQ_TCAT_WHITESPACE || c == HQ_TCAT_PUNCT) continue;
        view[at].text = in->analysis + in->tokens[i].analysis_start;
        view[at].text_len = in->tokens[i].analysis_end - in->tokens[i].analysis_start;
        view[at].original_start = in->tokens[i].original_start;
        view[at].original_end = in->tokens[i].original_end;
        at++;
    }
    free(om); free(am);
    *view_out = view;
    *view_count = n;
    return 0;
}

void hq_tokens_free_view(HqRetrievalTokenInput *view) {
    free(view);
}
