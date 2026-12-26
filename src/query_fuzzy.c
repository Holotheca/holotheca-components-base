/* SPDX-License-Identifier: Apache-2.0 */
/* T05 Unicode code-point Levenshtein distance (insert/delete/substitute = 1)
 * with length-difference pruning, banded DP and early termination. */
#include "query_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int hq_utf8_to_cps(const unsigned char *s, size_t len, uint32_t **out,
                   size_t *count, char *error, size_t error_len) {
    if (out != NULL) *out = NULL;
    if (count != NULL) *count = 0;
    if (s == NULL && len != 0) {
        if (error != NULL) snprintf(error, error_len, "invalid text pointer");
        return -1;
    }
    uint32_t *cps = (uint32_t *)malloc((len ? len : 1) * sizeof(uint32_t));
    if (cps == NULL) {
        if (error != NULL) snprintf(error, error_len, "out of memory decoding text");
        return -1;
    }
    size_t i = 0, n = 0;
    while (i < len) {
        unsigned char c = s[i];
        size_t k = 1; uint32_t v = c;
        if (c >= 0x80) {
            if ((c & 0xe0) == 0xc0) { k = 2; v = c & 0x1f; }
            else if ((c & 0xf0) == 0xe0) { k = 3; v = c & 0x0f; }
            else if ((c & 0xf8) == 0xf0) { k = 4; v = c & 0x07; }
            else { free(cps); if (error != NULL) snprintf(error, error_len, "invalid UTF-8 at byte %lu", (unsigned long)i); return -1; }
            if (i + k > len) { free(cps); if (error != NULL) snprintf(error, error_len, "truncated UTF-8 at byte %lu", (unsigned long)i); return -1; }
            for (size_t j = 1; j < k; j++) {
                if ((s[i + j] & 0xc0) != 0x80) { free(cps); if (error != NULL) snprintf(error, error_len, "invalid UTF-8 at byte %lu", (unsigned long)i); return -1; }
                v = (v << 6) | (s[i + j] & 0x3f);
            }
            if ((k == 2 && v < 0x80) || (k == 3 && v < 0x800) || (k == 4 && v < 0x10000) ||
                v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) {
                free(cps); if (error != NULL) snprintf(error, error_len, "invalid UTF-8 at byte %lu", (unsigned long)i); return -1;
            }
        }
        cps[n++] = v;
        i += k;
    }
    *out = cps; *count = n;
    return 0;
}

int hq_levenshtein_cps(const uint32_t *a, size_t na, const uint32_t *b, size_t nb,
                       int threshold, size_t step_budget, size_t *steps_out,
                       int *dist_out, char *error, size_t error_len) {
    if (steps_out != NULL) *steps_out = 0;
    if (dist_out != NULL) *dist_out = 0;
    if (threshold < -1) {
        if (error != NULL) snprintf(error, error_len, "invalid edit-distance threshold");
        return -1;
    }
    size_t steps = 0;
    if (threshold >= 0) {
        size_t diff = na > nb ? na - nb : nb - na;
        if (diff > (size_t)threshold) {
            if (dist_out != NULL) *dist_out = threshold + 1;
            return 0;
        }
    }
    size_t band = threshold < 0 ? (na > nb ? na : nb) : (size_t)threshold;
    size_t inf = threshold < 0 ? (size_t)-1 / 4 : (size_t)threshold + 1;
    size_t *prev = (size_t *)malloc((nb + 1) * sizeof(size_t));
    size_t *cur = (size_t *)malloc((nb + 1) * sizeof(size_t));
    if (prev == NULL || cur == NULL) {
        free(prev); free(cur);
        if (error != NULL) snprintf(error, error_len, "out of memory computing edit distance");
        return -1;
    }
    for (size_t j = 0; j <= nb; j++) prev[j] = (threshold < 0 || j <= band) ? j : inf;
    for (size_t i = 1; i <= na; i++) {
        for (size_t j = 0; j <= nb; j++) cur[j] = inf;
        if (threshold < 0 || i <= band) cur[0] = i;
        size_t jlo = 1, jhi = nb;
        if (threshold >= 0) {
            jlo = i > band ? i - band : 1;
            jhi = i + band < nb ? i + band : nb;
        }
        size_t row_min = cur[0];
        for (size_t j = jlo; j <= jhi; j++) {
            size_t cost = a[i - 1] == b[j - 1] ? 0 : 1;
            size_t v = prev[j] + 1;
            if (cur[j - 1] + 1 < v) v = cur[j - 1] + 1;
            if (prev[j - 1] + cost < v) v = prev[j - 1] + cost;
            if (v > inf) v = inf;
            cur[j] = v;
            if (v < row_min) row_min = v;
            steps++;
            if (step_budget != 0 && steps > step_budget) {
                free(prev); free(cur);
                if (steps_out != NULL) *steps_out = steps;
                if (error != NULL) snprintf(error, error_len, "edit-distance computation budget exhausted");
                return -1;
            }
        }
        if (threshold >= 0 && row_min > (size_t)threshold) {
            free(prev); free(cur);
            if (steps_out != NULL) *steps_out = steps;
            if (dist_out != NULL) *dist_out = threshold + 1;
            return 0;
        }
        size_t *tmp = prev; prev = cur; cur = tmp;
    }
    int d = (int)prev[nb];
    if (threshold >= 0 && d > threshold) d = threshold + 1;
    free(prev); free(cur);
    if (steps_out != NULL) *steps_out = steps;
    if (dist_out != NULL) *dist_out = d;
    return 0;
}
