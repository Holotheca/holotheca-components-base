#ifndef HOLO_ALIGN_H
#define HOLO_ALIGN_H

/*
 * holo-align: token-level alignment used for grounding and re-ranking
 * (ADR-0015 §4; the WordAligner/LCS design from Chronolith).
 *
 * Tokenization: CJK and other non-ASCII code points are one token each;
 * ASCII alphanumeric runs are one lowercased token. Punctuation separates.
 *
 * Exact match wins; otherwise a sliding window around occurrences of the
 * first token is scored with the LCS ratio 2*LCS/(|a|+|b|). The LCS uses
 * bit-parallel Hyyrö when the pattern fits 64 tokens (the grounding case:
 * short needle against a page); longer patterns fall back to exact DP.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLO_ALIGN_EXACT 0
#define HOLO_ALIGN_FUZZY 1
#define HOLO_ALIGN_UNGROUNDED 2

typedef struct HoloAlignResult {
    size_t start;   /* byte offset in the haystack */
    size_t end;
    unsigned ratio; /* basis points, 0..10000 */
    int status;     /* HOLO_ALIGN_* */
} HoloAlignResult;

/* Token-level LCS ratio in basis points (0..10000). */
unsigned holo_align_ratio(const char *left, const char *right);

/* Symmetric pair score in basis points: the same 2*LCS/(|a|+|b|) metric used
 * for grounding, exposed for ranking and benchmarks. */
unsigned holo_pair_score(const char *left, const char *right);

/*
 * Aligns `needle` (an excerpt/claim) against `haystack` (a page).
 * `min_ratio` is the fuzzy threshold in basis points (8000 = 0.80).
 * Returns 0 and writes `out`; -1 only for invalid arguments.
 */
int holo_align(const char *haystack, const char *needle, unsigned min_ratio,
               HoloAlignResult *out);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_ALIGN_H */
