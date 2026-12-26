/* SPDX-License-Identifier: Apache-2.0 */
/* Holotheca text analysis interface (T02 proposal).
 *
 * Three selectable analysis profiles over valid UTF-8:
 *   original: raw-byte identity mapping (legacy htxt1 token semantics remain
 *             available through the existing hq_tokenize_bytes path)
 *   nfc:      Unicode NFC, case-sensitive, full-token unicode-words-v1 view
 *   compat:   NFKC, full default case folding, then NFC
 * The fixed Unicode data version is 16.0.0 (see NOTICE / query_unicode_tables.h).
 * Analysis output is UTF-8; each analyzed code point records the original
 * UTF-8 byte interval it came from.  All returned ranges are half-open.
 */
#ifndef HOLO_TEXT_ANALYSIS_H
#define HOLO_TEXT_ANALYSIS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOLO_TEXT_UNICODE_VERSION "16.0.0"

typedef enum HoloTextProfile {
    HOLO_TEXT_PROFILE_ORIGINAL = 0,
    HOLO_TEXT_PROFILE_NFC = 1,
    HOLO_TEXT_PROFILE_COMPAT = 2
} HoloTextProfile;

/* Mapping flags returned by holo_text_map_range. */
#define HOLO_TEXT_MAP_EXACT 1          /* one contiguous, complete original range */
#define HOLO_TEXT_MAP_ENCLOSING 2      /* at least one source has outputs outside the requested range */
#define HOLO_TEXT_MAP_NONCONTIGUOUS 4  /* union needs more than one range */

typedef struct HoloTextPoint {
    uint32_t codepoint;
    size_t analysis_start;   /* UTF-8 byte offset in analysis text */
    size_t analysis_end;
    size_t original_start;   /* UTF-8 byte offset in original input */
    size_t original_end;
} HoloTextPoint;

typedef struct HoloTextRange {
    size_t start;
    size_t end;
} HoloTextRange;

typedef struct HoloTextAnalysis {
    HoloTextProfile profile;
    unsigned char *text;      /* owned analyzed UTF-8 bytes (NUL terminated for convenience) */
    size_t length;            /* byte length of text */
    HoloTextPoint *points;    /* owned array, one per analyzed code point */
    size_t point_count;
    size_t original_length;
} HoloTextAnalysis;

/* Analyze input.  Returns 0 on success, -1 on invalid UTF-8 / bad arguments /
 * allocation failure with a stable diagnostic in error.  Empty input is valid
 * and yields an empty analysis.  Embedded U+0000 is allowed and maps as a
 * regular code point. */
int holo_text_analyze(const unsigned char *input, size_t input_len,
                      HoloTextProfile profile, HoloTextAnalysis *out,
                      char *error, size_t error_len);
void holo_text_analysis_free(HoloTextAnalysis *analysis);

const char *holo_text_profile_name(HoloTextProfile profile);
/* Canonical JSON config object (keys sorted, no whitespace) and its digest. */
const char *holo_text_analysis_config_json(HoloTextProfile profile);
const char *holo_text_analysis_config_digest(HoloTextProfile profile);

/* 1 when cp belongs to the unicode-words-v1 token set (general category
 * L*, N* or M*), 0 otherwise. */
int holo_text_is_word_codepoint(uint32_t cp);

/* Map an analysis byte range [start,end) back to original byte ranges.
 * The range must lie on analyzed code-point boundaries.  On return *count is
 * the number of merged sorted ranges (may exceed cap; in that case only the
 * first cap are written) and *flags is a bit mask of HOLO_TEXT_MAP_*. */
int holo_text_map_range(const HoloTextAnalysis *analysis,
                        size_t analysis_start, size_t analysis_end,
                        HoloTextRange *out, size_t cap, size_t *count,
                        int *flags, char *error, size_t error_len);

/* unicode-words-v1 tokenization: CJK/kana/hangul/bopomofo word code points
 * are single tokens (combining marks attach to them); other L/N/M code
 * points form maximal runs; other categories split tokens.  Returns an owned
 * array in *tokens_out (caller frees with free()). */
int holo_text_tokenize(const HoloTextAnalysis *analysis,
                       HoloTextRange **tokens_out, size_t *count_out,
                       char *error, size_t error_len);

#ifdef __cplusplus
}
#endif

#endif /* HOLO_TEXT_ANALYSIS_H */
