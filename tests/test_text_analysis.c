/* SPDX-License-Identifier: Apache-2.0 */
/* T02 text analysis unit tests: NFC / NFKC + full casefold + NFC and original
 * byte mapping.  Expected outputs are also independently recomputed by the
 * Python oracle in contract/fixtures/text_analysis_oracle.py. */
#include "holo/text_analysis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failed = 0, checks = 0;
#define CHECK(cond, label) do { checks++; if (!(cond)) { failed++; \
    printf("FAIL %s (line %d)\n", label, __LINE__); } } while (0)

static int analyze_text(HoloTextProfile p, const char *s, HoloTextAnalysis *a) {
    char err[256];
    int rc = holo_text_analyze((const unsigned char *)s, strlen(s), p, a, err, sizeof(err));
    if (rc != 0) printf("analyze error: %s\n", err);
    return rc;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Batch oracle mode used by the Python differential fixture:
 * stdin lines "o|n|c<TAB>hex-utf8"; stdout "OK <hex-analysis>" or "ERR <msg>". */
static int batch_mode(void) {
    static char line[1 << 20];
    static unsigned char input[(1 << 19)];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
        if (len < 2 || line[1] != '\t') { printf("ERR bad line\n"); fflush(stdout); continue; }
        HoloTextProfile p = line[0] == 'o' ? HOLO_TEXT_PROFILE_ORIGINAL :
                            line[0] == 'n' ? HOLO_TEXT_PROFILE_NFC : HOLO_TEXT_PROFILE_COMPAT;
        const char *h = line + 2;
        size_t in_len = 0;
        while (h[0] && h[1]) {
            int a = hexval((unsigned char)h[0]), b = hexval((unsigned char)h[1]);
            if (a < 0 || b < 0) { in_len = (size_t)-1; break; }
            input[in_len++] = (unsigned char)((a << 4) | b);
            h += 2;
        }
        if (in_len == (size_t)-1) { printf("ERR bad hex\n"); fflush(stdout); continue; }
        HoloTextAnalysis a; char err[256];
        if (holo_text_analyze(input, in_len, p, &a, err, sizeof(err)) != 0) {
            printf("ERR %s\n", err);
        } else {
            printf("OK ");
            for (size_t i = 0; i < a.length; i++) printf("%02x", a.text[i]);
            printf("\n");
            holo_text_analysis_free(&a);
        }
        fflush(stdout);
    }
    return 0;
}

static void expect_text(HoloTextProfile p, const char *input, const char *want, const char *label) {
    HoloTextAnalysis a;
    int rc = analyze_text(p, input, &a);
    CHECK(rc == 0, label);
    if (rc == 0) {
        CHECK(a.length == strlen(want) && memcmp(a.text, want, a.length) == 0, label);
        printf("  %-10s -> [%s]\n", label, a.text);
        holo_text_analysis_free(&a);
    }
}

static void expect_map(HoloTextAnalysis *a, size_t as, size_t ae, size_t want_start,
                       size_t want_end, int want_flags, const char *label) {
    HoloTextRange r[4]; size_t n = 0; int flags = 0; char err[128];
    int rc = holo_text_map_range(a, as, ae, r, 4, &n, &flags, err, sizeof(err));
    CHECK(rc == 0 && n >= 1 && r[0].start == want_start && r[0].end == want_end &&
          (flags & want_flags) == want_flags, label);
    if (!(rc == 0 && n >= 1 && r[0].start == want_start && r[0].end == want_end)) {
        printf("    map %s got rc=%d n=%lu", label, rc, (unsigned long)n);
        if (n) printf(" [%lu,%lu)", (unsigned long)r[0].start, (unsigned long)r[0].end);
        printf(" flags=%d\n", flags);
    }
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--stdin-hex") == 0) return batch_mode();
    HoloTextAnalysis a, q; char err[256];
    HoloTextRange *toks = NULL; size_t nt = 0;

    /* 1. Fixed example: 甲ＡＢＣ乙 / abc under compat maps to original [3,12). */
    CHECK(analyze_text(HOLO_TEXT_PROFILE_COMPAT, "甲ＡＢＣ乙", &a) == 0, "compat analyze");
    expect_text(HOLO_TEXT_PROFILE_COMPAT, "甲ＡＢＣ乙", "甲abc乙", "width compat");
    CHECK(holo_text_tokenize(&a, &toks, &nt, err, sizeof(err)) == 0 && nt == 3, "width tokens");
    CHECK(memcmp(a.text + toks[1].start, "abc", 3) == 0 && toks[1].end - toks[1].start == 3,
          "width token is abc");
    expect_map(&a, toks[1].start, toks[1].end, 3, 12, HOLO_TEXT_MAP_EXACT, "width map [3,12)");
    free(toks); toks = NULL; nt = 0;
    holo_text_analysis_free(&a);
    CHECK(analyze_text(HOLO_TEXT_PROFILE_NFC, "甲ＡＢＣ乙", &a) == 0, "nfc width analyze");
    expect_text(HOLO_TEXT_PROFILE_NFC, "甲ＡＢＣ乙", "甲ＡＢＣ乙", "NFC no width fold");
    holo_text_analysis_free(&a);
    CHECK(analyze_text(HOLO_TEXT_PROFILE_COMPAT, "café", &a) == 0, "cafe analyze");
    CHECK(holo_text_tokenize(&a, &toks, &nt, err, sizeof(err)) == 0 && nt == 1, "café one run token");
    free(toks); toks = NULL; holo_text_analysis_free(&a);
    CHECK(analyze_text(HOLO_TEXT_PROFILE_COMPAT, "ガ", &a) == 0, "kana analyze");
    CHECK(holo_text_tokenize(&a, &toks, &nt, err, sizeof(err)) == 0 && nt == 1 && toks[0].end - toks[0].start == 3,
          "katakana one token");
    free(toks); toks = NULL; holo_text_analysis_free(&a);
    CHECK(analyze_text(HOLO_TEXT_PROFILE_COMPAT, "人人人", &a) == 0, "han analyze");
    CHECK(holo_text_tokenize(&a, &toks, &nt, err, sizeof(err)) == 0 && nt == 3, "han three single tokens");
    free(toks); toks = NULL; holo_text_analysis_free(&a);
    CHECK(analyze_text(HOLO_TEXT_PROFILE_COMPAT, "abc", &q) == 0, "query compat analyze");

    /* 2. e + combining acute -> NFC é [0,3). */
    expect_text(HOLO_TEXT_PROFILE_NFC, "e\xCC\x81", "\xC3\xA9", "nfc compose");
    CHECK(analyze_text(HOLO_TEXT_PROFILE_NFC, "e\xCC\x81", &a) == 0, "nfc nfd analyze");
    CHECK(holo_text_tokenize(&a, &toks, &nt, err, sizeof(err)) == 0 && nt == 1, "nfc one token");
    expect_map(&a, 0, a.length, 0, 3, HOLO_TEXT_MAP_EXACT, "nfc composed map [0,3)");
    free(toks); toks = NULL; holo_text_analysis_free(&a);

    /* 3. Straße -> strasse (casefold), ﬁ -> fi one original char. */
    expect_text(HOLO_TEXT_PROFILE_COMPAT, "Straße", "strasse", "casefold strasse");
    expect_text(HOLO_TEXT_PROFILE_COMPAT, "STRASSE", "strasse", "casefold STRASSE");
    expect_text(HOLO_TEXT_PROFILE_COMPAT, "ﬁ", "fi", "ligature fi");
    CHECK(analyze_text(HOLO_TEXT_PROFILE_COMPAT, "ﬁ", &a) == 0, "ligature analyze");
    CHECK(a.length == 2 && a.point_count == 2 && a.points[0].original_start == 0 &&
          a.points[0].original_end == 3 && a.points[1].original_end == 3, "ligature mapping");
    expect_map(&a, 0, 2, 0, 3, HOLO_TEXT_MAP_EXACT, "ligature full map");
    expect_map(&a, 0, 1, 0, 3, HOLO_TEXT_MAP_ENCLOSING, "ligature partial enclosing");
    holo_text_analysis_free(&a);

    /* 4. Japanese halfwidth voiced mark and fullwidth space. */
    expect_text(HOLO_TEXT_PROFILE_COMPAT, "ｶﾞ", "ガ", "halfwidth voiced");
    expect_text(HOLO_TEXT_PROFILE_COMPAT, "Ａ　Ｂ", "a b", "fullwidth space");
    CHECK(analyze_text(HOLO_TEXT_PROFILE_COMPAT, "Ａ　Ｂ", &a) == 0, "fullwidth space analyze");
    CHECK(holo_text_tokenize(&a, &toks, &nt, err, sizeof(err)) == 0 && nt == 2, "space separator tokens");
    CHECK(toks[0].start == 0 && toks[0].end == 1 && toks[1].start == 2 && toks[1].end == 3, "space token ranges");
    free(toks); toks = NULL; holo_text_analysis_free(&a);

    /* 5. Casefold expansions and ambiguity. */
    expect_text(HOLO_TEXT_PROFILE_COMPAT, "ẞ", "ss", "capital sharp s");
    expect_text(HOLO_TEXT_PROFILE_COMPAT, "İ", "i\xCC\x87", "dotted capital I casefold NFKC/NFC");
    expect_text(HOLO_TEXT_PROFILE_COMPAT, "ΣΣ", "σσ", "sigma casefold");
    expect_text(HOLO_TEXT_PROFILE_COMPAT, "ς", "σ", "final sigma casefold");

    /* 6. Combining mark reorder: q + acute(230) + dot-below(220) -> q dot-below acute. */
    expect_text(HOLO_TEXT_PROFILE_NFC, "q\xCC\x81\xCC\xA3", "q\xCC\xA3\xCC\x81", "canonical reorder");
    CHECK(analyze_text(HOLO_TEXT_PROFILE_NFC, "q\xCC\x81\xCC\xA3", &a) == 0, "reorder analyze");
    CHECK(a.point_count == 3 && a.points[1].original_start == 3 && a.points[1].original_end == 5 &&
          a.points[2].original_start == 1 && a.points[2].original_end == 3, "reordered source intervals");
    {
        HoloTextRange r[4]; size_t n = 0; int flags = 0;
        CHECK(holo_text_map_range(&a, a.points[1].analysis_start, a.points[1].analysis_end,
                                  r, 4, &n, &flags, err, sizeof(err)) == 0, "reorder map call");
        CHECK(n == 1 && r[0].start == 3 && r[0].end == 5 && flags == HOLO_TEXT_MAP_EXACT,
              "reordered dot-below maps to original [3,5)");
    }
    holo_text_analysis_free(&a);
    holo_text_analysis_free(&q);

    /* 7. Emoji ZWJ sequence is not a word token; full mapping covers original. */
    CHECK(analyze_text(HOLO_TEXT_PROFILE_COMPAT, "👨‍👩‍👧‍👦", &a) == 0, "family analyze");
    CHECK(holo_text_tokenize(&a, &toks, &nt, err, sizeof(err)) == 0 && nt == 0, "family no word tokens");
    expect_map(&a, 0, a.length, 0, a.original_length, HOLO_TEXT_MAP_EXACT, "family map exact");
    free(toks); toks = NULL; holo_text_analysis_free(&a);

    /* 8. Embedded NUL, empty, overlong combining sequence. */
    {
        const char nul_input[] = {'a', 0, 'b'};
        CHECK(holo_text_analyze((const unsigned char *)nul_input, 3, HOLO_TEXT_PROFILE_NFC, &a, err, sizeof(err)) == 0,
              "embedded NUL analyze");
        CHECK(a.length == 3 && a.text[1] == 0, "NUL retained");
        CHECK(holo_text_tokenize(&a, &toks, &nt, err, sizeof(err)) == 0 && nt == 2, "NUL splits tokens");
        CHECK(toks[0].start == 0 && toks[0].end == 1 && toks[1].start == 2 && toks[1].end == 3, "NUL token ranges");
        expect_map(&a, 1, 2, 1, 2, HOLO_TEXT_MAP_EXACT, "NUL map");
        free(toks); toks = NULL; holo_text_analysis_free(&a);
    }
    CHECK(holo_text_analyze((const unsigned char *)"", 0, HOLO_TEXT_PROFILE_COMPAT, &a, err, sizeof(err)) == 0,
          "empty analyze");
    CHECK(a.length == 0 && a.point_count == 0, "empty result");
    CHECK(holo_text_tokenize(&a, &toks, &nt, err, sizeof(err)) == 0 && nt == 0, "empty tokens");
    holo_text_analysis_free(&a);
    {
        char *longc = (char *)malloc(2 + 500 * 2 + 1);
        longc[0] = 'a';
        for (int i = 0; i < 500; i++) { longc[1 + i * 2] = (char)0xCC; longc[2 + i * 2] = (char)0x81; }
        longc[2 + 500 * 2 - 1 + 1] = 0;
        /* actual length: 1 + 1000 bytes */
        CHECK(holo_text_analyze((const unsigned char *)longc, 1001, HOLO_TEXT_PROFILE_NFC, &a, err, sizeof(err)) == 0,
              "long combining analyze");
        CHECK(a.point_count == 500, "long combining point count");
        CHECK(holo_text_tokenize(&a, &toks, &nt, err, sizeof(err)) == 0 && nt == 1, "long combining one token");
        free(toks); toks = NULL; holo_text_analysis_free(&a); free(longc);
    }

    /* 9. Invalid UTF-8 produces deterministic diagnostics. */
    {
        const unsigned char bad1[] = {0xC0, 0xAF};
        const unsigned char bad2[] = {0xE4, 0xB8};
        const unsigned char bad3[] = {0xED, 0xA0, 0x80};
        const unsigned char bad4[] = {0xF5, 0x80, 0x80, 0x80};
        const unsigned char *bads[] = {bad1, bad2, bad3, bad4};
        size_t lens[] = {2, 2, 3, 4};
        for (int i = 0; i < 4; i++) {
            int rc = holo_text_analyze(bads[i], lens[i], HOLO_TEXT_PROFILE_NFC, &a, err, sizeof(err));
            CHECK(rc != 0 && strstr(err, "invalid UTF-8") != NULL, "invalid UTF-8 rejected");
        }
    }

    /* 10. Config identities. */
    CHECK(strcmp(holo_text_profile_name(HOLO_TEXT_PROFILE_NFC), "nfc") == 0, "profile name nfc");
    CHECK(strcmp(holo_text_analysis_config_digest(HOLO_TEXT_PROFILE_COMPAT),
                 "sha256:e9a40dfdcdec93476c9b5afcf32f9c31c3eefe6806e546683cc9e5b6314c14b2") == 0,
          "compat digest");
    CHECK(holo_text_is_word_codepoint('a') && holo_text_is_word_codepoint(0x4E2D) &&
          holo_text_is_word_codepoint(0x0301) && !holo_text_is_word_codepoint(' ') &&
          !holo_text_is_word_codepoint(0xFF0C), "word codepoint classes");

    printf("%s text_analysis_tests - %d checks, %d failed\n", failed ? "FAIL" : "PASS", checks, failed);
    return failed ? 1 : 0;
}
