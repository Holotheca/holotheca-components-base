/* SPDX-License-Identifier: Apache-2.0 */
/* holo-align 自测：精确/模糊/未锚定、比率、偏移、性能。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "holo/align.h"

static int failures = 0;

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

/* Random differential test: the bit-parallel path must agree with exact DP on
 * the same tokenization (including patterns spanning several 64-token words). */
static size_t ref_tokenize(const char *text, char tokens[][8], size_t max) {
    size_t count = 0;
    size_t i = 0;
    while (text[i] != '\0' && count < max) {
        unsigned char c = (unsigned char)text[i];
        if (c < 0x80) {
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                size_t used = 0;
                while (text[i] != '\0' && text[i] != ' ' && used < 7) {
                    tokens[count][used++] = text[i++];
                }
                tokens[count][used] = '\0';
                count++;
                continue;
            }
            i++;
            continue;
        }
        size_t len = 1;
        if ((c & 0xE0) == 0xC0) {
            len = 2;
        } else if ((c & 0xF0) == 0xE0) {
            len = 3;
        } else if ((c & 0xF8) == 0xF0) {
            len = 4;
        }
        if (len > 7) {
            len = 7;
        }
        memcpy(tokens[count], text + i, len);
        tokens[count][len] = '\0';
        count++;
        i += len;
    }
    return count;
}

static size_t ref_lcs(char a[][8], size_t n, char b[][8], size_t m) {
    size_t *row = (size_t *)calloc(m + 1, sizeof(size_t));
    if (row == NULL) {
        return 0;
    }
    for (size_t i = 1; i <= n; i++) {
        size_t diagonal = 0;
        for (size_t j = 1; j <= m; j++) {
            size_t previous = row[j];
            if (strcmp(a[i - 1], b[j - 1]) == 0) {
                row[j] = diagonal + 1;
            } else if (row[j - 1] > row[j]) {
                row[j] = row[j - 1];
            }
            diagonal = previous;
        }
    }
    size_t result = row[m];
    free(row);
    return result;
}

static unsigned ref_ratio(const char *left, const char *right) {
    static char a[400][8];
    static char b[400][8];
    size_t n = ref_tokenize(left, a, 400);
    size_t m = ref_tokenize(right, b, 400);
    if (n + m == 0) {
        return 10000;
    }
    size_t lcs = ref_lcs(a, n, b, m);
    unsigned long long value = (unsigned long long)lcs * 20000ULL / (n + m);
    return value > 10000 ? 10000 : (unsigned)value;
}
static double now_ms(void) {
    return (double)clock() * 1000.0 / (double)CLOCKS_PER_SEC;
}

int main(void) {
    check("identical text scores 10000",
          holo_align_ratio("宋代东坡肉", "宋代东坡肉") == 10000);
    check("one substitution lowers the ratio",
          holo_align_ratio("a b c", "a x c") == 6666);
    check("extra tokens lower the ratio",
          holo_align_ratio("a b c", "a b c d") == 8571);
    check("empty text scores 10000",
          holo_align_ratio("", "") == 10000);

    HoloAlignResult result = {0};
    check("exact substring is found",
          holo_align("abc 康熙字典 def", "康熙字典", 8000, &result) == 0 &&
              result.status == HOLO_ALIGN_EXACT && result.start == 4 &&
              result.end == 16 && result.ratio == 10000);
    check("a changed character is fuzzy",
          holo_align("清代 康熙字典 刻本", "康熙子典", 7000, &result) == 0 &&
              result.status == HOLO_ALIGN_FUZZY && result.ratio == 7500);
    check("a changed character is ungrounded at 0.80",
          holo_align("清代 康熙字典 刻本", "康熙子典", 8000, &result) == 0 &&
              result.status == HOLO_ALIGN_UNGROUNDED);
    check("unrelated text stays ungrounded",
          holo_align("完全无关的内容", "康熙字典", 8000, &result) == 0 &&
              result.status == HOLO_ALIGN_UNGROUNDED);
    check("a spaced excerpt still anchors",
          holo_align("宋代 东坡肉 做法", "宋代东坡肉", 8000, &result) == 0 &&
              result.status == HOLO_ALIGN_FUZZY && result.ratio == 10000);
    check("empty needle is not an error",
          holo_align("abc", "", 8000, &result) == 0);

    /* Performance: 9000-token page, 10-token needle, 100 alignments. */
    {
        const size_t page_tokens = 9000;
        char *page = (char *)malloc(page_tokens * 8);
        if (page != NULL) {
            size_t used = 0;
            for (size_t i = 0; i < page_tokens; i++) {
                used += (size_t)snprintf(page + used, 8, "w%lu ", (unsigned long)(i % 900));
            }
            page[used] = '\0';
            const char *needle = "w100 w101 w102 w103 w104 w105 w106 w107 w108 w109";
            clock_t started = clock();
            int hits = 0;
            for (int round = 0; round < 100; round++) {
                if (holo_align(page, needle, 8000, &result) == 0 &&
                    result.status != HOLO_ALIGN_UNGROUNDED) {
                    hits++;
                }
            }
            double ms = (double)(clock() - started) * 1000.0 / CLOCKS_PER_SEC;
            printf("INFO align 9k-token page: 100 needles in %.1f ms (hits %d)\n",
                   ms, hits);
            check("a matching needle is found", hits == 100);
            check("100 alignments under 500 ms", ms < 500.0);
            free(page);
        }
    }

    /* Benchmark for item 10: a realistic needle (a short claim) against a page,
     * which is what the sliding window actually processes. */
    {
        char *page = (char *)malloc(1 << 16);
        char *needle = (char *)malloc(512);
        if (page != NULL && needle != NULL) {
            size_t used = 0;
            const char *words[] = {"宋代", "东坡肉", "康熙字典", "刻本", "清代",
                                   "宮保鸡丁", "recipe", "flour", "water"};
            for (int i = 0; i < 3000; i++) {
                const char *w = words[i % 9];
                size_t len = strlen(w);
                if (used + len + 2 >= (1 << 16)) {
                    break;
                }
                memcpy(page + used, w, len);
                used += len;
                page[used++] = (i % 7 == 0) ? ' ' : ' ';
            }
            page[used] = '\0';
            size_t n = 0;
            for (int i = 0; i < 40; i++) {
                const char *w = words[(i * 7 + 5) % 9];
                size_t len = strlen(w);
                memcpy(needle + n, w, len);
                n += len;
                needle[n++] = ' ';
            }
            needle[n] = '\0';
            double started = now_ms();
            unsigned last = 0;
            for (int round = 0; round < 20; round++) {
                HoloAlignResult r = {0};
                holo_align(page, needle, 8000, &r);
                last = r.ratio;
            }
            double elapsed = now_ms() - started;
            printf("INFO align benchmark: 20 runs of a 40-token needle against a "
                   "3000-token page in %.1f ms (%.2f ms/run), ratio %u\n",
                   elapsed, elapsed / 20.0, last);
        }
        free(page);
        free(needle);
    }
    {
        const char *alphabet[] = {"a", "b", "c", "中", "國", "人"};
        unsigned state = 12345;
        int mismatches = 0;
        for (int round = 0; round < 300; round++) {
            char left[600] = {0};
            char right[600] = {0};
            size_t ln = 0;
            size_t rn = 0;
            int tokens = 1 + (int)((state = state * 1103515245u + 12345u) % 120);
            for (int i = 0; i < tokens; i++) {
                state = state * 1103515245u + 12345u;
                const char *w = alphabet[state % 6];
                ln += (size_t)snprintf(left + ln, sizeof(left) - ln, "%s ", w);
            }
            tokens = 1 + (int)((state = state * 1103515245u + 12345u) % 120);
            for (int i = 0; i < tokens; i++) {
                state = state * 1103515245u + 12345u;
                const char *w = alphabet[state % 6];
                rn += (size_t)snprintf(right + rn, sizeof(right) - rn, "%s ", w);
            }
            unsigned expected = ref_ratio(left, right);
            unsigned actual = holo_align_ratio(left, right);
            if (expected != actual) {
                mismatches++;
                printf("FAIL differential %s vs %s: expected %u, got %u\n", left,
                       right, expected, actual);
            }
        }
        check("bit-parallel LCS agrees with DP on 300 random pairs", mismatches == 0);
        check("pair_score matches the ratio", holo_pair_score("a b c", "a x c") == 6666);
    }
    /* Anchor case: the pattern's first token is a stopword that occurs 1000
     * times in the page, while the rest of the pattern is rare. Scanning every
     * occurrence of the first token is the cost the anchor removes. */
    {
        char *page = (char *)malloc(1 << 16);
        char *needle = (char *)malloc(512);
        if (page != NULL && needle != NULL) {
            size_t used = 0;
            for (int i = 0; i < 3000; i++) {
                char word[16];
                if (i % 3 == 0) {
                    snprintf(word, sizeof(word), "the ");
                } else {
                    snprintf(word, sizeof(word), "w%d ", i);
                }
                size_t len = strlen(word);
                if (used + len + 1 >= (1 << 16)) {
                    break;
                }
                memcpy(page + used, word, len);
                used += len;
            }
            page[used] = '\0';
            size_t n = 0;
            n += (size_t)snprintf(needle + n, 512 - n, "the ");
            for (int i = 0; i < 39; i++) {
                n += (size_t)snprintf(needle + n, 512 - n, "w%d ", 3 * i + 1);
            }
            double started = now_ms();
            unsigned last = 0;
            for (int round = 0; round < 20; round++) {
                HoloAlignResult r = {0};
                holo_align(page, needle, 8000, &r);
                last = r.ratio;
            }
            double elapsed = now_ms() - started;
            printf("INFO align anchor benchmark: 20 runs (stopword first token, "
                   "1000 occurrences) in %.1f ms (%.2f ms/run), ratio %u\n",
                   elapsed, elapsed / 20.0, last);
        }
        free(page);
        free(needle);
    }
    printf("align tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
