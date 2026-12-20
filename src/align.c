/* SPDX-License-Identifier: Apache-2.0 */
/* holo-align: token-level exact/sliding-window alignment (LCS ratio). */
#include "holo/align.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HOLO_ALIGN_TOKEN_MAX 16
#define HOLO_ALIGN_MAX_TOKENS 65536

typedef struct Token {
    const char *ptr;
    size_t len;
    size_t offset; /* byte offset into the original text */
} Token;

static size_t utf8_length(unsigned char first) {
    if (first < 0x80) {
        return 1;
    }
    if ((first & 0xE0) == 0xC0) {
        return 2;
    }
    if ((first & 0xF0) == 0xE0) {
        return 3;
    }
    if ((first & 0xF8) == 0xF0) {
        return 4;
    }
    return 1;
}

static int token_equal(const Token *a, const Token *b);
static unsigned long long token_hash(const Token *token);

typedef struct TokenVec {
    Token *items;
    size_t count;
    size_t capacity;
} TokenVec;

static void token_vec_free(TokenVec *vec) {
    free(vec->items);
    memset(vec, 0, sizeof(*vec));
}

static int token_vec_push(TokenVec *vec, const char *ptr, size_t len,
                          size_t offset) {
    if (vec->count == vec->capacity) {
        size_t next = vec->capacity == 0 ? 256 : vec->capacity * 2;
        Token *grown = (Token *)realloc(vec->items, next * sizeof(Token));
        if (grown == NULL) {
            return -1;
        }
        vec->items = grown;
        vec->capacity = next;
    }
    vec->items[vec->count] = (Token){ptr, len, offset};
    vec->count++;
    return 0;
}

/* Whole input, no silent cap: the old fixed 65536-token array truncated long
 * pages without telling the caller. */
static int tokenize_all(const char *text, TokenVec *out) {
    size_t i = 0;
    while (text[i] != '\0') {
        unsigned char first = (unsigned char)text[i];
        size_t length = utf8_length(first);
        if (first < 0x80) {
            if ((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') ||
                (first >= '0' && first <= '9')) {
                size_t start = i;
                while (text[i] != '\0' && (unsigned char)text[i] < 0x80 &&
                       ((text[i] >= 'a' && text[i] <= 'z') ||
                        (text[i] >= 'A' && text[i] <= 'Z') ||
                        (text[i] >= '0' && text[i] <= '9'))) {
                    i++;
                }
                if (token_vec_push(out, text + start, i - start, start) != 0) {
                    return -1;
                }
                continue;
            }
            i++;
            continue;
        }
        if (length > HOLO_ALIGN_TOKEN_MAX - 1) {
            length = HOLO_ALIGN_TOKEN_MAX - 1;
        }
        if (token_vec_push(out, text + i, length, i) != 0) {
            return -1;
        }
        i += utf8_length(first);
    }
    return 0;
}

typedef struct FreqEntry {
    unsigned long long hash;
    size_t token_index;
    size_t count;
} FreqEntry;

/* Occurrence counts of the page's tokens, used to pick a rare anchor. */
typedef struct FreqTable {
    FreqEntry *entries;
    size_t capacity;
} FreqTable;

static void freq_table_free(FreqTable *table) {
    free(table->entries);
    table->entries = NULL;
    table->capacity = 0;
}

static int freq_table_build(FreqTable *table, const Token *tokens, size_t count) {
    memset(table, 0, sizeof(*table));
    size_t capacity = 16;
    while (capacity < count * 2) {
        capacity *= 2;
    }
    table->capacity = capacity;
    table->entries = (FreqEntry *)calloc(capacity, sizeof(FreqEntry));
    if (table->entries == NULL) {
        table->capacity = 0;
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        unsigned long long hash = token_hash(&tokens[i]);
        size_t slot = (size_t)(hash & (capacity - 1));
        while (table->entries[slot].count != 0 &&
               table->entries[slot].hash != hash) {
            slot = (slot + 1) & (capacity - 1);
        }
        if (table->entries[slot].count == 0) {
            table->entries[slot].hash = hash;
            table->entries[slot].token_index = i;
        }
        table->entries[slot].count++;
    }
    return 0;
}

static size_t freq_table_count(const FreqTable *table, const Token *tokens,
                               const Token *probe) {
    unsigned long long hash = token_hash(probe);
    size_t slot = (size_t)(hash & (table->capacity - 1));
    while (table->entries[slot].count != 0) {
        if (table->entries[slot].hash == hash &&
            token_equal(&tokens[table->entries[slot].token_index], probe)) {
            return table->entries[slot].count;
        }
        slot = (slot + 1) & (table->capacity - 1);
    }
    return 0;
}

static int token_equal(const Token *a, const Token *b) {
    if (a->len != b->len) {
        return 0;
    }
    for (size_t i = 0; i < a->len; i++) {
        char ca = a->ptr[i];
        char cb = b->ptr[i];
        if (ca >= 'A' && ca <= 'Z') {
            ca = (char)(ca - 'A' + 'a');
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (char)(cb - 'A' + 'a');
        }
        if (ca != cb) {
            return 0;
        }
    }
    return 1;
}

/* Case-insensitive FNV-1a over the token bytes. */
static unsigned long long token_hash(const Token *token) {
    unsigned long long hash = 1469598103934665603ULL;
    for (size_t i = 0; i < token->len; i++) {
        unsigned char byte = (unsigned char)token->ptr[i];
        if (byte >= 'A' && byte <= 'Z') {
            byte = (unsigned char)(byte - 'A' + 'a');
        }
        hash ^= byte;
        hash *= 1099511628211ULL;
    }
    return hash;
}

/*
 * Masks for the bit-parallel LCS, built once per pattern. The old inner loop
 * rebuilt the mask for every text token by comparing against all pattern
 * tokens, which made the sliding window O(text x pattern) even though the
 * bit-parallel recurrence is O(text).
 */
#define HOLO_LCS_MAX_WORDS 32 /* patterns up to 2048 tokens use Hyyrö */

typedef struct LcsMasks {
    uint64_t *masks;   /* capacity * words, one bit per pattern position */
    size_t *first_pos; /* pattern position that created the slot */
    unsigned long long *hashes;
    unsigned char *used;
    size_t capacity;
    size_t words;
    size_t pattern_len;
} LcsMasks;

static void lcs_masks_free(LcsMasks *table) {
    free(table->masks);
    free(table->first_pos);
    free(table->hashes);
    free(table->used);
    memset(table, 0, sizeof(*table));
}

static int lcs_masks_build(LcsMasks *table, const Token *pattern,
                           size_t pattern_len) {
    memset(table, 0, sizeof(*table));
    table->words = (pattern_len + 63) / 64;
    if (table->words == 0) {
        return 0;
    }
    size_t capacity = 16;
    while (capacity < pattern_len * 2) {
        capacity *= 2;
    }
    table->capacity = capacity;
    table->pattern_len = pattern_len;
    table->masks = (uint64_t *)calloc(capacity * table->words, sizeof(uint64_t));
    table->first_pos = (size_t *)calloc(capacity, sizeof(size_t));
    table->hashes = (unsigned long long *)calloc(capacity, sizeof(unsigned long long));
    table->used = (unsigned char *)calloc(capacity, 1);
    if (table->masks == NULL || table->first_pos == NULL ||
        table->hashes == NULL || table->used == NULL) {
        lcs_masks_free(table);
        return -1;
    }
    for (size_t p = 0; p < pattern_len; p++) {
        unsigned long long hash = token_hash(&pattern[p]);
        size_t slot = (size_t)(hash & (capacity - 1));
        while (table->used[slot] && table->hashes[slot] != hash) {
            slot = (slot + 1) & (capacity - 1);
        }
        if (!table->used[slot]) {
            table->used[slot] = 1;
            table->hashes[slot] = hash;
            table->first_pos[slot] = p;
        }
        table->masks[slot * table->words + p / 64] |= 1ULL << (p % 64);
    }
    return 0;
}

static const uint64_t *lcs_mask_lookup(const LcsMasks *table,
                                       const Token *pattern,
                                       const Token *token) {
    unsigned long long hash = token_hash(token);
    size_t slot = (size_t)(hash & (table->capacity - 1));
    while (table->used[slot]) {
        if (table->hashes[slot] == hash &&
            token_equal(&pattern[table->first_pos[slot]], token)) {
            return table->masks + slot * table->words;
        }
        slot = (slot + 1) & (table->capacity - 1);
    }
    return NULL;
}

/* One Hyyrö step: V = (V + (V & M)) | (V - (V & M)), with carry and borrow
 * propagated across the words (V is an m-bit big integer). */
static void lcs_step(uint64_t *v, const uint64_t *match, size_t words,
                     uint64_t *u, uint64_t *sum, uint64_t *diff) {
    for (size_t i = 0; i < words; i++) {
        u[i] = v[i] & match[i];
    }
    uint64_t carry = 0;
    for (size_t i = 0; i < words; i++) {
        uint64_t total = v[i] + u[i];
        uint64_t next = total + carry;
        carry = (total < v[i] ? 1ULL : 0ULL) | (next < total ? 1ULL : 0ULL);
        sum[i] = next;
    }
    uint64_t borrow = 0;
    for (size_t i = 0; i < words; i++) {
        uint64_t total = v[i] - u[i];
        uint64_t next = total - borrow;
        borrow = (v[i] < u[i] ? 1ULL : 0ULL) | (total < borrow ? 1ULL : 0ULL);
        diff[i] = next;
    }
    for (size_t i = 0; i < words; i++) {
        v[i] = sum[i] | diff[i];
    }
}

static void lcs_v_init(uint64_t *v, size_t pattern_len, size_t words) {
    for (size_t i = 0; i < words; i++) {
        v[i] = ~0ULL;
    }
    size_t tail = pattern_len % 64;
    if (tail != 0) {
        v[words - 1] &= (1ULL << tail) - 1;
    }
}

static size_t lcs_v_zeros(const uint64_t *v, size_t pattern_len, size_t words) {
    size_t zeros = 0;
    for (size_t i = 0; i < words; i++) {
        uint64_t word = v[i];
        size_t bits = 64;
        if (i + 1 == words && pattern_len % 64 != 0) {
            bits = pattern_len % 64;
            word &= (1ULL << bits) - 1;
        }
        zeros += bits - (size_t)__builtin_popcountll(word);
    }
    return zeros;
}

/* Hyyrö LCS for patterns up to HOLO_LCS_MAX_WORDS * 64 tokens. */
static size_t lcs_hyyro(const Token *pattern, size_t pattern_len,
                        const Token *text, size_t text_len) {
    if (pattern_len == 0 || text_len == 0) {
        return 0;
    }
    LcsMasks table;
    if (lcs_masks_build(&table, pattern, pattern_len) != 0) {
        return 0;
    }
    size_t words = table.words;
    uint64_t *v = (uint64_t *)malloc(words * sizeof(uint64_t));
    uint64_t *u = (uint64_t *)malloc(words * sizeof(uint64_t));
    uint64_t *sum = (uint64_t *)malloc(words * sizeof(uint64_t));
    uint64_t *diff = (uint64_t *)malloc(words * sizeof(uint64_t));
    size_t result = 0;
    if (v != NULL && u != NULL && sum != NULL && diff != NULL) {
        lcs_v_init(v, pattern_len, words);
        for (size_t t = 0; t < text_len; t++) {
            const uint64_t *match = lcs_mask_lookup(&table, pattern, &text[t]);
            if (match != NULL) {
                lcs_step(v, match, words, u, sum, diff);
            }
        }
        result = lcs_v_zeros(v, pattern_len, words);
    }
    free(v);
    free(u);
    free(sum);
    free(diff);
    lcs_masks_free(&table);
    return result;
}

/* Exact DP, used for patterns beyond the Hyyrö limit and as the reference in
 * the random differential test. */
static size_t lcs_dp(const Token *a, size_t a_len, const Token *b, size_t b_len) {
    if (a_len == 0 || b_len == 0) {
        return 0;
    }
    size_t *row = (size_t *)malloc((b_len + 1) * sizeof(size_t));
    if (row == NULL) {
        return 0;
    }
    memset(row, 0, (b_len + 1) * sizeof(size_t));
    for (size_t i = 1; i <= a_len; i++) {
        size_t diagonal = 0;
        for (size_t j = 1; j <= b_len; j++) {
            size_t previous = row[j];
            if (token_equal(&a[i - 1], &b[j - 1])) {
                row[j] = diagonal + 1;
            } else if (row[j - 1] > row[j]) {
                row[j] = row[j - 1];
            }
            diagonal = previous;
        }
    }
    size_t result = row[b_len];
    free(row);
    return result;
}

static size_t lcs_length(const Token *a, size_t a_len, const Token *b, size_t b_len) {
    if (a_len == 0 || b_len == 0) {
        return 0;
    }
    /* Run the bit-parallel recurrence over the longer side. */
    if ((a_len + 63) / 64 <= HOLO_LCS_MAX_WORDS) {
        return lcs_hyyro(a, a_len, b, b_len);
    }
    if ((b_len + 63) / 64 <= HOLO_LCS_MAX_WORDS) {
        return lcs_hyyro(b, b_len, a, a_len);
    }
    return lcs_dp(a, a_len, b, b_len);
}

static unsigned ratio_bp(size_t lcs, size_t a_len, size_t b_len) {
    size_t total = a_len + b_len;
    if (total == 0) {
        return 10000;
    }
    unsigned long long value = (unsigned long long)lcs * 20000ULL / total;
    return value > 10000 ? 10000 : (unsigned)value;
}


unsigned holo_pair_score(const char *left, const char *right) {
    return holo_align_ratio(left, right);
}

unsigned holo_align_ratio(const char *left, const char *right) {
    if (left == NULL || right == NULL) {
        return 0;
    }
    TokenVec a = {0};
    TokenVec b = {0};
    if (tokenize_all(left, &a) != 0 || tokenize_all(right, &b) != 0) {
        token_vec_free(&a);
        token_vec_free(&b);
        return 0;
    }
    unsigned ratio =
        ratio_bp(lcs_length(a.items, a.count, b.items, b.count), a.count, b.count);
    token_vec_free(&a);
    token_vec_free(&b);
    return ratio;
}

/* How far from the anchor's expected offset a candidate start may sit. */
#define HOLO_ALIGN_SLACK 1

int holo_align(const char *haystack, const char *needle, unsigned min_ratio,
               HoloAlignResult *out) {
    if (haystack == NULL || needle == NULL || out == NULL) {
        return -1;
    }
    out->start = 0;
    out->end = 0;
    out->ratio = 0;
    out->status = HOLO_ALIGN_UNGROUNDED;

    size_t needle_len = strlen(needle);
    if (needle_len == 0) {
        return 0;
    }
    const char *exact = strstr(haystack, needle);
    if (exact != NULL) {
        out->start = (size_t)(exact - haystack);
        out->end = out->start + needle_len;
        out->ratio = 10000;
        out->status = HOLO_ALIGN_EXACT;
        return 0;
    }

    TokenVec pattern_vec = {0};
    TokenVec text_vec = {0};
    if (tokenize_all(needle, &pattern_vec) != 0 ||
        tokenize_all(haystack, &text_vec) != 0) {
        token_vec_free(&pattern_vec);
        token_vec_free(&text_vec);
        return -1;
    }
    Token *pattern = pattern_vec.items;
    size_t pattern_len = pattern_vec.count;
    Token *text = text_vec.items;
    size_t text_len = text_vec.count;
    if (pattern_len == 0 || text_len == 0) {
        token_vec_free(&pattern_vec);
        token_vec_free(&text_vec);
        return 0;
    }

    /* Anchor on the pattern token that is rarest in the page: a common first
     * token (a stopword) used to drive one full scan per occurrence. */
    FreqTable freq;
    size_t anchor_pos = 0;
    size_t anchor_count = 0;
    if (freq_table_build(&freq, text, text_len) != 0) {
        token_vec_free(&pattern_vec);
        token_vec_free(&text_vec);
        return -1;
    }
    for (size_t p = 0; p < pattern_len; p++) {
        size_t count = freq_table_count(&freq, text, &pattern[p]);
        if (count != 0 && (anchor_count == 0 || count < anchor_count)) {
            anchor_count = count;
            anchor_pos = p;
        }
    }
    freq_table_free(&freq);
    if (anchor_count == 0) {
        token_vec_free(&pattern_vec);
        token_vec_free(&text_vec);
        return 0;
    }

    size_t low = pattern_len * 8 / 10;
    size_t high = pattern_len * 12 / 10;
    if (low == 0) {
        low = 1;
    }
    unsigned best_ratio = 0;
    size_t best_start = 0;
    size_t best_end = 0;
    size_t recent[2 * HOLO_ALIGN_SLACK + 2];
    size_t recent_count = 0;

    if ((pattern_len + 63) / 64 <= HOLO_LCS_MAX_WORDS) {
        LcsMasks table;
        if (lcs_masks_build(&table, pattern, pattern_len) != 0) {
            token_vec_free(&pattern_vec);
            token_vec_free(&text_vec);
            return -1;
        }
        size_t words = table.words;
        uint64_t *v = (uint64_t *)malloc(words * sizeof(uint64_t));
        uint64_t *u = (uint64_t *)malloc(words * sizeof(uint64_t));
        uint64_t *sum = (uint64_t *)malloc(words * sizeof(uint64_t));
        uint64_t *diff = (uint64_t *)malloc(words * sizeof(uint64_t));
        if (v == NULL || u == NULL || sum == NULL || diff == NULL) {
            free(v);
            free(u);
            free(sum);
            free(diff);
            lcs_masks_free(&table);
            token_vec_free(&pattern_vec);
            token_vec_free(&text_vec);
            return -1;
        }
        for (size_t a = 0; a < text_len && best_ratio != 10000; a++) {
            if (!token_equal(&text[a], &pattern[anchor_pos])) {
                continue;
            }
            for (int delta = -HOLO_ALIGN_SLACK; delta <= HOLO_ALIGN_SLACK; delta++) {
                long base = (long)a - (long)anchor_pos + delta;
                if (base < 0 || (size_t)base >= text_len) {
                    continue;
                }
                size_t candidate = (size_t)base;
                int seen = 0;
                for (size_t r = 0; r < recent_count; r++) {
                    if (recent[r] == candidate) {
                        seen = 1;
                        break;
                    }
                }
                if (seen || !token_equal(&text[candidate], &pattern[0])) {
                    continue;
                }
                if (recent_count == sizeof(recent) / sizeof(recent[0])) {
                    memmove(recent, recent + 1,
                            (recent_count - 1) * sizeof(size_t));
                    recent_count--;
                }
                recent[recent_count++] = candidate;

                lcs_v_init(v, pattern_len, words);
                size_t available = text_len - candidate;
                size_t limit = high < available ? high : available;
                for (size_t step = 1; step <= limit; step++) {
                    const uint64_t *match = lcs_mask_lookup(
                        &table, pattern, &text[candidate + step - 1]);
                    if (match != NULL) {
                        lcs_step(v, match, words, u, sum, diff);
                    }
                    if (step < low) {
                        continue;
                    }
                    unsigned ratio = ratio_bp(lcs_v_zeros(v, pattern_len, words),
                                              pattern_len, step);
                    if (ratio > best_ratio) {
                        best_ratio = ratio;
                        best_start = candidate;
                        best_end = step;
                    }
                    if (ratio == 10000) {
                        break;
                    }
                }
                if (best_ratio == 10000) {
                    break;
                }
            }
        }
        free(v);
        free(u);
        free(sum);
        free(diff);
        lcs_masks_free(&table);
    } else {
        for (size_t a = 0; a < text_len && best_ratio != 10000; a++) {
            if (!token_equal(&text[a], &pattern[anchor_pos])) {
                continue;
            }
            for (int delta = -HOLO_ALIGN_SLACK; delta <= HOLO_ALIGN_SLACK; delta++) {
                long base = (long)a - (long)anchor_pos + delta;
                if (base < 0 || (size_t)base >= text_len) {
                    continue;
                }
                size_t candidate = (size_t)base;
                int seen = 0;
                for (size_t r = 0; r < recent_count; r++) {
                    if (recent[r] == candidate) {
                        seen = 1;
                        break;
                    }
                }
                if (seen || !token_equal(&text[candidate], &pattern[0])) {
                    continue;
                }
                if (recent_count == sizeof(recent) / sizeof(recent[0])) {
                    memmove(recent, recent + 1,
                            (recent_count - 1) * sizeof(size_t));
                    recent_count--;
                }
                recent[recent_count++] = candidate;
                for (size_t window = low; window <= high; window++) {
                    size_t available = text_len - candidate;
                    size_t take = window < available ? window : available;
                    if (take == 0) {
                        continue;
                    }
                    size_t lcs = lcs_length(pattern, pattern_len, &text[candidate], take);
                    unsigned ratio = ratio_bp(lcs, pattern_len, take);
                    if (ratio > best_ratio) {
                        best_ratio = ratio;
                        best_start = candidate;
                        best_end = take;
                    }
                    if (ratio == 10000) {
                        break;
                    }
                }
                if (best_ratio == 10000) {
                    break;
                }
            }
        }
    }
    if (best_ratio > 0) {
        out->start = text[best_start].offset;
        size_t last = best_start + best_end - 1;
        out->end = text[last].offset + text[last].len;
        out->ratio = best_ratio;
        out->status = best_ratio >= min_ratio ? HOLO_ALIGN_FUZZY : HOLO_ALIGN_UNGROUNDED;
    }
    token_vec_free(&pattern_vec);
    token_vec_free(&text_vec);
    return 0;
}
