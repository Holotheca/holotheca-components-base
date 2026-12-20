/* SPDX-License-Identifier: Apache-2.0 */
/* holo-store query/search glue and (until their cards) the remaining modules.
 * Public C ABI is include/holo/store.h; internal shared declarations are in
 * store_internal.h. */
#include "store_internal.h"

static size_t holo_store_match_phrase_inner(const HoloStore *store,
                                            const char *query, size_t gap,
                                            size_t *out, size_t *offsets,
                                            double *scores, size_t cap);




/* Loads index/props.jsonl when present. A malformed or stale index is ignored
 * (the store still works by scanning; the index is derived state, never
 * truth). Staleness is decided against the digest of the bytes this store
 * parsed, so an equal-length edit cannot slip past (M1 C1). */
/* --- text index ------------------------------------------------------- */


/* WP05: the hsi_tokenizer now lives in one place (index_codec.c) and is shared
 * by the legacy path, the new builder and the new query engine. The wrappers
 * keep the old call sites unchanged and preserve the exact legacy semantics
 * (CJK code points one token each, ASCII words lowercased/truncated at 15
 * bytes, punctuation separates). See holo_index_tokenize_all(). */


/* ---- loading ----------------------------------------------------------- */


/* ---- querying ---------------------------------------------------------- */


/* Property the text index was (or would be) built over. With a new index the
 * scan fallback reads the field that index is bound to. */

static size_t scan_match(const HoloStore *store, const char *query, size_t *out,
                         size_t *offsets, size_t cap) {
    char tokens[HOLO_MAX_QUERY_TOKENS][HOLO_TOKEN_MAX];
    size_t token_offsets[HOLO_MAX_QUERY_TOKENS];
    size_t token_count =
        hsi_tokenize(query, tokens, token_offsets, HOLO_MAX_QUERY_TOKENS);
    if (token_count == 0) {
        return 0;
    }
    const char *key = hsi_text_property(store);
    size_t matches = 0;
    for (size_t n = 0; n < store->node_count; n++) {
        const char *text = holo_store_prop_string(store, n, key);
        if (text == NULL) {
            continue;
        }
        TokenBuf found = {0};
        if (hsi_tokenize_all(text, &found) != 0) {
            hsi_token_buf_free(&found);
            return matches; /* out of memory: stop, do not invent a miss */
        }
        int all = 1;
        size_t first_offset = 0;
        int have_offset = 0;
        for (size_t t = 0; t < token_count && all; t++) {
            int present = 0;
            for (size_t k = 0; k < found.count; k++) {
                if (strcmp(found.tokens[k], tokens[t]) != 0) {
                    continue;
                }
                if (!have_offset) {
                    first_offset = found.offsets[k];
                    have_offset = 1;
                }
                present = 1;
            }
            if (!present) {
                all = 0;
            }
        }
        hsi_token_buf_free(&found);
        if (!all) {
            continue;
        }
        if (out != NULL && matches < cap) {
            out[matches] = n;
            if (offsets != NULL) {
                offsets[matches] = first_offset;
            }
        }
        matches++;
    }
    return matches;
}

/* Scan variant that distinguishes "complete" from "ran out of memory". */
static int scan_match_status(const HoloStore *store, const char *query,
                             size_t *out, size_t *offsets, size_t cap,
                             size_t *count, int *failed) {
    char tokens[HOLO_MAX_QUERY_TOKENS][HOLO_TOKEN_MAX];
    size_t token_offsets[HOLO_MAX_QUERY_TOKENS];
    size_t token_count =
        hsi_tokenize(query, tokens, token_offsets, HOLO_MAX_QUERY_TOKENS);
    *failed = 0;
    if (token_count == 0) {
        *count = 0;
        return 0;
    }
    const char *key = hsi_text_property(store);
    size_t matches = 0;
    for (size_t n = 0; n < store->node_count; n++) {
        const char *text = holo_store_prop_string(store, n, key);
        if (text == NULL) {
            continue;
        }
        TokenBuf found = {0};
        if (hsi_tokenize_all(text, &found) != 0) {
            hsi_token_buf_free(&found);
            *failed = 1;
            return -1;
        }
        int all = 1;
        size_t first_offset = 0;
        int have_offset = 0;
        for (size_t t = 0; t < token_count && all; t++) {
            int present = 0;
            for (size_t k = 0; k < found.count; k++) {
                if (strcmp(found.tokens[k], tokens[t]) != 0) {
                    continue;
                }
                if (!have_offset) {
                    first_offset = found.offsets[k];
                    have_offset = 1;
                }
                present = 1;
            }
            if (!present) {
                all = 0;
            }
        }
        hsi_token_buf_free(&found);
        if (!all) {
            continue;
        }
        if (out != NULL && matches < cap) {
            out[matches] = n;
            if (offsets != NULL) {
                offsets[matches] = first_offset;
            }
        }
        matches++;
    }
    *count = matches;
    return 0;
}

/* ---- WP05 backend selection and query dispatch -------------------------- */

/* Legacy/absent-index MATCH attempt (the pre-WP05 logic, unchanged). */

size_t holo_store_match_ex(const HoloStore *store, const char *query,
                           size_t *out, size_t *offsets, size_t cap,
                           HoloQueryStatus *status) {
    if (status != NULL) {
        *status = HOLO_QUERY_OK;
    }
    if (store == NULL || query == NULL) {
        return 0;
    }
    HoloStore *mutable_store = (HoloStore *)store;
    mutable_store->last_query_reason[0] = '\0';
    char why[640];
    why[0] = '\0';
    /* 1) new index when selected and valid */
    if (hsi_backend_allows_v1(store) && hsi_v1_valid(store)) {
        HoloIndexQueryStatus qst = HOLO_INDEX_QUERY_OK;
        char qr[320];
        size_t count = 0;
        qr[0] = '\0';
        size_t c = holo_index_query(store->index_v1, query, HOLO_INDEX_MODE_MATCH,
                                    0, out, offsets, NULL, cap, &qst, qr,
                                    sizeof(qr));
        if (qst == HOLO_INDEX_QUERY_OK) {
            hsi_record_query(mutable_store, HOLO_QUERY_OK, "");
            return c;
        }
        if (qst == HOLO_INDEX_QUERY_CORRUPT) {
            mutable_store->index_v1_state = HOLO_INDEX_CORRUPT;
            snprintf(mutable_store->index_v1_reason,
                     sizeof(mutable_store->index_v1_reason), "%s",
                     qr[0] != '\0' ? qr : "posting read failed");
            snprintf(why, sizeof(why), "new index read failed (%s)",
                     qr[0] != '\0' ? qr : "corrupt");
        } else {
            snprintf(why, sizeof(why), "new index query could not complete (%s)",
                     qr[0] != '\0' ? qr : "out of memory");
        }
        (void)count;
    } else if (hsi_backend_allows_v1(store) &&
               store->index_v1_state != HOLO_INDEX_NO_INDEX &&
               store->index_v1_state != HOLO_INDEX_OK) {
        snprintf(why, sizeof(why), "new index unusable (%s): %s",
                 holo_index_status_name(store->index_v1_state),
                 store->index_v1_reason);
    }
    /* 2) legacy index when selected and valid */
    if (hsi_backend_allows_legacy(store)) {
        size_t count = 0;
        int before_damaged = store->index_damaged;
        if (hsi_legacy_match_attempt(store, query, out, offsets, cap, &count) == 0) {
            hsi_record_query(mutable_store, HOLO_QUERY_OK, why);
            return count;
        }
        if (store->index_damaged || before_damaged) {
            char more[640];
            snprintf(more, sizeof(more), "%slegacy index read failed; ",
                     why[0] != '\0' ? "; " : "");
            snprintf(why, sizeof(why), "%s%sanswered by scanning",
                     why[0] != '\0' ? why : "", more);
        }
    } else if (why[0] == '\0') {
        snprintf(why, sizeof(why), "%s",
                 store->text_backend == HOLO_TEXT_BACKEND_SCAN
                     ? "scan backend requested; answered by scanning"
                     : "no usable index; answered by scanning");
    }
    /* 3) direct scan (complete, but reported as degraded) */
    {
        size_t count = 0;
        int failed = 0;
        if (scan_match_status(store, query, out, offsets, cap, &count, &failed) == 0 &&
            !failed) {
            if (why[0] == '\0') {
                snprintf(why, sizeof(why), "no usable index; answered by scanning");
            } else if (strstr(why, "answered by scanning") == NULL) {
                size_t used = strlen(why);
                snprintf(why + used, sizeof(why) - used, "; answered by scanning");
            }
            if (status != NULL) {
                *status = HOLO_QUERY_DEGRADED;
            }
            hsi_record_query(mutable_store, HOLO_QUERY_DEGRADED, why);
            return count;
        }
    }
    if (status != NULL) {
        *status = HOLO_QUERY_FAILED;
    }
    hsi_record_query(mutable_store, HOLO_QUERY_FAILED,
                 "query could not complete (out of memory); the count is not a result");
    return 0;
}

size_t holo_store_match(const HoloStore *store, const char *query, size_t *out,
                        size_t *offsets, size_t cap) {
    return holo_store_match_ex(store, query, out, offsets, cap, NULL);
}

/* ---- phrase / near / scored matching ------------------------------------ */
/*
 * Positions are recorded per posting (the k-th token of a document), which is
 * what makes PHRASE and NEAR checkable without re-reading the text. Plain
 * MATCH keeps the doc-at-a-time path so a stopword query does not materialize
 * millions of positions.
 */

/* All positions of `token` found by walking the documents: the fallback used
 * when no trustworthy index exists. Order is (doc, pos) like the index path. */
static int collect_positions_scan(const HoloStore *store, const char *token,
                                  DocHit **out, size_t *out_count, char *error,
                                  size_t error_len) {
    HoloStore *mutable_store = (HoloStore *)store;
    const char *key = hsi_text_property(store);
    size_t capacity = 256;
    size_t count = 0;
    DocHit *hits = (DocHit *)malloc(capacity * sizeof(DocHit));
    if (hits == NULL) {
        snprintf(error, error_len, "out of memory");
        mutable_store->query_oom = 1;
        return -1;
    }
    for (size_t n = 0; n < store->node_count; n++) {
        const char *text = holo_store_prop_string(store, n, key);
        if (text == NULL) {
            continue;
        }
        TokenBuf found = {0};
        if (hsi_tokenize_all(text, &found) != 0) {
            hsi_token_buf_free(&found);
            free(hits);
            mutable_store->query_oom = 1;
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        for (size_t k = 0; k < found.count; k++) {
            if (strcmp(found.tokens[k], token) != 0) {
                continue;
            }
            if (count == capacity) {
                size_t next = capacity * 2;
                DocHit *grown = (DocHit *)realloc(hits, next * sizeof(DocHit));
                if (grown == NULL) {
                    hsi_token_buf_free(&found);
                    free(hits);
                    mutable_store->query_oom = 1;
                    snprintf(error, error_len, "out of memory");
                    return -1;
                }
                hits = grown;
                capacity = next;
            }
            hits[count].node = n;
            hits[count].pos = k;
            hits[count].offset = found.offsets[k];
            count++;
        }
        hsi_token_buf_free(&found);
    }
    *out = hits;
    *out_count = count;
    return 0;
}

/* All positions of `token`, ascending by (doc, pos): segments cover disjoint
 * doc ranges, so concatenation keeps that order. Falls back to a scan when the
 * index cannot be trusted, so PHRASE/NEAR never answer from stale postings. */
static int collect_positions(const HoloStore *store, const char *token,
                             DocHit **out, size_t *out_count, char *error,
                             size_t error_len) {
    HoloStore *mutable_store = (HoloStore *)store;
    /* The legacy index answers PHRASE/NEAR only when the selected backend
     * allows it; a forced scan or a forced new index never silently reads the
     * legacy postings. */
    if (!hsi_backend_allows_legacy(store) || store->text_state != HOLO_TEXT_INDEX_VALID ||
        store->index_damaged) {
        return collect_positions_scan(store, token, out, out_count, error,
                                      error_len);
    }
    uint8_t key[HOLO_TOKEN_FIELD];
    hsi_encode_token(key, token);
    size_t capacity = 1024;
    size_t count = 0;
    DocHit *all = (DocHit *)malloc(capacity * sizeof(DocHit));
    if (all == NULL) {
        snprintf(error, error_len, "out of memory");
        mutable_store->query_oom = 1;
        return -1;
    }
    for (size_t s = 0; s < store->segment_count; s++) {
        DocHit *hits = NULL;
        size_t hit_count = 0;
        if (!hsi_segment_trusted(store, s)) {
            free(all);
            snprintf(error, error_len,
                     "text index segment %lu is not trustworthy",
                     (unsigned long)s);
            mutable_store->index_damaged = 1;
            return collect_positions_scan(store, token, out, out_count, error,
                                          error_len);
        }
        if (hsi_segment_token_positions(&store->segments[s], key, &hits, &hit_count,
                                    error, error_len) != 0) {
            free(all);
            free(hits);
            mutable_store->index_damaged = 1;
            return collect_positions_scan(store, token, out, out_count, error,
                                          error_len);
        }
        if (count + hit_count > capacity) {
            size_t next = capacity;
            while (next < count + hit_count) {
                next *= 2;
            }
            DocHit *grown = (DocHit *)realloc(all, next * sizeof(DocHit));
            if (grown == NULL) {
                free(all);
                free(hits);
                snprintf(error, error_len, "out of memory");
                return -1;
            }
            all = grown;
            capacity = next;
        }
        memcpy(all + count, hits, hit_count * sizeof(DocHit));
        count += hit_count;
        free(hits);
    }
    *out = all;
    *out_count = count;
    return 0;
}

static double token_idf(size_t total_docs, size_t docs_with_token) {
    if (docs_with_token == 0) {
        return 0.0;
    }
    return log(1.0 + (double)total_docs / (double)docs_with_token);
}

typedef struct TokenPositions {
    DocHit *hits;
    size_t count;
    double idf;
} TokenPositions;

/* Does this doc contain the query as a phrase (gap == 0: consecutive, in
 * order) or within a window of `gap` positions (any order)? */
static int doc_matches_window(const TokenPositions *lists, size_t token_count,
                              size_t start, size_t gap, size_t *out_offset,
                              double *out_score) {
    /* `start` points at the first hit of token 0 for this doc. Find the doc. */
    size_t node = lists[0].hits[start].node;
    double score = 0.0;
    /* Locate each later token's slice for this doc. */
    size_t slice_start[HOLO_MAX_QUERY_TOKENS];
    size_t slice_end[HOLO_MAX_QUERY_TOKENS];
    slice_start[0] = start;
    slice_end[0] = start;
    while (slice_end[0] < lists[0].count && lists[0].hits[slice_end[0]].node == node) {
        slice_end[0]++;
    }
    for (size_t t = 1; t < token_count; t++) {
        const DocHit *hits = lists[t].hits;
        size_t low = 0;
        size_t high = lists[t].count;
        while (low < high) {
            size_t mid = low + (high - low) / 2;
            if (hits[mid].node < node) {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        if (low >= lists[t].count || hits[low].node != node) {
            return 0;
        }
        slice_start[t] = low;
        slice_end[t] = low;
        while (slice_end[t] < lists[t].count && hits[slice_end[t]].node == node) {
            slice_end[t]++;
        }
    }
    int matched = 0;
    size_t best_offset = 0;
    if (token_count == 1) {
        matched = 1;
        best_offset = lists[0].hits[start].offset;
    } else if (gap == 0) {
        /* Phrase: token i must sit at position p + i. */
        for (size_t s = slice_start[0]; s < slice_end[0] && !matched; s++) {
            size_t base = lists[0].hits[s].pos;
            int all_there = 1;
            for (size_t t = 1; t < token_count; t++) {
                size_t wanted = base + t;
                int found = 0;
                size_t a = slice_start[t];
                size_t b = slice_end[t];
                while (a < b) {
                    size_t mid = a + (b - a) / 2;
                    if (lists[t].hits[mid].pos < wanted) {
                        a = mid + 1;
                    } else {
                        b = mid;
                    }
                }
                if (a < slice_end[t] && lists[t].hits[a].pos == wanted) {
                    found = 1;
                }
                if (!found) {
                    all_there = 0;
                    break;
                }
            }
            if (all_there) {
                matched = 1;
                best_offset = lists[0].hits[s].offset;
            }
        }
    } else {
        /* NEAR: some window of `gap` positions holds every token. */
        for (size_t s = slice_start[0]; s < slice_end[0] && !matched; s++) {
            size_t low_pos = lists[0].hits[s].pos;
            size_t window_low = low_pos;
            size_t window_high = low_pos;
            int ok = 1;
            for (size_t t = 1; t < token_count; t++) {
                size_t a = slice_start[t];
                size_t b = slice_end[t];
                while (a < b) {
                    size_t mid = a + (b - a) / 2;
                    if (lists[t].hits[mid].pos < window_low) {
                        a = mid + 1;
                    } else {
                        b = mid;
                    }
                }
                if (a >= slice_end[t]) {
                    ok = 0;
                    break;
                }
                size_t pos = lists[t].hits[a].pos;
                if (pos < window_low) {
                    window_low = pos;
                }
                if (pos > window_high) {
                    window_high = pos;
                }
                if (window_high - window_low + 1 > gap) {
                    ok = 0;
                    break;
                }
            }
            if (ok) {
                matched = 1;
                best_offset = lists[0].hits[s].offset;
            }
        }
    }
    if (!matched) {
        return 0;
    }
    for (size_t t = 0; t < token_count; t++) {
        score += (double)(slice_end[t] - slice_start[t]) * lists[t].idf;
    }
    *out_offset = best_offset;
    *out_score = score;
    return 1;
}

size_t holo_store_match_phrase_ex(const HoloStore *store, const char *query,
                                  size_t gap, size_t *out, size_t *offsets,
                                  double *scores, size_t cap,
                                  HoloQueryStatus *status) {
    if (status != NULL) {
        *status = HOLO_QUERY_OK;
    }
    if (store == NULL || query == NULL) {
        return 0;
    }
    HoloStore *mutable_store = (HoloStore *)store;
    mutable_store->last_query_reason[0] = '\0';
    char why[640];
    why[0] = '\0';
    /* 1) new index when selected and valid */
    if (hsi_backend_allows_v1(store) && hsi_v1_valid(store)) {
        HoloIndexQueryStatus qst = HOLO_INDEX_QUERY_OK;
        char qr[320];
        qr[0] = '\0';
        size_t count = holo_index_query(
            store->index_v1, query,
            gap == 0 ? HOLO_INDEX_MODE_PHRASE : HOLO_INDEX_MODE_NEAR, gap, out,
            offsets, scores, cap, &qst, qr, sizeof(qr));
        if (qst == HOLO_INDEX_QUERY_OK) {
            hsi_record_query(mutable_store, HOLO_QUERY_OK, "");
            return count;
        }
        if (qst == HOLO_INDEX_QUERY_CORRUPT) {
            mutable_store->index_v1_state = HOLO_INDEX_CORRUPT;
            snprintf(mutable_store->index_v1_reason,
                     sizeof(mutable_store->index_v1_reason), "%s",
                     qr[0] != '\0' ? qr : "posting read failed");
            snprintf(why, sizeof(why), "new index read failed (%s)",
                     qr[0] != '\0' ? qr : "corrupt");
        } else {
            snprintf(why, sizeof(why), "new index query could not complete (%s)",
                     qr[0] != '\0' ? qr : "out of memory");
        }
    } else if (hsi_backend_allows_v1(store) &&
               store->index_v1_state != HOLO_INDEX_NO_INDEX &&
               store->index_v1_state != HOLO_INDEX_OK) {
        snprintf(why, sizeof(why), "new index unusable (%s): %s",
                 holo_index_status_name(store->index_v1_state),
                 store->index_v1_reason);
    }
    /* 2) legacy index and/or direct scan (the pre-WP05 logic) */
    int damaged_before = mutable_store->index_damaged;
    int legacy_avail = hsi_backend_allows_legacy(store) &&
                       store->text_state == HOLO_TEXT_INDEX_VALID &&
                       !mutable_store->index_damaged;
    mutable_store->query_oom = 0;
    size_t produced = holo_store_match_phrase_inner(store, query, gap, out,
                                                    offsets, scores, cap);
    /* Legacy postings are authoritative for lexical lookup, but some token
     * streams (notably continuous CJK text) have no usable phrase positions:
     * the legacy path returns zero even though the documents contain the
     * ordered phrase.  In AUTO mode an empty legacy phrase answer is never
     * accepted as final; re-run the phrase window over scanned positions and
     * report degradation instead of returning a silent false empty. */
    int phrase_scan_fallback = 0;
    if (produced == 0 && !mutable_store->query_oom &&
        store->text_backend == HOLO_TEXT_BACKEND_AUTO && legacy_avail) {
        mutable_store->text_backend = HOLO_TEXT_BACKEND_SCAN;
        produced = holo_store_match_phrase_inner(store, query, gap, out,
                                                 offsets, scores, cap);
        mutable_store->text_backend = HOLO_TEXT_BACKEND_AUTO;
        phrase_scan_fallback = 1;
        if (why[0] == '\0') {
            snprintf(why, sizeof(why),
                     "legacy phrase positions were not conclusive; answered by scanning");
        }
    }
    if (mutable_store->query_oom) {
        if (status != NULL) {
            *status = HOLO_QUERY_FAILED;
        }
        hsi_record_query(mutable_store, HOLO_QUERY_FAILED,
                     "query could not complete (out of memory); the count is not a result");
        return produced;
    }
    {
        int forced_scan = store->text_backend == HOLO_TEXT_BACKEND_SCAN;
        int forced_v1 = store->text_backend == HOLO_TEXT_BACKEND_V1;
        int degraded = forced_scan || forced_v1 || !legacy_avail || phrase_scan_fallback ||
                       damaged_before || mutable_store->index_damaged;
        if (degraded) {
            if (why[0] == '\0') {
                if (forced_scan) {
                    snprintf(why, sizeof(why),
                             "scan backend requested; answered by scanning");
                } else if (forced_v1) {
                    snprintf(why, sizeof(why),
                             "new index unavailable; answered by scanning");
                } else if (store->text_backend == HOLO_TEXT_BACKEND_LEGACY) {
                    snprintf(why, sizeof(why),
                             "legacy index unavailable; answered by scanning");
                } else {
                    snprintf(why, sizeof(why),
                             "no usable index; answered by scanning");
                }
            } else if (mutable_store->index_damaged || damaged_before) {
                size_t used = strlen(why);
                snprintf(why + used, sizeof(why) - used,
                         "; legacy index read failed; answered by scanning");
            } else if (strstr(why, "answered by scanning") == NULL) {
                size_t used = strlen(why);
                snprintf(why + used, sizeof(why) - used, "; answered by scanning");
            }
            if (status != NULL) {
                *status = HOLO_QUERY_DEGRADED;
            }
            hsi_record_query(mutable_store, HOLO_QUERY_DEGRADED, why);
        } else {
            hsi_record_query(mutable_store, HOLO_QUERY_OK, why);
        }
        return produced;
    }
}

size_t holo_store_match_phrase(const HoloStore *store, const char *query,
                               size_t gap, size_t *out, size_t *offsets,
                               double *scores, size_t cap) {
    return holo_store_match_phrase_ex(store, query, gap, out, offsets, scores,
                                      cap, NULL);
}

static size_t holo_store_match_phrase_inner(const HoloStore *store,
                                            const char *query, size_t gap,
                                            size_t *out, size_t *offsets,
                                            double *scores, size_t cap) {
    if (store == NULL || query == NULL) {
        return 0;
    }
    /* A stale or absent index is answered by scanning (M1 C2); only a store
     * with no documents at all has nothing to report. */
    if (store->text_state != HOLO_TEXT_INDEX_VALID && store->node_count == 0) {
        return 0;
    }
    char tokens[HOLO_MAX_QUERY_TOKENS][HOLO_TOKEN_MAX];
    size_t token_offsets[HOLO_MAX_QUERY_TOKENS];
    size_t token_count =
        hsi_tokenize(query, tokens, token_offsets, HOLO_MAX_QUERY_TOKENS);
    if (token_count == 0) {
        return 0;
    }
    TokenPositions lists[HOLO_MAX_QUERY_TOKENS];
    memset(lists, 0, sizeof(lists));
    size_t total_docs = store->node_count;
    for (size_t t = 0; t < token_count; t++) {
        char error[256];
        if (collect_positions(store, tokens[t], &lists[t].hits, &lists[t].count,
                              error, sizeof(error)) != 0) {
            for (size_t k = 0; k <= t; k++) {
                free(lists[k].hits);
            }
            return 0;
        }
        size_t docs = 0;
        for (size_t i = 0; i < lists[t].count; i++) {
            if (i == 0 || lists[t].hits[i].node != lists[t].hits[i - 1].node) {
                docs++;
            }
        }
        lists[t].idf = token_idf(total_docs, docs);
    }
    size_t matches = 0;
    size_t i = 0;
    while (i < lists[0].count) {
        size_t start = i;
        while (i < lists[0].count &&
               lists[0].hits[i].node == lists[0].hits[start].node) {
            i++;
        }
        size_t offset = 0;
        double score = 0.0;
        if (doc_matches_window(lists, token_count, start, gap, &offset, &score)) {
            if (out != NULL && matches < cap) {
                out[matches] = lists[0].hits[start].node;
                if (offsets != NULL) {
                    offsets[matches] = offset;
                }
                if (scores != NULL) {
                    scores[matches] = score;
                }
            }
            matches++;
        }
    }
    for (size_t t = 0; t < token_count; t++) {
        free(lists[t].hits);
    }
    return matches;
}
