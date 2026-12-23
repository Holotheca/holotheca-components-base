/* SPDX-License-Identifier: Apache-2.0 */
/* holo-store index layer: property index build/load, segmented text index
 * build (segments/merge/meta), legacy and v1 text index loading, backend
 * selection/state and legacy postings/posting-read helpers. */
#include "store_internal.h"

static int compare_edge_prop_entries(const void *left, const void *right);
static int compare_type_entries(const void *left, const void *right);
static int compare_entries(const void *left, const void *right);

/* ---- text tokenizer wrappers and text/props index build ---------------- */
size_t hsi_tokenize(const char *text, char tokens[][HOLO_TOKEN_MAX],
                       size_t *offsets, size_t max) {
    return holo_index_tokenize(text, tokens, offsets, max);
}

void hsi_token_buf_free(TokenBuf *buf) { holo_index_token_list_free(buf); }

/* Whole-document hsi_tokenizer: the old fixed 4096-token array silently indexed
 * only the first ~12 KiB of a 100 KiB page. */
int hsi_tokenize_all(const char *text, TokenBuf *buf) {
    return holo_index_tokenize_all(text, buf);
}
static int compare_text(const void *left, const void *right) {
    const TextEntry *a = (const TextEntry *)left;
    const TextEntry *b = (const TextEntry *)right;
    int cmp = strcmp(a->token, b->token);
    if (cmp != 0) {
        return cmp;
    }
    cmp = strcmp(a->id, b->id);
    if (cmp != 0) {
        return cmp;
    }
    return a->offset < b->offset ? -1 : (a->offset > b->offset ? 1 : 0);
}


/* JSON string escaping for everything this module writes: a raw control byte
 * would split the JSONL line and silently invalidate the whole index. */
void hsi_escape_to(FILE *file, const char *text) {
    static const char hex[] = "0123456789abcdef";
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++) {
        unsigned char byte = *p;
        if (byte == '"' || byte == '\\') {
            fputc('\\', file);
            fputc((int)byte, file);
        } else if (byte == '\b') {
            fputs("\\b", file);
        } else if (byte == '\f') {
            fputs("\\f", file);
        } else if (byte == '\n') {
            fputs("\\n", file);
        } else if (byte == '\r') {
            fputs("\\r", file);
        } else if (byte == '\t') {
            fputs("\\t", file);
        } else if (byte < 0x20) {
            fputs("\\u00", file);
            fputc(hex[(byte >> 4) & 0xF], file);
            fputc(hex[byte & 0xF], file);
        } else {
            fputc((int)byte, file);
        }
    }
}

/* ---- segmented text index (v3, fixed-width binary records) ------------- */
/*
 * index/text.meta.json      segment directory + nodes fingerprint (JSON)
 * index/text-NNNN.bin       24-byte records, sorted by (token, doc, offset):
 *                             char token[16]  NUL padded, memcmp order = strcmp
 *                             u32  doc        node index
 *                             u32  offset     byte offset in the text
 *
 * Fixed width is what makes a query cheap: the token range is found by binary
 * search directly on the file (no sparse sidecar, no per-line JSON), and the
 * matching records are read as one block. The JSONL form was the debug-first
 * step; measured on 109 MB of real OCR text it cost 5-10 s per query, which
 * this replaces.
 */


static size_t text_chunk_entries(void) {
    const char *text = getenv("HOLO_TEXT_SEGMENT_CHUNK");
    if (text != NULL) {
        long value = strtol(text, NULL, 10);
        if (value > 0) {
            return (size_t)value;
        }
    }
    return 200000;
}


void hsi_encode_token(uint8_t out[HOLO_TOKEN_FIELD], const char *token) {
    memset(out, 0, HOLO_TOKEN_FIELD);
    size_t len = token == NULL ? 0 : strlen(token);
    if (len > HOLO_TOKEN_FIELD - 1) {
        len = HOLO_TOKEN_FIELD - 1;
    }
    memcpy(out, token, len);
}

static int compare_records(const void *left, const void *right) {
    const TextEntry *a = (const TextEntry *)left;
    const TextEntry *b = (const TextEntry *)right;
    int cmp = strcmp(a->token, b->token);
    if (cmp != 0) {
        return cmp;
    }
    if (a->node != b->node) {
        return a->node < b->node ? -1 : 1;
    }
    if (a->pos != b->pos) {
        return a->pos < b->pos ? -1 : 1;
    }
    return a->offset < b->offset ? -1 : (a->offset > b->offset ? 1 : 0);
}

static int write_segment_file(const char *path, TextEntry *entries,
                              size_t count, char *error, size_t error_len) {
    qsort(entries, count, sizeof(TextEntry), compare_records);
    FILE *file = holo_fopen(path, "wb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot write %s", path);
        return -1;
    }
    uint8_t record[HOLO_RECORD_SIZE];
    for (size_t i = 0; i < count; i++) {
        hsi_encode_token(record, entries[i].token);
        hsi_put_u32(record + 16, (uint32_t)entries[i].node);
        hsi_put_u32(record + 20, (uint32_t)entries[i].pos);
        hsi_put_u32(record + 24, (uint32_t)entries[i].offset);
        if (fwrite(record, 1, HOLO_RECORD_SIZE, file) != HOLO_RECORD_SIZE) {
            fclose(file);
            snprintf(error, error_len, "cannot write %s", path);
            return -1;
        }
    }
    if (fclose(file) != 0) {
        snprintf(error, error_len, "cannot write %s", path);
        return -1;
    }
    return 0;
}

static void free_text_entries(TextEntry *entries, size_t count) {
    for (size_t i = 0; i < count; i++) {
        free((void *)entries[i].token);
        free((void *)entries[i].id);
    }
}

/* Text index metadata. v4 drops the cheap fingerprint from the freshness
 * decision: the full nodes.jsonl digest plus the format version and the
 * indexed property decide whether the index may answer a query (M1 C1).
 * v3 files (which also carry nodes_sha256) stay readable. */

/*
 * Identity of an index definition: which property was indexed, with which
 * hsi_tokenizer, producing which posting algorithm. It deliberately excludes build
 * parameters that cannot change a query result (chunk size), so a rebuild with
 * a different chunk size keeps the same definition.
 */
void hsi_text_definition_id(const char *key, int hsi_tokenizer,
                               const char *algorithm, char out[65]) {
    /* snprintf stops at the first NUL, so the canonical form (key \0 hsi_tokenizer
     * \0 algorithm) is assembled piece by piece. */
    HoloSha256 ctx;
    holo_sha256_init(&ctx);
    const char *parts[3];
    parts[0] = key == NULL ? "" : key;
    parts[1] = algorithm == NULL ? "" : algorithm;
    char hsi_tokenizer_text[16];
    snprintf(hsi_tokenizer_text, sizeof(hsi_tokenizer_text), "%d", hsi_tokenizer);
    holo_sha256_update(&ctx, (const uint8_t *)parts[0], strlen(parts[0]));
    holo_sha256_update(&ctx, (const uint8_t *)"\0", 1);
    holo_sha256_update(&ctx, (const uint8_t *)hsi_tokenizer_text,
                       strlen(hsi_tokenizer_text));
    holo_sha256_update(&ctx, (const uint8_t *)"\0", 1);
    holo_sha256_update(&ctx, (const uint8_t *)parts[1], strlen(parts[1]));
    uint8_t raw[32];
    holo_sha256_final(&ctx, raw);
    holo_sha256_hex_digest(raw, out);
}

static int write_text_meta(const char *dir, const char *key,
                           const char *digest, const TextSegment *segments,
                           size_t count, char *error, size_t error_len) {
    char path[2048];
    char tmp[2080];
    if (hsi_join_path(path, sizeof(path), dir, "index/text.meta.json") != 0) {
        snprintf(error, error_len, "store path is too long");
        return -1;
    }
    /* Record a digest per segment. A same-length edit inside a posting file
     * changes no length and used to pass unnoticed (index-integrity rework). */
    char *segment_digests = (char *)calloc(count == 0 ? 1 : count, 65);
    if (segment_digests == NULL) {
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        char full[2048];
        if (hsi_join_path(full, sizeof(full), dir, segments[i].path) != 0 ||
            hsi_digest_path(full, segment_digests + i * 65) != 0) {
            free(segment_digests);
            snprintf(error, error_len, "cannot hash %s", segments[i].path);
            return -1;
        }
    }
    char definition[65];
    hsi_text_definition_id(key, HOLO_TOKENIZER_VERSION, HOLO_TEXT_ALGORITHM,
                       definition);
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *file = holo_fopen(tmp, "wb");
    if (file == NULL) {
        free(segment_digests);
        snprintf(error, error_len, "cannot write %s", tmp);
        return -1;
    }
    fputs("{\"version\":5,\"key\":\"", file);
    hsi_escape_to(file, key);
    fprintf(file,
            "\",\"nodes_sha256\":\"%s\",\"tokenizer\":%d,\"algorithm\":\"%s\","
            "\"definition_id\":\"%s\",\"segments\":[",
            digest, HOLO_TOKENIZER_VERSION, HOLO_TEXT_ALGORITHM, definition);
    for (size_t i = 0; i < count; i++) {
        fputs(i == 0 ? "{\"path\":\"" : ",{\"path\":\"", file);
        hsi_escape_to(file, segments[i].path);
        fprintf(file, "\",\"entries\":%lu,\"sha256\":\"%s\"}",
                (unsigned long)segments[i].entries, segment_digests + i * 65);
    }
    fputs("]}\n", file);
    int closed = fclose(file);
    free(segment_digests);
    if (closed != 0) {
        snprintf(error, error_len, "cannot write %s", tmp);
        return -1;
    }
    /* Derived data: readers treat a missing or mismatched meta as "no usable
     * index", so a replace is enough and the name never disappears. */
    if (holo_file_replace_atomic(tmp, path, NULL, 0) != 0) {
        remove(tmp);
        snprintf(error, error_len, "cannot replace %s", path);
        return -1;
    }
    return 0;
}

static int flush_segment(const char *dir, TextSegment **segments,
                         size_t *segment_count, size_t *segment_cap,
                         TextEntry *chunk, size_t chunk_count, char *error,
                         size_t error_len) {
    if (*segment_count == *segment_cap) {
        size_t next = *segment_cap * 2;
        TextSegment *grown =
            (TextSegment *)realloc(*segments, next * sizeof(TextSegment));
        if (grown == NULL) {
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        *segments = grown;
        *segment_cap = next;
    }
    TextSegment *segment = &(*segments)[*segment_count];
    snprintf(segment->path, sizeof(segment->path), "index/text-%04lu.bin",
             (unsigned long)*segment_count);
    segment->entries = chunk_count;
    char full[2048];
    if (hsi_join_path(full, sizeof(full), dir, segment->path) != 0) {
        snprintf(error, error_len, "store path is too long");
        return -1;
    }
    if (write_segment_file(full, chunk, chunk_count, error, error_len) != 0) {
        return -1;
    }
    (*segment_count)++;
    return 0;
}

/* ---- segment merging ---------------------------------------------------- */
/*
 * A chunked build leaves one file per 200k postings (512 files for the full
 * corpus). Every query then opens and seeks all of them, which is what made
 * the first query after a build take seconds. Merging in 64-way passes keeps
 * the format identical and cuts the file count to a handful.
 */
#define HOLO_MERGE_FANIN 64

typedef struct MergeItem {
    uint8_t token[HOLO_TOKEN_FIELD];
    uint32_t doc;
    uint32_t pos;
    uint32_t offset;
    size_t source;
} MergeItem;

typedef struct MergeSource {
    FILE *file;
    int exhausted;
    MergeItem item;
} MergeSource;

static int merge_item_less(const MergeItem *a, const MergeItem *b) {
    int cmp = memcmp(a->token, b->token, HOLO_TOKEN_FIELD);
    if (cmp != 0) {
        return cmp < 0;
    }
    if (a->doc != b->doc) {
        return a->doc < b->doc;
    }
    if (a->pos != b->pos) {
        return a->pos < b->pos;
    }
    return a->offset < b->offset;
}

static void merge_heap_down(size_t *heap, size_t count, size_t pos,
                            MergeSource *sources) {
    while (1) {
        size_t left = pos * 2 + 1;
        size_t right = left + 1;
        size_t best = pos;
        if (left < count &&
            merge_item_less(&sources[heap[left]].item, &sources[heap[best]].item)) {
            best = left;
        }
        if (right < count &&
            merge_item_less(&sources[heap[right]].item, &sources[heap[best]].item)) {
            best = right;
        }
        if (best == pos) {
            break;
        }
        size_t swap = heap[pos];
        heap[pos] = heap[best];
        heap[best] = swap;
        pos = best;
    }
}

static int advance_source(MergeSource *source, const char *path, char *error,
                          size_t error_len) {
    uint8_t record[HOLO_RECORD_SIZE];
    size_t got = fread(record, 1, HOLO_RECORD_SIZE, source->file);
    if (got == 0) {
        source->exhausted = 1;
        return 0;
    }
    if (got != HOLO_RECORD_SIZE) {
        snprintf(error, error_len, "truncated segment %s", path);
        return -1;
    }
    memcpy(source->item.token, record, HOLO_TOKEN_FIELD);
    source->item.doc = hsi_get_u32(record + 16);
    source->item.pos = hsi_get_u32(record + 20);
    source->item.offset = hsi_get_u32(record + 24);
    source->item.source = 0;
    return 0;
}

static int merge_group(const char *dir, TextSegment *segments, size_t first,
                       size_t group, const char *out_name, TextSegment *out,
                       char *error, size_t error_len) {
    MergeSource sources[HOLO_MERGE_FANIN];
    size_t heap[HOLO_MERGE_FANIN];
    size_t heap_count = 0;
    memset(sources, 0, sizeof(sources));
    char out_path[2048];
    if (hsi_join_path(out_path, sizeof(out_path), dir, out_name) != 0) {
        snprintf(error, error_len, "store path is too long");
        return -1;
    }
    for (size_t i = 0; i < group; i++) {
        char full[2048];
        if (hsi_join_path(full, sizeof(full), dir, segments[first + i].path) != 0) {
            snprintf(error, error_len, "store path is too long");
            goto fail;
        }
        sources[i].file = holo_fopen(full, "rb");
        if (sources[i].file == NULL) {
            snprintf(error, error_len, "cannot open %s", full);
            goto fail;
        }
        if (advance_source(&sources[i], full, error, error_len) != 0) {
            goto fail;
        }
        sources[i].item.source = i;
        if (!sources[i].exhausted) {
            heap[heap_count++] = i;
        }
    }
    FILE *out_file = holo_fopen(out_path, "wb");
    if (out_file == NULL) {
        snprintf(error, error_len, "cannot write %s", out_path);
        goto fail;
    }
    size_t written = 0;
    /* Build the heap bottom-up. */
    for (size_t i = heap_count / 2; i > 0; i--) {
        merge_heap_down(heap, heap_count, i - 1, sources);
    }
    while (heap_count > 0) {
        size_t top = heap[0];
        uint8_t record[HOLO_RECORD_SIZE];
        memcpy(record, sources[top].item.token, HOLO_TOKEN_FIELD);
        hsi_put_u32(record + 16, sources[top].item.doc);
        hsi_put_u32(record + 20, sources[top].item.pos);
        hsi_put_u32(record + 24, sources[top].item.offset);
        if (fwrite(record, 1, HOLO_RECORD_SIZE, out_file) != HOLO_RECORD_SIZE) {
            snprintf(error, error_len, "cannot write %s", out_path);
            fclose(out_file);
            goto fail;
        }
        written++;
        char full[2048];
        if (hsi_join_path(full, sizeof(full), dir, segments[first + top].path) != 0) {
            snprintf(error, error_len, "store path is too long");
            fclose(out_file);
            goto fail;
        }
        if (advance_source(&sources[top], full, error, error_len) != 0) {
            fclose(out_file);
            goto fail;
        }
        if (sources[top].exhausted) {
            heap[0] = heap[--heap_count];
        }
        merge_heap_down(heap, heap_count, 0, sources);
    }
    if (fclose(out_file) != 0) {
        snprintf(error, error_len, "cannot write %s", out_path);
        goto fail;
    }
    snprintf(out->path, sizeof(out->path), "%s", out_name);
    out->entries = written;
    for (size_t i = 0; i < group; i++) {
        fclose(sources[i].file);
    }
    return 0;

fail:
    for (size_t i = 0; i < group; i++) {
        if (sources[i].file != NULL) {
            fclose(sources[i].file);
        }
    }
    return -1;
}

/* Merges the segment list down to at most HOLO_MERGE_FANIN files. */
static int merge_segments(const char *dir, TextSegment **segments,
                          size_t *segment_count, char *error,
                          size_t error_len) {
    size_t pass = 0;
    while (*segment_count > HOLO_MERGE_FANIN) {
        size_t old_count = *segment_count;
        TextSegment *old = *segments;
        size_t capacity = old_count / HOLO_MERGE_FANIN + 1;
        TextSegment *merged = (TextSegment *)calloc(capacity, sizeof(TextSegment));
        if (merged == NULL) {
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        size_t merged_count = 0;
        for (size_t first = 0; first < old_count; first += HOLO_MERGE_FANIN) {
            size_t group = old_count - first;
            if (group > HOLO_MERGE_FANIN) {
                group = HOLO_MERGE_FANIN;
            }
            char name[64];
            snprintf(name, sizeof(name), "index/text-merge%02lu-%04lu.bin",
                     (unsigned long)pass, (unsigned long)merged_count);
            if (merge_group(dir, old, first, group, name, &merged[merged_count],
                            error, error_len) != 0) {
                free(merged);
                return -1;
            }
            merged_count++;
        }
        for (size_t i = 0; i < old_count; i++) {
            char full[2048];
            if (hsi_join_path(full, sizeof(full), dir, old[i].path) == 0) {
                remove(full);
            }
        }
        free(old);
        *segments = merged;
        *segment_count = merged_count;
        pass++;
    }
    return 0;
}

int holo_store_build_text_index(const char *dir, const char *key, char *error,
                                size_t error_len) {
    if (dir == NULL) {
        snprintf(error, error_len, "invalid store path");
        return -1;
    }
    /* An ordinary build writes into <dir>/index, which a managed root never
     * reads. Succeeding here used to look like the index had been published
     * when nothing had changed (audit P1-10). */
    if (holo_store_is_managed(dir)) {
        snprintf(error, error_len,
                 "%s is a managed store; publish through "
                 "`holotheca snapshot rebuild-index`", dir);
        return -1;
    }
    if (key == NULL) {
        key = "text";
    }
    /* The property name is part of the index identity. Refusing a name the
     * reader cannot record would silently index a truncated key (P1-11). */
    if (strlen(key) >= 256) {
        snprintf(error, error_len,
                 "property name is too long for the index identity (%lu bytes, "
                 "max 255)", (unsigned long)strlen(key));
        return -1;
    }
    HoloStore *store = holo_store_open(dir, error, error_len);
    if (store == NULL) {
        return -1;
    }
    char index_dir[2048];
    if (hsi_join_path(index_dir, sizeof(index_dir), dir, "index") != 0) {
        holo_store_free(store);
        snprintf(error, error_len, "store path is too long");
        return -1;
    }
#ifdef _WIN32
    _mkdir(index_dir);
#else
    mkdir(index_dir, 0700);
#endif
    char digest[65];
    if (hsi_store_nodes_digest(store, dir, digest) != 0) {
        holo_store_free(store);
        snprintf(error, error_len, "cannot read nodes.jsonl");
        return -1;
    }

    size_t chunk_cap = 4096;
    size_t chunk_count = 0;
    TextEntry *chunk = (TextEntry *)malloc(chunk_cap * sizeof(TextEntry));
    size_t segment_cap = 16;
    size_t segment_count = 0;
    TextSegment *segments =
        (TextSegment *)calloc(segment_cap, sizeof(TextSegment));
    if (chunk == NULL || segments == NULL) {
        free(chunk);
        free(segments);
        holo_store_free(store);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    size_t chunk_limit = text_chunk_entries();
    int result = -1;

    for (size_t i = 0; i < store->node_count; i++) {
        const char *text = holo_store_prop_string(store, i, key);
        if (text == NULL) {
            continue;
        }
        TokenBuf tokens = {0};
        if (hsi_tokenize_all(text, &tokens) != 0) {
            hsi_token_buf_free(&tokens);
            snprintf(error, error_len, "out of memory");
            goto done;
        }
        for (size_t k = 0; k < tokens.count; k++) {
            if (chunk_count == chunk_cap) {
                size_t next = chunk_cap * 2;
                TextEntry *grown =
                    (TextEntry *)realloc(chunk, next * sizeof(TextEntry));
                if (grown == NULL) {
                    hsi_token_buf_free(&tokens);
                    snprintf(error, error_len, "out of memory");
                    goto done;
                }
                chunk = grown;
                chunk_cap = next;
            }
            chunk[chunk_count].token = strdup(tokens.tokens[k]);
            chunk[chunk_count].id = NULL;
            chunk[chunk_count].offset = tokens.offsets[k];
            chunk[chunk_count].node = i;
            chunk[chunk_count].pos = k;
            if (chunk[chunk_count].token == NULL) {
                chunk_count++;
                hsi_token_buf_free(&tokens);
                snprintf(error, error_len, "out of memory");
                goto done;
            }
            chunk_count++;
        }
        hsi_token_buf_free(&tokens);
        /* Segment boundaries follow node boundaries so a document is never
         * split across segments (per-segment AND depends on that). */
        if (chunk_count >= chunk_limit) {
            if (flush_segment(dir, &segments, &segment_count, &segment_cap,
                              chunk, chunk_count, error, error_len) != 0) {
                goto done;
            }
            free_text_entries(chunk, chunk_count);
            chunk_count = 0;
        }
    }
    if (chunk_count > 0) {
        if (flush_segment(dir, &segments, &segment_count, &segment_cap, chunk,
                          chunk_count, error, error_len) != 0) {
            goto done;
        }
        free_text_entries(chunk, chunk_count);
        chunk_count = 0;
    }
    if (merge_segments(dir, &segments, &segment_count, error, error_len) != 0) {
        goto done;
    }
    if (write_text_meta(dir, key, digest, segments, segment_count, error,
                        error_len) != 0) {
        goto done;
    }
    result = 0;

done:
    if (chunk_count > 0) {
        free_text_entries(chunk, chunk_count);
    }
    free(chunk);
    free(segments);
    holo_store_free(store);
    return result;
}

/* ---- property index: load, state, build -------------------------------- */
void hsi_load_index(HoloStore *store, const char *dir) {
    char path[2048];
    if (hsi_join_path(path, sizeof(path), dir, "index/props.jsonl") != 0) {
        return;
    }
    size_t length = 0;
    char error[256];
    char *text = hsi_read_text(path, &length, error, sizeof(error));
    if (text == NULL) {
        return;
    }
    /* First line is the header: version + nodes.jsonl fingerprint. A stale
     * index is ignored, never trusted (it is derived, not truth). */
    size_t header_end = 0;
    while (header_end < length && text[header_end] != '\n') {
        header_end++;
    }
    if (header_end == 0 || header_end >= length) {
        free(text);
        return;
    }
    char header_error[256];
    HoloJson *header = holo_json_parse(text, header_end, header_error, sizeof(header_error));
    if (header == NULL) {
        free(text);
        return;
    }
    const char *wanted_value = holo_json_get_string(holo_json_get(holo_json_root(header), "nodes_sha256"), NULL);
    char wanted[65];
    int wanted_ok = wanted_value != NULL && strlen(wanted_value) == 64;
    if (wanted_ok) {
        memcpy(wanted, wanted_value, 64);
        wanted[64] = '\0';
    }
    holo_json_free(header);
    if (!wanted_ok) {
        free(text);
        return;
    }
    char digest[65];
    if (hsi_store_nodes_digest(store, dir, digest) != 0 ||
        strcmp(digest, wanted) != 0) {
        free(text);
        return;
    }

    size_t capacity = 1024;
    size_t count = 0;
    IndexEntry *entries = (IndexEntry *)malloc(capacity * sizeof(IndexEntry));
    if (entries == NULL) {
        free(text);
        return;
    }
    size_t start = header_end + 1;
    while (start <= length) {
        size_t end = start;
        while (end < length && text[end] != '\n') {
            end++;
        }
        size_t line_len = end - start;
        if (line_len > 0 && text[start + line_len - 1] == '\r') {
            line_len--;
        }
        if (line_len > 0) {
            char json_error[256];
            HoloJson *document = holo_json_parse(text + start, line_len, json_error,
                                                 sizeof(json_error));
            if (document == NULL) {
                for (size_t i = 0; i < count; i++) {
                    free((void *)entries[i].key);
                    free((void *)entries[i].value);
                    free((void *)entries[i].id);
                }
                free(entries);
                free(text);
                return;
            }
            const HoloJsonValue *root = holo_json_root(document);
            const char *key = holo_json_get_string(holo_json_get(root, "k"), NULL);
            const char *type = holo_json_get_string(holo_json_get(root, "t"), NULL);
            const char *value = holo_json_get_string(holo_json_get(root, "v"), NULL);
            const char *id = holo_json_get_string(holo_json_get(root, "id"), NULL);
            if (key == NULL || type == NULL || value == NULL || id == NULL) {
                holo_json_free(document);
                for (size_t i = 0; i < count; i++) {
                    free((void *)entries[i].key);
                    free((void *)entries[i].value);
                    free((void *)entries[i].id);
                }
                free(entries);
                free(text);
                return;
            }
            if (count == capacity) {
                capacity *= 2;
                IndexEntry *grown = (IndexEntry *)realloc(entries, capacity * sizeof(IndexEntry));
                if (grown == NULL) {
                    holo_json_free(document);
                    for (size_t i = 0; i < count; i++) {
                        free((void *)entries[i].key);
                        free((void *)entries[i].value);
                        free((void *)entries[i].id);
                    }
                    free(entries);
                    free(text);
                    return;
                }
                entries = grown;
            }
            entries[count].key = strdup(key);
            entries[count].type = strcmp(type, "i") == 0 ? "i" :
                                  strcmp(type, "r") == 0 ? "r" : "s";
            entries[count].value = strdup(value);
            entries[count].id = strdup(id);
            if (strcmp(entries[count].type, "r") == 0)
                store->has_real_prop_index = 1;
            holo_json_free(document);
            if (entries[count].key == NULL || entries[count].value == NULL ||
                entries[count].id == NULL) {
                free(entries);
                free(text);
                return;
            }
            count++;
        }
        if (end >= length) {
            break;
        }
        start = end + 1;
    }
    free(text);
    int entries_sorted = 1;
    for (size_t i = 1; i < count; i++) {
        if (compare_entries(&entries[i - 1], &entries[i]) > 0) {
            entries_sorted = 0;
            break;
        }
    }
    if (!entries_sorted)
        qsort(entries, count, sizeof(IndexEntry), compare_entries);
    store->entries = entries;
    store->entry_count = count;
}

int holo_store_has_index(const HoloStore *store) {
    return store != NULL && store->entries != NULL;
}

int holo_store_has_edge_prop_index(const HoloStore *store) {
    return store != NULL && store->edge_entries != NULL;
}

int holo_store_has_type_index(const HoloStore *store) {
    return store != NULL && store->type_entries != NULL;
}

size_t holo_store_find_type_index(const HoloStore *store, const char *type,
                                  size_t *out, size_t cap) {
    if (store == NULL || type == NULL || store->type_entries == NULL) return 0;
    size_t low = 0, high = store->type_entry_count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strcmp(store->type_entries[mid].type, type) < 0) low = mid + 1;
        else high = mid;
    }
    size_t matches = 0;
    for (size_t i = low; i < store->type_entry_count; i++) {
        const TypeIndexEntry *entry = &store->type_entries[i];
        if (strcmp(entry->type, type) != 0) break;
        if (out != NULL && matches < cap) out[matches] = entry->node;
        matches++;
    }
    return matches;
}

size_t holo_store_find_edge_prop(const HoloStore *store, const char *key,
                                 const char *value, size_t *out, size_t cap) {
    if (store == NULL || key == NULL || value == NULL ||
        store->edge_entries == NULL) {
        return 0;
    }
    size_t low = 0, high = store->edge_entry_count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strcmp(store->edge_entries[mid].key, key) < 0) low = mid + 1;
        else high = mid;
    }
    char *end = NULL;
    double wanted_real = strtod(value, &end);
    int wanted_numeric = end != value && end != NULL && *end == '\0' &&
                         isfinite(wanted_real);
    long long wanted_int = strtoll(value, &end, 10);
    int wanted_integer = end != value && end != NULL && *end == '\0';
    size_t matches = 0;
    for (size_t i = low; i < store->edge_entry_count; i++) {
        const EdgeIndexEntry *entry = &store->edge_entries[i];
        if (strcmp(entry->key, key) != 0) break;
        int equal = 0;
        if (strcmp(entry->type, "s") == 0) {
            equal = strcmp(entry->value, value) == 0;
        } else if (strcmp(entry->type, "i") == 0) {
            long long stored = strtoll(entry->value, NULL, 10);
            equal = wanted_integer && stored == wanted_int;
        } else if (strcmp(entry->type, "r") == 0 && wanted_numeric) {
            double stored = strtod(entry->value, NULL);
            equal = stored == wanted_real;
        }
        if (equal) {
            if (out != NULL && matches < cap) out[matches] = entry->edge;
            matches++;
        }
    }
    return matches;
}

void hsi_load_type_index(HoloStore *store, const char *dir) {
    char path[2048];
    if (hsi_join_path(path, sizeof(path), dir, "index/node_types.jsonl") != 0) return;
    size_t length = 0;
    char error[256];
    char *text = hsi_read_text(path, &length, error, sizeof(error));
    if (text == NULL) return;
    size_t header_end = 0;
    while (header_end < length && text[header_end] != '\n') header_end++;
    if (header_end == 0 || header_end >= length) { free(text); return; }
    HoloJson *header = holo_json_parse(text, header_end, error, sizeof(error));
    if (header == NULL) { free(text); return; }
    const char *wanted_value = holo_json_get_string(
        holo_json_get(holo_json_root(header), "nodes_sha256"), NULL);
    char wanted[65];
    int wanted_ok = wanted_value != NULL && strlen(wanted_value) == 64;
    if (wanted_ok) { memcpy(wanted, wanted_value, 64); wanted[64] = '\0'; }
    holo_json_free(header);
    if (!wanted_ok) { free(text); return; }
    char digest[65];
    if (hsi_store_nodes_digest(store, dir, digest) != 0 ||
        strcmp(digest, wanted) != 0) { free(text); return; }
    size_t capacity = 1024, count = 0;
    TypeIndexEntry *entries = (TypeIndexEntry *)malloc(capacity * sizeof(TypeIndexEntry));
    if (entries == NULL) { free(text); return; }
    size_t start = header_end + 1;
    int failed = 0;
    while (start <= length && !failed) {
        size_t end = start;
        while (end < length && text[end] != '\n') end++;
        size_t line_len = end - start;
        if (line_len > 0 && text[start + line_len - 1] == '\r') line_len--;
        if (line_len > 0) {
            HoloJson *document = holo_json_parse(text + start, line_len, error, sizeof(error));
            if (document == NULL) { failed = 1; break; }
            const HoloJsonValue *root = holo_json_root(document);
            const char *type = holo_json_get_string(holo_json_get(root, "t"), NULL);
            long long node = -1;
            int has_node = holo_json_get_integer(holo_json_get(root, "n"), &node);
            if (type == NULL || !has_node || node < 0 || (size_t)node >= store->node_count) {
                holo_json_free(document);
                failed = 1;
                break;
            }
            if (count == capacity) {
                size_t next = capacity * 2;
                TypeIndexEntry *grown = (TypeIndexEntry *)realloc(
                    entries, next * sizeof(TypeIndexEntry));
                if (grown == NULL) { holo_json_free(document); failed = 1; break; }
                entries = grown; capacity = next;
            }
            entries[count].type = strdup(type);
            entries[count].node = (size_t)node;
            holo_json_free(document);
            if (entries[count].type == NULL) { failed = 1; break; }
            count++;
        }
        if (end >= length) break;
        start = end + 1;
    }
    free(text);
    if (failed) {
        for (size_t i = 0; i < count; i++) free((void *)entries[i].type);
        free(entries);
        return;
    }
    int entries_sorted = 1;
    for (size_t i = 1; i < count; i++) {
        if (compare_type_entries(&entries[i - 1], &entries[i]) > 0) {
            entries_sorted = 0;
            break;
        }
    }
    if (!entries_sorted)
        qsort(entries, count, sizeof(TypeIndexEntry), compare_type_entries);
    store->type_entries = entries;
    store->type_entry_count = count;
}

void hsi_load_edge_prop_index(HoloStore *store, const char *dir) {
    char path[2048];
    if (hsi_join_path(path, sizeof(path), dir, "index/edge_props.jsonl") != 0) {
        return;
    }
    size_t length = 0;
    char error[256];
    char *text = hsi_read_text(path, &length, error, sizeof(error));
    if (text == NULL) return;
    size_t header_end = 0;
    while (header_end < length && text[header_end] != '\n') header_end++;
    if (header_end == 0 || header_end >= length) { free(text); return; }
    HoloJson *header = holo_json_parse(text, header_end, error, sizeof(error));
    if (header == NULL) { free(text); return; }
    const char *wanted_value = holo_json_get_string(
        holo_json_get(holo_json_root(header), "edges_sha256"), NULL);
    char wanted[65];
    int wanted_ok = wanted_value != NULL && strlen(wanted_value) == 64;
    if (wanted_ok) {
        memcpy(wanted, wanted_value, 64);
        wanted[64] = '\0';
    }
    holo_json_free(header);
    if (!wanted_ok) { free(text); return; }
    char digest[65];
    if (hsi_store_edges_digest(store, dir, digest) != 0 ||
        strcmp(digest, wanted) != 0) {
        free(text);
        return;
    }
    size_t capacity = 1024, count = 0;
    EdgeIndexEntry *entries = (EdgeIndexEntry *)malloc(capacity * sizeof(EdgeIndexEntry));
    if (entries == NULL) { free(text); return; }
    size_t start = header_end + 1;
    int failed = 0;
    while (start <= length && !failed) {
        size_t end = start;
        while (end < length && text[end] != '\n') end++;
        size_t line_len = end - start;
        if (line_len > 0 && text[start + line_len - 1] == '\r') line_len--;
        if (line_len > 0) {
            HoloJson *document = holo_json_parse(text + start, line_len, error, sizeof(error));
            if (document == NULL) { failed = 1; break; }
            const HoloJsonValue *root = holo_json_root(document);
            const char *key = holo_json_get_string(holo_json_get(root, "k"), NULL);
            const char *type = holo_json_get_string(holo_json_get(root, "t"), NULL);
            const char *value = holo_json_get_string(holo_json_get(root, "v"), NULL);
            long long edge = -1;
            int has_edge = holo_json_get_integer(holo_json_get(root, "e"), &edge);
            if (key == NULL || type == NULL || value == NULL || !has_edge ||
                edge < 0 || (size_t)edge >= store->edge_count) {
                holo_json_free(document);
                failed = 1;
                break;
            }
            if (count == capacity) {
                size_t next = capacity * 2;
                EdgeIndexEntry *grown = (EdgeIndexEntry *)realloc(
                    entries, next * sizeof(EdgeIndexEntry));
                if (grown == NULL) {
                    holo_json_free(document);
                    failed = 1;
                    break;
                }
                entries = grown;
                capacity = next;
            }
            entries[count].key = strdup(key);
            entries[count].type = strcmp(type, "i") == 0 ? "i" :
                                  strcmp(type, "r") == 0 ? "r" : "s";
            entries[count].value = strdup(value);
            entries[count].edge = (size_t)edge;
            holo_json_free(document);
            if (entries[count].key == NULL || entries[count].value == NULL) {
                failed = 1;
                break;
            }
            count++;
        }
        if (end >= length) break;
        start = end + 1;
    }
    free(text);
    if (failed) {
        for (size_t i = 0; i < count; i++) {
            free((void *)entries[i].key);
            free((void *)entries[i].value);
        }
        free(entries);
        return;
    }
    int entries_sorted = 1;
    for (size_t i = 1; i < count; i++) {
        if (compare_edge_prop_entries(&entries[i - 1], &entries[i]) > 0) {
            entries_sorted = 0;
            break;
        }
    }
    if (!entries_sorted)
        qsort(entries, count, sizeof(EdgeIndexEntry), compare_edge_prop_entries);
    store->edge_entries = entries;
    store->edge_entry_count = count;
}

static int compare_entries(const void *left, const void *right) {
    const IndexEntry *a = (const IndexEntry *)left;
    const IndexEntry *b = (const IndexEntry *)right;
    int cmp = strcmp(a->key, b->key);
    if (cmp != 0) {
        return cmp;
    }
    cmp = strcmp(a->type, b->type);
    if (cmp != 0) {
        return cmp;
    }
    if (strcmp(a->type, "i") == 0) {
        long long number_a = strtoll(a->value, NULL, 10);
        long long number_b = strtoll(b->value, NULL, 10);
        return number_a < number_b ? -1 : (number_a > number_b ? 1 : 0);
    }
    return strcmp(a->value, b->value);
}

static int compare_edge_prop_entries(const void *left, const void *right) {
    const EdgeIndexEntry *a = (const EdgeIndexEntry *)left;
    const EdgeIndexEntry *b = (const EdgeIndexEntry *)right;
    int cmp = strcmp(a->key, b->key);
    if (cmp != 0) return cmp;
    cmp = strcmp(a->type, b->type);
    if (cmp != 0) return cmp;
    if (strcmp(a->type, "i") == 0) {
        long long na = strtoll(a->value, NULL, 10);
        long long nb = strtoll(b->value, NULL, 10);
        if (na != nb) return na < nb ? -1 : 1;
    } else if (strcmp(a->type, "r") == 0) {
        double na = strtod(a->value, NULL);
        double nb = strtod(b->value, NULL);
        if (na != nb) return na < nb ? -1 : 1;
    } else {
        cmp = strcmp(a->value, b->value);
        if (cmp != 0) return cmp;
    }
    if (a->edge != b->edge) return a->edge < b->edge ? -1 : 1;
    return 0;
}

static int compare_type_entries(const void *left, const void *right) {
    const TypeIndexEntry *a = (const TypeIndexEntry *)left;
    const TypeIndexEntry *b = (const TypeIndexEntry *)right;
    int cmp = strcmp(a->type, b->type);
    if (cmp != 0) return cmp;
    if (a->node == b->node) return 0;
    return a->node < b->node ? -1 : 1;
}

int hsi_save_type_index(HoloStore *store, const char *dir,
                        char *error, size_t error_len) {
    if (store->node_count == 0) return 0;
    char nodes_path[2048];
    if (hsi_join_path(nodes_path, sizeof(nodes_path), dir, "nodes.jsonl") != 0) {
        snprintf(error, error_len, "store path is too long");
        return -1;
    }
    size_t nodes_len = 0;
    char nodes_error[256];
    char *nodes_bytes = hsi_read_text(nodes_path, &nodes_len, nodes_error,
                                      sizeof(nodes_error));
    if (nodes_bytes == NULL) {
        snprintf(error, error_len, "cannot read nodes.jsonl");
        return -1;
    }
    char nodes_digest[65];
    holo_sha256_hex((const uint8_t *)nodes_bytes, nodes_len, nodes_digest);
    free(nodes_bytes);
    TypeIndexEntry *entries = (TypeIndexEntry *)malloc(
        store->node_count * sizeof(TypeIndexEntry));
    if (entries == NULL) {
        snprintf(error, error_len, "out of memory building node type index");
        return -1;
    }
    size_t count = 0;
    int failed = 0;
    for (size_t i = 0; i < store->node_count; i++) {
        const char *type = holo_store_node_type(store, i);
        entries[count].type = strdup(type != NULL ? type : "");
        entries[count].node = i;
        if (entries[count].type == NULL) { failed = 1; break; }
        count++;
    }
    if (failed) {
        for (size_t i = 0; i < count; i++) free((void *)entries[i].type);
        free(entries);
        snprintf(error, error_len, "out of memory building node type index");
        return -1;
    }
    qsort(entries, count, sizeof(TypeIndexEntry), compare_type_entries);
    char path[2048];
    if (hsi_join_path(path, sizeof(path), dir, "index/node_types.jsonl") != 0) {
        for (size_t i = 0; i < count; i++) free((void *)entries[i].type);
        free(entries);
        snprintf(error, error_len, "store path is too long");
        return -1;
    }
    FILE *file = holo_fopen(path, "wb");
    if (file == NULL) {
        for (size_t i = 0; i < count; i++) free((void *)entries[i].type);
        free(entries);
        snprintf(error, error_len, "cannot write %s", path);
        return -1;
    }
    fprintf(file, "{\"version\":1,\"nodes\":%lu,\"nodes_sha256\":\"%s\"}\n",
            (unsigned long)store->node_count, nodes_digest);
    for (size_t i = 0; i < count; i++) {
        fputs("{\"t\":\"", file);
        hsi_escape_to(file, entries[i].type);
        fprintf(file, "\",\"n\":%lu}\n", (unsigned long)entries[i].node);
    }
    int closed = fclose(file);
    for (size_t i = 0; i < count; i++) free((void *)entries[i].type);
    free(entries);
    if (closed != 0) {
        snprintf(error, error_len, "cannot write %s", path);
        return -1;
    }
    return 0;
}

int hsi_save_edge_prop_index(HoloStore *store, const char *dir,
                             char *error, size_t error_len) {
    if (store->edge_count == 0) {
        return 0;
    }
    char edges_path[2048];
    if (hsi_join_path(edges_path, sizeof(edges_path), dir, "edges.jsonl") != 0) {
        snprintf(error, error_len, "store path is too long");
        return -1;
    }
    size_t edges_len = 0;
    char edges_error[256];
    char *edges_bytes = hsi_read_text(edges_path, &edges_len, edges_error,
                                      sizeof(edges_error));
    if (edges_bytes == NULL) {
        snprintf(error, error_len, "cannot read edges.jsonl");
        return -1;
    }
    char edges_digest[65];
    holo_sha256_hex((const uint8_t *)edges_bytes, edges_len, edges_digest);
    free(edges_bytes);
    EdgeIndexEntry *entries = NULL;
    size_t count = 0, capacity = 0;
    int failed = 0;
    for (size_t i = 0; i < store->edge_count && !failed; i++) {
        if (store->edge_docs == NULL || store->edge_docs[i] == NULL) continue;
        const HoloJsonValue *props = holo_json_get(
            holo_json_root(store->edge_docs[i]), "props");
        if (props == NULL || holo_json_type(props) != HOLO_JSON_OBJECT) continue;
        size_t prop_count = holo_json_size(props);
        for (size_t p = 0; p < prop_count && !failed; p++) {
            const char *key = holo_json_key(props, p);
            const HoloJsonValue *value = holo_json_at(props, p);
            char number[32];
            const char *type = NULL;
            const char *text = NULL;
            if (value != NULL && holo_json_type(value) == HOLO_JSON_STRING) {
                type = "s";
                text = holo_json_get_string(value, NULL);
            } else if (value != NULL && holo_json_type(value) == HOLO_JSON_INTEGER) {
                long long parsed = 0;
                if (holo_json_get_integer(value, &parsed)) {
                    snprintf(number, sizeof(number), "%lld", parsed);
                    type = "i"; text = number;
                }
            } else if (value != NULL && holo_json_type(value) == HOLO_JSON_REAL) {
                double parsed = 0;
                if (holo_json_get_real(value, &parsed)) {
                    if (parsed == 0) parsed = 0;
                    snprintf(number, sizeof(number), "%.17g", parsed);
                    type = "r"; text = number;
                }
            }
            if (key == NULL || type == NULL || text == NULL) continue;
            if (count == capacity) {
                size_t next = capacity ? capacity * 2 : 64;
                EdgeIndexEntry *grown = (EdgeIndexEntry *)realloc(
                    entries, next * sizeof(EdgeIndexEntry));
                if (grown == NULL) { failed = 1; break; }
                entries = grown; capacity = next;
            }
            entries[count].key = strdup(key);
            entries[count].type = type;
            entries[count].value = strdup(text);
            entries[count].edge = i;
            if (entries[count].key == NULL || entries[count].value == NULL) {
                failed = 1;
                break;
            }
            count++;
        }
    }
    if (failed) {
        for (size_t i = 0; i < count; i++) {
            free((void *)entries[i].key);
            free((void *)entries[i].value);
        }
        free(entries);
        snprintf(error, error_len, "out of memory building edge property index");
        return -1;
    }
    qsort(entries, count, sizeof(EdgeIndexEntry), compare_edge_prop_entries);
    char path[2048];
    if (hsi_join_path(path, sizeof(path), dir, "index/edge_props.jsonl") != 0) {
        for (size_t i = 0; i < count; i++) {
            free((void *)entries[i].key);
            free((void *)entries[i].value);
        }
        free(entries);
        snprintf(error, error_len, "store path is too long");
        return -1;
    }
    FILE *file = holo_fopen(path, "wb");
    if (file == NULL) {
        for (size_t i = 0; i < count; i++) {
            free((void *)entries[i].key);
            free((void *)entries[i].value);
        }
        free(entries);
        snprintf(error, error_len, "cannot write %s", path);
        return -1;
    }
    fprintf(file, "{\"version\":1,\"edges\":%lu,\"edges_sha256\":\"%s\"}\n",
            (unsigned long)store->edge_count, edges_digest);
    for (size_t i = 0; i < count; i++) {
        fputs("{\"k\":\"", file);
        hsi_escape_to(file, entries[i].key);
        fputs("\",\"t\":\"", file);
        fputs(entries[i].type, file);
        fputs("\",\"v\":\"", file);
        hsi_escape_to(file, entries[i].value);
        fprintf(file, "\",\"e\":%lu}\n", (unsigned long)entries[i].edge);
    }
    int closed = fclose(file);
    for (size_t i = 0; i < count; i++) {
        free((void *)entries[i].key);
        free((void *)entries[i].value);
    }
    free(entries);
    if (closed != 0) {
        snprintf(error, error_len, "cannot write %s", path);
        return -1;
    }
    return 0;
}

int holo_store_build_index(const char *dir, char *error, size_t error_len) {
    if (dir != NULL && holo_store_is_managed(dir)) {
        snprintf(error, error_len,
                 "%s is a managed store; publish through "
                 "`holotheca snapshot rebuild-index`", dir);
        return -1;
    }
    HoloStore *store = holo_store_open(dir, error, error_len);
    if (store == NULL) {
        return -1;
    }
    size_t capacity = 64;
    size_t count = 0;
    IndexEntry *entries = (IndexEntry *)malloc(capacity * sizeof(IndexEntry));
    if (entries == NULL) {
        holo_store_free(store);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < store->node_count; i++) {
        const HoloJsonValue *props =
            holo_json_get(holo_json_root(hsi_node_document(store, i)), "props");
        if (props == NULL || holo_json_type(props) != HOLO_JSON_OBJECT) {
            continue;
        }
        size_t prop_count = holo_json_size(props);
        for (size_t p = 0; p < prop_count; p++) {
            const char *key = holo_json_key(props, p);
            const HoloJsonValue *value = holo_json_at(props, p);
            char number[32];
            const char *type = NULL;
            const char *text = NULL;
            if (holo_json_type(value) == HOLO_JSON_STRING) {
                type = "s";
                text = holo_json_get_string(value, NULL);
            } else if (holo_json_type(value) == HOLO_JSON_INTEGER) {
                long long parsed = 0;
                if (holo_json_get_integer(value, &parsed)) {
                    snprintf(number, sizeof(number), "%lld", parsed);
                    type = "i";
                    text = number;
                }
            } else if (holo_json_type(value) == HOLO_JSON_REAL) {
                double parsed = 0;
                if (holo_json_get_real(value, &parsed)) {
                    if (parsed == 0) parsed = 0; /* normalize -0 */
                    snprintf(number, sizeof(number), "%.17g", parsed);
                    type = "r";
                    text = number;
                }
            }
            if (key == NULL || type == NULL || text == NULL) {
                continue;
            }
            if (count == capacity) {
                size_t next = capacity * 2;
                IndexEntry *grown = (IndexEntry *)realloc(entries, next * sizeof(IndexEntry));
                if (grown == NULL) {
                    free(entries);
                    holo_store_free(store);
                    snprintf(error, error_len, "out of memory");
                    return -1;
                }
                entries = grown;
                capacity = next;
            }
            entries[count].key = strdup(key);
            entries[count].type = type;
            entries[count].value = strdup(text);
            entries[count].id = strdup(store->nodes[i].id);
            if (entries[count].key == NULL || entries[count].value == NULL ||
                entries[count].id == NULL) {
                free(entries);
                holo_store_free(store);
                snprintf(error, error_len, "out of memory");
                return -1;
            }
            count++;
        }
    }
    qsort(entries, count, sizeof(IndexEntry), compare_entries);

    char index_dir[2048];
    if (hsi_join_path(index_dir, sizeof(index_dir), dir, "index") != 0) {
        snprintf(error, error_len, "store path is too long");
        free(entries);
        holo_store_free(store);
        return -1;
    }
#ifdef _WIN32
    _mkdir(index_dir);
#else
    mkdir(index_dir, 0700);
#endif
    char path[2048];
    if (hsi_join_path(path, sizeof(path), dir, "index/props.jsonl") != 0) {
        snprintf(error, error_len, "store path is too long");
        free(entries);
        holo_store_free(store);
        return -1;
    }
    char nodes_path[2048];
    if (hsi_join_path(nodes_path, sizeof(nodes_path), dir, "nodes.jsonl") != 0) {
        snprintf(error, error_len, "store path is too long");
        free(entries);
        holo_store_free(store);
        return -1;
    }
    size_t nodes_len = 0;
    char nodes_error[256];
    char *nodes_bytes = hsi_read_text(nodes_path, &nodes_len, nodes_error, sizeof(nodes_error));
    if (nodes_bytes == NULL) {
        snprintf(error, error_len, "cannot read nodes.jsonl");
        free(entries);
        holo_store_free(store);
        return -1;
    }
    char nodes_digest[65];
    holo_sha256_hex((const uint8_t *)nodes_bytes, nodes_len, nodes_digest);
    free(nodes_bytes);
    FILE *file = holo_fopen(path, "wb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot write %s", path);
        free(entries);
        holo_store_free(store);
        return -1;
    }
    fprintf(file, "{\"version\":1,\"nodes\":%lu,\"nodes_sha256\":\"%s\"}\n",
            (unsigned long)store->node_count, nodes_digest);
    for (size_t i = 0; i < count; i++) {
        fputs("{\"k\":\"", file);
        hsi_escape_to(file, entries[i].key);
        fputs("\",\"t\":\"", file);
        fputs(entries[i].type, file);
        fputs("\",\"v\":\"", file);
        hsi_escape_to(file, entries[i].value);
        fputs("\",\"id\":\"", file);
        hsi_escape_to(file, entries[i].id);
        fputs("\"}\n", file);
    }
    int closed = fclose(file);
    for (size_t i = 0; i < count; i++) {
        free((void *)entries[i].key);
        free((void *)entries[i].value);
        free((void *)entries[i].id);
    }
    free(entries);
    int edge_rc = closed == 0
        ? hsi_save_edge_prop_index(store, dir, error, error_len) : 0;
    int type_rc = closed == 0
        ? hsi_save_type_index(store, dir, error, error_len) : 0;
    holo_store_free(store);
    if (closed != 0) {
        snprintf(error, error_len, "cannot write %s", path);
        return -1;
    }
    if (edge_rc != 0) return -1;
    if (type_rc != 0) return -1;
    return 0;
}

/* ---- backend selection, v1 mount and index state ----------------------- */
int holo_store_set_text_backend(HoloStore *store, int backend) {
    if (store == NULL || backend < HOLO_TEXT_BACKEND_AUTO ||
        backend > HOLO_TEXT_BACKEND_V1) {
        return -1;
    }
    store->text_backend = backend;
    return 0;
}

int holo_store_text_backend(const HoloStore *store) {
    return store == NULL ? HOLO_TEXT_BACKEND_AUTO : store->text_backend;
}

const char *holo_store_text_backend_name(int backend) {
    switch (backend) {
    case HOLO_TEXT_BACKEND_SCAN: return "scan";
    case HOLO_TEXT_BACKEND_LEGACY: return "legacy";
    case HOLO_TEXT_BACKEND_V1: return "v1";
    default: return "auto";
    }
}

static int backend_parse(const char *text) {
    if (text == NULL) {
        return HOLO_TEXT_BACKEND_AUTO;
    }
    if (strcmp(text, "scan") == 0) {
        return HOLO_TEXT_BACKEND_SCAN;
    }
    if (strcmp(text, "legacy") == 0) {
        return HOLO_TEXT_BACKEND_LEGACY;
    }
    if (strcmp(text, "v1") == 0) {
        return HOLO_TEXT_BACKEND_V1;
    }
    return HOLO_TEXT_BACKEND_AUTO;
}

int hsi_backend_from_env(void) {
    return backend_parse(getenv("HOLO_INDEX_BACKEND"));
}

int hsi_backend_allows_v1(const HoloStore *store) {
    return store->text_backend == HOLO_TEXT_BACKEND_AUTO ||
           store->text_backend == HOLO_TEXT_BACKEND_V1;
}

int hsi_backend_allows_legacy(const HoloStore *store) {
    return store->text_backend == HOLO_TEXT_BACKEND_AUTO ||
           store->text_backend == HOLO_TEXT_BACKEND_LEGACY;
}

int hsi_v1_valid(const HoloStore *store) {
    return store->index_v1 != NULL && store->index_v1_state == HOLO_INDEX_OK;
}

int hsi_legacy_valid(const HoloStore *store) {
    return store->text_state == HOLO_TEXT_INDEX_VALID && !store->index_damaged;
}

/* Physical validity of either index, ignoring the forced backend. */
int hsi_any_index_present(const HoloStore *store) {
    return store->text_state != HOLO_TEXT_INDEX_NONE ||
           store->index_v1_state != HOLO_INDEX_NO_INDEX;
}

int hsi_v1_usable(const HoloStore *store) {
    return hsi_backend_allows_v1(store) && hsi_v1_valid(store);
}

int hsi_legacy_usable(const HoloStore *store) {
    return hsi_backend_allows_legacy(store) && hsi_legacy_valid(store);
}

void hsi_record_query(HoloStore *store, HoloQueryStatus status,
                         const char *reason) {
    store->last_query_status = (int)status;
    snprintf(store->last_query_reason, sizeof(store->last_query_reason), "%s",
             reason == NULL ? "" : reason);
}

void hsi_load_v1_index(HoloStore *store, const char *dir) {
    char reason[320];
    HoloIndexStatus state = HOLO_INDEX_NO_INDEX;
    reason[0] = '\0';
    HoloIndex *index = holo_index_open(dir, NULL, &state, reason, sizeof(reason));
    store->index_v1 = index;
    store->index_v1_state = state;
    snprintf(store->index_v1_reason, sizeof(store->index_v1_reason), "%s", reason);
    store->index_v1_identity[0] = '\0';
    store->index_v1_definition[0] = '\0';
    store->index_v1_mount[0] = '\0';
    store->scan_key[0] = '\0';
    if (index != NULL) {
        HoloIndexInfo info;
        memset(&info, 0, sizeof(info));
        if (holo_index_get_info(index, &info) == 0) {
            snprintf(store->index_v1_identity, sizeof(store->index_v1_identity),
                     "%s", info.identity_sha256);
            snprintf(store->index_v1_definition,
                     sizeof(store->index_v1_definition), "%s",
                     info.definition_id);
            snprintf(store->index_v1_mount, sizeof(store->index_v1_mount), "%s",
                     info.mount);
            snprintf(store->scan_key, sizeof(store->scan_key), "%s", info.field);
            holo_index_info_free(&info);
        }
    } else {
        HoloIndexBinding probe;
        char preason[320];
        if (holo_index_probe(dir, NULL, &probe, preason, sizeof(preason)) ==
                HOLO_INDEX_OK &&
            probe.field[0] != '\0') {
            snprintf(store->scan_key, sizeof(store->scan_key), "%s", probe.field);
        }
    }
    if (store->scan_key[0] == '\0') {
        if (store->text_key[0] != '\0') {
            snprintf(store->scan_key, sizeof(store->scan_key), "%s", store->text_key);
        } else {
            snprintf(store->scan_key, sizeof(store->scan_key), "%s", "text");
        }
    }
}


const char *holo_store_index_v1_state_name(const HoloStore *store) {
    return store == NULL ? "no_index" : holo_index_status_name(store->index_v1_state);
}

const char *holo_store_index_v1_reason(const HoloStore *store) {
    return store == NULL ? "" : store->index_v1_reason;
}

const char *holo_store_index_v1_identity(const HoloStore *store) {
    return store == NULL ? "" : store->index_v1_identity;
}

const char *holo_store_index_v1_mount(const HoloStore *store) {
    return store == NULL ? "" : store->index_v1_mount;
}

const char *holo_store_last_query_reason(const HoloStore *store) {
    return store == NULL ? "" : store->last_query_reason;
}

int holo_store_last_query_status(const HoloStore *store) {
    return store == NULL ? 0 : store->last_query_status;
}

/* ---- text index loading and state -------------------------------------- */
static void free_segments(HoloStore *store) {
    free(store->segments);
    store->segments = NULL;
    store->segment_count = 0;
}

/* Returns 0 when a trustworthy index was loaded, -1 otherwise. */
static int load_segment_meta(HoloStore *store, const char *dir) {
    char path[2048];
    if (hsi_join_path(path, sizeof(path), dir, "index/text.meta.json") != 0) {
        return -1;
    }
    size_t length = 0;
    char error[256];
    char *text = hsi_read_text(path, &length, error, sizeof(error));
    if (text == NULL) {
        return -1;
    }
    char json_error[256];
    HoloJson *document =
        holo_json_parse(text, length, json_error, sizeof(json_error));
    free(text);
    if (document == NULL) {
        return -1;
    }
    const HoloJsonValue *root = holo_json_root(document);
    const HoloJsonValue *version = holo_json_get(root, "version");
    long long version_value = 0;
    if (version == NULL || !holo_json_get_integer(version, &version_value) ||
        (version_value != 3 && version_value != 4 &&
         version_value != HOLO_TEXT_META_VERSION)) {
        holo_json_free(document);
        return -1;
    }
    /* Property identity first, then the access path (audit P1-11). The key is
     * recorded even when the hsi_tokenizer version later rejects the postings, so
     * the scan fallback still reads the property the index was built over
     * instead of silently reverting to "text". */
    const char *key = holo_json_get_string(holo_json_get(root, "key"), NULL);
    if (key == NULL || key[0] == '\0') {
        holo_json_free(document);
        return -1;
    }
    snprintf(store->text_key, sizeof(store->text_key), "%s", key);
    /* v5 is the first format that records a digest per segment and a
     * definition id. Older indexes cannot be proven to match their metadata,
     * so they are treated as unverified and answered by scanning (the caller
     * can rebuild). This is stricter than "length looks right" on purpose. */
    if (version_value < HOLO_TEXT_META_VERSION) {
        holo_json_free(document);
        return -1;
    }
    const char *algorithm =
        holo_json_get_string(holo_json_get(root, "algorithm"), NULL);
    const char *definition = holo_json_get_string(
        holo_json_get(root, "definition_id"), NULL);
    if (algorithm == NULL || definition == NULL || strlen(definition) != 64) {
        holo_json_free(document);
        return -1;
    }
    {
        char expected[65];
        hsi_text_definition_id(key, HOLO_TOKENIZER_VERSION, algorithm, expected);
        if (strcmp(expected, definition) != 0) {
            holo_json_free(document);
            return -1;
        }
        snprintf(store->index_definition_id,
                 sizeof(store->index_definition_id), "%s", expected);
    }
    /* A hsi_tokenizer change makes old postings unreadable in the new semantics;
     * v3 predates the field, so it is accepted at the current version. */
    const HoloJsonValue *hsi_tokenizer = holo_json_get(root, "tokenizer");
    long long hsi_tokenizer_value = HOLO_TOKENIZER_VERSION;
    if (hsi_tokenizer != NULL &&
        (!holo_json_get_integer(hsi_tokenizer, &hsi_tokenizer_value) ||
         hsi_tokenizer_value != HOLO_TOKENIZER_VERSION)) {
        holo_json_free(document);
        return -1;
    }
    const char *wanted = holo_json_get_string(
        holo_json_get(root, "nodes_sha256"), NULL);
    if (wanted == NULL || strlen(wanted) != 64) {
        holo_json_free(document);
        return -1;
    }
    /* The full digest of the bytes this store parsed is the only freshness
     * proof. The cheap fingerprint was removed here because an equal-length
     * edit in the middle of the file leaves it unchanged (M1 C1, A01). */
    char digest[65];
    if (hsi_store_nodes_digest(store, dir, digest) != 0 ||
        strcmp(digest, wanted) != 0) {
        holo_json_free(document);
        return -1;
    }
    const HoloJsonValue *segments = holo_json_get(root, "segments");
    if (segments == NULL || holo_json_type(segments) != HOLO_JSON_ARRAY) {
        holo_json_free(document);
        return -1;
    }
    size_t count = holo_json_size(segments);
    TextSegment *loaded =
        (TextSegment *)calloc(count == 0 ? 1 : count, sizeof(TextSegment));
    if (loaded == NULL) {
        holo_json_free(document);
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        const HoloJsonValue *item = holo_json_at(segments, i);
        const char *path_value =
            holo_json_get_string(holo_json_get(item, "path"), NULL);
        long long entries = 0;
        const HoloJsonValue *entries_value = holo_json_get(item, "entries");
        if (path_value == NULL || entries_value == NULL ||
            !holo_json_get_integer(entries_value, &entries)) {
            free(loaded);
            holo_json_free(document);
            return -1;
        }
        const char *segment_digest =
            holo_json_get_string(holo_json_get(item, "sha256"), NULL);
        if (segment_digest == NULL || strlen(segment_digest) != 64) {
            free(loaded);
            holo_json_free(document);
            return -1;
        }
        snprintf(loaded[i].sha256, sizeof(loaded[i].sha256), "%s",
                 segment_digest);
        loaded[i].verified = 0;
        if (hsi_join_path(loaded[i].path, sizeof(loaded[i].path), dir,
                      path_value) != 0) {
            free(loaded);
            holo_json_free(document);
            return -1;
        }
        loaded[i].entries = (size_t)entries;
    }
    /* A segment that is missing, empty or the wrong length means the postings
     * are not the ones this metadata describes. Refusing the index here turns
     * "corrupted index" into a scan fallback instead of a confident empty
     * result (audit P0-2). */
    for (size_t i = 0; i < count; i++) {
        if (!hsi_file_exists(loaded[i].path)) {
            free(loaded);
            holo_json_free(document);
            return -1;
        }
        long long bytes = hsi_file_bytes(loaded[i].path);
        long long expected = (long long)loaded[i].entries * HOLO_RECORD_SIZE;
        if (bytes != expected) {
            free(loaded);
            holo_json_free(document);
            return -1;
        }
    }
    holo_json_free(document);
    free(store->segments);
    store->segments = loaded;
    store->segment_count = count;
    return 0;
}

/* Legacy single-file JSONL index: still readable, no longer written. It was
 * only ever built over the "text" property. Returns 0 when it was trusted. */
static int load_legacy_text_index(HoloStore *store, const char *dir) {
    char path[2048];
    if (hsi_join_path(path, sizeof(path), dir, "index/text.jsonl") != 0) {
        return -1;
    }
    size_t length = 0;
    char error[256];
    char *text = hsi_read_text(path, &length, error, sizeof(error));
    if (text == NULL) {
        return -1;
    }
    size_t header_end = 0;
    while (header_end < length && text[header_end] != '\n') {
        header_end++;
    }
    if (header_end == 0 || header_end >= length) {
        free(text);
        return -1;
    }
    char header_error[256];
    HoloJson *header =
        holo_json_parse(text, header_end, header_error, sizeof(header_error));
    if (header == NULL) {
        free(text);
        return -1;
    }
    const char *wanted_value = holo_json_get_string(
        holo_json_get(holo_json_root(header), "nodes_sha256"), NULL);
    char wanted[65];
    int wanted_ok = wanted_value != NULL && strlen(wanted_value) == 64;
    if (wanted_ok) {
        memcpy(wanted, wanted_value, 64);
        wanted[64] = '\0';
    }
    holo_json_free(header);
    char digest[65];
    if (!wanted_ok || hsi_store_nodes_digest(store, dir, digest) != 0 ||
        strcmp(digest, wanted) != 0) {
        free(text);
        return -1;
    }
    size_t capacity = 1024;
    size_t count = 0;
    TextEntry *entries = (TextEntry *)malloc(capacity * sizeof(TextEntry));
    if (entries == NULL) {
        free(text);
        return -1;
    }
    size_t start = header_end + 1;
    while (start <= length) {
        size_t end = start;
        while (end < length && text[end] != '\n') {
            end++;
        }
        size_t line_len = end - start;
        if (line_len > 0 && text[start + line_len - 1] == '\r') {
            line_len--;
        }
        if (line_len > 0) {
            char json_error[256];
            HoloJson *line = holo_json_parse(text + start, line_len, json_error,
                                             sizeof(json_error));
            if (line == NULL) {
                break;
            }
            const HoloJsonValue *root = holo_json_root(line);
            const char *token =
                holo_json_get_string(holo_json_get(root, "t"), NULL);
            const char *id =
                holo_json_get_string(holo_json_get(root, "id"), NULL);
            long long offset = 0;
            if (token == NULL || id == NULL ||
                !holo_json_get_integer(holo_json_get(root, "off"), &offset)) {
                holo_json_free(line);
                break;
            }
            if (count == capacity) {
                capacity *= 2;
                TextEntry *grown =
                    (TextEntry *)realloc(entries, capacity * sizeof(TextEntry));
                if (grown == NULL) {
                    holo_json_free(line);
                    break;
                }
                entries = grown;
            }
            entries[count].token = strdup(token);
            entries[count].id = strdup(id);
            entries[count].offset = (size_t)offset;
            entries[count].node = 0;
            entries[count].pos = 0;
            holo_json_free(line);
            if (entries[count].token == NULL || entries[count].id == NULL) {
                break;
            }
            count++;
        }
        if (end >= length) {
            break;
        }
        start = end + 1;
    }
    free(text);
    int entries_sorted = 1;
    for (size_t i = 1; i < count; i++) {
        if (compare_text(&entries[i - 1], &entries[i]) > 0) {
            entries_sorted = 0;
            break;
        }
    }
    if (!entries_sorted)
        qsort(entries, count, sizeof(TextEntry), compare_text);
    store->text_entries = entries;
    store->text_count = count;
    snprintf(store->text_key, sizeof(store->text_key), "%s", "text");
    return 0;
}

void hsi_load_text_index(HoloStore *store, const char *dir) {
    /* M1 C2: an index that exists but cannot be proven fresh is STALE, not
     * absent. The difference is what lets MATCH scan instead of reporting a
     * confident empty result. */
    int present = 0;
    {
        const char *names[] = {"index/text.meta.json", "index/text.jsonl"};
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            char path[2048];
            if (hsi_join_path(path, sizeof(path), dir, names[i]) == 0) {
                FILE *probe = holo_fopen(path, "rb");
                if (probe != NULL) {
                    fclose(probe);
                    present = 1;
                }
            }
        }
    }
    store->text_state = HOLO_TEXT_INDEX_NONE;
    store->text_key[0] = '\0';
    if (load_segment_meta(store, dir) == 0) {
        store->text_state = HOLO_TEXT_INDEX_VALID;
        return;
    }
    free_segments(store);
    if (load_legacy_text_index(store, dir) == 0) {
        store->text_state = HOLO_TEXT_INDEX_VALID;
        return;
    }
    free_text_entries(store->text_entries, store->text_count);
    store->text_entries = NULL;
    store->text_count = 0;
    store->text_state = present ? HOLO_TEXT_INDEX_STALE : HOLO_TEXT_INDEX_NONE;
}

int holo_store_has_text_index(const HoloStore *store) {
    if (store == NULL) {
        return 0;
    }
    /* Honest access-path answer for the current backend: true only when an
     * index that is valid for this backend can actually answer MATCH. */
    return hsi_v1_usable(store) || hsi_legacy_usable(store);
}

HoloTextIndexState holo_store_text_index_state(const HoloStore *store) {
    if (store == NULL) {
        return HOLO_TEXT_INDEX_NONE;
    }
    if (hsi_v1_valid(store) || hsi_legacy_valid(store)) {
        return HOLO_TEXT_INDEX_VALID;
    }
    if (hsi_any_index_present(store)) {
        return HOLO_TEXT_INDEX_STALE;
    }
    return HOLO_TEXT_INDEX_NONE;
}

const char *holo_store_text_index_key(const HoloStore *store) {
    if (store == NULL) {
        return NULL;
    }
    if (hsi_v1_valid(store) && store->scan_key[0] != '\0') {
        return store->scan_key;
    }
    if (store->text_state != HOLO_TEXT_INDEX_VALID || store->text_key[0] == '\0') {
        return NULL;
    }
    return store->text_key;
}

/* ---- posting reads and legacy MATCH ------------------------------------ */
static size_t lower_bound_token(const HoloStore *store, const char *token) {
    size_t low = 0;
    size_t high = store->text_count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strcmp(store->text_entries[mid].token, token) < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    return low;
}

static long token_offset(const HoloStore *store, const char *token,
                         const char *id) {
    size_t low = lower_bound_token(store, token);
    while (low < store->text_count &&
           strcmp(store->text_entries[low].token, token) == 0) {
        if (strcmp(store->text_entries[low].id, id) == 0) {
            return (long)store->text_entries[low].offset;
        }
        low++;
    }
    return -1;
}

static int read_record(FILE *file, size_t index, uint8_t out[HOLO_RECORD_SIZE]) {
    if (fseek(file, (long)(index * HOLO_RECORD_SIZE), SEEK_SET) != 0) {
        return -1;
    }
    return fread(out, 1, HOLO_RECORD_SIZE, file) == HOLO_RECORD_SIZE ? 0 : -1;
}

/* Nodes holding `token` in one segment, sorted ascending (records are sorted
 * by (token, doc, offset), so doc order comes for free). */
static int segment_token_hits(const TextSegment *segment,
                              const uint8_t key[HOLO_TOKEN_FIELD], int want_offsets,
                              DocHit **out, size_t *out_count, char *error,
                              size_t error_len) {
    FILE *file = holo_fopen(segment->path, "rb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot open %s", segment->path);
        return -1;
    }
    size_t low = 0;
    size_t high = segment->entries;
    uint8_t record[HOLO_RECORD_SIZE];
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (read_record(file, mid, record) != 0) {
            fclose(file);
            snprintf(error, error_len, "cannot read %s", segment->path);
            return -1;
        }
        int cmp = memcmp(record, key, HOLO_TOKEN_FIELD);
        if (cmp < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    size_t capacity = 64;
    size_t count = 0;
    DocHit *hits = (DocHit *)malloc(capacity * sizeof(DocHit));
    if (hits == NULL) {
        fclose(file);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    if (fseek(file, (long)(low * HOLO_RECORD_SIZE), SEEK_SET) != 0) {
        free(hits);
        fclose(file);
        snprintf(error, error_len, "cannot seek %s", segment->path);
        return -1;
    }
    /* One fread per record cost ~1 s for a common character; read the token
     * range in 4096-record blocks instead. */
    const size_t block_records = 4096;
    uint8_t *block = (uint8_t *)malloc(block_records * HOLO_RECORD_SIZE);
    if (block == NULL) {
        free(hits);
        fclose(file);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    size_t index = low;
    long last_node = -1;
    int stop = 0;
    while (index < segment->entries && !stop) {
        size_t take = segment->entries - index;
        if (take > block_records) {
            take = block_records;
        }
        size_t got = fread(block, HOLO_RECORD_SIZE, take, file);
        for (size_t r = 0; r < got; r++) {
            const uint8_t *entry = block + r * HOLO_RECORD_SIZE;
            if (memcmp(entry, key, HOLO_TOKEN_FIELD) != 0) {
                stop = 1;
                break;
            }
            size_t node = hsi_get_u32(entry + 16);
            size_t pos = hsi_get_u32(entry + 20);
            size_t offset = hsi_get_u32(entry + 24);
            if ((long)node == last_node) {
                continue;
            }
            last_node = (long)node;
            if (count == capacity) {
                capacity *= 2;
                DocHit *grown = (DocHit *)realloc(hits, capacity * sizeof(DocHit));
                if (grown == NULL) {
                    free(block);
                    free(hits);
                    fclose(file);
                    snprintf(error, error_len, "out of memory");
                    return -1;
                }
                hits = grown;
            }
            hits[count].node = node;
            hits[count].offset = want_offsets ? offset : 0;
            hits[count].pos = pos;
            count++;
        }
        index += got;
        if (got < take) {
            break;
        }
    }
    free(block);
    fclose(file);
    *out = hits;
    *out_count = count;
    return 0;
}

/* Returns 0 and fills *count on success; -1 when any segment could not be
 * read or failed its digest. A partial count is never returned. */
static int match_segments(const HoloStore *store, const char *query,
                          size_t *out, size_t *offsets, size_t cap,
                          size_t *count, char *error, size_t error_len) {
    char tokens[HOLO_MAX_QUERY_TOKENS][HOLO_TOKEN_MAX];
    size_t token_offsets[HOLO_MAX_QUERY_TOKENS];
    size_t token_count =
        hsi_tokenize(query, tokens, token_offsets, HOLO_MAX_QUERY_TOKENS);
    if (token_count == 0) {
        *count = 0;
        return 0;
    }
    uint8_t key[HOLO_TOKEN_FIELD];
    size_t total = 0;
    for (size_t s = 0; s < store->segment_count; s++) {
        const TextSegment *segment = &store->segments[s];
        hsi_encode_token(key, tokens[0]);
        DocHit *hits = NULL;
        size_t hit_count = 0;
        if (!hsi_segment_trusted(store, s)) {
            snprintf(error, error_len,
                     "text index segment %lu is not trustworthy",
                     (unsigned long)s);
            return -1;
        }
        if (segment_token_hits(segment, key, 1, &hits, &hit_count, error,
                               error_len) != 0) {
            free(hits);
            return -1;
        }
        for (size_t t = 1; t < token_count && hit_count > 0; t++) {
            hsi_encode_token(key, tokens[t]);
            DocHit *others = NULL;
            size_t other_count = 0;
            if (segment_token_hits(segment, key, 0, &others, &other_count,
                                   error, error_len) != 0) {
                free(hits);
                free(others);
                return -1;
            }
            /* Both lists are sorted by node: intersect without extra sorting. */
            size_t a = 0;
            size_t b = 0;
            size_t keep = 0;
            while (a < hit_count && b < other_count) {
                if (hits[a].node < others[b].node) {
                    a++;
                } else if (hits[a].node > others[b].node) {
                    b++;
                } else {
                    hits[keep++] = hits[a];
                    a++;
                    b++;
                }
            }
            hit_count = keep;
            free(others);
        }
        for (size_t h = 0; h < hit_count; h++) {
            if (out != NULL && total < cap) {
                out[total] = hits[h].node;
                if (offsets != NULL) {
                    offsets[total] = hits[h].offset;
                }
            }
            total++;
        }
        free(hits);
    }
    *count = total;
    return 0;
}

int hsi_legacy_match_attempt(const HoloStore *store, const char *query,
                                size_t *out, size_t *offsets, size_t cap,
                                size_t *count) {
    if (store->text_state == HOLO_TEXT_INDEX_VALID && !store->index_damaged) {
        if (store->segment_count > 0) {
            char error[256];
            size_t c = 0;
            if (match_segments(store, query, out, offsets, cap, &c, error,
                               sizeof(error)) == 0) {
                *count = c;
                return 0;
            }
            ((HoloStore *)store)->index_damaged = 1;
            return -1;
        }
        if (store->text_entries == NULL) {
            if (store->node_count == 0) {
                *count = 0;
                return 0;
            }
            ((HoloStore *)store)->index_damaged = 1;
            return -1;
        }
        {
            char tokens[HOLO_MAX_QUERY_TOKENS][HOLO_TOKEN_MAX];
            size_t token_offsets[HOLO_MAX_QUERY_TOKENS];
            size_t token_count =
                hsi_tokenize(query, tokens, token_offsets, HOLO_MAX_QUERY_TOKENS);
            if (token_count == 0) {
                *count = 0;
                return 0;
            }
            size_t low = lower_bound_token(store, tokens[0]);
            const char *last_id = NULL;
            size_t matches = 0;
            while (low < store->text_count &&
                   strcmp(store->text_entries[low].token, tokens[0]) == 0) {
                const char *id = store->text_entries[low].id;
                if (last_id != NULL && strcmp(last_id, id) == 0) {
                    low++;
                    continue;
                }
                last_id = id;
                int all = 1;
                for (size_t t = 1; t < token_count; t++) {
                    if (token_offset(store, tokens[t], id) < 0) {
                        all = 0;
                        break;
                    }
                }
                if (all) {
                    long node = hsi_lookup_id(store, id);
                    if (node >= 0) {
                        if (out != NULL && matches < cap) {
                            out[matches] = (size_t)node;
                            if (offsets != NULL) {
                                offsets[matches] = store->text_entries[low].offset;
                            }
                        }
                        matches++;
                    }
                }
                low++;
            }
            *count = matches;
            return 0;
        }
    }
    return -1;
}

/* ---- scan property, segment verification, posting positions ------------ */
const char *hsi_text_property(const HoloStore *store) {
    if (store->scan_key[0] != '\0') {
        return store->scan_key;
    }
    return store->text_key[0] != '\0' ? store->text_key : "text";
}

/*
 * M1 C2 scan fallback. MATCH has an equivalent path that does not depend on
 * the index, so a NONE or STALE index degrades to a scan instead of reporting
 * "no hits": a successful empty result must never stand in for "I could not
 * answer". Callers read holo_store_text_index_state() to report the reason.
 */
/*
 * Verifies the digest of one segment on first use in this open, then caches the
 * answer for the rest of the open. The cheap open-time checks (file exists,
 * length matches the entry count) cannot catch a same-length edit inside the
 * postings; this can. Any later change is still caught, because every query
 * reopens the file and a failed read is an error, never a hit count.
 */
int hsi_segment_trusted(const HoloStore *store, size_t index) {
    if (index >= store->segment_count) {
        return 0;
    }
    HoloStore *mutable_store = (HoloStore *)store;
    TextSegment *segment = &mutable_store->segments[index];
    if (segment->verified > 0) {
        return 1;
    }
    if (segment->verified < 0) {
        return 0;
    }
    if (segment->sha256[0] == '\0') {
        segment->verified = -1;
        return 0;
    }
    char actual[65];
    if (hsi_digest_path(segment->path, actual) != 0 ||
        strcmp(actual, segment->sha256) != 0) {
        segment->verified = -1;
        mutable_store->index_damaged = 1;
        return 0;
    }
    segment->verified = 1;
    return 1;
}

int hsi_segment_token_positions(const TextSegment *segment,
                                   const uint8_t key[HOLO_TOKEN_FIELD],
                                   DocHit **out, size_t *out_count, char *error,
                                   size_t error_len) {
    FILE *file = holo_fopen(segment->path, "rb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot open %s", segment->path);
        return -1;
    }
    size_t low = 0;
    size_t high = segment->entries;
    uint8_t record[HOLO_RECORD_SIZE];
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (read_record(file, mid, record) != 0) {
            fclose(file);
            snprintf(error, error_len, "cannot read %s", segment->path);
            return -1;
        }
        if (memcmp(record, key, HOLO_TOKEN_FIELD) < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    size_t capacity = 64;
    size_t count = 0;
    DocHit *hits = (DocHit *)malloc(capacity * sizeof(DocHit));
    if (hits == NULL) {
        fclose(file);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    if (fseek(file, (long)(low * HOLO_RECORD_SIZE), SEEK_SET) != 0) {
        free(hits);
        fclose(file);
        snprintf(error, error_len, "cannot seek %s", segment->path);
        return -1;
    }
    const size_t block_records = 4096;
    uint8_t *block = (uint8_t *)malloc(block_records * HOLO_RECORD_SIZE);
    if (block == NULL) {
        free(hits);
        fclose(file);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    size_t index = low;
    int stop = 0;
    while (index < segment->entries && !stop) {
        size_t take = segment->entries - index;
        if (take > block_records) {
            take = block_records;
        }
        size_t got = fread(block, HOLO_RECORD_SIZE, take, file);
        for (size_t r = 0; r < got; r++) {
            const uint8_t *entry = block + r * HOLO_RECORD_SIZE;
            if (memcmp(entry, key, HOLO_TOKEN_FIELD) != 0) {
                stop = 1;
                break;
            }
            if (count == capacity) {
                capacity *= 2;
                DocHit *grown = (DocHit *)realloc(hits, capacity * sizeof(DocHit));
                if (grown == NULL) {
                    free(block);
                    free(hits);
                    fclose(file);
                    snprintf(error, error_len, "out of memory");
                    return -1;
                }
                hits = grown;
            }
            hits[count].node = hsi_get_u32(entry + 16);
            hits[count].pos = hsi_get_u32(entry + 20);
            hits[count].offset = hsi_get_u32(entry + 24);
            count++;
        }
        index += got;
        if (got < take) {
            break;
        }
    }
    free(block);
    fclose(file);
    *out = hits;
    *out_count = count;
    return 0;
}

/* ---- index definition identity ----------------------------------------- */
const char *holo_store_index_definition_id(const HoloStore *store) {
    if (store == NULL) {
        return NULL;
    }
    if (hsi_v1_valid(store) && store->index_v1_definition[0] != '\0') {
        return store->index_v1_definition;
    }
    if (store->text_state != HOLO_TEXT_INDEX_VALID ||
        store->index_definition_id[0] == '\0') {
        return NULL;
    }
    return store->index_definition_id;
}
