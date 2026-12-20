/* SPDX-License-Identifier: Apache-2.0 */
/* holo-index reader: bounded decoding, manifest/identity/coverage validation,
 * per-token checksummed slices, and the MATCH / PHRASE / NEAR query engine.
 * See include/holo/index.h and docs/index-v1.md. */
#include "index_internal.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "holo/io.h"
#include "holo/json.h"
#include "holo/sha256.h"

#define HIDX_REASON 320

typedef struct HidxDirPage {
    uint64_t offset; /* relative to the dictionary area */
    uint32_t bytes;
    uint16_t entries;
    uint8_t first_len;
    uint8_t first[HOLO_INDEX_KEY_MAX + 1];
} HidxDirPage;

typedef struct HidxTokenRef {
    uint32_t groups;
    uint32_t occ;
    uint32_t group_bytes;
    uint32_t offset_bytes;
    uint32_t pos_bytes;
    uint64_t slice_offset; /* relative to the postings area */
    uint64_t head_hash64;  /* FNV-1a over group stream || offset stream */
    uint64_t slice_hash64; /* FNV-1a over group || offset || positions */
} HidxTokenRef;

typedef struct HidxSegRuntime {
    FILE *file;
    HidxDirPage *pages;
    size_t page_count;
    size_t page_capacity;
    /* Header fields (validated against the manifest). */
    uint64_t dict_offset, dict_bytes, dict_hash64;
    uint64_t dir_offset, dir_bytes, dir_hash64;
    uint64_t postings_offset, postings_bytes;
    uint64_t postings_count, groups_count;
} HidxSegRuntime;

struct HoloIndex {
    char store_dir[2048];
    char instance_dir[2048];
    HoloIndexBinding binding;
    HoloIndexInfo info;
    HidxSegRuntime *segs;
    size_t seg_count;
    HoloIndexStatus state;
    char reason[HIDX_REASON];
};

/* ---- small helpers ------------------------------------------------------- */
static void set_reason(char *reason, size_t reason_len, const char *text) {
    if (reason != NULL && reason_len > 0) {
        snprintf(reason, reason_len, "%s", text == NULL ? "" : text);
    }
}

static int fail_status(HoloIndexStatus *status, char *reason, size_t rlen,
                       HoloIndexStatus code, const char *text) {
    if (status != NULL) {
        *status = code;
    }
    set_reason(reason, rlen, text);
    return -1;
}

static int hex64_ok(const char *text) {
    if (text == NULL || strlen(text) != 64) {
        return 0;
    }
    for (size_t i = 0; i < 64; i++) {
        char c = text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static int safe_token(const char *text, size_t max_len) {
    if (text == NULL || text[0] == '\0' || strlen(text) > max_len) {
        return 0;
    }
    for (const char *p = text; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return 0;
        }
    }
    return strcmp(text, ".") != 0 && strcmp(text, "..") != 0;
}

static int all_digits(const char *text) {
    if (text == NULL || text[0] == '\0') {
        return 0;
    }
    for (const char *p = text; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return 0;
        }
    }
    return 1;
}

/* Generation directory name: "g-" + at least four digits. */
static int safe_generation(const char *text) {
    if (text == NULL || strncmp(text, "g-", 2) != 0) {
        return 0;
    }
    size_t len = strlen(text);
    return len >= 6 && len <= 31 && all_digits(text + 2);
}

/* Physical volume file name: "vol-" + at least four digits + ".hidx". The
 * number is a physical label and never enters the identity. */
static int safe_volume_name(const char *text) {
    if (text == NULL || strncmp(text, "vol-", 4) != 0) {
        return 0;
    }
    size_t len = strlen(text);
    if (len < 13 || len > 63 || strcmp(text + len - 5, ".hidx") != 0) {
        return 0;
    }
    for (size_t i = 4; i + 5 < len; i++) {
        if (text[i] < '0' || text[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static int known_key(const char *key, const char *const *allowed,
                     size_t allowed_count) {
    for (size_t i = 0; i < allowed_count; i++) {
        if (strcmp(key, allowed[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Every object key must be in the allowed list (closed schema). */
static int check_closed_object(const HoloJsonValue *object, const char *what,
                               const char *const *allowed, size_t allowed_count,
                               char *reason, size_t rlen, HoloIndexStatus *st) {
    size_t n = holo_json_size(object);
    for (size_t i = 0; i < n; i++) {
        const char *key = holo_json_key(object, i);
        if (key == NULL || !known_key(key, allowed, allowed_count)) {
            char text[160];
            snprintf(text, sizeof(text), "%s has unknown field '%s'", what,
                     key == NULL ? "?" : key);
            return fail_status(st, reason, rlen, HOLO_INDEX_MISMATCH, text);
        }
    }
    return 0;
}

static int json_str(const HoloJsonValue *root, const char *key, char *out,
                    size_t out_len, int required, char *reason, size_t rlen,
                    HoloIndexStatus *st) {
    const HoloJsonValue *value = holo_json_get(root, key);
    const char *text = value == NULL ? NULL : holo_json_get_string(value, NULL);
    if (text == NULL) {
        if (!required && value == NULL) {
            if (out_len > 0) {
                out[0] = '\0';
            }
            return 0;
        }
        char msg[160];
        snprintf(msg, sizeof(msg), "manifest field '%s' is missing or not a string",
                 key);
        return fail_status(st, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    if (strlen(text) >= out_len) {
        char msg[160];
        snprintf(msg, sizeof(msg), "manifest field '%s' is too long", key);
        return fail_status(st, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    memcpy(out, text, strlen(text) + 1);
    return 0;
}

static int json_u64(const HoloJsonValue *root, const char *key,
                    unsigned long long *out, char *reason, size_t rlen,
                    HoloIndexStatus *st) {
    const HoloJsonValue *value = holo_json_get(root, key);
    long long number = 0;
    if (value == NULL || !holo_json_get_integer(value, &number) || number < 0) {
        char msg[160];
        snprintf(msg, sizeof(msg), "manifest field '%s' is missing or not a non-negative integer",
                 key);
        return fail_status(st, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    *out = (unsigned long long)number;
    return 0;
}

/* ---- manifest ------------------------------------------------------------ */
static void hidx_info_reset_local(HoloIndexInfo *info) {
    free(info->segments);
    info->segments = NULL;
    info->segment_count = 0;
}

void hidx_info_reset(HoloIndexInfo *info) {
    if (info != NULL) {
        hidx_info_reset_local(info);
    }
}

static int parse_manifest_text(const char *text, size_t len, HoloIndexInfo *info,
                               HoloIndexStatus *status, char *reason,
                               size_t rlen) {
    static const char *const root_keys[] = {
        "format", "version", "model", "model_version", "mapping", "field",
        "tokenizer", "algorithm", "definition_id", "content_sha256", "doc_count",
        "postings", "tokens", "source", "segments", "identity_sha256",
        "created_utc", "generator"};
    static const char *const source_keys[] = {"size", "mtime_ns",
                                              "sample_sha256"};
    static const char *const segment_keys[] = {
        "file", "sha256", "bytes", "doc_first", "doc_count", "postings",
        "tokens"};
    memset(info, 0, sizeof(*info));
    char json_error[256];
    HoloJson *doc = holo_json_parse(text, len, json_error, sizeof(json_error));
    if (doc == NULL) {
        char msg[320];
        snprintf(msg, sizeof(msg), "manifest is not valid JSON: %s", json_error);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    const HoloJsonValue *root = holo_json_root(doc);
    char format[32], model[64], mapping[64], field[256], algorithm[32];
    char definition[65], content[65], identity[65];
    unsigned long long version = 0, model_version = 0, tokenizer = 0;
    unsigned long long doc_count = 0, postings = 0, tokens = 0;
    int rc = -1;
    if (holo_json_type(root) != HOLO_JSON_OBJECT) {
        fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                    "manifest root is not an object");
        goto done;
    }
    if (check_closed_object(root, "manifest", root_keys,
                            sizeof(root_keys) / sizeof(root_keys[0]), reason,
                            rlen, status) != 0) {
        goto done;
    }
    if (json_str(root, "format", format, sizeof(format), 1, reason, rlen,
                 status) != 0 ||
        json_u64(root, "version", &version, reason, rlen, status) != 0 ||
        json_str(root, "model", model, sizeof(model), 1, reason, rlen,
                 status) != 0 ||
        json_u64(root, "model_version", &model_version, reason, rlen, status) != 0 ||
        json_str(root, "mapping", mapping, sizeof(mapping), 1, reason, rlen,
                 status) != 0 ||
        json_str(root, "field", field, sizeof(field), 1, reason, rlen,
                 status) != 0 ||
        json_u64(root, "tokenizer", &tokenizer, reason, rlen, status) != 0 ||
        json_str(root, "algorithm", algorithm, sizeof(algorithm), 1, reason,
                 rlen, status) != 0 ||
        json_str(root, "definition_id", definition, sizeof(definition), 1,
                 reason, rlen, status) != 0 ||
        json_str(root, "content_sha256", content, sizeof(content), 1, reason,
                 rlen, status) != 0 ||
        json_u64(root, "doc_count", &doc_count, reason, rlen, status) != 0 ||
        json_u64(root, "postings", &postings, reason, rlen, status) != 0 ||
        json_u64(root, "tokens", &tokens, reason, rlen, status) != 0 ||
        json_str(root, "identity_sha256", identity, sizeof(identity), 1, reason,
                 rlen, status) != 0) {
        goto done;
    }
    if (strcmp(format, HOLO_INDEX_FORMAT) != 0) {
        char msg[160];
        snprintf(msg, sizeof(msg), "unsupported index format '%s' (want %s)",
                 format, HOLO_INDEX_FORMAT);
        fail_status(status, reason, rlen, HOLO_INDEX_UNSUPPORTED, msg);
        goto done;
    }
    if (version != HOLO_INDEX_VERSION) {
        char msg[160];
        snprintf(msg, sizeof(msg), "unsupported index version %llu (want %d)",
                 version, HOLO_INDEX_VERSION);
        fail_status(status, reason, rlen, HOLO_INDEX_UNSUPPORTED, msg);
        goto done;
    }
    if (field[0] == '\0' || model[0] == '\0' || mapping[0] == '\0' ||
        algorithm[0] == '\0' || !hex64_ok(definition) ||
        !hex64_ok(content) || !hex64_ok(identity)) {
        fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                    "manifest has an empty or malformed identity field");
        goto done;
    }
    if (tokenizer > 0x7FFFFFFFULL || model_version > 0x7FFFFFFFULL ||
        doc_count > 0xFFFFFFFFULL) {
        fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                    "manifest numeric field out of range");
        goto done;
    }
    {
        char expected_def[65];
        holo_index_definition_id(field, (int)tokenizer, algorithm,
                                 expected_def);
        if (strcmp(expected_def, definition) != 0) {
            fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH,
                        "definition_id does not match field/tokenizer/algorithm");
            goto done;
        }
    }
    const HoloJsonValue *source = holo_json_get(root, "source");
    if (source == NULL || holo_json_type(source) != HOLO_JSON_OBJECT ||
        check_closed_object(source, "manifest.source", source_keys,
                            sizeof(source_keys) / sizeof(source_keys[0]), reason,
                            rlen, status) != 0) {
        if (status != NULL && *status == HOLO_INDEX_OK) {
            fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                        "manifest.source is missing or not an object");
        }
        goto done;
    }
    unsigned long long source_size = 0, source_mtime = 0;
    char sample[65];
    if (json_u64(source, "size", &source_size, reason, rlen, status) != 0 ||
        json_u64(source, "mtime_ns", &source_mtime, reason, rlen, status) != 0 ||
        json_str(source, "sample_sha256", sample, sizeof(sample), 1, reason,
                 rlen, status) != 0) {
        goto done;
    }
    if (!hex64_ok(sample)) {
        fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                    "manifest.source.sample_sha256 is not 64 lowercase hex");
        goto done;
    }
    const HoloJsonValue *segments = holo_json_get(root, "segments");
    if (segments == NULL || holo_json_type(segments) != HOLO_JSON_ARRAY) {
        fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                    "manifest.segments is missing or not an array");
        goto done;
    }
    size_t seg_count = holo_json_size(segments);
    if (seg_count > HOLO_INDEX_MAX_SEGMENTS) {
        fail_status(status, reason, rlen, HOLO_INDEX_OVERFLOW,
                    "manifest has too many segments");
        goto done;
    }
    if (doc_count == 0 && seg_count != 0) {
        fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH,
                    "coverage: doc_count 0 requires zero segments");
        goto done;
    }
    if (doc_count > 0 && seg_count == 0) {
        fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH,
                    "coverage: non-empty source requires at least one segment");
        goto done;
    }
    HoloIndexSegmentMeta *metas = (HoloIndexSegmentMeta *)calloc(
        seg_count == 0 ? 1 : seg_count, sizeof(HoloIndexSegmentMeta));
    if (metas == NULL) {
        fail_status(status, reason, rlen, HOLO_INDEX_OOM, "out of memory");
        goto done;
    }
    unsigned long long sum_docs = 0, sum_postings = 0, sum_tokens = 0;
    int have_created = 0, have_generator = 0;
    for (size_t i = 0; i < seg_count; i++) {
        const HoloJsonValue *item = holo_json_at(segments, i);
        char what[48];
        snprintf(what, sizeof(what), "manifest.segments[%lu]", (unsigned long)i);
        if (item == NULL || holo_json_type(item) != HOLO_JSON_OBJECT ||
            check_closed_object(item, what, segment_keys,
                                sizeof(segment_keys) / sizeof(segment_keys[0]),
                                reason, rlen, status) != 0) {
            if (status != NULL && *status == HOLO_INDEX_OK) {
                char msg[96];
                snprintf(msg, sizeof(msg), "%s is not an object", what);
                fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
            }
            free(metas);
            goto done;
        }
        HoloIndexSegmentMeta *meta = &metas[i];
        unsigned long long bytes = 0, doc_first = 0, seg_docs = 0, seg_postings = 0;
        unsigned long long seg_tokens = 0;
        if (json_str(item, "file", meta->file, sizeof(meta->file), 1, reason,
                     rlen, status) != 0 ||
            json_str(item, "sha256", meta->sha256, sizeof(meta->sha256), 1,
                     reason, rlen, status) != 0 ||
            json_u64(item, "bytes", &bytes, reason, rlen, status) != 0 ||
            json_u64(item, "doc_first", &doc_first, reason, rlen, status) != 0 ||
            json_u64(item, "doc_count", &seg_docs, reason, rlen, status) != 0 ||
            json_u64(item, "postings", &seg_postings, reason, rlen, status) != 0 ||
            json_u64(item, "tokens", &seg_tokens, reason, rlen, status) != 0) {
            free(metas);
            goto done;
        }
        if (!safe_volume_name(meta->file)) {
            char msg[160];
            snprintf(msg, sizeof(msg), "coverage: segment[%lu] file name '%s' is not vol-NNNN.hidx",
                     (unsigned long)i, meta->file);
            fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH, msg);
            free(metas);
            goto done;
        }
        for (size_t j = 0; j < i; j++) {
            if (strcmp(metas[j].file, meta->file) == 0) {
                fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH,
                            "coverage: duplicate segment file name");
                free(metas);
                goto done;
            }
        }
        if (!hex64_ok(meta->sha256) || bytes == 0 || bytes > (1ULL << 62) ||
            doc_first > 0xFFFFFFFFULL || seg_docs == 0 ||
            seg_docs > 0xFFFFFFFFULL || seg_postings > (1ULL << 62) ||
            seg_tokens > 0xFFFFFFFFULL) {
            fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                        "manifest segment field is malformed or out of range");
            free(metas);
            goto done;
        }
        if ((seg_tokens == 0) != (seg_postings == 0)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "coverage: segment %s has tokens/postings mismatch "
                     "(%llu tokens, %llu postings)", meta->file, seg_tokens,
                     seg_postings);
            fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH, msg);
            free(metas);
            goto done;
        }
        if (doc_first != sum_docs) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "coverage: segment %s starts at doc %llu but previous "
                     "segments cover %llu docs", meta->file, doc_first, sum_docs);
            fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH, msg);
            free(metas);
            goto done;
        }
        sum_docs += seg_docs;
        if (sum_docs > doc_count) {
            fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH,
                        "coverage: segments overlap or extend past doc_count");
            free(metas);
            goto done;
        }
        meta->bytes = bytes;
        meta->doc_first = (unsigned int)doc_first;
        meta->doc_count = (unsigned int)seg_docs;
        meta->postings = seg_postings;
        meta->tokens = (unsigned int)seg_tokens;
        sum_postings += seg_postings;
        sum_tokens += seg_tokens;
    }
    {
        char extra[128];
        snprintf(extra, sizeof(extra), "manifest.created_utc");
        if (json_str(root, "created_utc", info->created_utc,
                     sizeof(info->created_utc), 0, reason, rlen, status) != 0) {
            free(metas);
            goto done;
        }
        have_created = info->created_utc[0] != '\0';
        (void)have_created;
        if (json_str(root, "generator", info->generator,
                     sizeof(info->generator), 0, reason, rlen, status) != 0) {
            free(metas);
            goto done;
        }
        have_generator = info->generator[0] != '\0';
        (void)have_generator;
    }
    if (sum_docs != doc_count) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "coverage: segments cover %llu of %llu documents", sum_docs,
                 doc_count);
        fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH, msg);
        free(metas);
        goto done;
    }
    if (sum_postings != postings || sum_tokens != tokens) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "coverage: manifest totals disagree with segment sums "
                 "(postings %llu vs %llu, tokens %llu vs %llu)", postings,
                 sum_postings, tokens, sum_tokens);
        fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH, msg);
        free(metas);
        goto done;
    }
    {
        char seg_sha[65 * HOLO_INDEX_MAX_SEGMENTS];
        unsigned long long seg_bytes[HOLO_INDEX_MAX_SEGMENTS];
        unsigned int seg_first[HOLO_INDEX_MAX_SEGMENTS];
        unsigned int seg_docs[HOLO_INDEX_MAX_SEGMENTS];
        unsigned long long seg_post[HOLO_INDEX_MAX_SEGMENTS];
        unsigned int seg_tok[HOLO_INDEX_MAX_SEGMENTS];
        for (size_t i = 0; i < seg_count; i++) {
            memcpy(seg_sha + i * 65, metas[i].sha256, 65);
            seg_bytes[i] = metas[i].bytes;
            seg_first[i] = metas[i].doc_first;
            seg_docs[i] = metas[i].doc_count;
            seg_post[i] = metas[i].postings;
            seg_tok[i] = metas[i].tokens;
        }
        HoloIndexIdentityInput input;
        memset(&input, 0, sizeof(input));
        input.format = format;
        input.version = (int)version;
        input.model = model;
        input.model_version = (int)model_version;
        input.mapping = mapping;
        input.field = field;
        input.tokenizer = (int)tokenizer;
        input.algorithm = algorithm;
        input.definition_id = definition;
        input.content_sha256 = content;
        input.doc_count = doc_count;
        input.postings = postings;
        input.tokens = tokens;
        input.segment_sha256 = seg_sha;
        input.segment_bytes = seg_bytes;
        input.segment_doc_first = seg_first;
        input.segment_doc_count = seg_docs;
        input.segment_postings = seg_post;
        input.segment_tokens = seg_tok;
        input.segment_count = seg_count;
        char computed[65];
        holo_index_identity(&input, computed);
        if (computed[0] == '\0' || strcmp(computed, identity) != 0) {
            fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH,
                        "identity_sha256 does not match the canonical manifest "
                        "identity (model/mapping/field/coverage/segments changed)");
            free(metas);
            goto done;
        }
    }
    snprintf(info->format, sizeof(info->format), "%s", format);
    info->version = (int)version;
    snprintf(info->model, sizeof(info->model), "%s", model);
    info->model_version = (int)model_version;
    snprintf(info->mapping, sizeof(info->mapping), "%s", mapping);
    snprintf(info->field, sizeof(info->field), "%s", field);
    info->tokenizer = (int)tokenizer;
    snprintf(info->algorithm, sizeof(info->algorithm), "%s", algorithm);
    snprintf(info->definition_id, sizeof(info->definition_id), "%s", definition);
    snprintf(info->content_sha256, sizeof(info->content_sha256), "%s", content);
    info->source_size = source_size;
    info->source_mtime_ns = source_mtime;
    snprintf(info->source_sample_sha256, sizeof(info->source_sample_sha256), "%s",
             sample);
    info->doc_count = doc_count;
    info->postings = postings;
    info->tokens = tokens;
    snprintf(info->identity_sha256, sizeof(info->identity_sha256), "%s", identity);
    info->segment_count = seg_count;
    info->segments = metas;
    rc = 0;
done:
    holo_json_free(doc);
    return rc;
}

static int load_manifest_file(const char *instance_dir, HoloIndexInfo *info,
                              HoloIndexStatus *status, char *reason,
                              size_t rlen) {
    char path[2200];
    uint8_t *text = NULL;
    size_t len = 0;
    if (hidx_path_join(path, sizeof(path), instance_dir, "manifest.json") != 0) {
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                           "instance path is too long");
    }
    if (!hidx_is_file(path) ||
        hidx_read_file(path, &text, &len, (size_t)HIDX_MANIFEST_MAX) != 0) {
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                           "manifest.json is missing or unreadable");
    }
    int rc = parse_manifest_text((const char *)text, len, info, status, reason,
                                 rlen);
    free(text);
    return rc;
}

static void binding_from_manifest(const HoloIndexInfo *info,
                                  HoloIndexBinding *binding) {
    memset(binding, 0, sizeof(*binding));
    binding->name[0] = '\0';
    snprintf(binding->field, sizeof(binding->field), "%s", info->field);
    snprintf(binding->model, sizeof(binding->model), "%s", info->model);
    binding->model_version = info->model_version;
    snprintf(binding->mapping, sizeof(binding->mapping), "%s", info->mapping);
    snprintf(binding->format, sizeof(binding->format), "%s", info->format);
    binding->version = info->version;
    binding->tokenizer = info->tokenizer;
    snprintf(binding->algorithm, sizeof(binding->algorithm), "%s",
             info->algorithm);
    snprintf(binding->definition_id, sizeof(binding->definition_id), "%s",
             info->definition_id);
    snprintf(binding->identity_sha256, sizeof(binding->identity_sha256), "%s",
             info->identity_sha256);
}

/* ---- segment header / directory / page ----------------------------------- */
static void close_runtime(HoloIndex *index) {
    if (index->segs != NULL) {
        for (size_t i = 0; i < index->seg_count; i++) {
            if (index->segs[i].file != NULL) {
                fclose(index->segs[i].file);
            }
            free(index->segs[i].pages);
        }
        free(index->segs);
        index->segs = NULL;
    }
    index->seg_count = 0;
}

static int seg_open(HoloIndex *index, size_t s, HoloIndexStatus *status,
                    char *reason, size_t rlen) {
    const HoloIndexSegmentMeta *meta = &index->info.segments[s];
    HidxSegRuntime *rt = &index->segs[s];
    char path[2400];
    memset(rt, 0, sizeof(*rt));
    if (hidx_path_join(path, sizeof(path), index->instance_dir, meta->file) != 0) {
        return fail_status(status, reason, rlen, HOLO_INDEX_IO,
                           "segment path is too long");
    }
    uint64_t actual_size = 0;
    if (!hidx_is_file(path)) {
        char msg[HIDX_REASON];
        snprintf(msg, sizeof(msg), "segment %s is missing", meta->file);
        return fail_status(status, reason, rlen, HOLO_INDEX_MISSING_SEGMENT, msg);
    }
    if (hidx_file_stat(path, &actual_size, NULL) != 0) {
        char msg[HIDX_REASON];
        snprintf(msg, sizeof(msg), "segment %s cannot be stat'ed", meta->file);
        return fail_status(status, reason, rlen, HOLO_INDEX_IO, msg);
    }
    if (actual_size != meta->bytes) {
        char msg[HIDX_REASON];
        snprintf(msg, sizeof(msg),
                 "segment %s size %llu differs from manifest bytes %llu "
                 "(truncated or extended)", meta->file,
                 (unsigned long long)actual_size, meta->bytes);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    rt->file = holo_fopen(path, "rb");
    if (rt->file == NULL) {
        char msg[HIDX_REASON];
        snprintf(msg, sizeof(msg), "segment %s cannot be opened", meta->file);
        return fail_status(status, reason, rlen, HOLO_INDEX_IO, msg);
    }
    uint8_t header[HOLO_IDX_HEADER_BYTES];
    if (hidx_read_at(rt->file, 0, header, sizeof(header)) != 0) {
        char msg[HIDX_REASON];
        snprintf(msg, sizeof(msg), "segment %s header is truncated", meta->file);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    if (memcmp(header, HOLO_IDX_MAGIC, 8) != 0) {
        char msg[HIDX_REASON];
        snprintf(msg, sizeof(msg), "segment %s has a bad magic", meta->file);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    uint32_t version = hidx_get_u32(header + 0x08);
    if (version != HOLO_INDEX_VERSION) {
        char msg[HIDX_REASON];
        snprintf(msg, sizeof(msg), "segment %s has unsupported version %lu",
                 meta->file, (unsigned long)version);
        return fail_status(status, reason, rlen, HOLO_INDEX_UNSUPPORTED, msg);
    }
    uint64_t stored_hash = hidx_get_u64(header + 0x78);
    if (holo_index_hash64(header, 0x78) != stored_hash) {
        char msg[HIDX_REASON];
        snprintf(msg, sizeof(msg), "segment %s header checksum mismatch",
                 meta->file);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    uint32_t header_bytes = hidx_get_u32(header + 0x0c);
    uint32_t flags = hidx_get_u32(header + 0x1c);
    uint32_t doc_first = hidx_get_u32(header + 0x10);
    uint32_t doc_count = hidx_get_u32(header + 0x14);
    uint32_t token_count = hidx_get_u32(header + 0x18);
    uint64_t file_bytes = hidx_get_u64(header + 0x20);
    rt->dict_offset = hidx_get_u64(header + 0x28);
    rt->dict_bytes = hidx_get_u64(header + 0x30);
    rt->dict_hash64 = hidx_get_u64(header + 0x38);
    rt->dir_offset = hidx_get_u64(header + 0x40);
    rt->dir_bytes = hidx_get_u64(header + 0x48);
    rt->dir_hash64 = hidx_get_u64(header + 0x50);
    rt->postings_offset = hidx_get_u64(header + 0x58);
    rt->postings_bytes = hidx_get_u64(header + 0x60);
    rt->postings_count = hidx_get_u64(header + 0x68);
    rt->groups_count = hidx_get_u64(header + 0x70);
    char msg[HIDX_REASON];
    if (header_bytes != HOLO_IDX_HEADER_BYTES || flags != 0 ||
        file_bytes != meta->bytes || doc_first != meta->doc_first ||
        doc_count != meta->doc_count || token_count != meta->tokens ||
        rt->postings_count != meta->postings ||
        rt->dict_offset != HOLO_IDX_HEADER_BYTES ||
        rt->dict_bytes > HIDX_DIR_MAX * 4 ||
        rt->dir_bytes > HIDX_DIR_MAX || rt->postings_bytes > HIDX_SLICE_MAX * 8 ||
        rt->dir_offset > file_bytes ||
        rt->dir_offset != HOLO_IDX_HEADER_BYTES + rt->dict_bytes ||
        rt->dir_offset > file_bytes || rt->dir_bytes > file_bytes - rt->dir_offset ||
        rt->postings_offset != rt->dir_offset + rt->dir_bytes ||
        rt->postings_offset > file_bytes ||
        rt->postings_bytes != file_bytes - rt->postings_offset ||
        rt->groups_count > rt->postings_count ||
        (rt->postings_count == 0) != (rt->groups_count == 0) ||
        (token_count == 0) != (rt->postings_count == 0)) {
        snprintf(msg, sizeof(msg),
                 "segment %s header fields disagree with the manifest or are "
                 "inconsistent", meta->file);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    if (rt->dir_bytes == 0) {
        if (token_count != 0) {
            snprintf(msg, sizeof(msg), "segment %s has tokens but no directory",
                     meta->file);
            return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
        }
        return 0;
    }
    uint8_t *dir = (uint8_t *)malloc((size_t)rt->dir_bytes);
    if (dir == NULL) {
        return fail_status(status, reason, rlen, HOLO_INDEX_OOM, "out of memory");
    }
    if (hidx_read_at(rt->file, rt->dir_offset, dir, (size_t)rt->dir_bytes) != 0) {
        free(dir);
        snprintf(msg, sizeof(msg), "segment %s directory is truncated",
                 meta->file);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    if (holo_index_hash64(dir, (size_t)rt->dir_bytes) != rt->dir_hash64) {
        free(dir);
        snprintf(msg, sizeof(msg), "segment %s directory checksum mismatch",
                 meta->file);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    size_t page_count = 0;
    size_t pos = 0;
    uint64_t expected_offset = 0;
    while (pos < rt->dir_bytes) {
        if (rt->dir_bytes - pos < 15) {
            free(dir);
            snprintf(msg, sizeof(msg), "segment %s directory entry is truncated",
                     meta->file);
            return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
        }
        uint64_t page_offset = hidx_get_u64(dir + pos);
        uint32_t page_bytes = hidx_get_u32(dir + pos + 8);
        uint16_t entries = hidx_get_u16(dir + pos + 12);
        uint8_t first_len = dir[pos + 14];
        if (page_count >= HOLO_IDX_MAX_DICT_PAGES || entries == 0 ||
            entries > HOLO_IDX_DICT_PAGE_ENTRIES || first_len == 0 ||
            pos + 15 + first_len > rt->dir_bytes) {
            free(dir);
            return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                               "segment directory entry is malformed");
        }
        if (page_offset != expected_offset || page_bytes < 10 + 46u * entries ||
            page_bytes > HIDX_PAGE_MAX ||
            page_offset > rt->dict_bytes ||
            page_bytes > rt->dict_bytes - page_offset) {
            free(dir);
            snprintf(msg, sizeof(msg),
                     "segment %s directory page bounds are malformed",
                     meta->file);
            return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
        }
        if (page_count == rt->page_capacity) {
            size_t next = rt->page_capacity == 0 ? 64 : rt->page_capacity * 2;
            HidxDirPage *grown = (HidxDirPage *)realloc(
                rt->pages, next * sizeof(HidxDirPage));
            if (grown == NULL) {
                free(dir);
                return fail_status(status, reason, rlen, HOLO_INDEX_OOM,
                                   "out of memory");
            }
            rt->pages = grown;
            rt->page_capacity = next;
        }
        HidxDirPage *page = &rt->pages[page_count];
        page->offset = page_offset;
        page->bytes = page_bytes;
        page->entries = entries;
        page->first_len = first_len;
        memcpy(page->first, dir + pos + 15, first_len);
        page->first[first_len] = '\0';
        pos += 15 + first_len;
        expected_offset += page_bytes;
        page_count++;
    }
    free(dir);
    if (pos != rt->dir_bytes || expected_offset != rt->dict_bytes ||
        page_count > HOLO_IDX_MAX_DICT_PAGES) {
        snprintf(msg, sizeof(msg),
                 "segment %s directory does not cover the dictionary area",
                 meta->file);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    rt->page_count = page_count;
    size_t total_entries = 0;
    for (size_t i = 0; i < page_count; i++) {
        total_entries += rt->pages[i].entries;
        if (i > 0 && hidx_key_cmp(rt->pages[i - 1].first,
                                  rt->pages[i - 1].first_len,
                                  rt->pages[i].first, rt->pages[i].first_len) >= 0) {
            snprintf(msg, sizeof(msg),
                     "segment %s directory first keys are not ascending",
                     meta->file);
            return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
        }
    }
    if (total_entries != token_count) {
        snprintf(msg, sizeof(msg),
                 "segment %s directory entry count %lu differs from header %lu",
                 meta->file, (unsigned long)total_entries,
                 (unsigned long)token_count);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    return 0;
}

/* Parse all entries of a dictionary page; verify its checksum and structure.
 * When `want_key` is non-NULL, fills *found/*out_ref on a match. Returns 0 when
 * the page is valid (found may be 0), -1 on corruption/OOM. */
static int seg_parse_page(HoloIndex *index, size_t s, size_t page_index,
                          const char *want_key, size_t want_len,
                          HidxTokenRef *out_ref, int *found,
                          HoloIndexStatus *status, char *reason, size_t rlen) {
    HidxSegRuntime *rt = &index->segs[s];
    const HidxDirPage *page = &rt->pages[page_index];
    char msg[HIDX_REASON];
    if (found != NULL) {
        *found = 0;
    }
    if (page->bytes < 10 || page->bytes > HIDX_PAGE_MAX) {
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                           "dictionary page size is out of range");
    }
    uint8_t *buf = (uint8_t *)malloc(page->bytes);
    if (buf == NULL) {
        return fail_status(status, reason, rlen, HOLO_INDEX_OOM, "out of memory");
    }
    if (hidx_read_at(rt->file, rt->dict_offset + page->offset, buf,
                     page->bytes) != 0) {
        free(buf);
        snprintf(msg, sizeof(msg), "segment %s dictionary page is truncated",
                 index->info.segments[s].file);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    size_t payload = page->bytes - 8;
    if (holo_index_hash64(buf, payload) != hidx_get_u64(buf + payload)) {
        free(buf);
        snprintf(msg, sizeof(msg),
                 "segment %s dictionary page checksum mismatch",
                 index->info.segments[s].file);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    uint16_t count = hidx_get_u16(buf);
    if (count != page->entries) {
        free(buf);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                           "dictionary page entry count differs from directory");
    }
    size_t pos = 2;
    const uint8_t *prev_key = NULL;
    size_t prev_len = 0;
    for (uint16_t i = 0; i < count; i++) {
        if (payload - pos < 1) {
            goto malformed;
        }
        uint8_t key_len = buf[pos++];
        if (key_len == 0 || payload - pos < (size_t)key_len + 44) {
            goto malformed;
        }
        const uint8_t *key = buf + pos;
        pos += key_len;
        HidxTokenRef ref;
        ref.groups = hidx_get_u32(buf + pos);
        ref.occ = hidx_get_u32(buf + pos + 4);
        ref.group_bytes = hidx_get_u32(buf + pos + 8);
        ref.offset_bytes = hidx_get_u32(buf + pos + 12);
        ref.pos_bytes = hidx_get_u32(buf + pos + 16);
        ref.slice_offset = hidx_get_u64(buf + pos + 20);
        ref.head_hash64 = hidx_get_u64(buf + pos + 28);
        ref.slice_hash64 = hidx_get_u64(buf + pos + 36);
        pos += 44;
        if ((i == 0) &&
            (key_len != page->first_len ||
             memcmp(key, page->first, key_len) != 0)) {
            goto malformed;
        }
        if (prev_key != NULL &&
            hidx_key_cmp(prev_key, prev_len, key, key_len) >= 0) {
            goto malformed;
        }
        prev_key = key;
        prev_len = key_len;
        if (ref.groups == 0 || ref.occ < ref.groups ||
            ref.group_bytes < (uint64_t)ref.groups * 2 ||
            ref.offset_bytes < (uint64_t)ref.groups ||
            ref.offset_bytes > (uint64_t)ref.groups * 10 ||
            ref.pos_bytes < (uint64_t)ref.occ ||
            ref.pos_bytes > (uint64_t)ref.occ * 10 ||
            ref.groups > index->info.segments[s].doc_count ||
            ref.slice_offset > rt->postings_bytes ||
            (uint64_t)ref.group_bytes + ref.offset_bytes + ref.pos_bytes >
                rt->postings_bytes - ref.slice_offset ||
            (uint64_t)ref.group_bytes + ref.offset_bytes >
                HIDX_SLICE_MAX ||
            (uint64_t)ref.group_bytes + ref.offset_bytes + ref.pos_bytes >
                HIDX_SLICE_MAX) {
            goto malformed;
        }
        if (want_key != NULL && key_len == want_len &&
            memcmp(key, want_key, want_len) == 0) {
            if (out_ref != NULL) {
                *out_ref = ref;
            }
            if (found != NULL) {
                *found = 1;
            }
        }
    }
    if (pos != payload) {
        goto malformed;
    }
    free(buf);
    return 0;
malformed:
    free(buf);
    snprintf(msg, sizeof(msg), "segment %s dictionary page is malformed",
             index->info.segments[s].file);
    return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
}

/* Returns 1 found, 0 absent, -1 corrupt/IO (status/reason set). */
static int seg_lookup(HoloIndex *index, size_t s, const char *key,
                      size_t key_len, HidxTokenRef *out_ref,
                      HoloIndexStatus *status, char *reason, size_t rlen) {
    HidxSegRuntime *rt = &index->segs[s];
    if (rt->page_count == 0) {
        return 0;
    }
    /* Last page whose first key <= target. */
    size_t lo = 0, hi = rt->page_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const HidxDirPage *page = &rt->pages[mid];
        if (hidx_key_cmp(page->first, page->first_len, (const uint8_t *)key,
                         key_len) <= 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) {
        return 0;
    }
    int found = 0;
    if (seg_parse_page(index, s, lo - 1, key, key_len, out_ref, &found,
                       status, reason, rlen) != 0) {
        return -1;
    }
    return found ? 1 : 0;
}

/* Read a byte range from the postings area of a segment. */
static int seg_read_postings(HoloIndex *index, size_t s, uint64_t offset,
                             uint64_t len, uint8_t **out, HoloIndexStatus *status,
                             char *reason, size_t rlen) {
    HidxSegRuntime *rt = &index->segs[s];
    char msg[HIDX_REASON];
    *out = NULL;
    if (len == 0 || len > HIDX_SLICE_MAX || offset > rt->postings_bytes ||
        len > rt->postings_bytes - offset) {
        snprintf(msg, sizeof(msg),
                 "segment %s posting range [%llu,+%llu) is out of bounds",
                 index->info.segments[s].file, (unsigned long long)offset,
                 (unsigned long long)len);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)len);
    if (buf == NULL) {
        return fail_status(status, reason, rlen, HOLO_INDEX_OOM, "out of memory");
    }
    if (hidx_read_at(rt->file, rt->postings_offset + offset, buf, (size_t)len) !=
        0) {
        free(buf);
        snprintf(msg, sizeof(msg), "segment %s posting slice is truncated",
                 index->info.segments[s].file);
        return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT, msg);
    }
    *out = buf;
    return 0;
}

/* ---- stream decoders ----------------------------------------------------- */
/* Decode a group stream into docs/freqs; requires exactly `groups` entries
 * consuming the whole buffer. */
int hidx_decode_groups(const uint8_t *buf, size_t len, uint32_t groups,
                         uint32_t doc_first, uint32_t doc_count,
                         uint32_t *docs, uint32_t *freqs, uint32_t *occ_out,
                         char *reason, size_t rlen) {
    size_t pos = 0;
    uint64_t prev_doc = 0;
    uint64_t occ = 0;
    for (uint32_t i = 0; i < groups; i++) {
        uint64_t delta = 0, freq = 0;
        if (!hidx_get_varint(buf, len, &pos, &delta) || delta == 0 ||
            !hidx_get_varint(buf, len, &pos, &freq) || freq == 0) {
            set_reason(reason, rlen, "posting group stream is truncated or has a zero delta/frequency");
            return -1;
        }
        uint64_t doc;
        if (i == 0) {
            if (delta - 1 >= doc_count) {
                set_reason(reason, rlen, "first posting document is outside the segment coverage");
                return -1;
            }
            doc = (uint64_t)doc_first + (delta - 1);
        } else {
            doc = prev_doc + delta;
            if (doc >= (uint64_t)doc_first + doc_count) {
                set_reason(reason, rlen, "posting document is outside the segment coverage");
                return -1;
            }
        }
        prev_doc = doc;
        occ += freq;
        if (occ > 0xFFFFFFFFULL) {
            set_reason(reason, rlen, "posting occurrence count overflows u32");
            return -1;
        }
        docs[i] = (uint32_t)doc;
        if (freqs != NULL) {
            freqs[i] = (uint32_t)freq;
        }
    }
    if (pos != len) {
        set_reason(reason, rlen, "posting group stream has trailing bytes");
        return -1;
    }
    if (occ_out != NULL) {
        *occ_out = (uint32_t)occ;
    }
    return 0;
}

static int decode_offsets(const uint8_t *buf, size_t len, uint32_t groups,
                          uint32_t *offsets, char *reason, size_t rlen) {
    size_t pos = 0;
    for (uint32_t i = 0; i < groups; i++) {
        uint64_t value = 0;
        if (!hidx_get_varint(buf, len, &pos, &value) || value > 0xFFFFFFFFULL) {
            set_reason(reason, rlen, "posting offset stream is truncated or overflows");
            return -1;
        }
        if (offsets != NULL) {
            offsets[i] = (uint32_t)value;
        }
    }
    if (pos != len) {
        set_reason(reason, rlen, "posting offset stream has trailing bytes");
        return -1;
    }
    return 0;
}

/* Skip `count` position varints, validating that each delta is >= 1 and that
 * the running position fits in u32. */
static int skip_positions(const uint8_t *buf, size_t len, size_t *cursor,
                          uint32_t count, char *reason, size_t rlen) {
    size_t pos = *cursor;
    uint64_t current = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t delta = 0;
        if (!hidx_get_varint(buf, len, &pos, &delta) || delta == 0) {
            set_reason(reason, rlen, "position stream is truncated or has a zero delta");
            return -1;
        }
        current = i == 0 ? delta - 1 : current + delta;
        if (current > 0xFFFFFFFFULL) {
            set_reason(reason, rlen, "position value overflows u32");
            return -1;
        }
    }
    *cursor = pos;
    return 0;
}

/* Decode `count` position deltas into out[0..count-1] (out must hold count). */
static int decode_positions(const uint8_t *buf, size_t len, size_t *cursor,
                            uint32_t count, uint32_t *out, char *reason,
                            size_t rlen) {
    size_t pos = *cursor;
    uint64_t current = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t delta = 0;
        if (!hidx_get_varint(buf, len, &pos, &delta) || delta == 0) {
            set_reason(reason, rlen, "position stream is truncated or has a zero delta");
            return -1;
        }
        current = i == 0 ? delta - 1 : current + delta;
        if (current > 0xFFFFFFFFULL) {
            set_reason(reason, rlen, "position value overflows u32");
            return -1;
        }
        out[i] = (uint32_t)current;
    }
    *cursor = pos;
    return 0;
}

/* ---- source freshness ---------------------------------------------------- */
static int check_source(const char *store_dir, const HoloIndexInfo *info,
                        int full_source, HoloIndexStatus *status, char *reason,
                        size_t rlen) {
    char nodes[2200];
    uint64_t size = 0, mtime = 0;
    if (hidx_path_join(nodes, sizeof(nodes), store_dir, "nodes.jsonl") != 0) {
        return fail_status(status, reason, rlen, HOLO_INDEX_SOURCE_MISSING,
                           "source path is too long");
    }
    if (hidx_file_stat(nodes, &size, &mtime) != 0) {
        return fail_status(status, reason, rlen, HOLO_INDEX_SOURCE_MISSING,
                           "source nodes.jsonl is missing or unreadable");
    }
    char msg[HIDX_REASON];
    if (full_source) {
        char digest[65];
        if (hidx_sha256_file(nodes, digest) != 0) {
            return fail_status(status, reason, rlen, HOLO_INDEX_SOURCE_MISSING,
                               "source nodes.jsonl could not be hashed");
        }
        if (strcmp(digest, info->content_sha256) != 0) {
            snprintf(msg, sizeof(msg),
                     "source content changed: nodes.jsonl sha256 %s does not "
                     "match index content_sha256 %s", digest,
                     info->content_sha256);
            return fail_status(status, reason, rlen, HOLO_INDEX_STALE, msg);
        }
        return 0;
    }
    if (size != info->source_size) {
        snprintf(msg, sizeof(msg),
                 "source size %llu differs from indexed size %llu",
                 (unsigned long long)size,
                 (unsigned long long)info->source_size);
        return fail_status(status, reason, rlen, HOLO_INDEX_STALE, msg);
    }
    if (mtime == info->source_mtime_ns) {
        char sample[65];
        if (hidx_source_fingerprint(nodes, size, sample) != 0) {
            return fail_status(status, reason, rlen, HOLO_INDEX_SOURCE_MISSING,
                               "source nodes.jsonl could not be fingerprinted");
        }
        if (strcmp(sample, info->source_sample_sha256) == 0) {
            return 0; /* fast path: stat matches and sampled content matches */
        }
        /* Same size and mtime but the sample differs: fall through to the full
         * digest so a same-length edit is classified, never trusted. */
    }
    {
        char digest[65];
        if (hidx_sha256_file(nodes, digest) != 0) {
            return fail_status(status, reason, rlen, HOLO_INDEX_SOURCE_MISSING,
                               "source nodes.jsonl could not be hashed");
        }
        if (strcmp(digest, info->content_sha256) != 0) {
            snprintf(msg, sizeof(msg),
                     "source content changed: nodes.jsonl sha256 %s does not "
                     "match index content_sha256 %s", digest,
                     info->content_sha256);
            return fail_status(status, reason, rlen, HOLO_INDEX_STALE, msg);
        }
    }
    return 0;
}

/* ---- deep verification of every posting slice ---------------------------- */
static int deep_check_entries(HoloIndex *index, HoloIndexStatus *status,
                              char *reason, size_t rlen,
                              unsigned long long *slices_out) {
    char msg[HIDX_REASON];
    for (size_t s = 0; s < index->seg_count; s++) {
        HidxSegRuntime *rt = &index->segs[s];
        const HoloIndexSegmentMeta *meta = &index->info.segments[s];
        uint64_t expected_slice = 0;
        unsigned long long sum_occ = 0, sum_groups = 0;
        uint64_t entries_seen = 0;
        const char *prev_key = NULL;
        size_t prev_len = 0;
        char *prev_copy = NULL;
        for (size_t pi = 0; pi < rt->page_count; pi++) {
            const HidxDirPage *page = &rt->pages[pi];
            uint8_t *buf = (uint8_t *)malloc(page->bytes);
            if (buf == NULL) {
                free(prev_copy);
                return fail_status(status, reason, rlen, HOLO_INDEX_OOM,
                                   "out of memory");
            }
            if (hidx_read_at(rt->file, rt->dict_offset + page->offset, buf,
                             page->bytes) != 0) {
                free(buf);
                free(prev_copy);
                snprintf(msg, sizeof(msg),
                         "segment %s dictionary page is truncated", meta->file);
                return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                                   msg);
            }
            size_t payload = page->bytes - 8;
            if (page->bytes < 10 || page->bytes > HIDX_PAGE_MAX ||
                holo_index_hash64(buf, payload) != hidx_get_u64(buf + payload)) {
                free(buf);
                free(prev_copy);
                snprintf(msg, sizeof(msg),
                         "segment %s dictionary page checksum mismatch",
                         meta->file);
                return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                                   msg);
            }
            uint16_t count = hidx_get_u16(buf);
            size_t pos = 2;
            if (count != page->entries) {
                free(buf);
                free(prev_copy);
                snprintf(msg, sizeof(msg),
                         "segment %s dictionary page entry count mismatch",
                         meta->file);
                return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                                   msg);
            }
            for (uint16_t i = 0; i < count; i++) {
                if (payload - pos < 1) {
                    goto malformed;
                }
                uint8_t key_len = buf[pos++];
                if (key_len == 0 || payload - pos < (size_t)key_len + 44) {
                    goto malformed;
                }
                const char *key = (const char *)buf + pos;
                pos += key_len;
                if ((entries_seen == 0) &&
                    (key_len != page->first_len ||
                     memcmp(key, page->first, key_len) != 0)) {
                    goto malformed;
                }
                if (prev_copy != NULL &&
                    hidx_key_cmp((const uint8_t *)prev_copy, prev_len,
                                 (const uint8_t *)key, key_len) >= 0) {
                    goto malformed;
                }
                HidxTokenRef ref;
                ref.groups = hidx_get_u32(buf + pos);
                ref.occ = hidx_get_u32(buf + pos + 4);
                ref.group_bytes = hidx_get_u32(buf + pos + 8);
                ref.offset_bytes = hidx_get_u32(buf + pos + 12);
                ref.pos_bytes = hidx_get_u32(buf + pos + 16);
                ref.slice_offset = hidx_get_u64(buf + pos + 20);
                ref.head_hash64 = hidx_get_u64(buf + pos + 28);
                ref.slice_hash64 = hidx_get_u64(buf + pos + 36);
                pos += 44;
                if (ref.groups == 0 || ref.occ < ref.groups ||
                    ref.group_bytes < (uint64_t)ref.groups * 2 ||
                    ref.offset_bytes < (uint64_t)ref.groups ||
                    ref.offset_bytes > (uint64_t)ref.groups * 10 ||
                    ref.pos_bytes < (uint64_t)ref.occ ||
                    ref.pos_bytes > (uint64_t)ref.occ * 10 ||
                    ref.groups > meta->doc_count ||
                    ref.slice_offset != expected_slice) {
                    goto malformed;
                }
                uint64_t total = (uint64_t)ref.group_bytes + ref.offset_bytes +
                                 ref.pos_bytes;
                if (total > HIDX_SLICE_MAX ||
                    ref.slice_offset > rt->postings_bytes ||
                    total > rt->postings_bytes - ref.slice_offset) {
                    goto malformed;
                }
                uint8_t *slice = NULL;
                if (seg_read_postings(index, s, ref.slice_offset, total, &slice,
                                      status, reason, rlen) != 0) {
                    free(buf);
                    free(prev_copy);
                    return -1;
                }
                uint64_t head_len = (uint64_t)ref.group_bytes + ref.offset_bytes;
                if (holo_index_hash64(slice, (size_t)head_len) != ref.head_hash64 ||
                    holo_index_hash64(slice, (size_t)total) != ref.slice_hash64) {
                    free(slice);
                    free(buf);
                    free(prev_copy);
                    snprintf(msg, sizeof(msg),
                             "segment %s posting slice checksum mismatch",
                             meta->file);
                    return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                                       msg);
                }
                uint32_t *docs = (uint32_t *)malloc(ref.groups * sizeof(uint32_t));
                uint32_t *freqs = (uint32_t *)malloc(ref.groups * sizeof(uint32_t));
                if (docs == NULL || freqs == NULL) {
                    free(docs);
                    free(freqs);
                    free(slice);
                    free(buf);
                    free(prev_copy);
                    return fail_status(status, reason, rlen, HOLO_INDEX_OOM,
                                       "out of memory");
                }
                uint32_t occ = 0;
                char why[160];
                if (hidx_decode_groups(slice, ref.group_bytes, ref.groups,
                                  meta->doc_first, meta->doc_count, docs, freqs,
                                  &occ, why, sizeof(why)) != 0 ||
                    occ != ref.occ ||
                    decode_offsets(slice + ref.group_bytes, ref.offset_bytes,
                                   ref.groups, NULL, why, sizeof(why)) != 0) {
                    free(docs);
                    free(freqs);
                    free(slice);
                    free(buf);
                    free(prev_copy);
                    snprintf(msg, sizeof(msg), "segment %s posting slice is malformed: %s",
                             meta->file, why);
                    return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                                       msg);
                }
                {
                    const uint8_t *pbase = slice + ref.group_bytes +
                                           ref.offset_bytes;
                    size_t ppos = 0;
                    for (uint32_t g = 0; g < ref.groups; g++) {
                        if (skip_positions(pbase, ref.pos_bytes, &ppos,
                                           freqs[g], why, sizeof(why)) != 0) {
                            free(docs);
                            free(freqs);
                            free(slice);
                            free(buf);
                            free(prev_copy);
                            snprintf(msg, sizeof(msg),
                                     "segment %s posting positions are malformed: %s",
                                     meta->file, why);
                            return fail_status(status, reason, rlen,
                                               HOLO_INDEX_CORRUPT, msg);
                        }
                    }
                    if (ppos != ref.pos_bytes) {
                        free(docs);
                        free(freqs);
                        free(slice);
                        free(buf);
                        free(prev_copy);
                        snprintf(msg, sizeof(msg),
                                 "segment %s posting position stream has trailing bytes",
                                 meta->file);
                        return fail_status(status, reason, rlen,
                                           HOLO_INDEX_CORRUPT, msg);
                    }
                }
                free(docs);
                free(freqs);
                free(slice);
                expected_slice += total;
                sum_occ += ref.occ;
                sum_groups += ref.groups;
                entries_seen++;
                free(prev_copy);
                prev_copy = (char *)malloc(key_len + 1);
                if (prev_copy == NULL) {
                    free(buf);
                    return fail_status(status, reason, rlen, HOLO_INDEX_OOM,
                                       "out of memory");
                }
                memcpy(prev_copy, key, key_len);
                prev_copy[key_len] = '\0';
                prev_len = key_len;
                continue;
            malformed:
                free(buf);
                free(prev_copy);
                snprintf(msg, sizeof(msg),
                         "segment %s dictionary entry is malformed",
                         meta->file);
                return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                                   msg);
            }
            if (pos != payload) {
                free(buf);
                free(prev_copy);
                snprintf(msg, sizeof(msg),
                         "segment %s dictionary page has trailing bytes",
                         meta->file);
                return fail_status(status, reason, rlen, HOLO_INDEX_CORRUPT,
                                   msg);
            }
            free(buf);
        }
        free(prev_copy);
        if (entries_seen != meta->tokens || expected_slice != rt->postings_bytes ||
            sum_occ != rt->postings_count || sum_groups != rt->groups_count) {
            snprintf(msg, sizeof(msg),
                     "segment %s deep totals disagree with header/manifest",
                     meta->file);
            return fail_status(status, reason, rlen, HOLO_INDEX_MISMATCH, msg);
        }
        if (slices_out != NULL) {
            *slices_out += entries_seen;
        }
    }
    return 0;
}

/* ---- open / close / info ------------------------------------------------- */
static int open_core(HoloIndex *index, const char *store_dir,
                     const char *instance_dir, HoloIndexStatus *status,
                     char *reason, size_t rlen) {
    char msg[HIDX_REASON];
    memset(&index->info, 0, sizeof(index->info));
    index->segs = NULL;
    index->seg_count = 0;
    index->state = HOLO_INDEX_NO_INDEX;
    index->reason[0] = '\0';
    snprintf(index->store_dir, sizeof(index->store_dir), "%s", store_dir);
    snprintf(index->instance_dir, sizeof(index->instance_dir), "%s",
             instance_dir);
    if (index->info.segments == NULL) {
        /* info is filled by load_manifest_file below. */
    }
    if (load_manifest_file(instance_dir, &index->info, status, reason, rlen) != 0) {
        return -1;
    }
    binding_from_manifest(&index->info, &index->binding);
    index->seg_count = index->info.segment_count;
    if (index->seg_count > 0) {
        index->segs = (HidxSegRuntime *)calloc(index->seg_count,
                                               sizeof(HidxSegRuntime));
        if (index->segs == NULL) {
            hidx_info_reset(&index->info);
            return fail_status(status, reason, rlen, HOLO_INDEX_OOM,
                               "out of memory");
        }
    }
    for (size_t s = 0; s < index->seg_count; s++) {
        if (seg_open(index, s, status, reason, rlen) != 0) {
            index->state = status != NULL ? *status : HOLO_INDEX_CORRUPT;
            set_reason(index->reason, sizeof(index->reason), reason);
            close_runtime(index);
            hidx_info_reset(&index->info);
            return -1;
        }
    }
    if (check_source(store_dir, &index->info, 0, status, reason, rlen) != 0) {
        index->state = status != NULL ? *status : HOLO_INDEX_STALE;
        set_reason(index->reason, sizeof(index->reason), reason);
        close_runtime(index);
        hidx_info_reset(&index->info);
        return -1;
    }
    if (status != NULL) {
        *status = HOLO_INDEX_OK;
    }
    set_reason(reason, rlen, "");
    index->state = HOLO_INDEX_OK;
    snprintf(msg, sizeof(msg), "");
    (void)msg;
    return 0;
}

HoloIndex *holo_index_open(const char *store_dir, const char *mount,
                           HoloIndexStatus *status, char *reason,
                           size_t reason_len) {
    if (status != NULL) {
        *status = HOLO_INDEX_NO_INDEX;
    }
    set_reason(reason, reason_len, "");
    if (store_dir == NULL) {
        if (status != NULL) {
            *status = HOLO_INDEX_BADARG;
        }
        set_reason(reason, reason_len, "invalid store path");
        return NULL;
    }
    char msg[HIDX_REASON];
    HoloIndexBinding binding;
    char dir[64];
    HoloIndexStatus local_status = HOLO_INDEX_NO_INDEX;
    if (hidx_registry_lookup(store_dir, mount, &binding, dir, sizeof(dir),
                             &local_status, msg, sizeof(msg)) != 0) {
        if (status != NULL) {
            *status = local_status;
        }
        set_reason(reason, reason_len, msg);
        return NULL;
    }
    char root[2100];
    if (hidx_path_join(root, sizeof(root), store_dir, HOLO_INDEX_MOUNTS_DIR) != 0) {
        fail_status(status, reason, reason_len, HOLO_INDEX_IO,
                    "store path is too long");
        return NULL;
    }
    char instance[2200];
    if (hidx_path_join(instance, sizeof(instance), root, dir) != 0) {
        fail_status(status, reason, reason_len, HOLO_INDEX_IO,
                    "index path is too long");
        return NULL;
    }
    if (!hidx_is_dir(instance)) {
        snprintf(msg, sizeof(msg), "mounted generation directory %s is missing",
                 dir);
        fail_status(status, reason, reason_len, HOLO_INDEX_MISSING_SEGMENT, msg);
        return NULL;
    }
    HoloIndex *index = (HoloIndex *)calloc(1, sizeof(HoloIndex));
    if (index == NULL) {
        fail_status(status, reason, reason_len, HOLO_INDEX_OOM, "out of memory");
        return NULL;
    }
    if (open_core(index, store_dir, instance, &local_status, msg, sizeof(msg)) != 0) {
        free(index);
        if (status != NULL) {
            *status = local_status;
        }
        set_reason(reason, reason_len, msg);
        return NULL;
    }
    /* The registry binding must agree with the manifest: a manifest or
     * registry edited on one side only is a binding mismatch, never used. */
    if (strcmp(binding.format, index->info.format) != 0 ||
        binding.version != index->info.version ||
        strcmp(binding.model, index->info.model) != 0 ||
        binding.model_version != index->info.model_version ||
        strcmp(binding.mapping, index->info.mapping) != 0 ||
        strcmp(binding.field, index->info.field) != 0 ||
        binding.tokenizer != index->info.tokenizer ||
        strcmp(binding.algorithm, index->info.algorithm) != 0 ||
        strcmp(binding.definition_id, index->info.definition_id) != 0 ||
        strcmp(binding.identity_sha256, index->info.identity_sha256) != 0) {
        snprintf(msg, sizeof(msg),
                 "registry binding for mount '%s' differs from the manifest "
                 "(field/model/version/mapping/identity)", binding.name);
        holo_index_close(index);
        fail_status(status, reason, reason_len, HOLO_INDEX_MISMATCH, msg);
        return NULL;
    }
    /* This reader implements exactly one model: the frozen legacy-compatible
     * tokenizer/token-posting model. Other models may be built, verified and
     * mounted alongside it (E05 coexistence) but this engine never answers
     * from them: model mismatch is rejected, not reinterpreted. */
    if (strcmp(index->info.model, HOLO_INDEX_MODEL) != 0 ||
        index->info.model_version != HOLO_INDEX_MODEL_VERSION ||
        strcmp(index->info.mapping, HOLO_INDEX_MAPPING) != 0 ||
        index->info.tokenizer != HOLO_INDEX_TOKENIZER ||
        strcmp(index->info.algorithm, HOLO_INDEX_ALGORITHM) != 0) {
        snprintf(msg, sizeof(msg),
                 "index model '%s' v%d mapping '%s' tokenizer %d algorithm "
                 "'%s' is not supported by this engine (only %s v%d)",
                 index->info.model, index->info.model_version,
                 index->info.mapping, index->info.tokenizer,
                 index->info.algorithm, HOLO_INDEX_MODEL,
                 HOLO_INDEX_MODEL_VERSION);
        holo_index_close(index);
        fail_status(status, reason, reason_len, HOLO_INDEX_MISMATCH, msg);
        return NULL;
    }
    snprintf(index->info.mount, sizeof(index->info.mount), "%s", binding.name);
    snprintf(index->info.generation, sizeof(index->info.generation), "%s", dir);
    if (status != NULL) {
        *status = HOLO_INDEX_OK;
    }
    set_reason(reason, reason_len, "");
    return index;
}

void holo_index_close(HoloIndex *index) {
    if (index == NULL) {
        return;
    }
    close_runtime(index);
    hidx_info_reset(&index->info);
    free(index);
}

int holo_index_get_info(const HoloIndex *index, HoloIndexInfo *out) {
    if (index == NULL || out == NULL) {
        return -1;
    }
    *out = index->info;
    out->segments = NULL;
    out->segment_count = 0;
    if (index->info.segment_count > 0) {
        out->segments = (HoloIndexSegmentMeta *)malloc(
            index->info.segment_count * sizeof(HoloIndexSegmentMeta));
        if (out->segments == NULL) {
            return -1;
        }
        memcpy(out->segments, index->info.segments,
               index->info.segment_count * sizeof(HoloIndexSegmentMeta));
        out->segment_count = index->info.segment_count;
    }
    return 0;
}

void holo_index_info_free(HoloIndexInfo *info) {
    if (info != NULL) {
        free(info->segments);
        info->segments = NULL;
        info->segment_count = 0;
    }
}

HoloIndexStatus holo_index_state(const HoloIndex *index) {
    return index == NULL ? HOLO_INDEX_NO_INDEX : index->state;
}

const char *holo_index_reason(const HoloIndex *index) {
    return index == NULL ? "" : index->reason;
}

int hidx_validate_instance(const char *store_dir, const char *instance_dir,
                           int deep, int full_source, HoloIndexBinding *binding,
                           HoloIndexInfo *info, HoloIndexStatus *status,
                           char *reason, size_t reason_len) {
    char msg[HIDX_REASON];
    HoloIndex *index = (HoloIndex *)calloc(1, sizeof(HoloIndex));
    if (index == NULL) {
        return fail_status(status, reason, reason_len, HOLO_INDEX_OOM,
                           "out of memory");
    }
    if (open_core(index, store_dir, instance_dir, status, msg, sizeof(msg)) != 0) {
        free(index);
        set_reason(reason, reason_len, msg);
        return -1;
    }
    if (full_source) {
        if (check_source(store_dir, &index->info, 1, status, msg, sizeof(msg)) != 0) {
            holo_index_close(index);
            set_reason(reason, reason_len, msg);
            return -1;
        }
    }
    /* Full SHA-256 of every volume file against the manifest. */
    for (size_t s = 0; s < index->seg_count; s++) {
        const HoloIndexSegmentMeta *meta = &index->info.segments[s];
        char path[2400], digest[65];
        if (hidx_path_join(path, sizeof(path), index->instance_dir,
                           meta->file) != 0 ||
            hidx_sha256_file(path, digest) != 0) {
            snprintf(msg, sizeof(msg), "cannot hash segment %s", meta->file);
            holo_index_close(index);
            fail_status(status, reason, reason_len, HOLO_INDEX_IO, msg);
            return -1;
        }
        if (strcmp(digest, meta->sha256) != 0) {
            snprintf(msg, sizeof(msg),
                     "segment %s sha256 %s differs from manifest %s",
                     meta->file, digest, meta->sha256);
            holo_index_close(index);
            fail_status(status, reason, reason_len, HOLO_INDEX_CORRUPT, msg);
            return -1;
        }
    }
    unsigned long long slices = 0;
    if (deep &&
        deep_check_entries(index, status, msg, sizeof(msg), &slices) != 0) {
        holo_index_close(index);
        set_reason(reason, reason_len, msg);
        return -1;
    }
    if (binding != NULL) {
        *binding = index->binding;
    }
    if (info != NULL) {
        *info = index->info;
        index->info.segments = NULL;
        index->info.segment_count = 0;
    }
    holo_index_close(index);
    if (status != NULL) {
        *status = HOLO_INDEX_OK;
    }
    set_reason(reason, reason_len, "");
    return 0;
}

int holo_index_verify(const char *store_dir, const char *mount, int deep,
                      char *report, size_t report_len, char *error,
                      size_t error_len) {
    char msg[HIDX_REASON];
    if (store_dir == NULL) {
        set_reason(error, error_len, "invalid store path");
        return -1;
    }
    HoloIndexBinding binding;
    char dir[64];
    HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
    if (hidx_registry_lookup(store_dir, mount, &binding, dir, sizeof(dir), &st,
                             msg, sizeof(msg)) != 0) {
        set_reason(error, error_len, msg);
        return -1;
    }
    char root[2100], instance[2200];
    if (hidx_path_join(root, sizeof(root), store_dir, HOLO_INDEX_MOUNTS_DIR) != 0 ||
        hidx_path_join(instance, sizeof(instance), root, dir) != 0) {
        set_reason(error, error_len, "index path is too long");
        return -1;
    }
    HoloIndexInfo info;
    memset(&info, 0, sizeof(info));
    if (hidx_validate_instance(store_dir, instance, deep, 1, NULL, &info, &st,
                               msg, sizeof(msg)) != 0) {
        hidx_info_reset(&info);
        snprintf(error, error_len, "%s", msg);
        return -1;
    }
    /* Registry binding must agree with the manifest. */
    if (strcmp(binding.format, info.format) != 0 ||
        binding.version != info.version ||
        strcmp(binding.model, info.model) != 0 ||
        binding.model_version != info.model_version ||
        strcmp(binding.mapping, info.mapping) != 0 ||
        strcmp(binding.field, info.field) != 0 ||
        binding.tokenizer != info.tokenizer ||
        strcmp(binding.algorithm, info.algorithm) != 0 ||
        strcmp(binding.definition_id, info.definition_id) != 0 ||
        strcmp(binding.identity_sha256, info.identity_sha256) != 0) {
        hidx_info_reset(&info);
        snprintf(error, error_len,
                 "registry binding for mount '%s' differs from the manifest",
                 binding.name);
        return -1;
    }
    /* Byte accounting: index bytes on disk = manifest + all volume files. */
    uint64_t manifest_bytes = 0, volume_bytes = 0, index_bytes = 0;
    {
        char manifest_path[2400];
        (void)hidx_path_join(manifest_path, sizeof(manifest_path), instance,
                             "manifest.json");
        (void)hidx_file_stat(manifest_path, &manifest_bytes, NULL);
        for (size_t s = 0; s < info.segment_count; s++) {
            volume_bytes += info.segments[s].bytes;
        }
        index_bytes = manifest_bytes + volume_bytes;
    }
    if (report != NULL && report_len > 0) {
        snprintf(report, report_len,
                 "{\"verified\":true,\"deep\":%s,\"format\":\"%s\","
                 "\"version\":%d,\"model\":\"%s\",\"model_version\":%d,"
                 "\"mapping\":\"%s\",\"field\":\"%s\",\"tokenizer\":%d,"
                 "\"algorithm\":\"%s\",\"definition_id\":\"%s\","
                 "\"identity_sha256\":\"%s\",\"content_sha256\":\"%s\","
                 "\"mount\":\"%s\",\"generation\":\"%s\",\"doc_count\":%llu,"
                 "\"postings\":%llu,\"tokens\":%llu,\"segments\":%lu,"
                 "\"source_bytes\":%llu,\"index_bytes\":%llu,"
                 "\"volumes_bytes\":%llu,\"manifest_bytes\":%llu,"
                 "\"checks\":{\"manifest_identity\":\"ok\",\"coverage\":\"ok\","
                 "\"segment_sha256\":\"ok\",\"source_sha256\":\"ok\","
                 "\"postings\":\"%s\"}}\n",
                 deep ? "true" : "false", info.format, info.version,
                 info.model, info.model_version, info.mapping, info.field,
                 info.tokenizer, info.algorithm, info.definition_id,
                 info.identity_sha256, info.content_sha256, binding.name, dir,
                 info.doc_count, info.postings, info.tokens,
                 (unsigned long)info.segment_count, info.source_size,
                 index_bytes, volume_bytes, manifest_bytes,
                 deep ? "decoded" : "sha256_only");
    }
    hidx_info_reset(&info);
    return 0;
}

/* ---- probe / info helpers ------------------------------------------------ */
HoloIndexStatus holo_index_probe(const char *store_dir, const char *mount,
                                 HoloIndexBinding *binding, char *reason,
                                 size_t reason_len) {
    char msg[HIDX_REASON];
    HoloIndexBinding local;
    char dir[64];
    HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
    if (binding == NULL) {
        binding = &local;
    }
    memset(binding, 0, sizeof(*binding));
    if (store_dir == NULL) {
        set_reason(reason, reason_len, "invalid store path");
        return HOLO_INDEX_BADARG;
    }
    if (hidx_registry_lookup(store_dir, mount, binding, dir, sizeof(dir), &st,
                             msg, sizeof(msg)) != 0) {
        set_reason(reason, reason_len, msg);
        return st;
    }
    /* A manifest field is evidence for the scan fallback key; it is never
     * trusted for index answers unless holo_index_open() succeeds. */
    if (binding->field[0] == '\0') {
        set_reason(reason, reason_len, "registry binding has no field");
        return HOLO_INDEX_MISMATCH;
    }
    set_reason(reason, reason_len, "");
    return HOLO_INDEX_OK;
}

/* ---- query engine --------------------------------------------------------- */
typedef struct HidxTokenSlice {
    uint8_t *buf;        /* full slice (phrase) or head bytes (match) */
    size_t len;
    const uint8_t *groups_buf;
    const uint8_t *offsets_buf;
    const uint8_t *pos_buf;
    size_t pos_len;
    uint32_t groups;
    uint32_t occ;
    uint32_t *docs;
    uint32_t *freqs;
    uint32_t *offsets;
} HidxTokenSlice;

typedef struct HidxQueryToken {
    char key[HOLO_INDEX_TOKEN_MAX];
    size_t key_len;
    uint32_t *docs;
    size_t doc_count;
} HidxQueryToken;

static int grow_u32(uint32_t **array, size_t *capacity, size_t needed) {
    if (needed <= *capacity) {
        return 0;
    }
    size_t next = *capacity == 0 ? 64 : *capacity;
    while (next < needed) {
        next *= 2;
    }
    uint32_t *grown = (uint32_t *)realloc(*array, next * sizeof(uint32_t));
    if (grown == NULL) {
        return -1;
    }
    *array = grown;
    *capacity = next;
    return 0;
}

static void token_slice_free(HidxTokenSlice *slice) {
    free(slice->buf);
    free(slice->docs);
    free(slice->freqs);
    free(slice->offsets);
    memset(slice, 0, sizeof(*slice));
}

/* Load a posting slice for `ref`.
 *   full == 0 (MATCH): reads only group+offset ("head") bytes, verifies the
 *                      head hash, decodes groups and offsets.
 *   full == 1 (PHRASE/NEAR): reads the entire slice, verifies both hashes,
 *                      decodes groups and offsets; positions stay in buf.
 * Returns 1 loaded, 0 absent, -1 corrupt/OOM. `reason` explains. */
static int load_slice(HoloIndex *index, size_t s, const HidxTokenRef *ref,
                      int full, HidxTokenSlice *out, char *reason, size_t rlen,
                      HoloIndexStatus *status) {
    memset(out, 0, sizeof(*out));
    char why[160];
    uint64_t head_len = (uint64_t)ref->group_bytes + ref->offset_bytes;
    uint64_t total = head_len + ref->pos_bytes;
    uint64_t want = full ? total : head_len;
    int rc = seg_read_postings(index, s, ref->slice_offset, want, &out->buf,
                               status, reason, rlen);
    if (rc != 0) {
        return -1;
    }
    out->len = (size_t)want;
    if (holo_index_hash64(out->buf, (size_t)head_len) != ref->head_hash64) {
        token_slice_free(out);
        set_reason(reason, rlen, "posting slice head checksum mismatch");
        return -1;
    }
    if (full && holo_index_hash64(out->buf, (size_t)total) != ref->slice_hash64) {
        token_slice_free(out);
        set_reason(reason, rlen, "posting slice checksum mismatch");
        return -1;
    }
    out->groups_buf = out->buf;
    out->offsets_buf = out->buf + ref->group_bytes;
    out->pos_buf = out->buf + head_len;
    out->pos_len = full ? (size_t)ref->pos_bytes : 0;
    out->groups = ref->groups;
    out->occ = ref->occ;
    out->docs = (uint32_t *)malloc(ref->groups * sizeof(uint32_t));
    out->freqs = (uint32_t *)malloc(ref->groups * sizeof(uint32_t));
    out->offsets = (uint32_t *)malloc(ref->groups * sizeof(uint32_t));
    if (out->docs == NULL || out->freqs == NULL || out->offsets == NULL) {
        token_slice_free(out);
        *status = HOLO_INDEX_QUERY_OOM;
        set_reason(reason, rlen, "out of memory");
        return -1;
    }
    uint32_t occ = 0;
    if (hidx_decode_groups(out->groups_buf, ref->group_bytes, ref->groups,
                      index->info.segments[s].doc_first,
                      index->info.segments[s].doc_count, out->docs, out->freqs,
                      &occ, why, sizeof(why)) != 0 ||
        occ != ref->occ ||
        decode_offsets(out->offsets_buf, ref->offset_bytes, ref->groups,
                       out->offsets, why, sizeof(why)) != 0) {
        token_slice_free(out);
        snprintf(reason, rlen, "posting slice is malformed: %s", why);
        return -1;
    }
    return 1;
}

static int slice_idf_total(HoloIndex *index, const HidxQueryToken *qt,
                           HoloIndexStatus *status, char *reason, size_t rlen) {
    unsigned long long docs = 0;
    for (size_t s = 0; s < index->seg_count; s++) {
        HidxTokenRef ref;
        HoloIndexStatus local = HOLO_INDEX_OK;
        int rc = seg_lookup(index, s, qt->key, qt->key_len, &ref, &local, reason,
                            rlen);
        if (rc < 0) {
            *status = local;
            return -1;
        }
        if (rc == 1) {
            docs += ref.groups;
        }
    }
    return (int)(docs > 0x7FFFFFFFULL ? 0x7FFFFFFF : (int)docs);
}

static int query_match(HoloIndex *index, HidxQueryToken *qt, size_t ntok,
                       size_t *out, size_t *offsets, double *scores, size_t cap,
                       size_t *count_out, char *reason, size_t rlen,
                       HoloIndexQueryStatus *qstatus) {
    (void)scores;
    size_t total = 0;
    for (size_t s = 0; s < index->seg_count; s++) {
        HidxTokenRef refs[HOLO_INDEX_MAX_QUERY_TOKENS];
        memset(refs, 0, sizeof(refs));
        int present = 1;
        for (size_t u = 0; u < ntok; u++) {
            HoloIndexStatus local = HOLO_INDEX_OK;
            int rc = seg_lookup(index, s, qt[u].key, qt[u].key_len, &refs[u],
                                &local, reason, rlen);
            if (rc < 0) {
                *qstatus = local == HOLO_INDEX_OOM ? HOLO_INDEX_QUERY_OOM
                                                   : HOLO_INDEX_QUERY_CORRUPT;
                return -1;
            }
            if (rc == 0) {
                present = 0;
                break;
            }
        }
        if (!present) {
            continue;
        }
        HidxTokenSlice slices[HOLO_INDEX_MAX_QUERY_TOKENS];
        memset(slices, 0, sizeof(slices));
        int ok = 1;
        for (size_t u = 0; u < ntok && ok; u++) {
            HoloIndexStatus local = HOLO_INDEX_OK;
            int rc = load_slice(index, s, &refs[u], 0, &slices[u], reason, rlen,
                                &local);
            if (rc < 0) {
                *qstatus = local == HOLO_INDEX_QUERY_OOM ? HOLO_INDEX_QUERY_OOM
                                                         : HOLO_INDEX_QUERY_CORRUPT;
                ok = 0;
                break;
            }
        }
        if (!ok) {
            for (size_t u = 0; u < ntok; u++) {
                token_slice_free(&slices[u]);
            }
            return -1;
        }
        /* Intersect docs[0] with every other token's doc list. */
        uint32_t *survivors = (uint32_t *)malloc(
            (slices[0].groups == 0 ? 1 : slices[0].groups) * sizeof(uint32_t));
        if (survivors == NULL) {
            for (size_t u = 0; u < ntok; u++) {
                token_slice_free(&slices[u]);
            }
            *qstatus = HOLO_INDEX_QUERY_OOM;
            set_reason(reason, rlen, "out of memory");
            return -1;
        }
        size_t survivor_count = slices[0].groups;
        memcpy(survivors, slices[0].docs, survivor_count * sizeof(uint32_t));
        for (size_t u = 1; u < ntok && survivor_count > 0; u++) {
            size_t a = 0, b = 0, keep = 0;
            while (a < survivor_count && b < slices[u].groups) {
                if (survivors[a] < slices[u].docs[b]) {
                    a++;
                } else if (survivors[a] > slices[u].docs[b]) {
                    b++;
                } else {
                    survivors[keep++] = survivors[a];
                    a++;
                    b++;
                }
            }
            survivor_count = keep;
        }
        /* Offsets come from the first query token's first occurrence. */
        size_t p0 = 0;
        for (size_t h = 0; h < survivor_count; h++) {
            uint32_t doc = survivors[h];
            while (p0 < slices[0].groups && slices[0].docs[p0] < doc) {
                p0++;
            }
            if (out != NULL && total < cap) {
                out[total] = doc;
                if (offsets != NULL) {
                    offsets[total] = p0 < slices[0].groups
                                         ? slices[0].offsets[p0]
                                         : 0;
                }
            }
            total++;
        }
        free(survivors);
        for (size_t u = 0; u < ntok; u++) {
            token_slice_free(&slices[u]);
        }
    }
    *count_out = total;
    return 0;
}

static int contains_u32(const uint32_t *array, size_t count, uint32_t value) {
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (array[mid] < value) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < count && array[lo] == value;
}

static int lower_bound_u32(const uint32_t *array, size_t count, uint32_t value,
                           size_t *out) {
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (array[mid] < value) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    *out = lo;
    return lo < count;
}

/* Window semantics identical to the legacy doc_matches_window(): PHRASE
 * (gap == 0) requires token t at base + t; NEAR (gap > 0) greedily checks, for
 * each occurrence of token 0, whether the first occurrences of each later
 * token at or after the window start keep high-low+1 <= gap. */
static int positions_match(uint32_t *const *cur, const size_t *n,
                           const int *dmap, size_t token_count, size_t gap) {
    const uint32_t *p0 = cur[dmap[0]];
    size_t n0 = n[dmap[0]];
    if (token_count == 1) {
        return 1;
    }
    if (gap == 0) {
        for (size_t s = 0; s < n0; s++) {
            uint64_t base = p0[s];
            int all = 1;
            for (size_t t = 1; t < token_count; t++) {
                const uint32_t *arr = cur[dmap[t]];
                size_t count = n[dmap[t]];
                uint64_t wanted = base + t;
                if (wanted > 0xFFFFFFFFULL ||
                    !contains_u32(arr, count, (uint32_t)wanted)) {
                    all = 0;
                    break;
                }
            }
            if (all) {
                return 1;
            }
        }
        return 0;
    }
    for (size_t s = 0; s < n0; s++) {
        uint64_t low = p0[s];
        uint64_t high = p0[s];
        int ok = 1;
        for (size_t t = 1; t < token_count; t++) {
            const uint32_t *arr = cur[dmap[t]];
            size_t count = n[dmap[t]];
            size_t idx = 0;
            if (!lower_bound_u32(arr, count, (uint32_t)low, &idx)) {
                ok = 0;
                break;
            }
            uint64_t pos = arr[idx];
            if (pos < low) {
                low = pos;
            }
            if (pos > high) {
                high = pos;
            }
            if (high - low + 1 > (uint64_t)gap) {
                ok = 0;
                break;
            }
        }
        if (ok) {
            return 1;
        }
    }
    return 0;
}

static int query_window(HoloIndex *index, const char *query,
                        HoloIndexQueryMode mode, size_t gap, size_t *out,
                        size_t *offsets, double *scores, size_t cap,
                        size_t *count_out, char *reason, size_t rlen,
                        HoloIndexQueryStatus *qstatus) {
    char qtok[HOLO_INDEX_MAX_QUERY_TOKENS][HOLO_INDEX_TOKEN_MAX];
    size_t qoff[HOLO_INDEX_MAX_QUERY_TOKENS];
    size_t token_count = holo_index_tokenize(
        query, qtok, qoff, HOLO_INDEX_MAX_QUERY_TOKENS);
    if (token_count == 0) {
        *count_out = 0;
        return 0;
    }
    char keys[HOLO_INDEX_MAX_QUERY_TOKENS][HOLO_INDEX_TOKEN_MAX];
    size_t key_lens[HOLO_INDEX_MAX_QUERY_TOKENS];
    int dmap[HOLO_INDEX_MAX_QUERY_TOKENS];
    size_t distinct = 0;
    for (size_t t = 0; t < token_count; t++) {
        size_t len = strlen(qtok[t]);
        int found = -1;
        for (size_t u = 0; u < distinct; u++) {
            if (key_lens[u] == len && memcmp(keys[u], qtok[t], len) == 0) {
                found = (int)u;
                break;
            }
        }
        if (found < 0) {
            found = (int)distinct;
            memcpy(keys[distinct], qtok[t], len + 1);
            key_lens[distinct] = len;
            distinct++;
        }
        dmap[t] = found;
    }
    /* Documents containing each distinct token, for idf. */
    unsigned long long docs_with[HOLO_INDEX_MAX_QUERY_TOKENS];
    memset(docs_with, 0, sizeof(docs_with));
    unsigned long long total_docs = index->info.doc_count;
    for (size_t u = 0; u < distinct; u++) {
        for (size_t s = 0; s < index->seg_count; s++) {
            HidxTokenRef ref;
            HoloIndexStatus local = HOLO_INDEX_OK;
            int rc = seg_lookup(index, s, keys[u], key_lens[u], &ref, &local,
                                reason, rlen);
            if (rc < 0) {
                *qstatus = local == HOLO_INDEX_OOM ? HOLO_INDEX_QUERY_OOM
                                                   : HOLO_INDEX_QUERY_CORRUPT;
                return -1;
            }
            if (rc == 1) {
                docs_with[u] += ref.groups;
            }
        }
        if (docs_with[u] == 0) {
            *count_out = 0;
            return 0; /* a token absent from every dictionary cannot match */
        }
    }
    double idf[HOLO_INDEX_MAX_QUERY_TOKENS];
    for (size_t u = 0; u < distinct; u++) {
        idf[u] = log(1.0 + (double)total_docs / (double)docs_with[u]);
    }
    size_t total = 0;
    for (size_t s = 0; s < index->seg_count; s++) {
        HidxTokenRef refs[HOLO_INDEX_MAX_QUERY_TOKENS];
        memset(refs, 0, sizeof(refs));
        int present = 1;
        for (size_t u = 0; u < distinct; u++) {
            HoloIndexStatus local = HOLO_INDEX_OK;
            int rc = seg_lookup(index, s, keys[u], key_lens[u], &refs[u], &local,
                                reason, rlen);
            if (rc < 0) {
                *qstatus = local == HOLO_INDEX_QUERY_OOM ? HOLO_INDEX_QUERY_OOM
                                                         : HOLO_INDEX_QUERY_CORRUPT;
                return -1;
            }
            if (rc == 0) {
                present = 0;
                break;
            }
        }
        if (!present) {
            continue;
        }
        HidxTokenSlice slices[HOLO_INDEX_MAX_QUERY_TOKENS];
        memset(slices, 0, sizeof(slices));
        int ok = 1;
        for (size_t u = 0; u < distinct && ok; u++) {
            HoloIndexStatus local = HOLO_INDEX_OK;
            int rc = load_slice(index, s, &refs[u], 1, &slices[u], reason, rlen,
                                &local);
            if (rc < 0) {
                *qstatus = local == HOLO_INDEX_QUERY_OOM ? HOLO_INDEX_QUERY_OOM
                                                         : HOLO_INDEX_QUERY_CORRUPT;
                ok = 0;
                break;
            }
        }
        if (!ok) {
            for (size_t u = 0; u < distinct; u++) {
                token_slice_free(&slices[u]);
            }
            return -1;
        }
        /* Candidate docs = intersection of the distinct tokens' doc lists. */
        size_t base = 0;
        for (size_t u = 1; u < distinct; u++) {
            if (slices[u].groups < slices[base].groups) {
                base = u;
            }
        }
        uint32_t *cand = (uint32_t *)malloc(
            (slices[base].groups == 0 ? 1 : slices[base].groups) * sizeof(uint32_t));
        if (cand == NULL) {
            for (size_t u = 0; u < distinct; u++) {
                token_slice_free(&slices[u]);
            }
            *qstatus = HOLO_INDEX_QUERY_OOM;
            set_reason(reason, rlen, "out of memory");
            return -1;
        }
        size_t cand_count = slices[base].groups;
        memcpy(cand, slices[base].docs, cand_count * sizeof(uint32_t));
        for (size_t u = 0; u < distinct && cand_count > 0; u++) {
            if (u == base) {
                continue;
            }
            size_t a = 0, b = 0, keep = 0;
            while (a < cand_count && b < slices[u].groups) {
                if (cand[a] < slices[u].docs[b]) {
                    a++;
                } else if (cand[a] > slices[u].docs[b]) {
                    b++;
                } else {
                    cand[keep++] = cand[a];
                    a++;
                    b++;
                }
            }
            cand_count = keep;
        }
        /* Per-token cursors over groups and positions. */
        size_t gc[HOLO_INDEX_MAX_QUERY_TOKENS];
        size_t pos_cursor[HOLO_INDEX_MAX_QUERY_TOKENS];
        uint32_t *cur[HOLO_INDEX_MAX_QUERY_TOKENS];
        size_t cur_cap[HOLO_INDEX_MAX_QUERY_TOKENS];
        size_t cur_n[HOLO_INDEX_MAX_QUERY_TOKENS];
        memset(gc, 0, sizeof(gc));
        memset(pos_cursor, 0, sizeof(pos_cursor));
        memset(cur, 0, sizeof(cur));
        memset(cur_cap, 0, sizeof(cur_cap));
        memset(cur_n, 0, sizeof(cur_n));
        int fail = 0;
        for (size_t ci = 0; ci < cand_count && !fail; ci++) {
            uint32_t doc = cand[ci];
            uint32_t freqs[HOLO_INDEX_MAX_QUERY_TOKENS];
            uint32_t first_off[HOLO_INDEX_MAX_QUERY_TOKENS];
            for (size_t u = 0; u < distinct; u++) {
                HidxTokenSlice *sl = &slices[u];
                const uint8_t *pbase = sl->pos_buf;
                size_t plen = sl->pos_len;
                while (gc[u] < sl->groups && sl->docs[gc[u]] < doc) {
                    if (skip_positions(pbase, plen, &pos_cursor[u],
                                       sl->freqs[gc[u]], reason, rlen) != 0) {
                        fail = 1;
                        break;
                    }
                    gc[u]++;
                }
                if (fail) {
                    break;
                }
                if (gc[u] >= sl->groups || sl->docs[gc[u]] != doc) {
                    snprintf(reason, rlen,
                             "posting stream is missing a candidate document");
                    fail = 1;
                    break;
                }
                uint32_t freq = sl->freqs[gc[u]];
                if (grow_u32(&cur[u], &cur_cap[u], freq) != 0) {
                    *qstatus = HOLO_INDEX_QUERY_OOM;
                    set_reason(reason, rlen, "out of memory");
                    fail = 1;
                    break;
                }
                if (decode_positions(pbase, plen, &pos_cursor[u], freq, cur[u],
                                     reason, rlen) != 0) {
                    fail = 1;
                    break;
                }
                cur_n[u] = freq;
                freqs[u] = sl->freqs[gc[u]];
                first_off[u] = sl->offsets[gc[u]];
                gc[u]++;
            }
            if (fail) {
                break;
            }
            if (positions_match(cur, cur_n, dmap, token_count, gap)) {
                if (out != NULL && total < cap) {
                    out[total] = doc;
                    if (offsets != NULL) {
                        offsets[total] = first_off[dmap[0]];
                    }
                    if (scores != NULL) {
                        double score = 0.0;
                        for (size_t t = 0; t < token_count; t++) {
                            score += (double)freqs[dmap[t]] * idf[dmap[t]];
                        }
                        scores[total] = score;
                    }
                }
                total++;
            }
        }
        /* Consume the remaining positions of every token and require exact
         * stream consumption (no forged trailing bytes, no truncation). */
        if (!fail) {
            for (size_t u = 0; u < distinct; u++) {
                HidxTokenSlice *sl = &slices[u];
                while (gc[u] < sl->groups) {
                    if (skip_positions(sl->pos_buf, sl->pos_len, &pos_cursor[u],
                                       sl->freqs[gc[u]], reason, rlen) != 0) {
                        fail = 1;
                        break;
                    }
                    gc[u]++;
                }
                if (fail) {
                    break;
                }
                if (pos_cursor[u] != sl->pos_len) {
                    snprintf(reason, rlen,
                             "posting position stream was not consumed exactly");
                    fail = 1;
                    break;
                }
            }
        }
        for (size_t u = 0; u < distinct; u++) {
            free(cur[u]);
            token_slice_free(&slices[u]);
        }
        free(cand);
        if (fail) {
            *qstatus = HOLO_INDEX_QUERY_CORRUPT;
            return -1;
        }
    }
    *count_out = total;
    return 0;
}

/* ---- standalone segment reader used by the merger ------------------------ */
void hidx_rawseg_close(HidxRawSeg *seg) {
    if (seg == NULL) {
        return;
    }
    if (seg->file != NULL) {
        fclose(seg->file);
    }
    free(seg->entries);
    memset(seg, 0, sizeof(*seg));
}

int hidx_rawseg_open(const char *path, HidxRawSeg *seg, char *reason,
                     size_t reason_len) {
    char msg[HIDX_REASON];
    memset(seg, 0, sizeof(*seg));
    set_reason(reason, reason_len, "");
    if (path == NULL || hidx_file_stat(path, &seg->file_bytes, NULL) != 0) {
        set_reason(reason, reason_len, "volume file is missing or unreadable");
        return -1;
    }
    seg->file = holo_fopen(path, "rb");
    if (seg->file == NULL) {
        set_reason(reason, reason_len, "volume file cannot be opened");
        return -1;
    }
    uint8_t header[HOLO_IDX_HEADER_BYTES];
    if (hidx_read_at(seg->file, 0, header, sizeof(header)) != 0 ||
        memcmp(header, HOLO_IDX_MAGIC, 8) != 0 ||
        hidx_get_u32(header + 0x08) != HOLO_INDEX_VERSION ||
        hidx_get_u32(header + 0x0c) != HOLO_IDX_HEADER_BYTES ||
        hidx_get_u32(header + 0x1c) != 0 ||
        holo_index_hash64(header, 0x78) != hidx_get_u64(header + 0x78)) {
        hidx_rawseg_close(seg);
        set_reason(reason, reason_len, "volume header is invalid");
        return -1;
    }
    uint32_t token_count = hidx_get_u32(header + 0x18);
    uint64_t file_bytes = hidx_get_u64(header + 0x20);
    uint64_t dict_offset = hidx_get_u64(header + 0x28);
    uint64_t dict_bytes = hidx_get_u64(header + 0x30);
    uint64_t dict_hash = hidx_get_u64(header + 0x38);
    uint64_t dir_offset = hidx_get_u64(header + 0x40);
    uint64_t dir_bytes = hidx_get_u64(header + 0x48);
    uint64_t dir_hash = hidx_get_u64(header + 0x50);
    uint64_t postings_offset = hidx_get_u64(header + 0x58);
    uint64_t postings_bytes = hidx_get_u64(header + 0x60);
    uint64_t postings_count = hidx_get_u64(header + 0x68);
    uint64_t groups_count = hidx_get_u64(header + 0x70);
    if (file_bytes != seg->file_bytes ||
        dict_offset != HOLO_IDX_HEADER_BYTES || dict_bytes > HIDX_DIR_MAX * 4 ||
        dir_bytes > HIDX_DIR_MAX || postings_bytes > HIDX_SLICE_MAX * 8 ||
        dir_offset != HOLO_IDX_HEADER_BYTES + dict_bytes ||
        postings_offset != dir_offset + dir_bytes ||
        postings_offset > file_bytes ||
        postings_bytes != file_bytes - postings_offset ||
        groups_count > postings_count ||
        (postings_count == 0) != (groups_count == 0)) {
        hidx_rawseg_close(seg);
        set_reason(reason, reason_len, "volume header fields are inconsistent");
        return -1;
    }
    seg->postings_offset = postings_offset;
    seg->postings_bytes = postings_bytes;
    if (dir_bytes == 0) {
        if (token_count != 0 || postings_count != 0 || postings_bytes != 0) {
            hidx_rawseg_close(seg);
            set_reason(reason, reason_len, "empty volume has non-zero contents");
            return -1;
        }
        return 0;
    }
    uint8_t *dir = (uint8_t *)malloc((size_t)dir_bytes);
    if (dir == NULL) {
        hidx_rawseg_close(seg);
        set_reason(reason, reason_len, "out of memory");
        return -1;
    }
    if (hidx_read_at(seg->file, dir_offset, dir, (size_t)dir_bytes) != 0 ||
        holo_index_hash64(dir, (size_t)dir_bytes) != dir_hash) {
        free(dir);
        hidx_rawseg_close(seg);
        set_reason(reason, reason_len, "volume directory is unreadable or corrupt");
        return -1;
    }
    typedef struct RawPage {
        uint64_t offset;
        uint32_t bytes;
        uint16_t entries;
        uint8_t first_len;
        uint8_t first[HOLO_INDEX_KEY_MAX + 1];
    } RawPage;
    size_t page_cap = 64, page_count = 0, pos = 0;
    RawPage *pages = (RawPage *)calloc(page_cap, sizeof(RawPage));
    if (pages == NULL) {
        free(dir);
        hidx_rawseg_close(seg);
        set_reason(reason, reason_len, "out of memory");
        return -1;
    }
    uint64_t expected_off = 0;
    while (pos < dir_bytes) {
        if (dir_bytes - pos < 15 ||
            page_count >= HOLO_IDX_MAX_DICT_PAGES) {
            goto bad_dir;
        }
        uint64_t page_offset = hidx_get_u64(dir + pos);
        uint32_t page_bytes = hidx_get_u32(dir + pos + 8);
        uint16_t entries = hidx_get_u16(dir + pos + 12);
        uint8_t first_len = dir[pos + 14];
        if (entries == 0 || entries > HOLO_IDX_DICT_PAGE_ENTRIES ||
            first_len == 0 || pos + 15 + first_len > dir_bytes ||
            page_offset != expected_off || page_bytes < 10 + 46u * entries ||
            page_bytes > HIDX_PAGE_MAX || page_offset > dict_bytes ||
            page_bytes > dict_bytes - page_offset) {
            goto bad_dir;
        }
        if (page_count == page_cap) {
            page_cap *= 2;
            RawPage *grown = (RawPage *)realloc(pages, page_cap * sizeof(RawPage));
            if (grown == NULL) {
                free(pages);
                free(dir);
                hidx_rawseg_close(seg);
                set_reason(reason, reason_len, "out of memory");
                return -1;
            }
            pages = grown;
        }
        RawPage *page = &pages[page_count++];
        page->offset = page_offset;
        page->bytes = page_bytes;
        page->entries = entries;
        page->first_len = first_len;
        memcpy(page->first, dir + pos + 15, first_len);
        page->first[first_len] = '\0';
        pos += 15 + first_len;
        expected_off += page_bytes;
    }
    free(dir);
    if (expected_off != dict_bytes) {
        goto bad_dir_after;
    }
    {
        size_t capacity = 256, count = 0;
        HidxDictEntry *entries = (HidxDictEntry *)malloc(capacity * sizeof(HidxDictEntry));
        if (entries == NULL) {
            free(pages);
            hidx_rawseg_close(seg);
            set_reason(reason, reason_len, "out of memory");
            return -1;
        }
        uint64_t expected_slice = 0, sum_occ = 0, sum_groups = 0;
        size_t total = 0;
        const HidxDictEntry *prev = NULL;
        for (size_t pi = 0; pi < page_count; pi++) {
            RawPage *page = &pages[pi];
            if (pi > 0 && hidx_key_cmp(pages[pi - 1].first,
                                       pages[pi - 1].first_len, page->first,
                                       page->first_len) >= 0) {
                goto bad_dict;
            }
            uint8_t *buf = (uint8_t *)malloc(page->bytes);
            if (buf == NULL) {
                free(entries);
                free(pages);
                hidx_rawseg_close(seg);
                set_reason(reason, reason_len, "out of memory");
                return -1;
            }
            if (hidx_read_at(seg->file, dict_offset + page->offset, buf,
                             page->bytes) != 0) {
                free(buf);
                goto bad_dict;
            }
            size_t payload = page->bytes - 8;
            if (holo_index_hash64(buf, payload) != hidx_get_u64(buf + payload) ||
                hidx_get_u16(buf) != page->entries) {
                free(buf);
                goto bad_dict;
            }
            size_t at = 2;
            for (uint16_t i = 0; i < page->entries; i++) {
                if (payload - at < 1) {
                    free(buf);
                    goto bad_dict;
                }
                uint8_t key_len = buf[at++];
                if (key_len == 0 || payload - at < (size_t)key_len + 44) {
                    free(buf);
                    goto bad_dict;
                }
                HidxDictEntry e;
                memset(&e, 0, sizeof(e));
                memcpy(e.key, buf + at, key_len);
                e.key[key_len] = '\0';
                e.key_len = key_len;
                at += key_len;
                e.groups = hidx_get_u32(buf + at);
                e.occ = hidx_get_u32(buf + at + 4);
                e.group_bytes = hidx_get_u32(buf + at + 8);
                e.offset_bytes = hidx_get_u32(buf + at + 12);
                e.pos_bytes = hidx_get_u32(buf + at + 16);
                e.slice_offset = hidx_get_u64(buf + at + 20);
                e.head_hash64 = hidx_get_u64(buf + at + 28);
                e.slice_hash64 = hidx_get_u64(buf + at + 36);
                at += 44;
                if ((i == 0) &&
                    (key_len != page->first_len ||
                     memcmp(e.key, page->first, key_len) != 0)) {
                    free(buf);
                    goto bad_dict;
                }
                if (prev != NULL &&
                    hidx_key_cmp((const uint8_t *)prev->key, prev->key_len,
                                 (const uint8_t *)e.key, key_len) >= 0) {
                    free(buf);
                    goto bad_dict;
                }
                uint64_t total_bytes = (uint64_t)e.group_bytes +
                                       e.offset_bytes + e.pos_bytes;
                if (e.groups == 0 || e.occ < e.groups ||
                    e.group_bytes < (uint64_t)e.groups * 2 ||
                    e.offset_bytes < (uint64_t)e.groups ||
                    e.offset_bytes > (uint64_t)e.groups * 10 ||
                    e.pos_bytes < (uint64_t)e.occ ||
                    e.pos_bytes > (uint64_t)e.occ * 10 ||
                    e.slice_offset != expected_slice ||
                    total_bytes > HIDX_SLICE_MAX ||
                    e.slice_offset > postings_bytes ||
                    total_bytes > postings_bytes - e.slice_offset) {
                    free(buf);
                    goto bad_dict;
                }
                if (count == capacity) {
                    capacity *= 2;
                    HidxDictEntry *grown = (HidxDictEntry *)realloc(
                        entries, capacity * sizeof(HidxDictEntry));
                    if (grown == NULL) {
                        free(buf);
                        free(entries);
                        free(pages);
                        hidx_rawseg_close(seg);
                        set_reason(reason, reason_len, "out of memory");
                        return -1;
                    }
                    entries = grown;
                }
                entries[count++] = e;
                prev = &entries[count - 1];
                expected_slice += total_bytes;
                sum_occ += e.occ;
                sum_groups += e.groups;
                total++;
            }
            free(buf);
            if (at != payload) {
                goto bad_dict;
            }
        }
        free(pages);
        if (total != token_count || expected_slice != postings_bytes ||
            sum_occ != postings_count || sum_groups != groups_count) {
            free(entries);
            hidx_rawseg_close(seg);
            set_reason(reason, reason_len,
                       "volume dictionary totals disagree with the header");
            return -1;
        }
        seg->entries = entries;
        seg->count = count;
        return 0;
    bad_dict:
        free(entries);
        free(pages);
        hidx_rawseg_close(seg);
        set_reason(reason, reason_len, "volume dictionary is corrupt");
        return -1;
    }
bad_dir:
    free(dir);
    free(pages);
    hidx_rawseg_close(seg);
    set_reason(reason, reason_len, "volume directory is corrupt");
    return -1;
bad_dir_after:
    free(pages);
    hidx_rawseg_close(seg);
    set_reason(reason, reason_len, "volume directory does not cover the dictionary");
    return -1;
}

int hidx_rawseg_read_slice(HidxRawSeg *seg, const HidxDictEntry *entry,
                           uint8_t **buf, size_t *len, char *reason,
                           size_t reason_len) {
    uint64_t total = (uint64_t)entry->group_bytes + entry->offset_bytes +
                     entry->pos_bytes;
    if (total > HIDX_SLICE_MAX || entry->slice_offset > seg->postings_bytes ||
        total > seg->postings_bytes - entry->slice_offset) {
        set_reason(reason, reason_len, "posting slice is out of bounds");
        return -1;
    }
    uint8_t *data = (uint8_t *)malloc((size_t)total);
    if (data == NULL) {
        set_reason(reason, reason_len, "out of memory");
        return -1;
    }
    if (hidx_read_at(seg->file, seg->postings_offset + entry->slice_offset, data,
                     (size_t)total) != 0) {
        free(data);
        set_reason(reason, reason_len, "posting slice is truncated");
        return -1;
    }
    uint64_t head = (uint64_t)entry->group_bytes + entry->offset_bytes;
    if (holo_index_hash64(data, (size_t)head) != entry->head_hash64 ||
        holo_index_hash64(data, (size_t)total) != entry->slice_hash64) {
        free(data);
        set_reason(reason, reason_len, "posting slice checksum mismatch");
        return -1;
    }
    *buf = data;
    *len = (size_t)total;
    return 0;
}

size_t holo_index_doc_count(const HoloIndex *index) {
    return index == NULL ? 0 : (size_t)index->info.doc_count;
}

size_t holo_index_segment_count(const HoloIndex *index) {
    return index == NULL ? 0 : index->info.segment_count;
}

size_t holo_index_query(HoloIndex *index, const char *query,
                        HoloIndexQueryMode mode, size_t gap, size_t *out,
                        size_t *offsets, double *scores, size_t cap,
                        HoloIndexQueryStatus *status, char *reason,
                        size_t reason_len) {
    char local_reason[HIDX_REASON];
    HoloIndexQueryStatus local_status = HOLO_INDEX_QUERY_OK;
    if (reason == NULL || reason_len == 0) {
        reason = local_reason;
        reason_len = sizeof(local_reason);
    }
    set_reason(reason, reason_len, "");
    if (status == NULL) {
        status = &local_status;
    }
    *status = HOLO_INDEX_QUERY_OK;
    if (index == NULL || query == NULL) {
        *status = HOLO_INDEX_QUERY_BADARG;
        set_reason(reason, reason_len, "invalid query arguments");
        return 0;
    }
    if (index->state != HOLO_INDEX_OK) {
        *status = HOLO_INDEX_QUERY_CORRUPT;
        set_reason(reason, reason_len, "index is not in a usable state");
        return 0;
    }
    size_t count = 0;
    int rc;
    if (mode == HOLO_INDEX_MODE_MATCH && scores == NULL) {
        char qtok[HOLO_INDEX_MAX_QUERY_TOKENS][HOLO_INDEX_TOKEN_MAX];
        size_t qoff[HOLO_INDEX_MAX_QUERY_TOKENS];
        size_t token_count = holo_index_tokenize(
            query, qtok, qoff, HOLO_INDEX_MAX_QUERY_TOKENS);
        if (token_count == 0) {
            return 0;
        }
        HidxQueryToken qt[HOLO_INDEX_MAX_QUERY_TOKENS];
        memset(qt, 0, sizeof(qt));
        size_t ntok = 0;
        for (size_t t = 0; t < token_count; t++) {
            size_t len = strlen(qtok[t]);
            int found = -1;
            for (size_t u = 0; u < ntok; u++) {
                if (qt[u].key_len == len && memcmp(qt[u].key, qtok[t], len) == 0) {
                    found = (int)u;
                    break;
                }
            }
            if (found < 0) {
                memcpy(qt[ntok].key, qtok[t], len + 1);
                qt[ntok].key_len = len;
                ntok++;
            }
        }
        rc = query_match(index, qt, ntok, out, offsets, NULL, cap, &count,
                         reason, reason_len, status);
    } else {
        rc = query_window(index, query, mode, mode == HOLO_INDEX_MODE_PHRASE ? 0 : gap,
                          out, offsets, scores, cap, &count, reason, reason_len,
                          status);
    }
    if (rc != 0) {
        if (*status == HOLO_INDEX_QUERY_OK) {
            *status = HOLO_INDEX_QUERY_CORRUPT;
        }
        if (*status == HOLO_INDEX_QUERY_CORRUPT) {
            index->state = HOLO_INDEX_CORRUPT;
            snprintf(index->reason, sizeof(index->reason), "%s", reason);
        }
        return 0;
    }
    return count;
}
