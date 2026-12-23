/* SPDX-License-Identifier: Apache-2.0 */
/* holo-store managed snapshots: generation publish/verify/import/rebuild/
 * rollback, reader leases and locks, FALLBACK/CURRENT switching, retention,
 * shared-pool-aware reclaim and preview. */
#include "store_internal.h"

/* ==== managed snapshots (M2a S1-S4) ===================================== */
/*
 * Layout, immutability and the publish order are documented in holo/store.h.
 * The order is the point of this section:
 *
 *   lock -> build into a staging directory -> verify -> write the manifest ->
 *   atomically replace CURRENT -> release the lock
 *
 * Every step before the CURRENT replace leaves the previous generation as the
 * visible one, so a crash or a failed verification never exposes a half-built
 * generation. Manifest verification is an explicit operation, not a side
 * effect of opening.
 *
 * These functions live in this component on purpose: a managed root is store
 * lifecycle, and adding a new C file would change the three-repository
 * component list that check-contract.ps1 gates (plan task M5a splits store.c
 * properly later).
 */

typedef struct SnapFile {
    char path[256]; /* relative to the generation directory, '/' separated */
    char sha256[65];
    long long bytes;
    int is_index;
} SnapFile;

typedef struct SnapBuilder {
    SnapFile *files;
    size_t count;
    size_t capacity;
} SnapBuilder;

static int snap_read_manifest(const char *gen_dir, SnapBuilder *builder,
                              HoloSnapshotInfo *info, char *error,
                              size_t error_len);

static void snap_builder_free(SnapBuilder *builder) {
    free(builder->files);
    builder->files = NULL;
    builder->count = 0;
    builder->capacity = 0;
}

static int snap_meta_dir(const char *root, char *out, size_t out_len) {
    int n = snprintf(out, out_len, "%s/%s", root, HOLO_SNAP_DIR);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

static int snap_marker_path(const char *root, char *out, size_t out_len) {
    int n = snprintf(out, out_len, "%s/%s/FORMAT", root, HOLO_SNAP_DIR);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

static int snap_current_path(const char *root, char *out, size_t out_len) {
    int n = snprintf(out, out_len, "%s/%s/CURRENT", root, HOLO_SNAP_DIR);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

/* The generation CURRENT pointed at before the last switch. Recorded so a
 * rollback or a gap in the numbering still protects a real backup (ADR-0018). */
static int snap_fallback_path(const char *root, char *out, size_t out_len) {
    int n = snprintf(out, out_len, "%s/%s/FALLBACK", root, HOLO_SNAP_DIR);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

static int snap_retain_dir(const char *root, char *out, size_t out_len) {
    int n = snprintf(out, out_len, "%s/%s/retain", root, HOLO_SNAP_DIR);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

static int snap_retain_path(const char *root, const char *generation, char *out,
                            size_t out_len) {
    int n = snprintf(out, out_len, "%s/%s/retain/%s", root, HOLO_SNAP_DIR,
                     generation);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

static int snap_lock_path(const char *root, char *out, size_t out_len) {
    int n = snprintf(out, out_len, "%s/%s/LOCK", root, HOLO_SNAP_DIR);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

int hsi_snap_gen_dir(const char *root, const char *generation, char *out,
                        size_t out_len) {
    int n = snprintf(out, out_len, "%s/%s/%s", root, HOLO_SNAP_DIR, generation);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

int hsi_snap_gen_data_dir(const char *root, const char *generation,
                             char *out, size_t out_len) {
    int n = snprintf(out, out_len, "%s/%s/%s/data", root, HOLO_SNAP_DIR,
                     generation);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

/* A fresh staging directory per attempt. A leftover from an interrupted build
 * therefore cannot block the next one, which removes the "cannot clear the
 * staging directory" dead end (audit P1-12). Existing directories are skipped,
 * never deleted: they may be someone else's data. */
static int snap_staging_dir(const char *root, char *out, size_t out_len) {
    for (int n = 0; n < 1000; n++) {
        int written;
        if (n == 0) {
            written = snprintf(out, out_len, "%s/%s/staging", root, HOLO_SNAP_DIR);
        }
        else {
            written = snprintf(out, out_len, "%s/%s/staging-%d", root,
                               HOLO_SNAP_DIR, n);
        }
        if (written <= 0 || (size_t)written >= out_len) {
            return -1;
        }
        if (!hsi_dir_exists(out)) {
            return 0;
        }
    }
    return -1;
}


/* Reads the FORMAT marker and trims trailing whitespace. */
int hsi_snap_read_format(const char *root, char *out, size_t out_len) {
    char path[2048];
    if (snap_marker_path(root, path, sizeof(path)) != 0) {
        return -1;
    }
    size_t length = 0;
    char read_error[128];
    char *text = hsi_read_text(path, &length, read_error, sizeof(read_error));
    if (text == NULL) {
        return -1;
    }
    size_t used = length;
    while (used > 0 && (text[used - 1] == '\n' || text[used - 1] == '\r' ||
                        text[used - 1] == ' ' || text[used - 1] == '\t')) {
        used--;
    }
    if (used + 1 > out_len) {
        free(text);
        return -1;
    }
    memcpy(out, text, used);
    out[used] = '\0';
    free(text);
    return 0;
}

/* Every file the manifest declares must still be there. A declared file that
 * is missing is data loss, not an empty collection (P0-1). */
int hsi_snap_manifest_check_files(const char *gen_dir, char *error,
                                     size_t error_len) {
    SnapBuilder builder = {0};
    HoloSnapshotInfo info;
    memset(&info, 0, sizeof(info));
    if (snap_read_manifest(gen_dir, &builder, &info, error, error_len) != 0) {
        return -1;
    }
    int result = 0;
    for (size_t i = 0; i < builder.count; i++) {
        char full[4096];
        int n = snprintf(full, sizeof(full), "%s/%s", gen_dir, builder.files[i].path);
        if (n <= 0 || (size_t)n >= sizeof(full)) {
            snprintf(error, error_len, "generation path is too long");
            result = -1;
            break;
        }
        if (!hsi_file_exists(full)) {
            snprintf(error, error_len,
                     "declared file is missing from generation %s: %s",
                     info.generation, builder.files[i].path);
            result = -1;
            break;
        }
    }
    snap_builder_free(&builder);
    return result;
}


static int copy_file_path(const char *src, const char *dst) {
    FILE *in = holo_fopen(src, "rb");
    if (in == NULL) {
        return -1;
    }
    FILE *out = holo_fopen(dst, "wb");
    if (out == NULL) {
        fclose(in);
        return -1;
    }
    uint8_t buffer[65536];
    size_t read_bytes;
    int failed = 0;
    while ((read_bytes = fread(buffer, 1, sizeof(buffer), in)) > 0) {
        if (fwrite(buffer, 1, read_bytes, out) != read_bytes) {
            failed = 1;
            break;
        }
    }
    if (ferror(in)) {
        failed = 1;
    }
    fclose(in);
    if (fclose(out) != 0) {
        failed = 1;
    }
    return failed ? -1 : 0;
}


static void snap_make_dir(const char *path) {
#ifdef _WIN32
    _mkdir(path);
#else
    mkdir(path, 0700);
#endif
}


int holo_store_is_managed(const char *dir) {
    if (dir == NULL) {
        return 0;
    }
    char path[2048];
    if (snap_marker_path(dir, path, sizeof(path)) != 0) {
        return 0;
    }
    return hsi_file_exists(path);
}

/* "gen-0001": fixed prefix plus exactly four decimal digits. Rejecting
 * anything else keeps CURRENT from being used as a path traversal. */
static int snap_parse_generation(const char *text, char out[32]) {
    size_t len = text == NULL ? 0 : strlen(text);
    while (len > 0) {
        char c = text[len - 1];
        if (c != '\n' && c != '\r' && c != ' ' && c != '\t') {
            break;
        }
        len--;
    }
    size_t start = 0;
    while (start < len && (text[start] == ' ' || text[start] == '\t')) {
        start++;
    }
    len -= start;
    if (len != 8 || strncmp(text + start, "gen-", 4) != 0) {
        return -1;
    }
    for (size_t i = 4; i < 8; i++) {
        if (text[start + i] < '0' || text[start + i] > '9') {
            return -1;
        }
    }
    memcpy(out, text + start, len);
    out[len] = '\0';
    return 0;
}

int hsi_snap_read_current(const char *root, char out[32], char *error,
                             size_t error_len) {
    char path[2048];
    if (snap_current_path(root, path, sizeof(path)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        return -1;
    }
    size_t length = 0;
    char read_error[256];
    char *text = hsi_read_text(path, &length, read_error, sizeof(read_error));
    if (text == NULL) {
        snprintf(error, error_len,
                 "managed store has no readable CURRENT (%s): %s", path,
                 read_error);
        return -1;
    }
    int ok = snap_parse_generation(text, out);
    free(text);
    if (ok != 0) {
        snprintf(error, error_len,
                 "managed store CURRENT is malformed (expected gen-NNNN): %s",
                 path);
        return -1;
    }
    return 0;
}

/* Writes FALLBACK (the generation CURRENT pointed at before this switch), then
 * replaces CURRENT atomically: the destination name is never absent, so a
 * concurrent reader always sees either the old pointer or the new one
 * (audit P0-3). The caller holds the writer lock. */
static int snap_write_current(const char *root, const char *generation,
                              const char *previous, char *error,
                              size_t error_len) {
    if (previous != NULL && previous[0] != '\0' &&
        strcmp(previous, generation) != 0) {
        char fallback[2048];
        char tmp[2080];
        if (snap_fallback_path(root, fallback, sizeof(fallback)) != 0) {
            snprintf(error, error_len, "managed store path is too long");
            return -1;
        }
        snprintf(tmp, sizeof(tmp), "%s.tmp", fallback);
        FILE *file = holo_fopen(tmp, "wb");
        if (file == NULL) {
            snprintf(error, error_len, "cannot write %s", tmp);
            return -1;
        }
        int failed = fprintf(file, "%s\n", previous) < 0;
        if (fclose(file) != 0) {
            failed = 1;
        }
        if (failed || holo_file_replace_atomic(tmp, fallback, error,
                                               error_len) != 0) {
            remove(tmp);
            if (error != NULL && error[0] == '\0') {
                snprintf(error, error_len, "cannot replace %s", fallback);
            }
            return -1;
        }
    }
    char path[2048];
    char tmp[2080];
    if (snap_current_path(root, path, sizeof(path)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        return -1;
    }
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *file = holo_fopen(tmp, "wb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot write %s", tmp);
        return -1;
    }
    int failed = fprintf(file, "%s\n", generation) < 0;
    if (fclose(file) != 0) {
        failed = 1;
    }
    if (failed) {
        remove(tmp);
        snprintf(error, error_len, "cannot write %s", tmp);
        return -1;
    }
    if (holo_file_replace_atomic(tmp, path, error, error_len) != 0) {
        remove(tmp);
        if (error != NULL && error[0] == '\0') {
            snprintf(error, error_len, "cannot replace %s", path);
        }
        return -1;
    }
    return 0;
}

/* Single-writer lock: O_EXCL create. A crashed writer leaves the file behind;
 * the error names it instead of stealing the lock, because a timeout that
 * guesses liveness can corrupt a live publish. */
static int snap_lock(const char *root, char *lock_path, size_t lock_len,
                     char *error, size_t error_len) {
    if (snap_lock_path(root, lock_path, lock_len) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        return -1;
    }
#ifdef _WIN32
    int handle = _open(lock_path, _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY,
                       _S_IREAD | _S_IWRITE);
#else
    int handle = open(lock_path, O_CREAT | O_EXCL | O_WRONLY, 0600);
#endif
    if (handle < 0) {
        snprintf(error, error_len,
                 "another writer holds the lock (%s); remove it only after "
                 "confirming that no publish is running", lock_path);
        return -1;
    }
#ifdef _WIN32
    _close(handle);
#else
    close(handle);
#endif
    return 0;
}

void hsi_snap_unlock(const char *lock_path) {
    if (lock_path != NULL && lock_path[0] != '\0') {
        remove(lock_path);
    }
}

static void snap_sleep_ms(int ms) {
#ifdef _WIN32
    _sleep((unsigned)ms);
#else
    usleep((useconds_t)ms * 1000);
#endif
}

/* Openers wait briefly for a concurrent publisher/reclaimer instead of failing
 * on the very first collision. The lease is registered after this returns, so
 * waiting is what keeps two simultaneous opens from turning into a spurious
 * "another writer holds the lock" error. */
int hsi_snap_lock_wait(const char *root, char *lock_path, size_t lock_len,
                          char *error, size_t error_len) {
    for (int attempt = 0; attempt < 2000; attempt++) {
        if (snap_lock(root, lock_path, lock_len, error, error_len) == 0) {
            return 0;
        }
        if (attempt == 0) {
            snprintf(error, error_len,
                     "waiting for the managed store lock (%s)", lock_path);
        }
        snap_sleep_ms(5);
    }
    snprintf(error, error_len,
             "managed store is busy: another writer holds the lock (%s); "
             "retry when no publish or reclaim is running", lock_path);
    return -1;
}

static int snap_file_less(const void *left, const void *right) {
    const SnapFile *a = (const SnapFile *)left;
    const SnapFile *b = (const SnapFile *)right;
    return strcmp(a->path, b->path);
}

/* Adds one file to the manifest list. A missing file is not an error here:
 * edges.jsonl and most index files are optional, and the required ones are
 * checked explicitly by the caller. */
static int snap_add_file(SnapBuilder *builder, const char *gen_dir,
                         const char *relative, char *error, size_t error_len) {
    char full[4096];
    int n = snprintf(full, sizeof(full), "%s/%s", gen_dir, relative);
    if (n <= 0 || (size_t)n >= sizeof(full)) {
        snprintf(error, error_len, "generation path is too long");
        return -1;
    }
    if (!hsi_file_exists(full)) {
        return 0;
    }
    if (builder->count == builder->capacity) {
        size_t next = builder->capacity == 0 ? 16 : builder->capacity * 2;
        SnapFile *grown =
            (SnapFile *)realloc(builder->files, next * sizeof(SnapFile));
        if (grown == NULL) {
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        builder->files = grown;
        builder->capacity = next;
    }
    SnapFile *entry = &builder->files[builder->count];
    memset(entry, 0, sizeof(*entry));
    snprintf(entry->path, sizeof(entry->path), "%s", relative);
    if (hsi_digest_path(full, entry->sha256) != 0) {
        snprintf(error, error_len, "cannot hash %s", full);
        return -1;
    }
    entry->bytes = hsi_file_bytes(full);
    entry->is_index = strncmp(relative, "data/index/", 11) == 0;
    builder->count++;
    return 0;
}

/* Every file a generation owns. The set is declared, never discovered: the
 * text segment list comes from text.meta.json and the rest are fixed names, so
 * a stray file cannot silently join a generation. */
static int snap_collect(const char *gen_dir, SnapBuilder *builder, char *error,
                        size_t error_len) {
    if (snap_add_file(builder, gen_dir, "data/nodes.jsonl", error, error_len) != 0) {
        return -1;
    }
    {
        char required[4096];
        int n = snprintf(required, sizeof(required), "%s/data/nodes.jsonl", gen_dir);
        if (n <= 0 || (size_t)n >= sizeof(required) || !hsi_file_exists(required)) {
            snprintf(error, error_len, "generation has no data/nodes.jsonl");
            return -1;
        }
    }
    if (snap_add_file(builder, gen_dir, "data/edges.jsonl", error, error_len) != 0) {
        return -1;
    }
    {
        char meta_path[4096];
        int n = snprintf(meta_path, sizeof(meta_path), "%s/data/index/text.meta.json",
                         gen_dir);
        if (n > 0 && (size_t)n < sizeof(meta_path) && hsi_file_exists(meta_path)) {
            size_t length = 0;
            char read_error[256];
            char *text = hsi_read_text(meta_path, &length, read_error,
                                   sizeof(read_error));
            if (text != NULL) {
                char json_error[256];
                HoloJson *document =
                    holo_json_parse(text, length, json_error, sizeof(json_error));
                free(text);
                if (document != NULL) {
                    const HoloJsonValue *segments =
                        holo_json_get(holo_json_root(document), "segments");
                    size_t count = segments == NULL ? 0 : holo_json_size(segments);
                    for (size_t i = 0; i < count; i++) {
                        const char *path_value = holo_json_get_string(
                            holo_json_get(holo_json_at(segments, i), "path"), NULL);
                        if (path_value == NULL) {
                            continue;
                        }
                        char segment_rel[512];
                        snprintf(segment_rel, sizeof(segment_rel), "data/%s",
                                 path_value);
                        if (snap_add_file(builder, gen_dir, segment_rel, error,
                                          error_len) != 0) {
                            holo_json_free(document);
                            return -1;
                        }
                    }
                    holo_json_free(document);
                }
            }
        }
    }
    if (snap_add_file(builder, gen_dir, "data/index/text.meta.json", error,
                      error_len) != 0 ||
        snap_add_file(builder, gen_dir, "data/index/props.jsonl", error,
                      error_len) != 0 ||
        snap_add_file(builder, gen_dir, "data/index/edge_props.jsonl", error,
                      error_len) != 0 ||
        snap_add_file(builder, gen_dir, "data/index/node_types.jsonl", error,
                      error_len) != 0 ||
        snap_add_file(builder, gen_dir, "data/index/nodes.catalog", error,
                      error_len) != 0 ||
        snap_add_file(builder, gen_dir, "data/index/edges.idx", error,
                      error_len) != 0 ||
        snap_add_file(builder, gen_dir, "data/index/text.jsonl", error,
                      error_len) != 0) {
        return -1;
    }
    if (builder->count > 1) {
        qsort(builder->files, builder->count, sizeof(SnapFile), snap_file_less);
    }
    return 0;
}

/* Identity of a file subset: hash the ordered (path, digest) pairs so the same
 * content always yields the same id and a changed byte always changes it. */
static void snap_subset_id(const SnapBuilder *builder, int want_index,
                           char out[65]) {
    HoloSha256 ctx;
    holo_sha256_init(&ctx);
    for (size_t i = 0; i < builder->count; i++) {
        if (builder->files[i].is_index != want_index) {
            continue;
        }
        const char *path = builder->files[i].path;
        holo_sha256_update(&ctx, (const uint8_t *)path, strlen(path));
        holo_sha256_update(&ctx, (const uint8_t *)"\0", 1);
        holo_sha256_update(&ctx, (const uint8_t *)builder->files[i].sha256, 64);
        holo_sha256_update(&ctx, (const uint8_t *)"\n", 1);
    }
    uint8_t digest[32];
    holo_sha256_final(&ctx, digest);
    holo_sha256_hex_digest(digest, out);
}

static int snap_write_manifest(const char *gen_dir, const char *generation,
                               const SnapBuilder *builder,
                               const char *source_sha256, const char *data_id,
                               const char *index_id, long long nodes,
                               long long edges, const char *text_key,
                               const char *definition_id, long long built,
                               char *error, size_t error_len) {
    char path[4096];
    char tmp[4200];
    int n = snprintf(path, sizeof(path), "%s/manifest.json", gen_dir);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        snprintf(error, error_len, "generation path is too long");
        return -1;
    }
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *file = holo_fopen(tmp, "wb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot write %s", tmp);
        return -1;
    }
    fprintf(file,
            "{\"version\":%d,\"generation\":\"%s\",\"source_sha256\":\"%s\","
            "\"data_id\":\"%s\",\"index_id\":\"%s\",\"nodes\":%lld,"
            "\"edges\":%lld,\"text_key\":\"",
            HOLO_SNAP_MANIFEST_VERSION, generation, source_sha256, data_id,
            index_id, nodes, edges);
    hsi_escape_to(file, text_key == NULL ? "" : text_key);
    fprintf(file,
            "\",\"tokenizer\":%d,\"algorithm\":\"%s\","
            "\"index_definition_id\":\"%s\",\"built\":%lld,\"files\":[",
            HOLO_TOKENIZER_VERSION, HOLO_TEXT_ALGORITHM,
            definition_id == NULL ? "" : definition_id, built);
    for (size_t i = 0; i < builder->count; i++) {
        fputs(i == 0 ? "{\"path\":\"" : ",{\"path\":\"", file);
        fprintf(file, "%s\",\"sha256\":\"%s\",\"bytes\":%lld}",
                builder->files[i].path, builder->files[i].sha256,
                builder->files[i].bytes);
    }
    fputs("]}\n", file);
    int failed = ferror(file) != 0;
    if (fclose(file) != 0) {
        failed = 1;
    }
    if (failed) {
        remove(tmp);
        snprintf(error, error_len, "cannot write %s", tmp);
        return -1;
    }
    remove(path);
    if (rename(tmp, path) != 0) {
        remove(tmp);
        snprintf(error, error_len, "cannot replace %s", path);
        return -1;
    }
    return 0;
}

static int snap_read_manifest(const char *gen_dir, SnapBuilder *builder,
                              HoloSnapshotInfo *info, char *error,
                              size_t error_len) {
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/manifest.json", gen_dir);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        snprintf(error, error_len, "generation path is too long");
        return -1;
    }
    size_t length = 0;
    char read_error[256];
    char *text = hsi_read_text(path, &length, read_error, sizeof(read_error));
    if (text == NULL) {
        snprintf(error, error_len, "cannot read %s: %s", path, read_error);
        return -1;
    }
    char json_error[256];
    HoloJson *document =
        holo_json_parse(text, length, json_error, sizeof(json_error));
    free(text);
    if (document == NULL) {
        snprintf(error, error_len, "manifest is not valid JSON: %s", json_error);
        return -1;
    }
    const HoloJsonValue *root = holo_json_root(document);
    long long version = 0;
    const HoloJsonValue *version_value = holo_json_get(root, "version");
    if (version_value == NULL ||
        !holo_json_get_integer(version_value, &version) ||
        (version != 1 && version != HOLO_SNAP_MANIFEST_VERSION)) {
        holo_json_free(document);
        snprintf(error, error_len, "manifest version is not supported");
        return -1;
    }
    const char *generation = holo_json_get_string(
        holo_json_get(root, "generation"), NULL);
    const char *source_sha256 = holo_json_get_string(
        holo_json_get(root, "source_sha256"), NULL);
    const char *data_id = holo_json_get_string(holo_json_get(root, "data_id"), NULL);
    const char *index_id =
        holo_json_get_string(holo_json_get(root, "index_id"), NULL);
    if (generation == NULL || source_sha256 == NULL || data_id == NULL ||
        index_id == NULL || strlen(source_sha256) != 64 ||
        strlen(data_id) != 64 || strlen(index_id) != 64) {
        holo_json_free(document);
        snprintf(error, error_len, "manifest is missing required fields");
        return -1;
    }
    long long nodes = 0;
    long long edges = 0;
    if (!holo_json_get_integer(holo_json_get(root, "nodes"), &nodes) ||
        !holo_json_get_integer(holo_json_get(root, "edges"), &edges)) {
        holo_json_free(document);
        snprintf(error, error_len, "manifest is missing the counts");
        return -1;
    }
    if (info != NULL) {
        snprintf(info->generation, sizeof(info->generation), "%s", generation);
        snprintf(info->source_sha256, sizeof(info->source_sha256), "%s",
                 source_sha256);
        snprintf(info->data_id, sizeof(info->data_id), "%s", data_id);
        snprintf(info->index_id, sizeof(info->index_id), "%s", index_id);
        info->nodes = nodes;
        info->edges = edges;
        /* v1 manifests predate the field; the property was always "text". */
        const char *text_key = holo_json_get_string(
            holo_json_get(root, "text_key"), NULL);
        snprintf(info->text_key, sizeof(info->text_key), "%s",
                 text_key != NULL && text_key[0] != '\0' ? text_key : "text");
        const char *algorithm = holo_json_get_string(
            holo_json_get(root, "algorithm"), NULL);
        snprintf(info->algorithm, sizeof(info->algorithm), "%s",
                 algorithm != NULL && algorithm[0] != '\0' ? algorithm
                                                           : HOLO_TEXT_ALGORITHM);
        const char *definition = holo_json_get_string(
            holo_json_get(root, "index_definition_id"), NULL);
        snprintf(info->index_definition_id,
                 sizeof(info->index_definition_id), "%s",
                 definition == NULL ? "" : definition);
    }
    const HoloJsonValue *files = holo_json_get(root, "files");
    if (files == NULL || holo_json_type(files) != HOLO_JSON_ARRAY) {
        holo_json_free(document);
        snprintf(error, error_len, "manifest has no file list");
        return -1;
    }
    size_t count = holo_json_size(files);
    if (count == 0) {
        holo_json_free(document);
        snprintf(error, error_len, "manifest file list is empty");
        return -1;
    }
    SnapFile *loaded = (SnapFile *)calloc(count, sizeof(SnapFile));
    if (loaded == NULL) {
        holo_json_free(document);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        const HoloJsonValue *item = holo_json_at(files, i);
        const char *path_value =
            holo_json_get_string(holo_json_get(item, "path"), NULL);
        const char *digest =
            holo_json_get_string(holo_json_get(item, "sha256"), NULL);
        long long bytes = 0;
        if (path_value == NULL || digest == NULL || strlen(digest) != 64 ||
            !holo_json_get_integer(holo_json_get(item, "bytes"), &bytes)) {
            free(loaded);
            holo_json_free(document);
            snprintf(error, error_len, "manifest file entry %lu is incomplete",
                     (unsigned long)i);
            return -1;
        }
        snprintf(loaded[i].path, sizeof(loaded[i].path), "%s", path_value);
        snprintf(loaded[i].sha256, sizeof(loaded[i].sha256), "%s", digest);
        loaded[i].bytes = bytes;
        loaded[i].is_index = strncmp(path_value, "data/index/", 11) == 0;
    }
    holo_json_free(document);
    free(builder->files);
    builder->files = loaded;
    builder->count = count;
    builder->capacity = count;
    return 0;
}

static int snap_next_generation_number(const char *root, int *out) {
    char current[32];
    char ignored[256];
    int start = 1;
    if (hsi_snap_read_current(root, current, ignored, sizeof(ignored)) == 0) {
        start = atoi(current + 4) + 1;
    }
    for (int n = start; n <= 9999; n++) {
        char generation[32];
        char gen_dir[2048];
        char manifest[4096];
        snprintf(generation, sizeof(generation), "gen-%04d", n);
        if (hsi_snap_gen_dir(root, generation, gen_dir, sizeof(gen_dir)) != 0) {
            return -1;
        }
        snprintf(manifest, sizeof(manifest), "%s/manifest.json", gen_dir);
        if (!hsi_file_exists(manifest) && !hsi_dir_exists(gen_dir)) {
            *out = n;
            return 0;
        }
    }
    return -1;
}

/* Fills a generation directory into a manifest and publishes it. The directory
 * is not visible as a generation until CURRENT points at it. */
static int snap_publish(const char *root, const char *staging,
                        const char *generation, const char *text_key,
                        const char *expect_data_id, char *error,
                        size_t error_len) {
    char gen_dir[2048];
    if (hsi_snap_gen_dir(root, generation, gen_dir, sizeof(gen_dir)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        return -1;
    }
    SnapBuilder builder = {0};
    if (snap_collect(staging, &builder, error, error_len) != 0) {
        snap_builder_free(&builder);
        return -1;
    }
    char source_sha256[65];
    {
        char nodes_path[4096];
        int n = snprintf(nodes_path, sizeof(nodes_path), "%s/data/nodes.jsonl",
                         staging);
        if (n <= 0 || (size_t)n >= sizeof(nodes_path) ||
            hsi_digest_path(nodes_path, source_sha256) != 0) {
            snap_builder_free(&builder);
            snprintf(error, error_len, "cannot hash the imported nodes.jsonl");
            return -1;
        }
    }
    char data_id[65];
    char index_id[65];
    snap_subset_id(&builder, 0, data_id);
    snap_subset_id(&builder, 1, index_id);
    /* Publishing must not change the logical data. Rebuilding an index copies
     * the same bytes, so the identity has to come out identical; if it does
     * not, the source changed underneath us and the publish is abandoned with
     * CURRENT untouched (audit P0-1). */
    if (expect_data_id != NULL && strcmp(data_id, expect_data_id) != 0) {
        snap_builder_free(&builder);
        snprintf(error, error_len,
                 "refusing to publish: data_id would change from %.12s to %.12s",
                 expect_data_id, data_id);
        return -1;
    }

    char data_dir[4096];
    int n = snprintf(data_dir, sizeof(data_dir), "%s/data", staging);
    long long nodes = 0;
    long long edges = 0;
    HoloStore *store_for_definition = NULL;
    if (n > 0 && (size_t)n < sizeof(data_dir)) {
        char open_error[256];
        store_for_definition = holo_store_open(data_dir, open_error,
                                               sizeof(open_error));
        if (store_for_definition == NULL) {
            snap_builder_free(&builder);
            snprintf(error, error_len, "staged data does not open: %s",
                     open_error);
            return -1;
        }
        nodes = (long long)holo_store_node_count(store_for_definition);
        edges = (long long)holo_store_edge_count(store_for_definition);
    }
    char definition_id[65];
    {
        const char *actual = holo_store_index_definition_id(store_for_definition);
        if (actual != NULL) {
            snprintf(definition_id, sizeof(definition_id), "%s", actual);
        }
        else {
            hsi_text_definition_id(text_key, HOLO_TOKENIZER_VERSION,
                               HOLO_TEXT_ALGORITHM, definition_id);
        }
    }
    if (snap_write_manifest(staging, generation, &builder, source_sha256, data_id,
                            index_id, nodes, edges, text_key, definition_id, 0,
                            error, error_len) != 0) {
        if (store_for_definition != NULL) {
            holo_store_free(store_for_definition);
        }
        snap_builder_free(&builder);
        return -1;
    }
    if (store_for_definition != NULL) {
        holo_store_free(store_for_definition);
    }
    snap_builder_free(&builder);
    if (hsi_dir_exists(gen_dir)) {
        snprintf(error, error_len, "generation %s already exists", generation);
        return -1;
    }
    if (rename(staging, gen_dir) != 0) {
        snprintf(error, error_len, "cannot rename the staging directory");
        return -1;
    }
    char previous[32];
    char ignored[128];
    previous[0] = '\0';
    if (hsi_snap_read_current(root, previous, ignored, sizeof(ignored)) != 0) {
        previous[0] = '\0';
    }
    if (snap_write_current(root, generation, previous, error, error_len) != 0) {
        return -1;
    }
    return 0;
}

/* ---- public snapshot API ----------------------------------------------- */

int holo_snapshot_current(const char *root_dir, HoloSnapshotInfo *out,
                          char *error, size_t error_len) {
    if (root_dir == NULL) {
        snprintf(error, error_len, "invalid managed store path");
        return -1;
    }
    if (!holo_store_is_managed(root_dir)) {
        snprintf(error, error_len, "%s is not a managed store (no FORMAT marker)",
                 root_dir);
        return -1;
    }
    char generation[32];
    if (hsi_snap_read_current(root_dir, generation, error, error_len) != 0) {
        return -1;
    }
    char gen_dir[2048];
    if (hsi_snap_gen_dir(root_dir, generation, gen_dir, sizeof(gen_dir)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        return -1;
    }
    SnapBuilder builder = {0};
    int result = snap_read_manifest(gen_dir, &builder, out, error, error_len);
    snap_builder_free(&builder);
    return result;
}

size_t holo_snapshot_list(const char *root_dir, char out[][32], size_t cap) {
    if (root_dir == NULL) {
        return 0;
    }
    /* out == NULL asks for the count only: reclaim must not be capped at a
     * fixed array size (ADR-0018). */
    int count_only = out == NULL;
    size_t count = 0;
    for (int n = 1; n <= 9999 && (count_only || count < cap); n++) {
        char generation[32];
        char gen_dir[2048];
        char manifest[4096];
        snprintf(generation, sizeof(generation), "gen-%04d", n);
        if (hsi_snap_gen_dir(root_dir, generation, gen_dir, sizeof(gen_dir)) != 0) {
            continue;
        }
        snprintf(manifest, sizeof(manifest), "%s/manifest.json", gen_dir);
        if (!hsi_file_exists(manifest)) {
            continue;
        }
        if (!count_only) {
            snprintf(out[count], 32, "%s", generation);
        }
        count++;
    }
    return count;
}

/*
 * Verifies a generation. `data_only` checks the source data, its identity and
 * the definition-the-manifest-claims, but not the derived index files, so a
 * damaged index can be rebuilt while damaged data cannot be published over
 * (index-recovery rework).
 */
static int snap_verify_generation_mode(const char *root_dir,
                                       const char *generation,
                                       HoloSnapshotInfo *info_out, int data_only,
                                       char *error, size_t error_len) {
    char gen_dir[2048];
    if (hsi_snap_gen_dir(root_dir, generation, gen_dir, sizeof(gen_dir)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        return -1;
    }
    if (!hsi_dir_exists(gen_dir)) {
        snprintf(error, error_len, "generation %s does not exist", generation);
        return -1;
    }
    SnapBuilder builder = {0};
    HoloSnapshotInfo info;
    memset(&info, 0, sizeof(info));
    if (snap_read_manifest(gen_dir, &builder, &info, error, error_len) != 0) {
        snap_builder_free(&builder);
        return -1;
    }
    if (strcmp(info.generation, generation) != 0) {
        snap_builder_free(&builder);
        snprintf(error, error_len,
                 "manifest says %s but the directory is %s", info.generation,
                 generation);
        return -1;
    }
    /* Recompute the identities from the files that are actually there. A
     * manifest field is a claim, not evidence. */
    {
        char data_id[65];
        snap_subset_id(&builder, 0, data_id);
        if (strcmp(data_id, info.data_id) != 0) {
            snap_builder_free(&builder);
            snprintf(error, error_len,
                     "data_id does not match the files in %s", generation);
            return -1;
        }
        if (!data_only) {
            char index_id[65];
            snap_subset_id(&builder, 1, index_id);
            if (strcmp(index_id, info.index_id) != 0) {
                snap_builder_free(&builder);
                snprintf(error, error_len,
                         "index_id does not match the files in %s", generation);
                return -1;
            }
        }
    }
    /* The manifest's own definition must be internally consistent: an edited
     * text_key without the matching definition id is a claim that cannot hold.
     */
    {
        char expected[65];
        hsi_text_definition_id(info.text_key, HOLO_TOKENIZER_VERSION,
                           info.algorithm, expected);
        if (info.index_definition_id[0] == '\0' ||
            strcmp(expected, info.index_definition_id) != 0) {
            snap_builder_free(&builder);
            snprintf(error, error_len,
                     "manifest index definition is inconsistent with its "
                     "text_key/algorithm");
            return -1;
        }
    }
    for (size_t i = 0; i < builder.count; i++) {
        if (data_only && builder.files[i].is_index) {
            continue;
        }
        /* Keep the name in a local: the error paths free the array first. */
        char rel[256];
        snprintf(rel, sizeof(rel), "%s", builder.files[i].path);
        char full[4096];
        int n = snprintf(full, sizeof(full), "%s/%s", gen_dir, rel);
        if (n <= 0 || (size_t)n >= sizeof(full)) {
            snap_builder_free(&builder);
            snprintf(error, error_len, "generation path is too long");
            return -1;
        }
        char digest[65];
        if (hsi_digest_path(full, digest) != 0) {
            snap_builder_free(&builder);
            snprintf(error, error_len, "missing or unreadable file: %s", rel);
            return -1;
        }
        if (strcmp(digest, builder.files[i].sha256) != 0) {
            snap_builder_free(&builder);
            snprintf(error, error_len, "checksum mismatch in %s", rel);
            return -1;
        }
        long long bytes = hsi_file_bytes(full);
        if (bytes != builder.files[i].bytes) {
            snap_builder_free(&builder);
            snprintf(error, error_len, "size mismatch in %s", rel);
            return -1;
        }
    }
    /* The recorded source digest must still describe the data actually there. */
    {
        char nodes_path[4096];
        char digest[65];
        int n = snprintf(nodes_path, sizeof(nodes_path), "%s/data/nodes.jsonl",
                         gen_dir);
        if (n <= 0 || (size_t)n >= sizeof(nodes_path) ||
            hsi_digest_path(nodes_path, digest) != 0) {
            snap_builder_free(&builder);
            snprintf(error, error_len, "cannot hash data/nodes.jsonl");
            return -1;
        }
        if (strcmp(digest, info.source_sha256) != 0) {
            snap_builder_free(&builder);
            snprintf(error, error_len, "source digest does not match the manifest");
            return -1;
        }
        char data_dir[4096];
        int dn = snprintf(data_dir, sizeof(data_dir), "%s/data", gen_dir);
        char open_error[256];
        HoloStore *store =
            dn > 0 && (size_t)dn < sizeof(data_dir)
                ? hsi_store_open_read_only(data_dir, open_error, sizeof(open_error))
                : NULL;
        if (store == NULL) {
            snap_builder_free(&builder);
            snprintf(error, error_len, "generation data does not open: %s",
                     open_error);
            return -1;
        }
        long long nodes = (long long)holo_store_node_count(store);
        long long edges = (long long)holo_store_edge_count(store);
        if (nodes != info.nodes || edges != info.edges) {
            holo_store_free(store);
            snap_builder_free(&builder);
            snprintf(error, error_len,
                     "generation counts disagree with the manifest (%lld/%lld vs "
                     "%lld/%lld)",
                     nodes, edges, info.nodes, info.edges);
            return -1;
        }
        if (!data_only) {
            /* The definition the data actually carries must be the one the
             * manifest claims, or "same data, new index" would silently mean
             * "same data, different search semantics". */
            const char *actual = holo_store_index_definition_id(store);
            if (actual == NULL) {
                holo_store_free(store);
                snap_builder_free(&builder);
                snprintf(error, error_len,
                         "index definition in %s is not verifiable",
                         generation);
                return -1;
            }
            if (strcmp(actual, info.index_definition_id) != 0) {
                holo_store_free(store);
                snap_builder_free(&builder);
                snprintf(error, error_len,
                         "index definition in %s does not match the manifest",
                         generation);
                return -1;
            }
        }
        holo_store_free(store);
    }
    snap_builder_free(&builder);
    if (info_out != NULL) {
        *info_out = info;
    }
    return 0;
}

static int snap_verify_generation(const char *root_dir, const char *generation,
                                  HoloSnapshotInfo *info_out, char *error,
                                  size_t error_len) {
    return snap_verify_generation_mode(root_dir, generation, info_out, 0, error,
                                       error_len);
}

int holo_snapshot_verify(const char *root_dir, const char *generation,
                         char *error, size_t error_len) {
    if (root_dir == NULL) {
        snprintf(error, error_len, "invalid managed store path");
        return -1;
    }
    if (!holo_store_is_managed(root_dir)) {
        snprintf(error, error_len, "%s is not a managed store (no FORMAT marker)",
                 root_dir);
        return -1;
    }
    {
        char format[64] = {0};
        if (hsi_snap_read_format(root_dir, format, sizeof(format)) != 0 ||
            strcmp(format, HOLO_SNAP_MARKER_TEXT) != 0) {
            snprintf(error, error_len,
                     "managed store FORMAT is not supported: %s", format);
            return -1;
        }
    }
    char resolved[32];
    if (generation == NULL) {
        if (hsi_snap_read_current(root_dir, resolved, error, error_len) != 0) {
            return -1;
        }
    }
    else if (snap_parse_generation(generation, resolved) != 0) {
        snprintf(error, error_len, "invalid generation name: %s", generation);
        return -1;
    }
    return snap_verify_generation(root_dir, resolved, NULL, error, error_len);
}

/* Removes a staging directory this build created. Exact and recursive, so
 * there is no fixed segment-count ceiling and nothing outside the tree is
 * touched (audit P1-12). */
static int snap_clear_staging(const char *staging) {
    if (staging == NULL || staging[0] == '\0' || !hsi_dir_exists(staging)) {
        return 0;
    }
    return holo_remove_tree_all(staging);
}

/* The property a source store's text index was built over, or "text" when the
 * source has no index metadata. Import must keep it: rebuilding on "text" made
 * a title index silently unreachable (audit P1-9). */
static int snap_source_text_key(const char *source_dir, char *out,
                                size_t out_len) {
    snprintf(out, out_len, "%s", "text");
    char path[2048];
    if (hsi_join_path(path, sizeof(path), source_dir, "index/text.meta.json") != 0) {
        return 0;
    }
    size_t length = 0;
    char read_error[128];
    char *text = hsi_read_text(path, &length, read_error, sizeof(read_error));
    if (text == NULL) {
        return 0;
    }
    char json_error[128];
    HoloJson *document = holo_json_parse(text, length, json_error,
                                         sizeof(json_error));
    free(text);
    if (document == NULL) {
        return 0;
    }
    const char *key =
        holo_json_get_string(holo_json_get(holo_json_root(document), "key"), NULL);
    if (key != NULL && key[0] != '\0' && strlen(key) < out_len) {
        snprintf(out, out_len, "%s", key);
    }
    holo_json_free(document);
    return 0;
}
int holo_snapshot_import(const char *source_dir, const char *root_dir,
                         char *error, size_t error_len) {
    if (source_dir == NULL || root_dir == NULL) {
        snprintf(error, error_len, "invalid import path");
        return -1;
    }
    if (holo_store_is_managed(source_dir)) {
        snprintf(error, error_len,
                 "%s is already a managed store; import an ordinary directory",
                 source_dir);
        return -1;
    }
    {
        char nodes_path[2048];
        if (hsi_join_path(nodes_path, sizeof(nodes_path), source_dir, "nodes.jsonl") !=
                0 ||
            !hsi_file_exists(nodes_path)) {
            snprintf(error, error_len, "source has no nodes.jsonl: %s",
                     source_dir);
            return -1;
        }
    }
    if (holo_store_is_managed(root_dir)) {
        /* Marked and resolvable is a real managed store. Marked but with no
         * usable CURRENT is an interrupted earlier import; let it be retried
         * instead of bricking the target. */
        char existing[32];
        char ignored[256];
        if (hsi_snap_read_current(root_dir, existing, ignored, sizeof(ignored)) == 0) {
            snprintf(error, error_len, "%s is already a managed store", root_dir);
            return -1;
        }
    }
    if (hsi_dir_exists(root_dir)) {
        /* Refuse a non-empty target: an import must never mix with files the
         * user already has there. */
        char probe[2048];
        if (hsi_join_path(probe, sizeof(probe), root_dir, "nodes.jsonl") == 0 &&
            hsi_file_exists(probe)) {
            snprintf(error, error_len, "target already holds a store: %s",
                     root_dir);
            return -1;
        }
    }
    snap_make_dir(root_dir);
    if (!hsi_dir_exists(root_dir)) {
        snprintf(error, error_len, "cannot create %s", root_dir);
        return -1;
    }
    char meta[2048];
    if (snap_meta_dir(root_dir, meta, sizeof(meta)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        return -1;
    }
    snap_make_dir(meta);
    {
        char marker[2048];
        if (snap_marker_path(root_dir, marker, sizeof(marker)) != 0) {
            snprintf(error, error_len, "managed store path is too long");
            return -1;
        }
        FILE *file = holo_fopen(marker, "wb");
        if (file == NULL) {
            snprintf(error, error_len, "cannot write %s", marker);
            return -1;
        }
        int failed = fwrite(HOLO_SNAP_MARKER, 1, strlen(HOLO_SNAP_MARKER), file) !=
                     strlen(HOLO_SNAP_MARKER);
        if (fclose(file) != 0) {
            failed = 1;
        }
        if (failed) {
            remove(marker);
            snprintf(error, error_len, "cannot write %s", marker);
            return -1;
        }
    }
    char lock_path[2048];
    if (snap_lock(root_dir, lock_path, sizeof(lock_path), error, error_len) != 0) {
        return -1;
    }
    int result = -1;
    char staging[2048];
    staging[0] = '\0';
    char text_key[256];
    snap_source_text_key(source_dir, text_key, sizeof(text_key));
    if (snap_staging_dir(root_dir, staging, sizeof(staging)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        goto done;
    }
    if (snap_clear_staging(staging) != 0) {
        snprintf(error, error_len,
                 "cannot clear the leftover staging directory %s", staging);
        goto done;
    }
    snap_make_dir(staging);
    {
        char data_dir[4096];
        snprintf(data_dir, sizeof(data_dir), "%s/data", staging);
        snap_make_dir(data_dir);
        if (!hsi_dir_exists(data_dir)) {
            snprintf(error, error_len, "cannot create %s", data_dir);
            goto done;
        }
        char src[2048];
        char dst[4096];
        if (hsi_join_path(src, sizeof(src), source_dir, "nodes.jsonl") != 0) {
            snprintf(error, error_len, "source path is too long");
            goto done;
        }
        snprintf(dst, sizeof(dst), "%s/nodes.jsonl", data_dir);
        if (copy_file_path(src, dst) != 0) {
            snprintf(error, error_len, "cannot copy nodes.jsonl");
            goto done;
        }
        if (hsi_join_path(src, sizeof(src), source_dir, "edges.jsonl") == 0 &&
            hsi_file_exists(src)) {
            snprintf(dst, sizeof(dst), "%s/edges.jsonl", data_dir);
            if (copy_file_path(src, dst) != 0) {
                snprintf(error, error_len, "cannot copy edges.jsonl");
                goto done;
            }
        } else {
            /* An absent edges.jsonl is legitimate; do not invent one. */
            snprintf(dst, sizeof(dst), "%s/edges.jsonl", data_dir);
            remove(dst);
        }
        /* Full rebuild of both derived indexes inside the staging generation.
         * The indexed property comes from the source, never a hardcoded
         * "text" (audit P1-9). */
        if (holo_store_build_text_index(data_dir, text_key, error, error_len) != 0) {
            goto done;
        }
        if (holo_store_build_index(data_dir, error, error_len) != 0) {
            goto done;
        }
    }
    {
        int number = 0;
        char generation[32];
        if (snap_next_generation_number(root_dir, &number) != 0) {
            snprintf(error, error_len, "no free generation number");
            goto done;
        }
        snprintf(generation, sizeof(generation), "gen-%04d", number);
        if (snap_publish(root_dir, staging, generation, text_key, NULL, error,
                        error_len) != 0) {
            goto done;
        }
    }
    result = 0;
done:
    if (result != 0 && staging[0] != '\0') {
        (void)snap_clear_staging(staging);
    }
    hsi_snap_unlock(lock_path);
    return result;
}

/*
 * Rebuilding an index republishes the SAME logical data with a new index. The
 * order here is deliberate (audit P0-1):
 *
 *   validate FORMAT -> take the write lock -> read CURRENT -> verify the whole
 *   generation -> copy exactly the declared data files -> rebuild -> publish
 *   only if data_id is unchanged -> replace CURRENT
 *
 * Reading CURRENT before taking the lock let a second writer publish in
 * between; copying by probing "does edges.jsonl exist" turned a missing file
 * into "a store with no edges". Both are gone.
 */
int holo_snapshot_rebuild_index(const char *root_dir, char *error,
                                size_t error_len) {
    if (root_dir == NULL || !holo_store_is_managed(root_dir)) {
        snprintf(error, error_len, "%s is not a managed store", root_dir);
        return -1;
    }
    {
        char format[64] = {0};
        if (hsi_snap_read_format(root_dir, format, sizeof(format)) != 0 ||
            strcmp(format, HOLO_SNAP_MARKER_TEXT) != 0) {
            snprintf(error, error_len,
                     "managed store FORMAT is not supported: %s", format);
            return -1;
        }
    }
    char lock_path[2048];
    if (snap_lock(root_dir, lock_path, sizeof(lock_path), error, error_len) != 0) {
        return -1;
    }
    int result = -1;
    char staging[2048];
    staging[0] = '\0';
    SnapBuilder manifest = {0};
    char current[32];
    current[0] = '\0';
    if (hsi_snap_read_current(root_dir, current, error, error_len) != 0) {
        goto done;
    }
    char current_dir[2048];
    if (hsi_snap_gen_dir(root_dir, current, current_dir, sizeof(current_dir)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        goto done;
    }
    {
        HoloSnapshotInfo info;
        memset(&info, 0, sizeof(info));
        /* A generation whose declared data is missing or corrupted must not be
         * "rebuilt" into a clean-looking new one. verify() recomputes both
         * identities and re-hashes every declared file. */
        /* Data and the manifest's definition must be sound; a damaged derived
         * index is exactly what this operation is allowed to repair. */
        if (snap_verify_generation_mode(root_dir, current, &info, 1, error,
                                        error_len) != 0) {
            goto done;
        }
        char expect_data_id[65];
        memcpy(expect_data_id, info.data_id, sizeof(expect_data_id));
        if (snap_read_manifest(current_dir, &manifest, NULL, error, error_len) !=
            0) {
            goto done;
        }
        if (snap_staging_dir(root_dir, staging, sizeof(staging)) != 0) {
            snprintf(error, error_len, "cannot allocate a staging directory");
            goto done;
        }
        snap_make_dir(staging);
        char data_dir[4096];
        snprintf(data_dir, sizeof(data_dir), "%s/data", staging);
        snap_make_dir(data_dir);
        for (size_t i = 0; i < manifest.count; i++) {
            if (manifest.files[i].is_index) {
                continue;
            }
            char src[4096];
            char dst[4096];
            snprintf(src, sizeof(src), "%s/%s", current_dir,
                     manifest.files[i].path);
            snprintf(dst, sizeof(dst), "%s/%s", staging, manifest.files[i].path);
            if (copy_file_path(src, dst) != 0) {
                snprintf(error, error_len, "cannot copy %s",
                         manifest.files[i].path);
                goto done;
            }
        }
        if (holo_store_build_text_index(data_dir, info.text_key, error,
                                        error_len) != 0) {
            goto done;
        }
        if (holo_store_build_index(data_dir, error, error_len) != 0) {
            goto done;
        }
        int number = 0;
        char generation[32];
        if (snap_next_generation_number(root_dir, &number) != 0) {
            snprintf(error, error_len, "no free generation number");
            goto done;
        }
        snprintf(generation, sizeof(generation), "gen-%04d", number);
        if (snap_publish(root_dir, staging, generation, info.text_key,
                         expect_data_id, error, error_len) != 0) {
            goto done;
        }
    }
    result = 0;
done:
    if (result != 0 && staging[0] != '\0') {
        (void)snap_clear_staging(staging);
    }
    snap_builder_free(&manifest);
    hsi_snap_unlock(lock_path);
    return result;
}
int holo_snapshot_rollback(const char *root_dir, const char *generation,
                           char *error, size_t error_len) {
    if (root_dir == NULL || generation == NULL) {
        snprintf(error, error_len, "invalid rollback arguments");
        return -1;
    }
    if (!holo_store_is_managed(root_dir)) {
        snprintf(error, error_len, "%s is not a managed store", root_dir);
        return -1;
    }
    char resolved[32];
    if (snap_parse_generation(generation, resolved) != 0) {
        snprintf(error, error_len, "invalid generation name: %s", generation);
        return -1;
    }
    /* Verify before switching: a rollback to a damaged generation would be an
     * outage the caller chose. */
    if (snap_verify_generation(root_dir, resolved, NULL, error, error_len) != 0) {
        return -1;
    }
    char lock_path[2048];
    if (snap_lock(root_dir, lock_path, sizeof(lock_path), error, error_len) != 0) {
        return -1;
    }
    char previous[32];
    char ignored[128];
    previous[0] = '\0';
    if (hsi_snap_read_current(root_dir, previous, ignored, sizeof(ignored)) != 0) {
        previous[0] = '\0';
    }
    int result = snap_write_current(root_dir, resolved, previous, error,
                                    error_len);
    hsi_snap_unlock(lock_path);
    return result;
}

/* ==== generation reclaim (ADR-0018) ==================================== */

static int snap_readers_dir(const char *root, char *out, size_t out_len) {
    int n = snprintf(out, out_len, "%s/%s/readers", root, HOLO_SNAP_DIR);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

static long snap_process_id(void) {
#ifdef _WIN32
    return (long)_getpid();
#else
    return (long)getpid();
#endif
}

/* 1 when a reader lease exists, 0 when none does, -1 when it cannot be told. */
static int snap_readers_present(const char *root) {
    char readers[2048];
    if (snap_readers_dir(root, readers, sizeof(readers)) != 0) {
        return -1;
    }
    int empty = holo_dir_is_empty(readers);
    if (empty < 0) {
        /* No readers directory has ever been created: no reader has opened a
         * managed root here, so no lease exists. */
        return 0;
    }
    return empty == 1 ? 0 : 1;
}

static int snap_readers_writable(const char *root) {
    char readers[2048];
    char probe[2100];
    if (snap_readers_dir(root, readers, sizeof(readers)) != 0) {
        return 0;
    }
    snap_make_dir(readers);
    int n = snprintf(probe, sizeof(probe), "%s/.probe-%ld", readers,
                     snap_process_id());
    if (n <= 0 || (size_t)n >= sizeof(probe)) {
        return 0;
    }
    FILE *file = holo_fopen(probe, "wb");
    if (file == NULL) {
        return 0;
    }
    fclose(file);
    remove(probe);
    return 1;
}

/* Per-handle lease names. A name keyed only by (generation, pid) was shared by
 * every handle of one process, so closing one reader released the protection
 * of the others (audit round 3, P0-1). */
static volatile long snap_lease_serial = 0;

static long snap_next_lease_serial(void) {
    return __atomic_add_fetch(&snap_lease_serial, 1, __ATOMIC_SEQ_CST);
}

/* A reader lease is a file outside the generation: opening a published
 * generation stays a write-free operation on that generation. The caller holds
 * the writer lock, so a reader is either announced before reclaim decides or
 * it opens after the deletion has finished. If the store is read-only the lease
 * cannot be created; reclaim then also cannot create its probe and refuses. */
int hsi_snap_lease_acquire(const char *root, const char *generation,
                              char *lease_out, size_t lease_len, char *error,
                              size_t error_len) {
    if (lease_out != NULL && lease_len > 0) {
        lease_out[0] = '\0';
    }
    char readers[2048];
    if (snap_readers_dir(root, readers, sizeof(readers)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        return -1;
    }
    snap_make_dir(readers);
    char lease[2048];
    int n = snprintf(lease, sizeof(lease), "%s/%s-%ld-%ld", readers, generation,
                     snap_process_id(), snap_next_lease_serial());
    if (n <= 0 || (size_t)n >= sizeof(lease)) {
        snprintf(error, error_len, "managed store path is too long");
        return -1;
    }
    FILE *file = holo_fopen(lease, "wb");
    if (file == NULL) {
        if (!snap_readers_writable(root)) {
            /* Read-only media: the store still opens, and reclaim refuses
             * because it cannot prove there is no reader. */
            return 0;
        }
        snprintf(error, error_len,
                 "cannot register this reader (%s); a writable store must "
                 "record its readers", lease);
        return -1;
    }
    fclose(file);
    if (lease_out != NULL && lease_len > 0) {
        snprintf(lease_out, lease_len, "%s", lease);
    }
    return 0;
}


/* Sum of the bytes the manifest declares. An unreadable manifest means the
 * generation's references are unknown, which forbids deleting it. */
static long long snap_generation_bytes(const char *gen_dir, int *manifest_ok) {
    SnapBuilder builder = {0};
    char error[256];
    if (snap_read_manifest(gen_dir, &builder, NULL, error, sizeof(error)) != 0) {
        snap_builder_free(&builder);
        *manifest_ok = 0;
        return 0;
    }
    long long total = 0;
    for (size_t i = 0; i < builder.count; i++) {
        total += builder.files[i].bytes;
    }
    snap_builder_free(&builder);
    *manifest_ok = 1;
    return total;
}

/* A generation is intact when its manifest is readable, names itself, declares
 * data/nodes.jsonl and every declared file is present at the declared size.
 * Reclaim never deletes anything while CURRENT fails this test: a damaged
 * CURRENT is exactly when "which files are still referenced" is unknown. */
static int snap_generation_intact(const char *root, const char *generation,
                                  char *reason, size_t reason_len) {
    char gen_dir[2048];
    if (hsi_snap_gen_dir(root, generation, gen_dir, sizeof(gen_dir)) != 0) {
        if (reason != NULL && reason_len > 0) {
            snprintf(reason, reason_len, "generation path is too long");
        }
        return -1;
    }
    if (!hsi_dir_exists(gen_dir)) {
        if (reason != NULL && reason_len > 0) {
            snprintf(reason, reason_len, "generation does not exist");
        }
        return -1;
    }
    SnapBuilder builder = {0};
    HoloSnapshotInfo info;
    char error[256];
    memset(&info, 0, sizeof(info));
    if (snap_read_manifest(gen_dir, &builder, &info, error, sizeof(error)) != 0) {
        snap_builder_free(&builder);
        if (reason != NULL && reason_len > 0) {
            snprintf(reason, reason_len, "manifest is unreadable");
        }
        return -1;
    }
    int ok = 1;
    if (strcmp(info.generation, generation) != 0) {
        if (reason != NULL && reason_len > 0) {
            snprintf(reason, reason_len, "manifest names %s", info.generation);
        }
        ok = 0;
    }
    int nodes_declared = 0;
    for (size_t i = 0; ok && i < builder.count; i++) {
        char full[4096];
        if (strcmp(builder.files[i].path, "data/nodes.jsonl") == 0) {
            nodes_declared = 1;
        }
        int n = snprintf(full, sizeof(full), "%s/%s", gen_dir,
                         builder.files[i].path);
        if (n <= 0 || (size_t)n >= sizeof(full)) {
            if (reason != NULL && reason_len > 0) {
                snprintf(reason, reason_len, "declared path is too long");
            }
            ok = 0;
            break;
        }
        long long size = hsi_file_bytes(full);
        if (size < 0) {
            if (reason != NULL && reason_len > 0) {
                snprintf(reason, reason_len, "declared file %s is missing",
                         builder.files[i].path);
            }
            ok = 0;
        }
        else if (size != builder.files[i].bytes) {
            if (reason != NULL && reason_len > 0) {
                snprintf(reason, reason_len,
                         "declared file %s has the wrong size",
                         builder.files[i].path);
            }
            ok = 0;
        }
    }
    if (ok && !nodes_declared) {
        if (reason != NULL && reason_len > 0) {
            snprintf(reason, reason_len,
                     "manifest declares no data/nodes.jsonl");
        }
        ok = 0;
    }
    snap_builder_free(&builder);
    return ok ? 0 : -1;
}

/* All generations, in numeric order. The count is asked first, so the list is
 * not limited to a fixed 256 entries (audit round 3, P0-5). */
static int snap_collect_generations(const char *root, char (**out)[32],
                                    size_t *out_count) {
    *out = NULL;
    *out_count = 0;
    size_t count = holo_snapshot_list(root, NULL, 0);
    if (count == 0) {
        return 0;
    }
    char (*names)[32] = (char (*)[32])calloc(count, 32);
    if (names == NULL) {
        return -1;
    }
    size_t got = holo_snapshot_list(root, names, count);
    if (got < count) {
        count = got;
    }
    *out = names;
    *out_count = count;
    return 0;
}

/* 0: parsed, 1: definitely absent, -1: cannot be inspected, unreadable or
 * malformed. `error` explains -1 so the refusal can be specific. */
static int snap_read_fallback(const char *root, char out[32], char *error,
                              size_t error_len) {
    char path[2048];
    if (snap_fallback_path(root, path, sizeof(path)) != 0) {
        snprintf(error, error_len, "FALLBACK path is too long");
        return -1;
    }
    int state = holo_path_state(path);
    if (state == 0) {
        return 1;
    }
    if (state < 0) {
        snprintf(error, error_len,
                 "FALLBACK exists or cannot be inspected (sharing/access "
                 "conflict)");
        return -1;
    }
    size_t length = 0;
    char read_error[128];
    char *text = hsi_read_text(path, &length, read_error, sizeof(read_error));
    if (text == NULL) {
        snprintf(error, error_len, "FALLBACK exists but cannot be read (%s)",
                 read_error);
        return -1;
    }
    int ok = snap_parse_generation(text, out);
    free(text);
    if (ok != 0) {
        snprintf(error, error_len, "FALLBACK exists but is malformed");
        return -1;
    }
    return 0;
}

/* No FALLBACK record: derive one valid backup, preferring the newest complete
 * generation below CURRENT. */
static int snap_derive_fallback(const char *root, const char *current,
                                char out[32], size_t out_len, char *error,
                                size_t error_len) {
    char (*names)[32] = NULL;
    size_t count = 0;
    if (snap_collect_generations(root, &names, &count) != 0) {
        snprintf(error, error_len, "out of memory while deriving a backup");
        return -1;
    }
    int current_number = atoi(current + 4);
    int best_number = -1;
    size_t best = (size_t)-1;
    size_t other = (size_t)-1;
    for (size_t i = 0; i < count; i++) {
        if (strcmp(names[i], current) == 0) {
            continue;
        }
        if (snap_generation_intact(root, names[i], NULL, 0) != 0) {
            continue;
        }
        int number = atoi(names[i] + 4);
        if (number < current_number && number > best_number) {
            best_number = number;
            best = i;
        }
        if (other == (size_t)-1) {
            other = i;
        }
    }
    size_t chosen = best != (size_t)-1 ? best : other;
    int result = -1;
    if (chosen != (size_t)-1) {
        snprintf(out, out_len, "%s", names[chosen]);
        result = 0;
    }
    else {
        snprintf(error, error_len,
                 "no independent backup is available; refusing to reclaim");
    }
    free(names);
    return result;
}

/* The generation CURRENT pointed at before the last switch.
 *
 * A present FALLBACK record is authoritative: if it is unreadable, points at
 * CURRENT, or names a damaged generation, reclaim refuses instead of silently
 * substituting another generation (round-6 audit P1). Only a genuinely absent
 * record is derived from the remaining generations. */
static int snap_fallback_generation(const char *root, const char *current,
                                    char out[32], size_t out_len,
                                    int *recorded_flag, char *error,
                                    size_t error_len) {
    out[0] = '\0';
    if (recorded_flag != NULL) {
        *recorded_flag = 0;
    }
    char recorded[32];
    int status = snap_read_fallback(root, recorded, error, error_len);
    if (status == 0) {
        if (recorded_flag != NULL) {
            *recorded_flag = 1;
        }
        if (strcmp(recorded, current) == 0) {
            snprintf(error, error_len,
                     "FALLBACK points at CURRENT (%s)", recorded);
            return -1;
        }
        char problem[160];
        if (snap_generation_intact(root, recorded, problem, sizeof(problem)) != 0) {
            snprintf(error, error_len,
                     "recorded FALLBACK %s is not intact (%s)", recorded,
                     problem);
            return -1;
        }
        snprintf(out, out_len, "%s", recorded);
        return 0;
    }
    if (status < 0) {
        return -1;
    }
    return snap_derive_fallback(root, current, out, out_len, error, error_len);
}

/* 1 retained, 0 definitely not retained, -1 cannot be inspected. */
static int snap_retention_state(const char *root, const char *generation) {
    char path[2048];
    if (snap_retain_path(root, generation, path, sizeof(path)) != 0) {
        return -1;
    }
    return holo_path_state(path);
}

typedef struct SnapReclaimPlan {
    char current[32];
    int current_ok;
    int current_intact;
    char current_problem[192];
    char fallback[32];
    int have_fallback;
    int fallback_recorded;
    char fallback_error[192];
    int readers;          /* 0 none, 1 some, -1 cannot be told */
    int readers_writable;
    char (*names)[32];
    size_t count;
} SnapReclaimPlan;

static void snap_plan_free(SnapReclaimPlan *plan) {
    free(plan->names);
    plan->names = NULL;
    plan->count = 0;
}

static int snap_plan_build(const char *root, SnapReclaimPlan *plan) {
    memset(plan, 0, sizeof(*plan));
    plan->readers = snap_readers_present(root);
    plan->readers_writable = snap_readers_writable(root);
    char ignored[128];
    plan->current_ok =
        hsi_snap_read_current(root, plan->current, ignored, sizeof(ignored)) == 0;
    if (snap_collect_generations(root, &plan->names, &plan->count) != 0) {
        return -1;
    }
    if (plan->current_ok) {
        plan->current_intact =
            snap_generation_intact(root, plan->current, plan->current_problem,
                                   sizeof(plan->current_problem)) == 0;
        char fallback_problem[192] = {0};
        if (snap_fallback_generation(root, plan->current, plan->fallback,
                                     sizeof(plan->fallback),
                                     &plan->fallback_recorded, fallback_problem,
                                     sizeof(fallback_problem)) == 0) {
            plan->have_fallback = plan->fallback[0] != '\0';
        }
        else {
            plan->have_fallback = 0;
            snprintf(plan->fallback_error, sizeof(plan->fallback_error), "%s",
                     fallback_problem);
        }
    }
    return 0;
}

/* One set of rules for preview and execution. A reason means "not deletable
 * now"; candidate == 1 is the only state that permits the rename. */
static void snap_reclaim_fill(const char *root, const SnapReclaimPlan *plan,
                              const char *generation,
                              HoloSnapshotReclaim *entry) {
    memset(entry, 0, sizeof(*entry));
    snprintf(entry->generation, sizeof(entry->generation), "%s", generation);
    char gen_dir[2048];
    int exists = 0;
    int manifest_ok = 0;
    if (hsi_snap_gen_dir(root, generation, gen_dir, sizeof(gen_dir)) == 0) {
        exists = hsi_dir_exists(gen_dir);
        if (exists) {
            entry->bytes = snap_generation_bytes(gen_dir, &manifest_ok);
        }
    }
    entry->manifest_ok = manifest_ok;
    entry->is_current =
        plan->current_ok && strcmp(generation, plan->current) == 0;
    entry->is_fallback =
        plan->have_fallback && strcmp(generation, plan->fallback) == 0;
    int retained = snap_retention_state(root, generation);
    entry->is_retained = retained == 1;
    entry->has_reader = plan->readers == 1;
    /* Preview is a quick check only. The destructive path re-hashes CURRENT,
     * the target and the surviving backup under the lock before renaming. */
    entry->deep_verified = 0;
    char problem[192];
    problem[0] = '\0';
    int intact =
        snap_generation_intact(root, generation, problem, sizeof(problem)) == 0;
    if (entry->is_current) {
        snprintf(entry->reason, sizeof(entry->reason), "CURRENT");
    }
    else if (!exists) {
        snprintf(entry->reason, sizeof(entry->reason),
                 "generation does not exist");
    }
    else if (!manifest_ok) {
        snprintf(entry->reason, sizeof(entry->reason),
                 "manifest is unreadable, so references are unknown");
    }
    else if (entry->is_retained) {
        snprintf(entry->reason, sizeof(entry->reason), "explicitly retained");
    }
    else if (retained < 0) {
        snprintf(entry->reason, sizeof(entry->reason),
                 "the retention marker cannot be inspected (sharing/access "
                 "conflict); refusing");
    }
    else if (entry->is_fallback) {
        snprintf(entry->reason, sizeof(entry->reason),
                 "rollback target (the generation before CURRENT)");
    }
    else if (plan->fallback_error[0] != '\0') {
        snprintf(entry->reason, sizeof(entry->reason), "%s",
                 plan->fallback_error);
    }
    else if (!plan->current_ok) {
        snprintf(entry->reason, sizeof(entry->reason),
                 "CURRENT is not readable, so references are unknown");
    }
    else if (!plan->current_intact) {
        snprintf(entry->reason, sizeof(entry->reason),
                 "CURRENT (%s) is not intact (%s), so references are unknown",
                 plan->current, plan->current_problem);
    }
    else if (plan->readers != 0) {
        snprintf(entry->reason, sizeof(entry->reason),
                 plan->readers == 1 ? "a reader lease exists"
                                    : "reader leases cannot be inspected");
    }
    else if (!plan->readers_writable) {
        snprintf(entry->reason, sizeof(entry->reason),
                 "the readers directory is not writable, so a concurrent "
                 "reader could not be detected");
    }
    else if (!intact) {
        snprintf(entry->reason, sizeof(entry->reason),
                 "generation is not intact: %s", problem);
    }
    else {
        entry->candidate = 1;
    }
}

size_t holo_snapshot_reclaim_preview(const char *root_dir,
                                     HoloSnapshotReclaim *out, size_t cap) {
    if (root_dir == NULL) {
        return 0;
    }
    if (!holo_store_is_managed(root_dir)) {
        return 0;
    }
    SnapReclaimPlan plan;
    if (snap_plan_build(root_dir, &plan) != 0) {
        snap_plan_free(&plan);
        return 0;
    }
    if (out == NULL || cap == 0) {
        size_t total = plan.count;
        snap_plan_free(&plan);
        return total;
    }
    size_t written = 0;
    for (size_t i = 0; i < plan.count && written < cap; i++) {
        snap_reclaim_fill(root_dir, &plan, plan.names[i], &out[written]);
        written++;
    }
    snap_plan_free(&plan);
    return written;
}

/* The generation that must survive alongside CURRENT. The recorded fallback is
 * used only after a full verification; it is never the deletion target. If no
 * recorded fallback exists, the newest verified generation below CURRENT (or
 * any other verified generation) is chosen. Returning -1 means "cannot prove a
 * backup would remain", which forbids the deletion. */
static int snap_select_backup(const char *root, const SnapReclaimPlan *plan,
                              const char *target, char out[32],
                              size_t out_len, char *error,
                              size_t error_len) {
    char verify_error[512];
    out[0] = '\0';
    if (plan->fallback_recorded && plan->have_fallback &&
        strcmp(plan->fallback, plan->current) != 0 &&
        strcmp(plan->fallback, target) != 0) {
        if (snap_verify_generation(root, plan->fallback, NULL, verify_error,
                                   sizeof(verify_error)) != 0) {
            snprintf(error, error_len,
                     "the recorded rollback target %s does not verify (%s); "
                     "refusing to reclaim", plan->fallback, verify_error);
            return -1;
        }
        snprintf(out, out_len, "%s", plan->fallback);
        return 0;
    }
    int current_number = atoi(plan->current + 4);
    int best_number = -1;
    const char *best = NULL;
    const char *any = NULL;
    for (size_t i = 0; i < plan->count; i++) {
        if (strcmp(plan->names[i], plan->current) == 0 ||
            strcmp(plan->names[i], target) == 0) {
            continue;
        }
        if (snap_verify_generation(root, plan->names[i], NULL, verify_error,
                                   sizeof(verify_error)) != 0) {
            continue;
        }
        if (any == NULL) {
            any = plan->names[i];
        }
        int number = atoi(plan->names[i] + 4);
        if (number < current_number && number > best_number) {
            best_number = number;
            best = plan->names[i];
        }
    }
    const char *chosen = best != NULL ? best : any;
    if (chosen == NULL) {
        snprintf(error, error_len,
                 "no independent backup would remain verifiable after "
                 "reclaiming %s; refusing to reclaim", target);
        return -1;
    }
    snprintf(out, out_len, "%s", chosen);
    return 0;
}

int holo_snapshot_reclaim(const char *root_dir, const char *generation,
                          char *error, size_t error_len) {
    if (root_dir == NULL || generation == NULL) {
        snprintf(error, error_len, "invalid reclaim arguments");
        return -1;
    }
    if (!holo_store_is_managed(root_dir)) {
        snprintf(error, error_len, "%s is not a managed store", root_dir);
        return -1;
    }
    {
        char format[64] = {0};
        if (hsi_snap_read_format(root_dir, format, sizeof(format)) != 0 ||
            strcmp(format, HOLO_SNAP_MARKER_TEXT) != 0) {
            snprintf(error, error_len,
                     "managed store FORMAT is not supported: %s", format);
            return -1;
        }
    }
    char resolved[32];
    if (snap_parse_generation(generation, resolved) != 0) {
        snprintf(error, error_len, "invalid generation name: %s", generation);
        return -1;
    }
    char lock_path[2048];
    if (snap_lock(root_dir, lock_path, sizeof(lock_path), error, error_len) != 0) {
        return -1;
    }
    int result = -1;
    char gen_dir[2048];
    char trash[2048];
    SnapReclaimPlan plan;
    memset(&plan, 0, sizeof(plan));
    if (hsi_snap_gen_dir(root_dir, resolved, gen_dir, sizeof(gen_dir)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        goto done;
    }
    if (snprintf(trash, sizeof(trash), "%s/%s/trash-%s", root_dir, HOLO_SNAP_DIR,
                 resolved) <= 0) {
        snprintf(error, error_len, "managed store path is too long");
        goto done;
    }
    /* Re-evaluate everything under the lock: the preview may be stale. */
    if (snap_plan_build(root_dir, &plan) != 0) {
        snprintf(error, error_len, "out of memory while planning the reclaim");
        goto done;
    }
    if (!plan.current_ok) {
        snprintf(error, error_len,
                 "CURRENT is not readable; refusing to reclaim");
        goto done;
    }
    if (!plan.current_intact) {
        snprintf(error, error_len,
                 "CURRENT (%s) is not intact (%s); refusing to reclaim",
                 plan.current, plan.current_problem);
        goto done;
    }
    {
        /* The quick checks above only prove presence and size. A same-length
         * rewrite is invisible to them, so CURRENT is fully re-hashed before
         * anything is renamed (round-4 audit P0). */
        char verify_error[512];
        if (snap_verify_generation(root_dir, plan.current, NULL, verify_error,
                                   sizeof(verify_error)) != 0) {
            snprintf(error, error_len,
                     "CURRENT (%s) fails verification (%s); refusing to "
                     "reclaim", plan.current, verify_error);
            goto done;
        }
    }
    if (plan.fallback_error[0] != '\0') {
        snprintf(error, error_len, "%s; refusing to reclaim",
                 plan.fallback_error);
        goto done;
    }
    size_t target = (size_t)-1;
    for (size_t i = 0; i < plan.count; i++) {
        if (strcmp(plan.names[i], resolved) == 0) {
            target = i;
            break;
        }
    }
    if (target == (size_t)-1 && !hsi_dir_exists(gen_dir)) {
        /* An interrupted earlier run may have moved the generation to
         * trash-<gen> and died before removing it. Finishing that removal is
         * the recovery, not a refusal: nothing in the generation namespace is
         * deleted. */
        if (hsi_dir_exists(trash)) {
            if (holo_remove_tree_all(trash) != 0) {
                snprintf(error, error_len,
                         "generation %s is already in %s but could not be "
                         "removed", resolved, trash);
                goto done;
            }
            result = 0;
            goto done;
        }
        snprintf(error, error_len, "generation %s does not exist", resolved);
        goto done;
    }
    /* A generation whose manifest is unreadable no longer appears in the list,
     * but its directory is still there; evaluate it by path so the refusal can
     * name the real reason (it must never be simply "does not exist"). */
    {
        HoloSnapshotReclaim entry;
        snap_reclaim_fill(root_dir, &plan, resolved, &entry);
        if (!entry.candidate) {
            snprintf(error, error_len, "refusing to reclaim %s: %s", resolved,
                     entry.reason);
            goto done;
        }
    }
    {
        char verify_error[512];
        if (snap_verify_generation(root_dir, resolved, NULL, verify_error,
                                   sizeof(verify_error)) != 0) {
            snprintf(error, error_len,
                     "generation %s fails verification (%s); refusing to "
                     "reclaim", resolved, verify_error);
            goto done;
        }
        char backup[32];
        if (snap_select_backup(root_dir, &plan, resolved, backup,
                               sizeof(backup), verify_error,
                               sizeof(verify_error)) != 0) {
            snprintf(error, error_len, "%s", verify_error);
            goto done;
        }
    }
    /* Move it out of the generation namespace first: a half-deleted directory
     * is then clearly garbage instead of a generation that is still referenced
     * but incomplete. */
    (void)holo_remove_tree_all(trash);
    if (rename(gen_dir, trash) != 0) {
        snprintf(error, error_len, "cannot rename %s for deletion", resolved);
        goto done;
    }
    if (holo_remove_tree_all(trash) != 0) {
        snprintf(error, error_len,
                 "generation %s was moved to %s but could not be fully removed",
                 resolved, trash);
        goto done;
    }
    result = 0;
done:
    snap_plan_free(&plan);
    hsi_snap_unlock(lock_path);
    return result;
}

int holo_snapshot_retain(const char *root_dir, const char *generation,
                         int retained, char *error, size_t error_len) {
    if (root_dir == NULL || generation == NULL) {
        snprintf(error, error_len, "invalid retain arguments");
        return -1;
    }
    if (!holo_store_is_managed(root_dir)) {
        snprintf(error, error_len, "%s is not a managed store", root_dir);
        return -1;
    }
    char resolved[32];
    if (snap_parse_generation(generation, resolved) != 0) {
        snprintf(error, error_len, "invalid generation name: %s", generation);
        return -1;
    }
    char gen_dir[2048];
    if (hsi_snap_gen_dir(root_dir, resolved, gen_dir, sizeof(gen_dir)) != 0) {
        snprintf(error, error_len, "managed store path is too long");
        return -1;
    }
    if (!hsi_dir_exists(gen_dir)) {
        snprintf(error, error_len, "generation %s does not exist", resolved);
        return -1;
    }
    char lock_path[2048];
    if (snap_lock(root_dir, lock_path, sizeof(lock_path), error, error_len) != 0) {
        return -1;
    }
    int result = -1;
    if (retained) {
        char retain_dir[2048];
        char marker[2048];
        if (snap_retain_dir(root_dir, retain_dir, sizeof(retain_dir)) != 0 ||
            snap_retain_path(root_dir, resolved, marker, sizeof(marker)) != 0) {
            snprintf(error, error_len, "managed store path is too long");
            goto done;
        }
        snap_make_dir(retain_dir);
        if (!hsi_dir_exists(retain_dir)) {
            snprintf(error, error_len, "cannot create the retain directory");
            goto done;
        }
        FILE *file = holo_fopen(marker, "wb");
        if (file == NULL) {
            snprintf(error, error_len, "cannot mark %s as retained", resolved);
            goto done;
        }
        fclose(file);
    }
    else {
        char marker[2048];
        if (snap_retain_path(root_dir, resolved, marker, sizeof(marker)) != 0) {
            snprintf(error, error_len, "managed store path is too long");
            goto done;
        }
        remove(marker);
    }
    result = 0;
done:
    hsi_snap_unlock(lock_path);
    return result;
}

const char *holo_store_generation(const HoloStore *store) {
    if (store == NULL || !store->managed || store->generation[0] == '\0') {
        return NULL;
    }
    return store->generation;
}

const char *holo_store_managed_root(const HoloStore *store) {
    if (store == NULL || !store->managed || store->managed_root[0] == '\0') {
        return NULL;
    }
    return store->managed_root;
}
