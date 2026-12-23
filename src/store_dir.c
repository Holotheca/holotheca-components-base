/* SPDX-License-Identifier: Apache-2.0 */
/* holo-store directory layer: node catalog, lazy offset/id locating, path and
 * filesystem helpers, the persisted edge index and edge accessors. */
#include "store_internal.h"

/* ---- persisted node catalog (node directory for lazy opens) ------------- */

/* ---- fixed-width little-endian fields used by catalog / edge index ------- */
void hsi_put_u32(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)(value);
    out[1] = (uint8_t)(value >> 8);
    out[2] = (uint8_t)(value >> 16);
    out[3] = (uint8_t)(value >> 24);
}

uint32_t hsi_get_u32(const uint8_t *in) {
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) | ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}
#define HOLO_CATALOG_MAGIC "HOLOCAT2"
#define HOLO_CATALOG_ID 64
#define HOLO_CATALOG_RECORD (4 + 4 + HOLO_CATALOG_ID)

static int catalog_path(char *out, size_t out_len, const char *dir) {
    char index_dir[2048];
    if (hsi_join_path(index_dir, sizeof(index_dir), dir, "index") != 0) {
        return -1;
    }
#ifdef _WIN32
    _mkdir(index_dir);
#else
    mkdir(index_dir, 0700);
#endif
    return hsi_join_path(out, out_len, dir, "index/nodes.catalog");
}

int hsi_load_catalog(HoloStore *store, const char *dir, const char *digest) {
    char path[2048];
    if (catalog_path(path, sizeof(path), dir) != 0) {
        return -1;
    }
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    char magic[8];
    char stored_digest[65];
    uint8_t count_bytes[4];
    if (fread(magic, 1, 8, file) != 8 || memcmp(magic, HOLO_CATALOG_MAGIC, 8) != 0 ||
        fread(stored_digest, 1, 64, file) != 64) {
        fclose(file);
        return -1;
    }
    stored_digest[64] = '\0';
    if (strcmp(stored_digest, digest) != 0 || fread(count_bytes, 1, 4, file) != 4) {
        fclose(file);
        return -1;
    }
    uint32_t count = hsi_get_u32(count_bytes);
    size_t capacity = count == 0 ? 1 : count;
    Node *nodes = (Node *)calloc(capacity, sizeof(Node));
    size_t *offsets = (size_t *)malloc(capacity * sizeof(size_t));
    size_t *lengths = (size_t *)malloc(capacity * sizeof(size_t));
    if (nodes == NULL || offsets == NULL || lengths == NULL) {
        free(nodes);
        free(offsets);
        free(lengths);
        fclose(file);
        return -1;
    }
    uint8_t record[HOLO_CATALOG_RECORD];
    for (uint32_t i = 0; i < count; i++) {
        if (fread(record, 1, HOLO_CATALOG_RECORD, file) != HOLO_CATALOG_RECORD) {
            for (uint32_t k = 0; k < i; k++) {
                free((void *)nodes[k].id);
            }
            free(nodes);
            free(offsets);
            free(lengths);
            fclose(file);
            return -1;
        }
        char id[HOLO_CATALOG_ID + 1];
        memcpy(id, record + 8, HOLO_CATALOG_ID);
        id[HOLO_CATALOG_ID] = '\0';
        nodes[i].id = strdup(id);
        nodes[i].document = NULL;
        nodes[i].type = NULL;
        offsets[i] = hsi_get_u32(record);
        lengths[i] = hsi_get_u32(record + 4);
        if (nodes[i].id == NULL) {
            for (uint32_t k = 0; k < i; k++) {
                free((void *)nodes[k].id);
            }
            free(nodes);
            free(offsets);
            free(lengths);
            fclose(file);
            return -1;
        }
    }
    fclose(file);
    free(store->nodes);
    free(store->node_offsets);
    free(store->node_lengths);
    store->nodes = nodes;
    store->node_offsets = offsets;
    store->node_lengths = lengths;
    store->node_count = count;
    store->node_capacity = capacity;
    return 0;
}

int hsi_write_catalog(const char *dir, const char *digest, Node *nodes,
                         size_t *offsets, size_t *lengths, size_t count) {
    char path[2048];
    if (catalog_path(path, sizeof(path), dir) != 0) {
        return -1;
    }
    char tmp[2080];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *file = holo_fopen(tmp, "wb");
    if (file == NULL) {
        return -1;
    }
    uint8_t count_bytes[4];
    hsi_put_u32(count_bytes, (uint32_t)count);
    int failed = 0;
    if (fwrite(HOLO_CATALOG_MAGIC, 1, 8, file) != 8 ||
        fwrite(digest, 1, 64, file) != 64 ||
        fwrite(count_bytes, 1, 4, file) != 4) {
        failed = 1;
    }
    for (size_t i = 0; i < count && !failed; i++) {
        uint8_t record[HOLO_CATALOG_RECORD];
        hsi_put_u32(record, (uint32_t)offsets[i]);
        hsi_put_u32(record + 4, (uint32_t)lengths[i]);
        memset(record + 8, 0, HOLO_CATALOG_ID);
        size_t id_len = strlen(nodes[i].id);
        if (id_len >= HOLO_CATALOG_ID) {
            failed = 1;
            break;
        }
        memcpy(record + 8, nodes[i].id, id_len);
        if (fwrite(record, 1, HOLO_CATALOG_RECORD, file) != HOLO_CATALOG_RECORD) {
            failed = 1;
        }
    }
    if (fclose(file) != 0) {
        failed = 1;
    }
    if (failed) {
        remove(tmp);
        return -1;
    }
    remove(path);
    if (rename(tmp, path) != 0) {
        remove(tmp);
        return -1;
    }
    return 0;
}

/* ---- lazy locating: threshold and streaming id scan ---------------------- */
size_t hsi_lazy_threshold(void) {
    const char *text = getenv("HOLO_STORE_LAZY_BYTES");
    if (text != NULL) {
        long value = strtol(text, NULL, 10);
        if (value > 0) {
            return (size_t)value;
        }
    }
    return 8u * 1024u * 1024u;
}

/* Extracts the top-level "id" string without parsing the whole line. Lazy
 * open of a corpus with 36 KiB lines spent seconds in the JSON parser just to
 * learn the id; this is a plain scan and falls back to the parser only when
 * the line is unusual (escapes, odd layout). */
int hsi_scan_top_level_id(const char *line, size_t len, char *out,
                             size_t out_cap) {
    int depth = 0;
    size_t i = 0;
    while (i < len) {
        char c = line[i];
        if (c == '"') {
            size_t start = i + 1;
            size_t j = start;
            while (j < len) {
                if (line[j] == '\\') {
                    j += 2;
                    continue;
                }
                if (line[j] == '"') {
                    break;
                }
                j++;
            }
            if (j >= len) {
                return -1;
            }
            if (depth == 1) {
                size_t k = j + 1;
                if (k < len && line[k] == ':') {
                    if (j - start == 2 && line[start] == 'i' &&
                        line[start + 1] == 'd') {
                        size_t v = k + 1;
                        if (v < len && line[v] == '"') {
                            size_t vs = v + 1;
                            size_t ve = vs;
                            while (ve < len) {
                                if (line[ve] == '\\') {
                                    return -1; /* let the parser unescape */
                                }
                                if (line[ve] == '"') {
                                    break;
                                }
                                ve++;
                            }
                            if (ve >= len || ve - vs >= out_cap) {
                                return -1;
                            }
                            memcpy(out, line + vs, ve - vs);
                            out[ve - vs] = '\0';
                            return 0;
                        }
                    }
                }
            }
            i = j + 1;
            continue;
        }
        if (c == '{' || c == '[') {
            depth++;
        } else if (c == '}' || c == ']') {
            depth--;
        }
        i++;
    }
    return -1;
}

/* ---- path and filesystem helpers ---------------------------------------- */
int hsi_join_path(char *out, size_t out_len, const char *dir,
                     const char *name) {
    int n = snprintf(out, out_len, "%s/%s", dir, name);
    return (n > 0 && (size_t)n < out_len) ? 0 : -1;
}

/*
 * Resolves a store path once, at open. A lazy reader later seeks inside the
 * file it opened, and index segments are opened at query time: if those paths
 * were relative, a process that changed its working directory would read from
 * a different store (audit P1-8). Pinning the absolute form at open removes
 * that whole class of bug.
 */
int hsi_absolute_path(const char *path, char *out, size_t out_len) {
    if (path == NULL || out == NULL || out_len == 0) {
        return -1;
    }
#ifdef _WIN32
    if (_fullpath(out, path, out_len) == NULL) {
        return -1;
    }
    return 0;
#else
    char resolved[4096];
    if (realpath(path, resolved) == NULL) {
        return -1;
    }
    size_t len = strlen(resolved);
    if (len + 1 > out_len) {
        return -1;
    }
    memcpy(out, resolved, len + 1);
    return 0;
#endif
}

int hsi_file_exists(const char *path) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    fclose(file);
    return 1;
}

int hsi_dir_exists(const char *path) {
#ifdef _WIN32
    struct _stat info;
    if (_stat(path, &info) != 0) {
        return 0;
    }
    return (info.st_mode & _S_IFDIR) != 0;
#else
    struct stat info;
    if (stat(path, &info) != 0) {
        return 0;
    }
    return S_ISDIR(info.st_mode);
#endif
}

int hsi_edges_cache_exists(const char *dir) {
    char path[2048];
    if (hsi_join_path(path, sizeof(path), dir, "index/edges.idx") != 0) {
        return 0;
    }
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    fclose(file);
    return 1;
}

/* ---- edge directory: persisted edge index and edge accessors ------------- */
static const HoloStore *edge_sort_store;

static int compare_edge_src(const void *left, const void *right) {
    size_t a = *(const size_t *)left;
    size_t b = *(const size_t *)right;
    const Edge *ea = &edge_sort_store->edges[a];
    const Edge *eb = &edge_sort_store->edges[b];
    int cmp = strcmp(ea->src, eb->src);
    if (cmp != 0) return cmp;
    cmp = strcmp(ea->label, eb->label);
    if (cmp != 0) return cmp;
    return strcmp(ea->dst, eb->dst);
}

static int compare_edge_dst(const void *left, const void *right) {
    size_t a = *(const size_t *)left;
    size_t b = *(const size_t *)right;
    const Edge *ea = &edge_sort_store->edges[a];
    const Edge *eb = &edge_sort_store->edges[b];
    int cmp = strcmp(ea->dst, eb->dst);
    if (cmp != 0) return cmp;
    cmp = strcmp(ea->label, eb->label);
    if (cmp != 0) return cmp;
    return strcmp(ea->src, eb->src);
}

static int compare_edge_label(const void *left, const void *right) {
    size_t a = *(const size_t *)left;
    size_t b = *(const size_t *)right;
    const Edge *ea = &edge_sort_store->edges[a];
    const Edge *eb = &edge_sort_store->edges[b];
    int cmp = strcmp(ea->label, eb->label);
    if (cmp != 0) return cmp;
    cmp = strcmp(ea->src, eb->src);
    if (cmp != 0) return cmp;
    return strcmp(ea->dst, eb->dst);
}

/* ---- persisted edge index ---------------------------------------------- */
/*
 * The by_src/by_dst/by_label orders are a pure function of edges.jsonl, but
 * they were rebuilt (qsorts) on every open. index/edges.idx caches them behind the
 * full sha256 of edges.jsonl: the cheap fingerprint was not enough, because an
 * equal-length rewrite of a src/dst in the middle of the file leaves it
 * unchanged and a stale order silently mis-orders exact lookups (M1 C1).
 * v1/v2 files are treated as unverified and rebuilt.
 */
#define HOLO_EDGE_INDEX_MAGIC "HOLOEIX3"

static int edge_index_path(char *out, size_t out_len, const char *dir) {
    char index_dir[2048];
    if (hsi_join_path(index_dir, sizeof(index_dir), dir, "index") != 0) {
        return -1;
    }
#ifdef _WIN32
    _mkdir(index_dir);
#else
    mkdir(index_dir, 0700);
#endif
    return hsi_join_path(out, out_len, dir, "index/edges.idx");
}

int hsi_load_edge_index(HoloStore *store, const char *dir, const char *digest) {
    char path[2048];
    if (edge_index_path(path, sizeof(path), dir) != 0) {
        return 0;
    }
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    char magic[8];
    char stored[65];
    uint8_t count_bytes[4];
    int ok = fread(magic, 1, 8, file) == 8 &&
             memcmp(magic, HOLO_EDGE_INDEX_MAGIC, 8) == 0 &&
             fread(stored, 1, 64, file) == 64;
    if (!ok) {
        fclose(file);
        return 0;
    }
    stored[64] = '\0';
    if (strcmp(stored, digest) != 0 || fread(count_bytes, 1, 4, file) != 4) {
        fclose(file);
        return 0;
    }
    size_t count = hsi_get_u32(count_bytes);
    if (count != store->edge_count) {
        fclose(file);
        return 0;
    }
    size_t *by_src = (size_t *)malloc((count == 0 ? 1 : count) * sizeof(size_t));
    size_t *by_dst = (size_t *)malloc((count == 0 ? 1 : count) * sizeof(size_t));
    size_t *by_label = (size_t *)malloc((count == 0 ? 1 : count) * sizeof(size_t));
    uint8_t *raw_src = (uint8_t *)malloc(count * 4 + 4);
    uint8_t *raw_dst = (uint8_t *)malloc(count * 4 + 4);
    uint8_t *raw_label = (uint8_t *)malloc(count * 4 + 4);
    if (by_src == NULL || by_dst == NULL || by_label == NULL ||
        raw_src == NULL || raw_dst == NULL || raw_label == NULL) {
        free(by_src);
        free(by_dst);
        free(by_label);
        free(raw_src);
        free(raw_dst);
        free(raw_label);
        fclose(file);
        return 0;
    }
    ok = fread(raw_src, 4, count, file) == count &&
         fread(raw_dst, 4, count, file) == count &&
         fread(raw_label, 4, count, file) == count;
    fclose(file);
    if (!ok) {
        free(by_src);
        free(by_dst);
        free(by_label);
        free(raw_src);
        free(raw_dst);
        free(raw_label);
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        by_src[i] = hsi_get_u32(raw_src + i * 4);
        by_dst[i] = hsi_get_u32(raw_dst + i * 4);
        by_label[i] = hsi_get_u32(raw_label + i * 4);
    }
    free(raw_src);
    free(raw_dst);
    free(raw_label);
    free(store->by_src);
    free(store->by_dst);
    free(store->by_label);
    store->by_src = by_src;
    store->by_dst = by_dst;
    store->by_label = by_label;
    store->edge_total = count;
    return 1;
}

void hsi_save_edge_index(HoloStore *store, const char *dir, const char *digest) {
    char path[2048];
    if (edge_index_path(path, sizeof(path), dir) != 0) {
        return;
    }
    char tmp[2080];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *file = holo_fopen(tmp, "wb");
    if (file == NULL) {
        return;
    }
    uint8_t count_bytes[4];
    hsi_put_u32(count_bytes, (uint32_t)store->edge_total);
    int failed = fwrite(HOLO_EDGE_INDEX_MAGIC, 1, 8, file) != 8 ||
                 fwrite(digest, 1, 64, file) != 64 ||
                 fwrite(count_bytes, 1, 4, file) != 4;
    for (size_t i = 0; i < store->edge_total && !failed; i++) {
        uint8_t raw[4];
        hsi_put_u32(raw, (uint32_t)store->by_src[i]);
        failed = fwrite(raw, 1, 4, file) != 4;
    }
    for (size_t i = 0; i < store->edge_total && !failed; i++) {
        uint8_t raw[4];
        hsi_put_u32(raw, (uint32_t)store->by_dst[i]);
        failed = fwrite(raw, 1, 4, file) != 4;
    }
    for (size_t i = 0; i < store->edge_total && !failed; i++) {
        uint8_t raw[4];
        hsi_put_u32(raw, (uint32_t)store->by_label[i]);
        failed = fwrite(raw, 1, 4, file) != 4;
    }
    if (fclose(file) != 0) {
        failed = 1;
    }
    if (failed) {
        remove(tmp);
        return;
    }
    remove(path);
    if (rename(tmp, path) != 0) {
        remove(tmp);
    }
}
void hsi_build_edge_index(HoloStore *store) {
    if (store->edge_count == 0) {
        return;
    }
    store->edge_total = store->edge_count;
    store->by_src = (size_t *)malloc(store->edge_count * sizeof(size_t));
    store->by_dst = (size_t *)malloc(store->edge_count * sizeof(size_t));
    store->by_label = (size_t *)malloc(store->edge_count * sizeof(size_t));
    if (store->by_src == NULL || store->by_dst == NULL || store->by_label == NULL) {
        free(store->by_src);
        free(store->by_dst);
        free(store->by_label);
        store->by_src = NULL;
        store->by_dst = NULL;
        store->by_label = NULL;
        return;
    }
    for (size_t i = 0; i < store->edge_count; i++) {
        store->by_src[i] = i;
        store->by_dst[i] = i;
        store->by_label[i] = i;
    }
    edge_sort_store = store;
    qsort(store->by_src, store->edge_count, sizeof(size_t), compare_edge_src);
    qsort(store->by_dst, store->edge_count, sizeof(size_t), compare_edge_dst);
    qsort(store->by_label, store->edge_count, sizeof(size_t), compare_edge_label);
}

int holo_store_has_edge_index(const HoloStore *store) {
    return store != NULL && store->by_src != NULL;
}

size_t holo_store_edges_from_index(const HoloStore *store, const char *id,
                                   const char *label, size_t *out, size_t cap) {
    if (store == NULL || id == NULL || store->by_src == NULL) {
        return 0;
    }
    size_t low = 0;
    size_t high = store->edge_total;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strcmp(store->edges[store->by_src[mid]].src, id) < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    size_t matches = 0;
    for (size_t i = low; i < store->edge_total; i++) {
        const Edge *edge = &store->edges[store->by_src[i]];
        if (strcmp(edge->src, id) != 0) {
            break;
        }
        if (label != NULL && strcmp(edge->label, label) != 0) {
            continue;
        }
        if (out != NULL && matches < cap) {
            out[matches] = store->by_src[i];
        }
        matches++;
    }
    return matches;
}

size_t holo_store_edges_to_index(const HoloStore *store, const char *id,
                                 const char *label, size_t *out, size_t cap) {
    if (store == NULL || id == NULL || store->by_dst == NULL) {
        return 0;
    }
    size_t low = 0;
    size_t high = store->edge_total;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strcmp(store->edges[store->by_dst[mid]].dst, id) < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    size_t matches = 0;
    for (size_t i = low; i < store->edge_total; i++) {
        const Edge *edge = &store->edges[store->by_dst[i]];
        if (strcmp(edge->dst, id) != 0) {
            break;
        }
        if (label != NULL && strcmp(edge->label, label) != 0) {
            continue;
        }
        if (out != NULL && matches < cap) {
            out[matches] = store->by_dst[i];
        }
        matches++;
    }
    return matches;
}

size_t holo_store_edges_by_label_index(const HoloStore *store, const char *label,
                                       size_t *out, size_t cap) {
    if (store == NULL || label == NULL || store->by_label == NULL) {
        return 0;
    }
    size_t low = 0;
    size_t high = store->edge_total;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strcmp(store->edges[store->by_label[mid]].label, label) < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    size_t matches = 0;
    for (size_t i = low; i < store->edge_total; i++) {
        const Edge *edge = &store->edges[store->by_label[i]];
        if (strcmp(edge->label, label) != 0) break;
        if (out != NULL && matches < cap) out[matches] = store->by_label[i];
        matches++;
    }
    return matches;
}

size_t holo_store_edges_from(const HoloStore *store, const char *id,
                             const char *label, const char **out, size_t cap) {
    if (store == NULL || id == NULL || store->by_src == NULL) {
        return 0;
    }
    size_t low = 0;
    size_t high = store->edge_total;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strcmp(store->edges[store->by_src[mid]].src, id) < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    size_t matches = 0;
    for (size_t i = low; i < store->edge_total; i++) {
        const Edge *edge = &store->edges[store->by_src[i]];
        if (strcmp(edge->src, id) != 0) {
            break;
        }
        if (label != NULL && strcmp(edge->label, label) != 0) {
            continue;
        }
        if (out != NULL && matches < cap) {
            out[matches] = edge->dst;
        }
        matches++;
    }
    return matches;
}

size_t holo_store_edges_to(const HoloStore *store, const char *id,
                           const char *label, const char **out, size_t cap) {
    if (store == NULL || id == NULL || store->by_dst == NULL) {
        return 0;
    }
    size_t low = 0;
    size_t high = store->edge_total;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strcmp(store->edges[store->by_dst[mid]].dst, id) < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    size_t matches = 0;
    for (size_t i = low; i < store->edge_total; i++) {
        const Edge *edge = &store->edges[store->by_dst[i]];
        if (strcmp(edge->dst, id) != 0) {
            break;
        }
        if (label != NULL && strcmp(edge->label, label) != 0) {
            continue;
        }
        if (out != NULL && matches < cap) {
            out[matches] = edge->src;
        }
        matches++;
    }
    return matches;
}

int holo_store_has_edge_from(const HoloStore *store, const char *src,
                             const char *label, const char *dst) {
    if (store == NULL || src == NULL || label == NULL || dst == NULL ||
        store->by_src == NULL) {
        return 0;
    }
    size_t low = 0;
    size_t high = store->edge_total;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        const Edge *edge = &store->edges[store->by_src[mid]];
        int cmp = strcmp(edge->src, src);
        if (cmp == 0) cmp = strcmp(edge->label, label);
        if (cmp == 0) cmp = strcmp(edge->dst, dst);
        if (cmp < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    if (low >= store->edge_total) {
        return 0;
    }
    const Edge *edge = &store->edges[store->by_src[low]];
    return strcmp(edge->src, src) == 0 && strcmp(edge->label, label) == 0 &&
           strcmp(edge->dst, dst) == 0;
}

static long find_edge(const HoloStore *store, const char *src, const char *label,
                      const char *dst) {
    if (store == NULL || store->by_src == NULL) {
        return -1;
    }
    size_t low = 0;
    size_t high = store->edge_total;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        const Edge *edge = &store->edges[store->by_src[mid]];
        int cmp = strcmp(edge->src, src);
        if (cmp == 0) cmp = strcmp(edge->label, label);
        if (cmp == 0) cmp = strcmp(edge->dst, dst);
        if (cmp < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    if (low >= store->edge_total) {
        return -1;
    }
    const Edge *edge = &store->edges[store->by_src[low]];
    if (strcmp(edge->src, src) != 0 || strcmp(edge->label, label) != 0 ||
        strcmp(edge->dst, dst) != 0) {
        return -1;
    }
    return (long)store->by_src[low];
}

const char *holo_store_edge_prop_string(const HoloStore *store, const char *src,
                                        const char *label, const char *dst,
                                        const char *key) {
    long index = find_edge(store, src, label, dst);
    if (index < 0) {
        return NULL;
    }
    return holo_json_get_string(
        holo_json_get(holo_json_get(holo_json_root(store->edge_docs[index]), "props"), key),
        NULL);
}

static const HoloJsonValue *edge_props_at(const HoloStore *store, size_t index) {
    if (store == NULL || index >= store->edge_count || store->edge_docs == NULL ||
        store->edge_docs[index] == NULL)
        return NULL;
    return holo_json_get(holo_json_root(store->edge_docs[index]), "props");
}

size_t holo_store_edge_prop_count(const HoloStore *store, size_t index) {
    const HoloJsonValue *props = edge_props_at(store, index);
    if (props == NULL || holo_json_type(props) != HOLO_JSON_OBJECT) return 0;
    return holo_json_size(props);
}

const char *holo_store_edge_prop_key_at(const HoloStore *store, size_t index,
                                        size_t ordinal) {
    const HoloJsonValue *props = edge_props_at(store, index);
    if (props == NULL || holo_json_type(props) != HOLO_JSON_OBJECT ||
        ordinal >= holo_json_size(props))
        return NULL;
    return holo_json_key(props, ordinal);
}

HoloPropType holo_store_edge_prop_type(const HoloStore *store, size_t index,
                                       const char *key) {
    const HoloJsonValue *props = edge_props_at(store, index);
    const HoloJsonValue *value = holo_json_get(props, key);
    if (value == NULL) return HOLO_PROP_NONE;
    switch (holo_json_type(value)) {
    case HOLO_JSON_STRING: return HOLO_PROP_STRING;
    case HOLO_JSON_INTEGER: return HOLO_PROP_INTEGER;
    case HOLO_JSON_REAL: return HOLO_PROP_REAL;
    default: return HOLO_PROP_OTHER;
    }
}

const char *holo_store_edge_prop_string_at(const HoloStore *store, size_t index,
                                           const char *key) {
    const HoloJsonValue *props = edge_props_at(store, index);
    return holo_json_get_string(holo_json_get(props, key), NULL);
}

int holo_store_edge_prop_integer(const HoloStore *store, size_t index,
                                 const char *key, long long *out) {
    const HoloJsonValue *props = edge_props_at(store, index);
    long long parsed = 0;
    if (props == NULL || holo_json_type(holo_json_get(props, key)) != HOLO_JSON_INTEGER)
        return 0;
    if (!holo_json_get_integer(holo_json_get(props, key), &parsed)) return 0;
    if (out != NULL) *out = parsed;
    return 1;
}

int holo_store_edge_prop_real(const HoloStore *store, size_t index,
                              const char *key, double *out) {
    const HoloJsonValue *props = edge_props_at(store, index);
    double parsed = 0;
    if (props == NULL || holo_json_type(holo_json_get(props, key)) != HOLO_JSON_REAL)
        return 0;
    if (!holo_json_get_real(holo_json_get(props, key), &parsed)) return 0;
    if (out != NULL) *out = parsed;
    return 1;
}

int holo_store_has_edge_to(const HoloStore *store, const char *dst,
                           const char *label, const char *src) {
    if (store == NULL || dst == NULL || label == NULL || src == NULL ||
        store->by_dst == NULL) {
        return 0;
    }
    size_t low = 0;
    size_t high = store->edge_total;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        const Edge *edge = &store->edges[store->by_dst[mid]];
        int cmp = strcmp(edge->dst, dst);
        if (cmp == 0) cmp = strcmp(edge->label, label);
        if (cmp == 0) cmp = strcmp(edge->src, src);
        if (cmp < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    if (low >= store->edge_total) {
        return 0;
    }
    const Edge *edge = &store->edges[store->by_dst[low]];
    return strcmp(edge->dst, dst) == 0 && strcmp(edge->label, label) == 0 &&
           strcmp(edge->src, src) == 0;
}
