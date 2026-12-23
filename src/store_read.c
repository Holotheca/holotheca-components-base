#include "store_internal.h"

#include <limits.h>
#include <math.h>

static HoloStore *store_open_internal(const char *dir, int read_only,
                                      char *error, size_t error_len);

/* 64-bit file position helpers (see open/read notes in store.c). */
/* 64-bit file position: on Windows ftell/fseek are 32-bit and a 2.6 GB
 * nodes.jsonl made size detection fail, which silently disabled lazy mode. */
#ifdef _WIN32
long long hsi_store_file_size(FILE *file) { return _ftelli64(file); }
int hsi_store_seek(FILE *file, long long offset) {
    return _fseeki64(file, offset, SEEK_SET);
}
#else
long long hsi_store_file_size(FILE *file) { return (long long)ftello(file); }
int hsi_store_seek(FILE *file, long long offset) {
    return fseeko(file, (off_t)offset, SEEK_SET);
}
#endif

/* ---- lazy node loading (read + offset cache) --------------------- */
/* ---- lazy node loading (item 3a) --------------------------------------- */


static int file_size_of(const char *path, size_t *out) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    long long size = hsi_store_file_size(file);
    fclose(file);
    if (size < 0) {
        return -1;
    }
    *out = (size_t)size;
    return 0;
}

/* Parsed on demand: at most four documents are kept, which covers the access
 * pattern of every current caller (a node is looked at fully before the next). */
HoloJson *hsi_node_document(const HoloStore *store, size_t index) {
    if (store == NULL || index >= store->node_count) {
        return NULL;
    }
    if (!store->lazy && !store->compact_nodes) {
        return store->nodes[index].document;
    }
    HoloStore *mutable_store = (HoloStore *)store;
    for (int c = 0; c < 4; c++) {
        if (mutable_store->cache[c].document != NULL &&
            mutable_store->cache[c].index == index) {
            return mutable_store->cache[c].document;
        }
    }
    if (store->compact_nodes) {
        if (store->nodes_shadow == NULL ||
            store->node_offsets[index] > store->nodes_shadow_len ||
            store->node_lengths[index] >
                store->nodes_shadow_len - store->node_offsets[index]) {
            return NULL;
        }
        char json_error[128];
        HoloJson *document = holo_json_parse(
            (const char *)store->nodes_shadow + store->node_offsets[index],
            store->node_lengths[index], json_error, sizeof(json_error));
        if (document == NULL) {
            return NULL;
        }
        int slot = mutable_store->cache_next;
        if (mutable_store->cache[slot].document != NULL) {
            holo_json_free(mutable_store->cache[slot].document);
        }
        mutable_store->cache[slot].document = document;
        mutable_store->cache[slot].index = index;
        mutable_store->cache_next = (slot + 1) % 4;
        return document;
    }
    if (mutable_store->nodes_file == NULL) {
        mutable_store->nodes_file = holo_fopen(store->nodes_path, "rb");
    }
    FILE *file = mutable_store->nodes_file;
    if (file == NULL) {
        return NULL;
    }
    if (hsi_store_seek(file, (long long)store->node_offsets[index]) != 0) {
        return NULL;
    }
    size_t len = store->node_lengths[index];
    char *text = (char *)malloc(len + 1);
    if (text == NULL) {
        return NULL;
    }
    size_t got = fread(text, 1, len, file);
    if (got != len) {
        free(text);
        return NULL;
    }
    text[len] = '\0';
    char error[128];
    HoloJson *document = holo_json_parse(text, len, error, sizeof(error));
    free(text);
    if (document == NULL) {
        return NULL;
    }
    int slot = mutable_store->cache_next;
    if (mutable_store->cache[slot].document != NULL) {
        holo_json_free(mutable_store->cache[slot].document);
    }
    mutable_store->cache[slot].document = document;
    mutable_store->cache[slot].index = index;
    mutable_store->cache_next = (slot + 1) % 4;
    return document;
}


/* Records each line's byte range and extracts only the id; props stay on disk
 * until an accessor asks for them. Lines are scanned (not parsed) for the id,
 * with a full parse as the fallback that also reports a corrupt line. */
static int load_nodes_lazy(HoloStore *store, const char *path, char *error,
                           size_t error_len) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot open %s", path);
        return -1;
    }
    size_t capacity = 1024;
    store->nodes = (Node *)calloc(capacity, sizeof(Node));
    store->node_offsets = (size_t *)malloc(capacity * sizeof(size_t));
    store->node_lengths = (size_t *)malloc(capacity * sizeof(size_t));
    size_t line_cap = 1u << 16;
    char *line = (char *)malloc(line_cap);
    uint8_t *chunk = NULL;
    if (store->nodes == NULL || store->node_offsets == NULL ||
        store->node_lengths == NULL || line == NULL) {
        fclose(file);
        free(line);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    size_t offset = 0;
    size_t line_number = 0;
    int result = -1;
    /* Hash the same bytes this parse consumes, so the catalog written for
     * these nodes can never describe a different revision of the file. */
    HoloSha256 digest_ctx;
    holo_sha256_init(&digest_ctx);
    /* Read in 1 MiB blocks and split lines by hand: fgetc per byte made the
     * open of a 109 MB corpus take seconds. */
    size_t chunk_cap = 1u << 20;
    chunk = (uint8_t *)malloc(chunk_cap);
    size_t chunk_len = 0;
    size_t chunk_pos = 0;
    int eof = 0;
    if (chunk == NULL) {
        snprintf(error, error_len, "out of memory");
        goto done;
    }
    while (!eof) {
        size_t used = 0;
        int have_newline = 0;
        while (!have_newline) {
            if (chunk_pos >= chunk_len) {
                chunk_len = fread(chunk, 1, chunk_cap, file);
                chunk_pos = 0;
                if (chunk_len == 0) {
                    eof = 1;
                    break;
                }
                holo_sha256_update(&digest_ctx, chunk, chunk_len);
            }
            const uint8_t *start = chunk + chunk_pos;
            size_t available = chunk_len - chunk_pos;
            const uint8_t *newline =
                (const uint8_t *)memchr(start, '\n', available);
            size_t take = newline != NULL ? (size_t)(newline - start) : available;
            if (used + take + 1 > line_cap) {
                size_t next = line_cap;
                while (next < used + take + 1) {
                    next *= 2;
                }
                char *grown = (char *)realloc(line, next);
                if (grown == NULL) {
                    snprintf(error, error_len, "out of memory");
                    goto done;
                }
                line = grown;
                line_cap = next;
            }
            memcpy(line + used, start, take);
            used += take;
            chunk_pos += take;
            if (newline != NULL) {
                chunk_pos++;
                have_newline = 1;
            }
        }
        if (used == 0) {
            if (eof) {
                break;
            }
            continue;
        }
        line[used] = '\0';
        line_number++;
        size_t raw_len = used;
        if (used > 0 && line[used - 1] == '\r') {
            used--;
        }
        if (used > 0) {
            char id_buffer[256];
            const char *id = id_buffer;
            if (hsi_scan_top_level_id(line, used, id_buffer, sizeof(id_buffer)) != 0) {
                char json_error[128];
                HoloJson *document =
                    holo_json_parse(line, used, json_error, sizeof(json_error));
                if (document == NULL) {
                    snprintf(error, error_len,
                             "%s line %lu is not valid JSON: %s", path,
                             (unsigned long)line_number, json_error);
                    goto done;
                }
                const char *parsed = holo_json_get_string(
                    holo_json_get(holo_json_root(document), "id"), NULL);
                if (parsed == NULL) {
                    holo_json_free(document);
                    snprintf(error, error_len, "node line %lu has no id",
                             (unsigned long)line_number);
                    goto done;
                }
                snprintf(id_buffer, sizeof(id_buffer), "%s", parsed);
                holo_json_free(document);
            }
            char *id_copy = strdup(id);
            if (id_copy == NULL) {
                snprintf(error, error_len, "out of memory");
                goto done;
            }
            if (store->node_count == capacity) {
                size_t next = capacity * 2;
                Node *nodes = (Node *)realloc(store->nodes, next * sizeof(Node));
                size_t *offsets =
                    (size_t *)realloc(store->node_offsets, next * sizeof(size_t));
                size_t *lengths = (size_t *)realloc(store->node_lengths,
                                                    next * sizeof(size_t));
                if (nodes == NULL || offsets == NULL || lengths == NULL) {
                    free(id_copy);
                    snprintf(error, error_len, "out of memory");
                    goto done;
                }
                store->nodes = nodes;
                store->node_offsets = offsets;
                store->node_lengths = lengths;
                capacity = next;
            }
            store->nodes[store->node_count].document = NULL;
            store->nodes[store->node_count].id = id_copy;
            store->nodes[store->node_count].type = NULL;
            store->node_offsets[store->node_count] = offset;
            store->node_lengths[store->node_count] = used;
            store->node_count++;
        }
        offset += raw_len;
        if (have_newline) {
            offset += 1;
        }
    }
    result = 0;
    {
        uint8_t raw[32];
        holo_sha256_final(&digest_ctx, raw);
        holo_sha256_hex_digest(raw, store->nodes_digest);
        store->nodes_digest_state = 1;
    }
done:
    fclose(file);
    free(chunk);
    free(line);
    return result;
}

/* ---- JSONL and text reading ---------------------------------------- */
char *hsi_read_text(const char *path, size_t *out_len, char *error,
                       size_t error_len) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot open %s", path);
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        snprintf(error, error_len, "cannot seek %s", path);
        return NULL;
    }
    long size = ftell(file);
    if (size < 0) {
        fclose(file);
        snprintf(error, error_len, "cannot size %s", path);
        return NULL;
    }
    rewind(file);
    char *text = (char *)malloc((size_t)size + 1);
    if (text == NULL) {
        fclose(file);
        snprintf(error, error_len, "out of memory");
        return NULL;
    }
    if (size > 0 && fread(text, 1, (size_t)size, file) != (size_t)size) {
        fclose(file);
        free(text);
        snprintf(error, error_len, "cannot read %s", path);
        return NULL;
    }
    fclose(file);
    text[size] = '\0';
    if (out_len != NULL) {
        *out_len = (size_t)size;
    }
    return text;
}

/*
 * Compact eager store: keep the exact bytes that were validated at open, but
 * store only each node's id and byte range.  Documents are parsed on demand
 * from this pinned snapshot (never from the live path), so later edits stay
 * invisible to this handle and the resident cost is one raw copy plus compact
 * metadata instead of one parsed JSON tree per node.
 */
static int load_nodes_compact(HoloStore *store, const char *path, char *error,
                              size_t error_len) {
    size_t length = 0;
    char *text = hsi_read_text(path, &length, error, error_len);
    if (text == NULL) {
        return -1;
    }
    store->compact_nodes = 1;
    store->nodes_shadow = (unsigned char *)text;
    store->nodes_shadow_len = length;
    size_t capacity = 16;
    store->nodes = (Node *)calloc(capacity, sizeof(Node));
    store->node_offsets = (size_t *)malloc(capacity * sizeof(size_t));
    store->node_lengths = (size_t *)malloc(capacity * sizeof(size_t));
    if (store->nodes == NULL || store->node_offsets == NULL ||
        store->node_lengths == NULL) {
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    store->node_capacity = capacity;
    size_t line_number = 0;
    size_t start = 0;
    while (start <= length) {
        size_t end = start;
        while (end < length && text[end] != '\n') {
            end++;
        }
        line_number++;
        size_t line_len = end - start;
        if (line_len > 0 && text[start + line_len - 1] == '\r') {
            line_len--;
        }
        if (line_len > 0) {
            char json_error[256];
            HoloJson *document = holo_json_parse(text + start, line_len,
                                                 json_error, sizeof(json_error));
            if (document == NULL) {
                snprintf(error, error_len, "%s line %lu is not valid JSON: %s",
                         path, (unsigned long)line_number, json_error);
                return -1;
            }
            const HoloJsonValue *root = holo_json_root(document);
            if (holo_json_type(root) != HOLO_JSON_OBJECT) {
                holo_json_free(document);
                snprintf(error, error_len, "node line %lu is not an object",
                         (unsigned long)line_number);
                return -1;
            }
            const char *id =
                holo_json_get_string(holo_json_get(root, "id"), NULL);
            if (id == NULL) {
                holo_json_free(document);
                snprintf(error, error_len, "node line %lu has no id",
                         (unsigned long)line_number);
                return -1;
            }
            char *id_copy = strdup(id);
            holo_json_free(document);
            if (id_copy == NULL) {
                snprintf(error, error_len, "out of memory");
                return -1;
            }
            if (store->node_count == store->node_capacity) {
                size_t next = store->node_capacity * 2;
                Node *nodes =
                    (Node *)realloc(store->nodes, next * sizeof(Node));
                if (nodes == NULL) {
                    free(id_copy);
                    snprintf(error, error_len, "out of memory");
                    return -1;
                }
                store->nodes = nodes;
                size_t *offsets = (size_t *)realloc(
                    store->node_offsets, next * sizeof(size_t));
                if (offsets == NULL) {
                    free(id_copy);
                    snprintf(error, error_len, "out of memory");
                    return -1;
                }
                store->node_offsets = offsets;
                size_t *lengths = (size_t *)realloc(
                    store->node_lengths, next * sizeof(size_t));
                if (lengths == NULL) {
                    free(id_copy);
                    snprintf(error, error_len, "out of memory");
                    return -1;
                }
                store->node_lengths = lengths;
                store->node_capacity = next;
            }
            store->nodes[store->node_count].document = NULL;
            store->nodes[store->node_count].id = id_copy;
            store->nodes[store->node_count].type = NULL;
            store->node_offsets[store->node_count] = start;
            store->node_lengths[store->node_count] = line_len;
            store->node_count++;
        }
        if (end >= length) {
            break;
        }
        start = end + 1;
    }
    holo_sha256_hex((const uint8_t *)text, length, store->nodes_digest);
    store->nodes_digest_state = 1;
    return 0;
}

static int append_node(HoloStore *store, HoloJson *document, size_t line_number,
                       char *error, size_t error_len) {
    const HoloJsonValue *root = holo_json_root(document);
    if (holo_json_type(root) != HOLO_JSON_OBJECT) {
        snprintf(error, error_len, "node line %lu is not an object",
                 (unsigned long)line_number);
        return -1;
    }
    const char *id = holo_json_get_string(holo_json_get(root, "id"), NULL);
    if (id == NULL) {
        snprintf(error, error_len, "node line %lu has no id",
                 (unsigned long)line_number);
        return -1;
    }
    const char *type = holo_json_get_string(holo_json_get(root, "type"), NULL);
    if (type == NULL) {
        type = "";
    }
    if (store->node_count == store->node_capacity) {
        size_t next = store->node_capacity == 0 ? 64 : store->node_capacity * 2;
        Node *nodes = (Node *)realloc(store->nodes, next * sizeof(Node));
        if (nodes == NULL) {
            snprintf(error, error_len, "out of memory");
            return -1;
        }
        store->nodes = nodes;
        store->node_capacity = next;
    }
    store->nodes[store->node_count++] = (Node){document, id, type};
    return 0;
}

static int validate_edge(HoloJson *document, size_t line_number, char *error,
                         size_t error_len) {
    const HoloJsonValue *root = holo_json_root(document);
    if (holo_json_type(root) != HOLO_JSON_OBJECT ||
        holo_json_get_string(holo_json_get(root, "src"), NULL) == NULL ||
        holo_json_get_string(holo_json_get(root, "label"), NULL) == NULL ||
        holo_json_get_string(holo_json_get(root, "dst"), NULL) == NULL) {
        snprintf(error, error_len, "edge line %lu needs src/label/dst",
                 (unsigned long)line_number);
        return -1;
    }
    return 0;
}

/*
 * Parses one JSONL file line by line. `edge_mode` picks the validator; nodes
 * are appended, edges are only counted (edge queries arrive with the index).
 */
static int load_jsonl(HoloStore *store, const char *path, int edge_mode,
                      char *error, size_t error_len) {
    size_t length = 0;
    char *text = hsi_read_text(path, &length, error, error_len);
    if (text == NULL) {
        return -1;
    }
    size_t line_number = 0;
    size_t start = 0;
    int result = 0;
    while (start <= length) {
        size_t end = start;
        while (end < length && text[end] != '\n') {
            end++;
        }
        line_number++;
        size_t line_len = end - start;
        if (line_len > 0 && text[start + line_len - 1] == '\r') {
            line_len--;
        }
        if (line_len > 0) {
            char json_error[256];
            HoloJson *document = holo_json_parse(text + start, line_len,
                                                 json_error, sizeof(json_error));
            if (document == NULL) {
                snprintf(error, error_len, "%s line %lu is not valid JSON: %s",
                         path, (unsigned long)line_number, json_error);
                result = -1;
                break;
            }
            if (edge_mode) {
                if (validate_edge(document, line_number, error, error_len) != 0) {
                    holo_json_free(document);
                    result = -1;
                    break;
                }
                store->edge_count++;
                Edge *grown_edges = (Edge *)realloc(
                    store->edges, store->edge_count * sizeof(Edge));
                HoloJson **grown_docs = (HoloJson **)realloc(
                    store->edge_docs, store->edge_count * sizeof(HoloJson *));
                if (grown_edges == NULL || grown_docs == NULL) {
                    holo_json_free(document);
                    snprintf(error, error_len, "out of memory");
                    result = -1;
                    break;
                }
                store->edges = grown_edges;
                store->edge_docs = grown_docs;
                const HoloJsonValue *root = holo_json_root(document);
                store->edges[store->edge_count - 1] = (Edge){
                    holo_json_get_string(holo_json_get(root, "src"), NULL),
                    holo_json_get_string(holo_json_get(root, "label"), NULL),
                    holo_json_get_string(holo_json_get(root, "dst"), NULL)};
                store->edge_docs[store->edge_count - 1] = document;
            } else {
                if (append_node(store, document, line_number, error,
                                error_len) != 0) {
                    holo_json_free(document);
                    result = -1;
                    break;
                }
            }
        }
        if (end >= length) {
            break;
        }
        start = end + 1;
    }
    /* The digest covers the exact bytes just parsed, so a cache written from
     * this store is bound to this revision (M1 C1). */
    if (result == 0) {
        if (edge_mode) {
            holo_sha256_hex((const uint8_t *)text, length, store->edges_digest);
            store->edges_digest_state = 1;
        } else {
            holo_sha256_hex((const uint8_t *)text, length, store->nodes_digest);
            store->nodes_digest_state = 1;
        }
    }
    free(text);
    return result;
}



/* ---- id map -------------------------------------------------------- */
static int compare_ids(const void *left, const void *right) {
    const IdEntry *a = (const IdEntry *)left;
    const IdEntry *b = (const IdEntry *)right;
    return strcmp(a->id, b->id);
}

long hsi_lookup_id(const HoloStore *store, const char *id) {
    size_t low = 0;
    size_t high = store->node_count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        int cmp = strcmp(store->ids[mid].id, id);
        if (cmp < 0) {
            low = mid + 1;
        } else if (cmp > 0) {
            high = mid;
        } else {
            return (long)store->ids[mid].index;
        }
    }
    return -1;
}

static void build_id_map(HoloStore *store) {
    store->ids = (IdEntry *)malloc((store->node_count == 0 ? 1 : store->node_count) * sizeof(IdEntry));
    if (store->ids == NULL) {
        return;
    }
    for (size_t i = 0; i < store->node_count; i++) {
        store->ids[i].id = store->nodes[i].id;
        store->ids[i].index = i;
    }
    qsort(store->ids, store->node_count, sizeof(IdEntry), compare_ids);
}

/* ---- source digest cache ------------------------------------------- */
/* Hashes one JSONL file in 64 KiB chunks: the file can be gigabytes, and the
 * freshness digest must not require holding it in memory. */
static int read_file_digest(const char *dir, const char *name, char out[65]) {
    char source_path[2048];
    if (hsi_join_path(source_path, sizeof(source_path), dir, name) != 0) {
        return -1;
    }
    FILE *file = holo_fopen(source_path, "rb");
    if (file == NULL) {
        return -1;
    }
    HoloSha256 ctx;
    holo_sha256_init(&ctx);
    uint8_t buffer[65536];
    size_t read_bytes;
    while ((read_bytes = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        holo_sha256_update(&ctx, buffer, read_bytes);
    }
    int failed = ferror(file);
    fclose(file);
    if (failed) {
        return -1;
    }
    uint8_t digest[32];
    holo_sha256_final(&ctx, digest);
    holo_sha256_hex_digest(digest, out);
    return 0;
}

static int read_nodes_digest(const char *dir, char out[65]) {
    return read_file_digest(dir, "nodes.jsonl", out);
}

static int read_edges_digest(const char *dir, char out[65]) {
    return read_file_digest(dir, "edges.jsonl", out);
}

/* M1 C1: the full digest is computed at most once per open and shared by the
 * catalog, the property index and the text index, so strict validation costs
 * one pass over the source, not one pass per cache. */
int hsi_store_nodes_digest(HoloStore *store, const char *dir, char out[65]) {
    if (store->nodes_digest_state == 0) {
        store->nodes_digest_state =
            read_nodes_digest(dir, store->nodes_digest) == 0 ? 1 : -1;
    }
    if (store->nodes_digest_state < 0) {
        return -1;
    }
    memcpy(out, store->nodes_digest, 65);
    return 0;
}

int hsi_store_edges_digest(HoloStore *store, const char *dir, char out[65]) {
    if (store->edges_digest_state == 0) {
        store->edges_digest_state =
            read_edges_digest(dir, store->edges_digest) == 0 ? 1 : -1;
    }
    if (store->edges_digest_state < 0) {
        return -1;
    }
    memcpy(out, store->edges_digest, 65);
    return 0;
}

/* Does any derived cache exist that must be validated against nodes.jsonl?
 * When none does, an open does not need to hash the source at all. */
static int derived_cache_exists(const char *dir) {
    const char *names[] = {"index/nodes.catalog", "index/text.meta.json",
                           "index/text.jsonl", "index/props.jsonl"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char path[2048];
        if (hsi_join_path(path, sizeof(path), dir, names[i]) == 0) {
            FILE *file = holo_fopen(path, "rb");
            if (file != NULL) {
                fclose(file);
                return 1;
            }
        }
    }
    return 0;
}


static size_t lookup_indexed(const HoloStore *store, const char *key,
                             const char *type, const char *wanted, size_t *out,
                             size_t cap) {
    size_t low = 0;
    size_t high = store->entry_count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        const IndexEntry *entry = &store->entries[mid];
        int cmp = strcmp(entry->key, key);
        if (cmp == 0) {
            cmp = strcmp(entry->type, type);
        }
        if (cmp == 0) {
            if (strcmp(type, "i") == 0) {
                long long a = strtoll(entry->value, NULL, 10);
                long long b = strtoll(wanted, NULL, 10);
                cmp = a < b ? -1 : (a > b ? 1 : 0);
            } else {
                cmp = strcmp(entry->value, wanted);
            }
        }
        if (cmp < 0) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    size_t matches = 0;
    for (size_t i = low; i < store->entry_count; i++) {
        const IndexEntry *entry = &store->entries[i];
        if (strcmp(entry->key, key) != 0 || strcmp(entry->type, type) != 0) {
            break;
        }
        int equal = 0;
        if (strcmp(type, "i") == 0) {
            equal = strtoll(entry->value, NULL, 10) == strtoll(wanted, NULL, 10);
        } else {
            equal = strcmp(entry->value, wanted) == 0;
        }
        if (!equal) {
            break;
        }
        long node = hsi_lookup_id(store, entry->id);
        if (node >= 0) {
            if (out != NULL && matches < cap) {
                out[matches] = (size_t)node;
            }
            matches++;
        }
    }
    return matches;
}

static int value_matches(const HoloJsonValue *value, const char *wanted);
static int is_full_integer(const char *text) {
    char *end = NULL;
    long long parsed = strtoll(text, &end, 10);
    (void)parsed;
    return end != text && *end == '\0';
}

size_t holo_store_find_prop(const HoloStore *store, const char *key,
                            const char *value, size_t *out, size_t cap) {
    if (store == NULL || key == NULL || value == NULL) {
        return 0;
    }
    if (store->entries != NULL) {
        char *number_end = NULL;
        double numeric = strtod(value, &number_end);
        int is_numeric = number_end != value && number_end != NULL &&
                         *number_end == '\0' && isfinite(numeric);
        int full_integer = is_full_integer(value);
        /* An index built before REAL entries were indexed cannot prove that
         * numeric matches are complete; fall back to the scan below. */
        if (!is_numeric || store->has_real_prop_index) {
            char real_text[64];
            real_text[0] = '\0';
            if (is_numeric) {
                if (numeric == 0) numeric = 0;
                snprintf(real_text, sizeof(real_text), "%.17g", numeric);
            }
            size_t string_count = lookup_indexed(store, key, "s", value, NULL, 0);
            size_t integer_count = full_integer
                ? lookup_indexed(store, key, "i", value, NULL, 0) : 0;
            size_t real_count = is_numeric
                ? lookup_indexed(store, key, "r", real_text, NULL, 0) : 0;
            size_t written = 0;
            if (out != NULL) {
                if (cap > written && string_count > 0) {
                    (void)lookup_indexed(store, key, "s", value, out + written,
                                         cap - written);
                    written += cap - written < string_count
                                   ? cap - written : string_count;
                }
                if (full_integer && cap > written && integer_count > 0) {
                    (void)lookup_indexed(store, key, "i", value, out + written,
                                         cap - written);
                    written += cap - written < integer_count
                                   ? cap - written : integer_count;
                }
                if (is_numeric && cap > written && real_count > 0)
                    (void)lookup_indexed(store, key, "r", real_text, out + written,
                                         cap - written);
            }
            return string_count + integer_count + real_count;
        }
    }
    size_t matches = 0;
    for (size_t i = 0; i < store->node_count; i++) {
        const HoloJsonValue *props =
            holo_json_get(holo_json_root(hsi_node_document(store, i)), "props");
        if (props == NULL) {
            continue;
        }
        if (value_matches(holo_json_get(props, key), value)) {
            if (out != NULL && matches < cap) {
                out[matches] = i;
            }
            matches++;
        }
    }
    return matches;
}

int holo_store_has_real_prop_index(const HoloStore *store) {
    return store != NULL && store->entries != NULL && store->has_real_prop_index;
}

size_t holo_store_find_prop_real(const HoloStore *store, const char *key,
                                 double wanted, size_t *out, size_t cap) {
    if (store == NULL || key == NULL || !isfinite(wanted)) return 0;
    if (wanted == 0) wanted = 0; /* treat -0 and +0 alike */
    int use_index = store->entries != NULL && store->has_real_prop_index;
    if (use_index && wanted == floor(wanted) &&
        (wanted < -9.0e18 || wanted > 9.0e18))
        use_index = 0; /* keep long long conversion well-defined; scan instead */
    if (use_index) {
        char buf[64];
        snprintf(buf, sizeof(buf), "%.17g", wanted);
        size_t matches = lookup_indexed(store, key, "r", buf, out, cap);
        if (wanted == floor(wanted) && wanted >= -9.0e18 && wanted <= 9.0e18) {
            long long integer = (long long)wanted;
            char ibuf[32];
            snprintf(ibuf, sizeof(ibuf), "%lld", integer);
            size_t ints = lookup_indexed(store, key, "i", ibuf, NULL, 0);
            if (out != NULL && cap > matches)
                (void)lookup_indexed(store, key, "i", ibuf, out + matches,
                                     cap - matches);
            return matches + ints;
        }
        return matches;
    }
    size_t matches = 0;
    for (size_t i = 0; i < store->node_count; i++) {
        const HoloJsonValue *props =
            holo_json_get(holo_json_root(hsi_node_document(store, i)), "props");
        const HoloJsonValue *value = props != NULL ? holo_json_get(props, key) : NULL;
        int equal = 0;
        if (value != NULL && holo_json_type(value) == HOLO_JSON_REAL) {
            double parsed = 0;
            if (holo_json_get_real(value, &parsed) && parsed == wanted) equal = 1;
        } else if (value != NULL && holo_json_type(value) == HOLO_JSON_INTEGER) {
            long long parsed = 0;
            if (holo_json_get_integer(value, &parsed) &&
                (double)parsed == wanted)
                equal = 1;
        }
        if (equal) {
            if (out != NULL && matches < cap) out[matches] = i;
            matches++;
        }
    }
    return matches;
}

/* Reader lease release (per-handle file taken at open). */
static void snap_lease_release(HoloStore *store) {
    if (store != NULL && store->reader_lease[0] != '\0') {
        remove(store->reader_lease);
        store->reader_lease[0] = '\0';
    }
}

/* ---- open / lifecycle / accessors ---------------------------------- */
HoloStore *holo_store_open(const char *dir, char *error, size_t error_len) {
    return store_open_internal(dir, 0, error, error_len);
}

/* Opening a published generation must not write a cache into it. */
HoloStore *hsi_store_open_read_only(const char *dir, char *error,
                                       size_t error_len) {
    return store_open_internal(dir, 1, error, error_len);
}

static HoloStore *store_open_internal(const char *dir, int read_only,
                                      char *error, size_t error_len) {
    if (dir == NULL) {
        snprintf(error, error_len, "invalid store path");
        return NULL;
    }
    /* Pin the absolute location once; every later read uses it. */
    char absolute_dir[4096];
    if (hsi_absolute_path(dir, absolute_dir, sizeof(absolute_dir)) == 0) {
        dir = absolute_dir;
    }
    /* A managed root is resolved exactly once, here: every later operation on
     * this handle shares the generation pinned below (M2a S4). A marker with a
     * broken CURRENT is an error, never a reason to read the directory as an
     * ordinary store. */
    char effective_dir[2048];
    char pinned_generation[32];
    char managed_root_copy[2048];
    char pinned_lease[2048];
    managed_root_copy[0] = '\0';
    pinned_lease[0] = '\0';
    int managed = 0;
    if (holo_store_is_managed(dir)) {
        /* The marker is a format claim, not just a flag: an unknown format must
         * be refused instead of being serviced with today's layout (P0-1). */
        char format[64] = {0};
        if (hsi_snap_read_format(dir, format, sizeof(format)) != 0) {
            snprintf(error, error_len, "managed store FORMAT is unreadable");
            return NULL;
        }
        if (strcmp(format, HOLO_SNAP_MARKER_TEXT) != 0) {
            snprintf(error, error_len,
                     "managed store FORMAT is not supported: %s", format);
            return NULL;
        }
        /* Resolve CURRENT and announce this reader while holding the same lock
         * reclaim holds. A reclaim therefore either sees this lease and
         * refuses, or finished deleting before this open pinned a generation;
         * there is no window in which the reader is invisible (ADR-0018). */
        char lock_path[2048];
        if (hsi_snap_lock_wait(dir, lock_path, sizeof(lock_path), error,
                           error_len) != 0) {
            return NULL;
        }
        if (hsi_snap_read_current(dir, pinned_generation, error, error_len) != 0) {
            hsi_snap_unlock(lock_path);
            return NULL;
        }
        if (hsi_snap_gen_data_dir(dir, pinned_generation, effective_dir,
                              sizeof(effective_dir)) != 0) {
            snprintf(error, error_len, "managed store path is too long");
            hsi_snap_unlock(lock_path);
            return NULL;
        }
        {
            char gen_dir[2048];
            char manifest[4096];
            if (hsi_snap_gen_dir(dir, pinned_generation, gen_dir, sizeof(gen_dir)) != 0) {
                snprintf(error, error_len, "managed store path is too long");
                hsi_snap_unlock(lock_path);
                return NULL;
            }
            snprintf(manifest, sizeof(manifest), "%s/manifest.json", gen_dir);
            if (!hsi_file_exists(manifest)) {
                snprintf(error, error_len,
                         "managed store CURRENT points at %s, which has no "
                         "manifest", pinned_generation);
                hsi_snap_unlock(lock_path);
                return NULL;
            }
            /* Every file the manifest declares must be readable. Without this,
             * a missing edges.jsonl silently became "a store with no edges"
             * (P0-1). */
            if (hsi_snap_manifest_check_files(gen_dir, error, error_len) != 0) {
                hsi_snap_unlock(lock_path);
                return NULL;
            }
        }
        if (hsi_snap_lease_acquire(dir, pinned_generation, pinned_lease,
                               sizeof(pinned_lease), error, error_len) != 0) {
            hsi_snap_unlock(lock_path);
            return NULL;
        }
        hsi_snap_unlock(lock_path);
        managed = 1;
        snprintf(managed_root_copy, sizeof(managed_root_copy), "%s", dir);
        dir = effective_dir;
    }
    HoloStore *store = (HoloStore *)calloc(1, sizeof(HoloStore));
    if (store == NULL) {
        if (pinned_lease[0] != '\0') {
            remove(pinned_lease);
        }
        snprintf(error, error_len, "out of memory");
        return NULL;
    }
    store->read_only = read_only;
    store->text_backend = hsi_backend_from_env();
    snprintf(store->source_dir, sizeof(store->source_dir), "%s", dir);
    store->managed = managed;
    if (managed) {
        /* A published generation is immutable. Even a normal open must not
         * write a catalog or an edge index into it, or the next verification
         * would find files the manifest never described. */
        store->read_only = 1;
        snprintf(store->managed_root, sizeof(store->managed_root), "%s",
                 managed_root_copy);
        snprintf(store->generation, sizeof(store->generation), "%s",
                 pinned_generation);
        snprintf(store->reader_lease, sizeof(store->reader_lease), "%s",
                 pinned_lease);
    }
    char path[2048];
    if (hsi_join_path(path, sizeof(path), dir, "nodes.jsonl") != 0) {
        snprintf(error, error_len, "store path is too long");
        free(store);
        return NULL;
    }
    size_t nodes_size = 0;
    int lazy = file_size_of(path, &nodes_size) == 0 &&
               nodes_size > hsi_lazy_threshold();
    if (lazy) {
        /* The catalog is only usable when the full digest of nodes.jsonl is
         * known, so a lazy open pays exactly one hash of the source (or gets
         * the digest for free while scanning the lines). */
        char digest[65];
        int have_digest = hsi_store_nodes_digest(store, dir, digest) == 0;
        int loaded = have_digest && hsi_load_catalog(store, dir, digest) == 0;
        if (!loaded) {
            if (load_nodes_lazy(store, path, error, error_len) != 0) {
                holo_store_free(store);
                return NULL;
            }
            /* load_nodes_lazy computed the digest from the bytes it parsed,
             * so nothing stale can be written here. */
            have_digest = store->nodes_digest_state > 0;
            if (have_digest && !store->read_only) {
                (void)hsi_write_catalog(dir, store->nodes_digest, store->nodes,
                                    store->node_offsets,
                                    store->node_lengths, store->node_count);
            }
        }
        store->lazy = 1;
        memcpy(store->nodes_path, path, sizeof(store->nodes_path));
    } else if (load_nodes_compact(store, path, error, error_len) != 0) {
        holo_store_free(store);
        return NULL;
    }
    if (hsi_join_path(path, sizeof(path), dir, "edges.jsonl") != 0) {
        snprintf(error, error_len, "store path is too long");
        holo_store_free(store);
        return NULL;
    }
    FILE *edges = holo_fopen(path, "rb");
    if (edges != NULL) {
        fclose(edges);
        if (load_jsonl(store, path, 1, error, error_len) != 0) {
            holo_store_free(store);
            return NULL;
        }
    }
    build_id_map(store);
    {
        char edge_digest[65];
        int have_edge_digest = 0;
        if (hsi_edges_cache_exists(dir)) {
            have_edge_digest = hsi_store_edges_digest(store, dir, edge_digest) == 0;
        }
        if (!(have_edge_digest &&
              hsi_load_edge_index(store, dir, edge_digest) != 0)) {
            hsi_build_edge_index(store);
            /* Only cache when the order was built from a digest we know: a
             * cache keyed by an unknown digest can never validate. */
            if (store->by_src != NULL && !store->read_only &&
                hsi_store_edges_digest(store, dir, edge_digest) == 0) {
                hsi_save_edge_index(store, dir, edge_digest);
            }
        }
    }
    hsi_load_index(store, dir);
    hsi_load_edge_prop_index(store, dir);
    hsi_load_type_index(store, dir);
    if (!store->read_only && !store->lazy && store->node_count > 0 &&
        !holo_store_has_type_index(store)) {
        char type_error[256];
        type_error[0] = '\0';
        if (hsi_save_type_index(store, dir, type_error, sizeof(type_error)) == 0)
            hsi_load_type_index(store, dir);
    }
    if (!store->read_only && store->edge_count > 0 &&
        !holo_store_has_edge_prop_index(store)) {
        char edge_error[256];
        edge_error[0] = '\0';
        if (hsi_save_edge_prop_index(store, dir, edge_error,
                                     sizeof(edge_error)) == 0) {
            hsi_load_edge_prop_index(store, dir);
        }
    }
    hsi_load_text_index(store, dir);
    hsi_load_v1_index(store, dir);
    return store;
}

void holo_store_free(HoloStore *store) {
    if (store == NULL) {
        return;
    }
    snap_lease_release(store);
    if (store->index_v1 != NULL) {
        holo_index_close(store->index_v1);
        store->index_v1 = NULL;
    }
    for (size_t i = 0; i < store->node_count; i++) {
        if (store->lazy || store->compact_nodes) {
            free((void *)store->nodes[i].id);
        } else {
            holo_json_free(store->nodes[i].document);
        }
    }
    for (int c = 0; c < 4; c++) {
        if (store->cache[c].document != NULL) {
            holo_json_free(store->cache[c].document);
        }
    }
    if (store->nodes_file != NULL) {
        fclose(store->nodes_file);
    }
    free(store->segments);
    free(store->node_offsets);
    free(store->node_lengths);
    free(store->nodes);
    free(store->nodes_shadow);
    if (store->index_document != NULL) {
        holo_json_free(store->index_document);
    }
    if (store->entries != NULL) {
        for (size_t i = 0; i < store->entry_count; i++) {
            free((void *)store->entries[i].key);
            free((void *)store->entries[i].value);
            free((void *)store->entries[i].id);
        }
    }
    free(store->entries);
    free(store->ids);
    if (store->text_entries != NULL) {
        for (size_t i = 0; i < store->text_count; i++) {
            free((void *)store->text_entries[i].token);
            free((void *)store->text_entries[i].id);
        }
    }
    free(store->text_entries);
    for (size_t i = 0; i < store->edge_total; i++) {
        holo_json_free(store->edge_docs[i]);
    }
    free(store->edges);
    free(store->edge_docs);
    free(store->by_src);
    free(store->by_dst);
    free(store->by_label);
    if (store->edge_entries != NULL) {
        for (size_t i = 0; i < store->edge_entry_count; i++) {
            free((void *)store->edge_entries[i].key);
            free((void *)store->edge_entries[i].value);
        }
        free(store->edge_entries);
    }
    if (store->type_entries != NULL) {
        for (size_t i = 0; i < store->type_entry_count; i++)
            free((void *)store->type_entries[i].type);
        free(store->type_entries);
    }
    free(store);
}

size_t holo_store_node_count(const HoloStore *store) {
    return store == NULL ? 0 : store->node_count;
}

size_t holo_store_edge_count(const HoloStore *store) {
    return store == NULL ? 0 : store->edge_count;
}

const char *holo_store_node_id(const HoloStore *store, size_t index) {
    if (store == NULL || index >= store->node_count) {
        return NULL;
    }
    return store->nodes[index].id;
}

const char *holo_store_node_type(const HoloStore *store, size_t index) {
    if (store == NULL || index >= store->node_count) {
        return NULL;
    }
    if (!store->lazy && !store->compact_nodes) {
        return store->nodes[index].type;
    }
    HoloJson *document = hsi_node_document(store, index);
    if (document == NULL) {
        return NULL;
    }
    return holo_json_get_string(
        holo_json_get(holo_json_root(document), "type"), NULL);
}

const char *holo_store_edge_src(const HoloStore *store, size_t index) {
    if (store == NULL || index >= store->edge_count) {
        return NULL;
    }
    return store->edges[index].src;
}

const char *holo_store_edge_label(const HoloStore *store, size_t index) {
    if (store == NULL || index >= store->edge_count) {
        return NULL;
    }
    return store->edges[index].label;
}

const char *holo_store_edge_dst(const HoloStore *store, size_t index) {
    if (store == NULL || index >= store->edge_count) {
        return NULL;
    }
    return store->edges[index].dst;
}

long holo_store_index_of_id(const HoloStore *store, const char *id) {
    if (store == NULL || id == NULL) {
        return -1;
    }
    return hsi_lookup_id(store, id);
}

static int value_matches(const HoloJsonValue *value, const char *wanted) {
    if (value == NULL) {
        return 0;
    }
    if (holo_json_type(value) == HOLO_JSON_STRING) {
        const char *text = holo_json_get_string(value, NULL);
        return text != NULL && strcmp(text, wanted) == 0;
    }
    if (holo_json_type(value) == HOLO_JSON_INTEGER) {
        long long number = 0;
        if (!holo_json_get_integer(value, &number)) {
            return 0;
        }
        char *end = NULL;
        long long parsed = strtoll(wanted, &end, 10);
        return end != NULL && *end == '\0' && parsed == number;
    }
    if (holo_json_type(value) == HOLO_JSON_REAL) {
        double number = 0;
        if (!holo_json_get_real(value, &number)) {
            return 0;
        }
        char *end = NULL;
        double parsed = strtod(wanted, &end);
        return end != wanted && end != NULL && *end == '\0' &&
               isfinite(parsed) && parsed == number;
    }
    return 0;
}

long holo_store_find_id(const HoloStore *store, const char *id) {
    if (store == NULL || id == NULL) {
        return -1;
    }
    for (size_t i = 0; i < store->node_count; i++) {
        if (strcmp(store->nodes[i].id, id) == 0) {
            return (long)i;
        }
    }
    return -1;
}

const char *holo_store_prop_string(const HoloStore *store, size_t index,
                                   const char *key) {
    if (store == NULL || index >= store->node_count || key == NULL) {
        return NULL;
    }
    const HoloJsonValue *props =
        holo_json_get(holo_json_root(hsi_node_document(store, index)), "props");
    if (props == NULL) {
        return NULL;
    }
    return holo_json_get_string(holo_json_get(props, key), NULL);
}

size_t holo_store_prop_count(const HoloStore *store, size_t index) {
    if (store == NULL || index >= store->node_count) return 0;
    const HoloJsonValue *props =
        holo_json_get(holo_json_root(hsi_node_document(store, index)), "props");
    if (props == NULL || holo_json_type(props) != HOLO_JSON_OBJECT) return 0;
    return holo_json_size(props);
}

const char *holo_store_prop_key_at(const HoloStore *store, size_t index,
                                   size_t ordinal) {
    if (store == NULL || index >= store->node_count) return NULL;
    const HoloJsonValue *props =
        holo_json_get(holo_json_root(hsi_node_document(store, index)), "props");
    if (props == NULL || holo_json_type(props) != HOLO_JSON_OBJECT ||
        ordinal >= holo_json_size(props))
        return NULL;
    return holo_json_key(props, ordinal);
}

static const HoloJsonValue *node_prop(const HoloStore *store, size_t index,
                                      const char *key) {
    if (store == NULL || index >= store->node_count || key == NULL) {
        return NULL;
    }
    const HoloJsonValue *props =
        holo_json_get(holo_json_root(hsi_node_document(store, index)), "props");
    if (props == NULL) {
        return NULL;
    }
    return holo_json_get(props, key);
}

HoloPropType holo_store_prop_type(const HoloStore *store, size_t index,
                                  const char *key) {
    const HoloJsonValue *value = node_prop(store, index, key);
    if (value == NULL) {
        return HOLO_PROP_NONE;
    }
    switch (holo_json_type(value)) {
    case HOLO_JSON_STRING:
        return HOLO_PROP_STRING;
    case HOLO_JSON_INTEGER:
        return HOLO_PROP_INTEGER;
    case HOLO_JSON_REAL:
        return HOLO_PROP_REAL;
    default:
        return HOLO_PROP_OTHER;
    }
}

int holo_store_prop_integer(const HoloStore *store, size_t index,
                            const char *key, long long *out) {
    const HoloJsonValue *value = node_prop(store, index, key);
    if (value == NULL || holo_json_type(value) != HOLO_JSON_INTEGER) {
        return 0;
    }
    long long parsed = 0;
    if (!holo_json_get_integer(value, &parsed)) {
        return 0;
    }
    if (out != NULL) {
        *out = parsed;
    }
    return 1;
}

int holo_store_prop_real(const HoloStore *store, size_t index,
                         const char *key, double *out) {
    const HoloJsonValue *value = node_prop(store, index, key);
    if (value == NULL || holo_json_type(value) != HOLO_JSON_REAL) return 0;
    double parsed = 0;
    if (!holo_json_get_real(value, &parsed)) return 0;
    if (out != NULL) *out = parsed;
    return 1;
}


int holo_store_content_digest(const HoloStore *store, char out[65]) {
    if (store == NULL || out == NULL) {
        return -1;
    }
    return hsi_store_nodes_digest((HoloStore *)store, store->source_dir, out);
}

/* ---- shared filesystem helpers ------------------------------------- */
int hsi_digest_path(const char *path, char out[65]) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    HoloSha256 ctx;
    holo_sha256_init(&ctx);
    uint8_t buffer[65536];
    size_t read_bytes;
    while ((read_bytes = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        holo_sha256_update(&ctx, buffer, read_bytes);
    }
    int failed = ferror(file);
    fclose(file);
    if (failed) {
        return -1;
    }
    uint8_t digest[32];
    holo_sha256_final(&ctx, digest);
    holo_sha256_hex_digest(digest, out);
    return 0;
}
long long hsi_file_bytes(const char *path) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    long long size = -1;
    if (fseek(file, 0, SEEK_END) == 0) {
        size = hsi_store_file_size(file);
    }
    fclose(file);
    return size;
}
