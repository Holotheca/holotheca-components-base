/* SPDX-License-Identifier: Apache-2.0 */
/* holo-index builder/merger + mount registry (E04/E05).
 * Writes only into <store>/index/textv1 staging; publishes a generation
 * directory and mounts.json atomically; previous generations stay intact. */
#include "index_internal.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#else
#include <unistd.h>
#endif

#include "holo/io.h"
#include "holo/json.h"
#include "holo/sha256.h"
#include "holo/store.h"

#ifndef HOLO_IDX_DEFAULT_SLICE_POSTINGS
#define HOLO_IDX_DEFAULT_SLICE_POSTINGS 8000000ULL
#endif
#ifndef HOLO_IDX_DEFAULT_FANIN
#define HOLO_IDX_DEFAULT_FANIN 16u
#endif
#ifndef HOLO_IDX_DEFAULT_TARGET_SEGMENTS
#define HOLO_IDX_DEFAULT_TARGET_SEGMENTS 8u
#endif
#define HIDX_MERGE_FANIN_MAX 64u
#define HIDX_REASON_LEN 512

/* ---- growable byte buffer + JSON escaping -------------------------------- */
typedef struct GBuf {
    uint8_t *data;
    size_t len;
    size_t cap;
    int oom;
} GBuf;

static void gb_free(GBuf *buf) {
    free(buf->data);
    memset(buf, 0, sizeof(*buf));
}

static int gb_reserve(GBuf *buf, size_t extra) {
    if (buf->oom) {
        return -1;
    }
    if (buf->len + extra <= buf->cap) {
        return 0;
    }
    size_t next = buf->cap == 0 ? 256 : buf->cap;
    while (next < buf->len + extra) {
        next *= 2;
    }
    uint8_t *grown = (uint8_t *)realloc(buf->data, next);
    if (grown == NULL) {
        buf->oom = 1;
        return -1;
    }
    buf->data = grown;
    buf->cap = next;
    return 0;
}

static int gb_put(GBuf *buf, const void *data, size_t len) {
    if (gb_reserve(buf, len) != 0) {
        return -1;
    }
    if (len > 0) {
        memcpy(buf->data + buf->len, data, len);
    }
    buf->len += len;
    return 0;
}

static int gb_puts(GBuf *buf, const char *text) {
    return gb_put(buf, text, strlen(text));
}

static int gb_putc(GBuf *buf, char c) {
    return gb_put(buf, &c, 1);
}

static int gb_printf(GBuf *buf, const char *format, ...) {
    char temp[1024];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(temp, sizeof(temp), format, args);
    va_end(args);
    if (n < 0 || (size_t)n >= sizeof(temp)) {
        buf->oom = 1;
        return -1;
    }
    return gb_put(buf, temp, (size_t)n);
}

static int gb_json_string(GBuf *buf, const char *text) {
    static const char hex[] = "0123456789abcdef";
    if (gb_putc(buf, '"') != 0) {
        return -1;
    }
    for (const unsigned char *p = (const unsigned char *)(text == NULL ? "" : text);
         *p != '\0'; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            char pair[2] = {'\\', (char)c};
            if (gb_put(buf, pair, 2) != 0) {
                return -1;
            }
        } else if (c == '\n') {
            gb_puts(buf, "\\n");
        } else if (c == '\r') {
            gb_puts(buf, "\\r");
        } else if (c == '\t') {
            gb_puts(buf, "\\t");
        } else if (c < 0x20) {
            char esc[6] = {'\\', 'u', '0', '0', hex[(c >> 4) & 0xF], hex[c & 0xF]};
            if (gb_put(buf, esc, 6) != 0) {
                return -1;
            }
        } else {
            gb_putc(buf, (char)c);
        }
        if (buf->oom) {
            return -1;
        }
    }
    return gb_putc(buf, '"');
}

static uint64_t fnv_update(uint64_t hash, const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint64_t)p[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static int current_pid(void) {
#ifdef _WIN32
    return _getpid();
#else
    return (int)getpid();
#endif
}

static int env_uint(const char *name, unsigned long long *out) {
    const char *text = getenv(name);
    if (text == NULL || text[0] == '\0') {
        return 0;
    }
    char *end = NULL;
    unsigned long long value = strtoull(text, &end, 10);
    if (end == text || *end != '\0') {
        return -1;
    }
    *out = value;
    return 1;
}

/* ---- registry ------------------------------------------------------------- */
typedef struct MountEntry {
    HoloIndexBinding binding;
    char dir[32];
    char previous[32];
    char created_utc[32];
} MountEntry;

typedef struct Registry {
    unsigned long long next_gen;
    char active[HOLO_INDEX_MAX_MOUNT_NAME + 1];
    MountEntry mounts[HOLO_INDEX_MAX_MOUNTS];
    size_t count;
} Registry;

static void registry_init(Registry *reg) {
    memset(reg, 0, sizeof(*reg));
    reg->next_gen = 1;
}

static int mount_name_ok(const char *name) {
    if (name == NULL || name[0] == '\0' || strlen(name) > HOLO_INDEX_MAX_MOUNT_NAME) {
        return 0;
    }
    for (const char *p = name; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return 0;
        }
    }
    return strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
}

static int gen_name_ok(const char *text) {
    if (text == NULL || strncmp(text, "g-", 2) != 0) {
        return 0;
    }
    size_t len = strlen(text);
    if (len < 6 || len > 31) {
        return 0;
    }
    for (size_t i = 2; i < len; i++) {
        if (text[i] < '0' || text[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static unsigned long long gen_number(const char *text) {
    return strtoull(text + 2, NULL, 10);
}

static int registry_path(const char *store_dir, char *out, size_t out_len) {
    char root[2100];
    if (hidx_path_join(root, sizeof(root), store_dir, HOLO_INDEX_MOUNTS_DIR) != 0) {
        return -1;
    }
    return hidx_path_join(out, out_len, root, "mounts.json");
}

static int reg_parse(const char *text, size_t len, Registry *reg, char *reason,
                     size_t rlen, HoloIndexStatus *status) {
    static const char *const root_keys[] = {"format", "version", "next_gen",
                                            "active", "mounts"};
    static const char *const entry_keys[] = {
        "name", "dir", "previous", "field", "model", "model_version",
        "mapping", "format", "version", "tokenizer", "algorithm",
        "definition_id", "identity_sha256", "created_utc"};
    registry_init(reg);
    char json_error[256];
    HoloJson *doc = holo_json_parse(text, len, json_error, sizeof(json_error));
    if (doc == NULL) {
        snprintf(reason, rlen, "mounts.json is not valid JSON: %s", json_error);
        if (status != NULL) {
            *status = HOLO_INDEX_CORRUPT;
        }
        return -1;
    }
    const HoloJsonValue *root = holo_json_root(doc);
    int rc = -1;
    if (holo_json_type(root) != HOLO_JSON_OBJECT) {
        snprintf(reason, rlen, "mounts.json root is not an object");
        if (status != NULL) {
            *status = HOLO_INDEX_CORRUPT;
        }
        goto done;
    }
    for (size_t i = 0; i < holo_json_size(root); i++) {
        const char *key = holo_json_key(root, i);
        int known = 0;
        for (size_t k = 0; k < sizeof(root_keys) / sizeof(root_keys[0]); k++) {
            if (key != NULL && strcmp(key, root_keys[k]) == 0) {
                known = 1;
            }
        }
        if (!known) {
            snprintf(reason, rlen, "mounts.json has unknown field '%s'",
                     key == NULL ? "?" : key);
            if (status != NULL) {
                *status = HOLO_INDEX_CORRUPT;
            }
            goto done;
        }
    }
    const char *format = holo_json_get_string(holo_json_get(root, "format"), NULL);
    long long version = 0, next_gen = 0;
    if (format == NULL ||
        !holo_json_get_integer(holo_json_get(root, "version"), &version) ||
        !holo_json_get_integer(holo_json_get(root, "next_gen"), &next_gen)) {
        snprintf(reason, rlen, "mounts.json lacks format/version/next_gen");
        if (status != NULL) {
            *status = HOLO_INDEX_CORRUPT;
        }
        goto done;
    }
    if (strcmp(format, HOLO_INDEX_REGISTRY_FORMAT) != 0 ||
        version != HOLO_INDEX_REGISTRY_VERSION) {
        snprintf(reason, rlen, "unsupported mount registry format/version");
        if (status != NULL) {
            *status = HOLO_INDEX_UNSUPPORTED;
        }
        goto done;
    }
    if (next_gen < 1 || next_gen > 1000000000LL) {
        snprintf(reason, rlen, "mounts.json next_gen is out of range");
        if (status != NULL) {
            *status = HOLO_INDEX_CORRUPT;
        }
        goto done;
    }
    reg->next_gen = (unsigned long long)next_gen;
    const char *active = holo_json_get_string(holo_json_get(root, "active"), NULL);
    if (active == NULL || strlen(active) > HOLO_INDEX_MAX_MOUNT_NAME) {
        snprintf(reason, rlen, "mounts.json active is missing or malformed");
        if (status != NULL) {
            *status = HOLO_INDEX_CORRUPT;
        }
        goto done;
    }
    if (active[0] != '\0' && !mount_name_ok(active)) {
        snprintf(reason, rlen, "mounts.json active name is malformed");
        if (status != NULL) {
            *status = HOLO_INDEX_CORRUPT;
        }
        goto done;
    }
    snprintf(reg->active, sizeof(reg->active), "%s", active);
    const HoloJsonValue *mounts = holo_json_get(root, "mounts");
    if (mounts == NULL || holo_json_type(mounts) != HOLO_JSON_ARRAY) {
        snprintf(reason, rlen, "mounts.json mounts is missing or not an array");
        if (status != NULL) {
            *status = HOLO_INDEX_CORRUPT;
        }
        goto done;
    }
    size_t count = holo_json_size(mounts);
    if (count > HOLO_INDEX_MAX_MOUNTS) {
        snprintf(reason, rlen, "mounts.json lists too many mounts");
        if (status != NULL) {
            *status = HOLO_INDEX_OVERFLOW;
        }
        goto done;
    }
    for (size_t i = 0; i < count; i++) {
        const HoloJsonValue *item = holo_json_at(mounts, i);
        if (item == NULL || holo_json_type(item) != HOLO_JSON_OBJECT) {
            snprintf(reason, rlen, "mount entry %lu is not an object",
                     (unsigned long)i);
            if (status != NULL) {
                *status = HOLO_INDEX_CORRUPT;
            }
            goto done;
        }
        for (size_t k = 0; k < holo_json_size(item); k++) {
            const char *key = holo_json_key(item, k);
            int known = 0;
            for (size_t a = 0; a < sizeof(entry_keys) / sizeof(entry_keys[0]); a++) {
                if (key != NULL && strcmp(key, entry_keys[a]) == 0) {
                    known = 1;
                }
            }
            if (!known) {
                snprintf(reason, rlen, "mount entry has unknown field '%s'",
                         key == NULL ? "?" : key);
                if (status != NULL) {
                    *status = HOLO_INDEX_CORRUPT;
                }
                goto done;
            }
        }
        MountEntry entry;
        memset(&entry, 0, sizeof(entry));
        const char *name = holo_json_get_string(holo_json_get(item, "name"), NULL);
        const char *dir = holo_json_get_string(holo_json_get(item, "dir"), NULL);
        const char *prev = holo_json_get_string(holo_json_get(item, "previous"), NULL);
        const char *field = holo_json_get_string(holo_json_get(item, "field"), NULL);
        const char *model = holo_json_get_string(holo_json_get(item, "model"), NULL);
        const char *mapping = holo_json_get_string(holo_json_get(item, "mapping"), NULL);
        const char *efmt = holo_json_get_string(holo_json_get(item, "format"), NULL);
        const char *alg = holo_json_get_string(holo_json_get(item, "algorithm"), NULL);
        const char *defid = holo_json_get_string(holo_json_get(item, "definition_id"), NULL);
        const char *ident = holo_json_get_string(holo_json_get(item, "identity_sha256"), NULL);
        const char *created = holo_json_get_string(holo_json_get(item, "created_utc"), NULL);
        long long mv = 0, ver = 0, tok = 0;
        if (name == NULL || dir == NULL || prev == NULL || field == NULL ||
            model == NULL || mapping == NULL || efmt == NULL || alg == NULL ||
            defid == NULL || ident == NULL || created == NULL ||
            !holo_json_get_integer(holo_json_get(item, "model_version"), &mv) ||
            !holo_json_get_integer(holo_json_get(item, "version"), &ver) ||
            !holo_json_get_integer(holo_json_get(item, "tokenizer"), &tok) ||
            !mount_name_ok(name) || !gen_name_ok(dir) ||
            (prev[0] != '\0' && !gen_name_ok(prev)) ||
            strlen(field) == 0 || strlen(field) >= sizeof(entry.binding.field) ||
            strlen(model) == 0 || strlen(model) >= sizeof(entry.binding.model) ||
            strlen(mapping) == 0 || strlen(mapping) >= sizeof(entry.binding.mapping) ||
            strlen(alg) == 0 || strlen(alg) >= sizeof(entry.binding.algorithm) ||
            strlen(efmt) == 0 || strlen(efmt) >= sizeof(entry.binding.format) ||
            strlen(defid) != 64 || strlen(ident) != 64 ||
            mv < 0 || ver < 0 || tok < 0 || tok > 0x7FFFFFFFLL ||
            strlen(created) >= sizeof(entry.created_utc)) {
            snprintf(reason, rlen, "mount entry %lu is malformed", (unsigned long)i);
            if (status != NULL) {
                *status = HOLO_INDEX_CORRUPT;
            }
            goto done;
        }
        for (size_t j = 0; j < reg->count; j++) {
            if (strcmp(reg->mounts[j].binding.name, name) == 0) {
                snprintf(reason, rlen, "mounts.json has duplicate mount '%s'", name);
                if (status != NULL) {
                    *status = HOLO_INDEX_CORRUPT;
                }
                goto done;
            }
        }
        snprintf(entry.binding.name, sizeof(entry.binding.name), "%s", name);
        snprintf(entry.dir, sizeof(entry.dir), "%s", dir);
        snprintf(entry.previous, sizeof(entry.previous), "%s", prev);
        snprintf(entry.binding.field, sizeof(entry.binding.field), "%s", field);
        snprintf(entry.binding.model, sizeof(entry.binding.model), "%s", model);
        entry.binding.model_version = (int)mv;
        snprintf(entry.binding.mapping, sizeof(entry.binding.mapping), "%s", mapping);
        snprintf(entry.binding.format, sizeof(entry.binding.format), "%s", efmt);
        entry.binding.version = (int)ver;
        entry.binding.tokenizer = (int)tok;
        snprintf(entry.binding.algorithm, sizeof(entry.binding.algorithm), "%s", alg);
        snprintf(entry.binding.definition_id, sizeof(entry.binding.definition_id), "%s", defid);
        snprintf(entry.binding.identity_sha256, sizeof(entry.binding.identity_sha256), "%s", ident);
        snprintf(entry.created_utc, sizeof(entry.created_utc), "%s", created);
        reg->mounts[reg->count++] = entry;
    }
    if (reg->active[0] != '\0') {
        int found = 0;
        for (size_t i = 0; i < reg->count; i++) {
            if (strcmp(reg->mounts[i].binding.name, reg->active) == 0) {
                found = 1;
            }
        }
        if (!found) {
            snprintf(reason, rlen, "mounts.json active mount '%s' is not listed",
                     reg->active);
            if (status != NULL) {
                *status = HOLO_INDEX_CORRUPT;
            }
            goto done;
        }
    }
    rc = 0;
done:
    holo_json_free(doc);
    return rc;
}

/* Loads the registry. Returns 0 on success (including "absent": *exists=0,
 * registry initialised); -1 with reason/status on a broken registry. */
static int reg_load(const char *store_dir, Registry *reg, int *exists,
                    char *reason, size_t rlen, HoloIndexStatus *status) {
    char path[2400];
    registry_init(reg);
    *exists = 0;
    if (registry_path(store_dir, path, sizeof(path)) != 0) {
        snprintf(reason, rlen, "store path is too long");
        if (status != NULL) {
            *status = HOLO_INDEX_IO;
        }
        return -1;
    }
    if (!hidx_is_file(path)) {
        return 0;
    }
    uint8_t *text = NULL;
    size_t len = 0;
    if (hidx_read_file(path, &text, &len, 2u * 1024u * 1024u) != 0) {
        snprintf(reason, rlen, "mounts.json is unreadable or too large");
        if (status != NULL) {
            *status = HOLO_INDEX_CORRUPT;
        }
        return -1;
    }
    int rc = reg_parse((const char *)text, len, reg, reason, rlen, status);
    free(text);
    if (rc == 0) {
        *exists = 1;
    }
    return rc;
}

static int reg_serialize(const Registry *reg, GBuf *out) {
    if (gb_puts(out, "{\"format\":") != 0 ||
        gb_json_string(out, HOLO_INDEX_REGISTRY_FORMAT) != 0 ||
        gb_printf(out, ",\"version\":%d,\"next_gen\":%llu,\"active\":",
                  HOLO_INDEX_REGISTRY_VERSION, reg->next_gen) != 0 ||
        gb_json_string(out, reg->active) != 0 || gb_puts(out, ",\"mounts\":[") != 0) {
        return -1;
    }
    for (size_t i = 0; i < reg->count; i++) {
        const MountEntry *e = &reg->mounts[i];
        if (i > 0 && gb_putc(out, ',') != 0) {
            return -1;
        }
        if (gb_puts(out, "{\"name\":") != 0 || gb_json_string(out, e->binding.name) != 0 ||
            gb_puts(out, ",\"dir\":") != 0 || gb_json_string(out, e->dir) != 0 ||
            gb_puts(out, ",\"previous\":") != 0 || gb_json_string(out, e->previous) != 0 ||
            gb_puts(out, ",\"field\":") != 0 || gb_json_string(out, e->binding.field) != 0 ||
            gb_puts(out, ",\"model\":") != 0 || gb_json_string(out, e->binding.model) != 0 ||
            gb_printf(out, ",\"model_version\":%d,\"mapping\":", e->binding.model_version) != 0 ||
            gb_json_string(out, e->binding.mapping) != 0 ||
            gb_puts(out, ",\"format\":") != 0 || gb_json_string(out, e->binding.format) != 0 ||
            gb_printf(out, ",\"version\":%d,\"tokenizer\":%d,\"algorithm\":",
                      e->binding.version, e->binding.tokenizer) != 0 ||
            gb_json_string(out, e->binding.algorithm) != 0 ||
            gb_puts(out, ",\"definition_id\":") != 0 ||
            gb_json_string(out, e->binding.definition_id) != 0 ||
            gb_puts(out, ",\"identity_sha256\":") != 0 ||
            gb_json_string(out, e->binding.identity_sha256) != 0 ||
            gb_puts(out, ",\"created_utc\":") != 0 ||
            gb_json_string(out, e->created_utc) != 0 || gb_putc(out, '}') != 0) {
            return -1;
        }
    }
    if (gb_puts(out, "]}\n") != 0) {
        return -1;
    }
    return out->oom ? -1 : 0;
}

static int reg_write(const char *store_dir, const Registry *reg, char *reason,
                     size_t rlen) {
    char path[2400], tmp[2500], root[2100], error[256];
    GBuf out;
    memset(&out, 0, sizeof(out));
    if (registry_path(store_dir, path, sizeof(path)) != 0 ||
        hidx_path_join(root, sizeof(root), store_dir, HOLO_INDEX_MOUNTS_DIR) != 0 ||
        hidx_make_dir_tree(root) != 0) {
        snprintf(reason, rlen, "cannot create index mount directory");
        return -1;
    }
    if (reg_serialize(reg, &out) != 0) {
        gb_free(&out);
        snprintf(reason, rlen, "out of memory serialising mounts.json");
        return -1;
    }
    snprintf(tmp, sizeof(tmp), "%s.tmp-%d", path, current_pid());
    if (hidx_write_file(tmp, out.data, out.len) != 0) {
        gb_free(&out);
        snprintf(reason, rlen, "cannot write mounts.json temporary file");
        return -1;
    }
    gb_free(&out);
    if (holo_file_replace_atomic(tmp, path, error, sizeof(error)) != 0) {
        hidx_remove_file(tmp);
        snprintf(reason, rlen, "cannot atomically replace mounts.json: %s", error);
        return -1;
    }
    return 0;
}

static MountEntry *reg_find(Registry *reg, const char *name) {
    for (size_t i = 0; i < reg->count; i++) {
        if (strcmp(reg->mounts[i].binding.name, name) == 0) {
            return &reg->mounts[i];
        }
    }
    return NULL;
}

int hidx_registry_lookup(const char *store_dir, const char *mount,
                         HoloIndexBinding *binding, char *dir, size_t dir_len,
                         HoloIndexStatus *status, char *reason, size_t reason_len) {
    Registry reg;
    int exists = 0;
    HoloIndexStatus local = HOLO_INDEX_NO_INDEX;
    if (reg_load(store_dir, &reg, &exists, reason, reason_len, &local) != 0) {
        if (status != NULL) {
            *status = local;
        }
        return -1;
    }
    if (!exists) {
        snprintf(reason, reason_len, "no %s/mounts.json", HOLO_INDEX_MOUNTS_DIR);
        if (status != NULL) {
            *status = HOLO_INDEX_NO_INDEX;
        }
        return -1;
    }
    const char *wanted = mount;
    if (wanted == NULL) {
        if (reg.active[0] == '\0') {
            snprintf(reason, reason_len, "mount registry has no active mount");
            if (status != NULL) {
                *status = HOLO_INDEX_NO_INDEX;
            }
            return -1;
        }
        wanted = reg.active;
    }
    MountEntry *entry = reg_find(&reg, wanted);
    if (entry == NULL) {
        snprintf(reason, reason_len, "no mount named '%s'", wanted);
        if (status != NULL) {
            *status = HOLO_INDEX_NO_INDEX;
        }
        return -1;
    }
    if (binding != NULL) {
        *binding = entry->binding;
    }
    if (dir != NULL && dir_len > 0) {
        snprintf(dir, dir_len, "%s", entry->dir);
    }
    if (status != NULL) {
        *status = HOLO_INDEX_OK;
    }
    return 0;
}

/* ---- volume writer -------------------------------------------------------- */
typedef struct EncToken {
    char key[HOLO_INDEX_TOKEN_MAX];
    uint8_t key_len;
    uint32_t groups;
    uint32_t occ;
    uint32_t group_bytes;
    uint32_t offset_bytes;
    uint32_t pos_bytes;
    uint64_t slice_offset;
} EncToken;

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    const char *back = strrchr(path, '\\');
    const char *cut = slash;
    if (back != NULL && (cut == NULL || back > cut)) {
        cut = back;
    }
    return cut == NULL ? path : cut + 1;
}

/* Writes a complete volume from encoded tokens + concatenated posting
 * slices. `tokens` must be sorted by key and slices contiguous in that order.
 * Fills meta (file name = basename of `path`, sha256 of the file bytes). */
static int write_volume(const char *path, uint32_t doc_first, uint32_t doc_count,
                        const EncToken *tokens, size_t token_count,
                        const uint8_t *postings, size_t postings_len,
                        HoloIndexSegmentMeta *meta, char *error,
                        size_t error_len) {
    GBuf dict, dirbuf;
    memset(&dict, 0, sizeof(dict));
    memset(&dirbuf, 0, sizeof(dirbuf));
    memset(meta, 0, sizeof(*meta));
    uint64_t expected_slice = 0, groups_total = 0, occ_total = 0;
    for (size_t i = 0; i < token_count; i++) {
        const EncToken *t = &tokens[i];
        if (i > 0 && hidx_key_cmp((const uint8_t *)tokens[i - 1].key,
                                  tokens[i - 1].key_len, (const uint8_t *)t->key,
                                  t->key_len) >= 0) {
            snprintf(error, error_len, "internal: encoded tokens are not sorted");
            goto fail;
        }
        if (t->slice_offset != expected_slice || t->groups == 0 ||
            t->occ < t->groups) {
            snprintf(error, error_len, "internal: encoded slices are not contiguous");
            goto fail;
        }
        uint64_t total = (uint64_t)t->group_bytes + t->offset_bytes + t->pos_bytes;
        if (t->slice_offset > postings_len || total > postings_len - t->slice_offset) {
            snprintf(error, error_len, "internal: encoded slice is out of bounds");
            goto fail;
        }
        expected_slice += total;
        groups_total += t->groups;
        occ_total += t->occ;
    }
    if (expected_slice != postings_len || occ_total > 0xFFFFFFFFULL) {
        snprintf(error, error_len, "internal: posting totals disagree");
        goto fail;
    }
    for (size_t first = 0; first < token_count; first += HOLO_IDX_DICT_PAGE_ENTRIES) {
        size_t count = token_count - first;
        if (count > HOLO_IDX_DICT_PAGE_ENTRIES) {
            count = HOLO_IDX_DICT_PAGE_ENTRIES;
        }
        size_t page_offset = dict.len;
        GBuf page;
        memset(&page, 0, sizeof(page));
        uint8_t count_bytes[2];
        hidx_put_u16(count_bytes, (uint16_t)count);
        if (gb_put(&page, count_bytes, 2) != 0) {
            gb_free(&page);
            goto oom;
        }
        for (size_t k = 0; k < count; k++) {
            const EncToken *t = &tokens[first + k];
            uint8_t scalar[44];
            if (gb_putc(&page, (char)t->key_len) != 0 ||
                gb_put(&page, t->key, t->key_len) != 0) {
                gb_free(&page);
                goto oom;
            }
            const uint8_t *slice = postings + t->slice_offset;
            uint64_t head_len = (uint64_t)t->group_bytes + t->offset_bytes;
            uint64_t full_len = head_len + t->pos_bytes;
            uint64_t head_hash = holo_index_hash64(slice, (size_t)head_len);
            uint64_t slice_hash = holo_index_hash64(slice, (size_t)full_len);
            hidx_put_u32(scalar, t->groups);
            hidx_put_u32(scalar + 4, t->occ);
            hidx_put_u32(scalar + 8, t->group_bytes);
            hidx_put_u32(scalar + 12, t->offset_bytes);
            hidx_put_u32(scalar + 16, t->pos_bytes);
            hidx_put_u64(scalar + 20, t->slice_offset);
            hidx_put_u64(scalar + 28, head_hash);
            hidx_put_u64(scalar + 36, slice_hash);
            if (gb_put(&page, scalar, 44) != 0) {
                gb_free(&page);
                goto oom;
            }
        }
        uint8_t tail[8];
        hidx_put_u64(tail, holo_index_hash64(page.data, page.len));
        if (gb_put(&page, tail, 8) != 0) {
            gb_free(&page);
            goto oom;
        }
        if (page.len > HIDX_PAGE_MAX ||
            gb_put(&dict, page.data, page.len) != 0) {
            gb_free(&page);
            goto oom;
        }
        uint8_t dhead[15];
        hidx_put_u64(dhead, page_offset);
        hidx_put_u32(dhead + 8, (uint32_t)page.len);
        hidx_put_u16(dhead + 12, (uint16_t)count);
        dhead[14] = tokens[first].key_len;
        if (gb_put(&dirbuf, dhead, 15) != 0 ||
            gb_put(&dirbuf, tokens[first].key, tokens[first].key_len) != 0) {
            gb_free(&page);
            goto oom;
        }
        gb_free(&page);
    }
    uint64_t dict_offset = HOLO_IDX_HEADER_BYTES;
    uint64_t dir_offset = dict_offset + dict.len;
    uint64_t postings_offset = dir_offset + dirbuf.len;
    uint64_t file_bytes = postings_offset + postings_len;
    uint8_t header[HOLO_IDX_HEADER_BYTES];
    memset(header, 0, sizeof(header));
    memcpy(header, HOLO_IDX_MAGIC, 8);
    hidx_put_u32(header + 0x08, HOLO_INDEX_VERSION);
    hidx_put_u32(header + 0x0c, HOLO_IDX_HEADER_BYTES);
    hidx_put_u32(header + 0x10, doc_first);
    hidx_put_u32(header + 0x14, doc_count);
    hidx_put_u32(header + 0x18, (uint32_t)token_count);
    hidx_put_u32(header + 0x1c, 0);
    hidx_put_u64(header + 0x20, file_bytes);
    hidx_put_u64(header + 0x28, dict_offset);
    hidx_put_u64(header + 0x30, dict.len);
    hidx_put_u64(header + 0x38, holo_index_hash64(dict.data, dict.len));
    hidx_put_u64(header + 0x40, dir_offset);
    hidx_put_u64(header + 0x48, dirbuf.len);
    hidx_put_u64(header + 0x50, holo_index_hash64(dirbuf.data, dirbuf.len));
    hidx_put_u64(header + 0x58, postings_offset);
    hidx_put_u64(header + 0x60, postings_len);
    hidx_put_u64(header + 0x68, occ_total);
    hidx_put_u64(header + 0x70, groups_total);
    hidx_put_u64(header + 0x78, holo_index_hash64(header, 0x78));
    FILE *file = holo_fopen(path, "wb");
    if (file == NULL) {
        snprintf(error, error_len, "cannot create volume %s", path);
        goto fail;
    }
    int ok = fwrite(header, 1, sizeof(header), file) == sizeof(header) &&
             (dict.len == 0 || fwrite(dict.data, 1, dict.len, file) == dict.len) &&
             (dirbuf.len == 0 ||
              fwrite(dirbuf.data, 1, dirbuf.len, file) == dirbuf.len) &&
             (postings_len == 0 ||
              fwrite(postings, 1, postings_len, file) == postings_len);
    if (fclose(file) != 0) {
        ok = 0;
    }
    if (!ok) {
        hidx_remove_file(path);
        snprintf(error, error_len, "cannot write volume %s", path);
        goto fail;
    }
    {
        HoloSha256 ctx;
        uint8_t digest[32];
        holo_sha256_init(&ctx);
        holo_sha256_update(&ctx, header, sizeof(header));
        holo_sha256_update(&ctx, dict.data, dict.len);
        holo_sha256_update(&ctx, dirbuf.data, dirbuf.len);
        holo_sha256_update(&ctx, postings, postings_len);
        holo_sha256_final(&ctx, digest);
        holo_sha256_hex_digest(digest, meta->sha256);
    }
    snprintf(meta->file, sizeof(meta->file), "%s", base_name(path));
    meta->bytes = file_bytes;
    meta->postings = occ_total;
    meta->tokens = (unsigned int)token_count;
    meta->doc_first = doc_first;
    meta->doc_count = doc_count;
    gb_free(&dict);
    gb_free(&dirbuf);
    return 0;
oom:
    snprintf(error, error_len, "out of memory");
fail:
    gb_free(&dict);
    gb_free(&dirbuf);
    return -1;
}

/* ---- slice accumulator ---------------------------------------------------- */
typedef struct BRec {
    uint32_t doc;
    uint32_t pos;
    uint32_t off;
} BRec;

typedef struct BToken {
    char key[HOLO_INDEX_TOKEN_MAX];
    uint8_t key_len;
    uint64_t hash;
    BRec *recs;
    uint32_t count;
    uint32_t cap;
} BToken;

typedef struct BSlice {
    BToken *tokens;
    size_t count;
    size_t cap;
    uint32_t *slots; /* index + 1; 0 = empty */
    size_t slot_cap;
    uint32_t doc_first;
    uint32_t next_doc;
} BSlice;

static void bslice_free(BSlice *bs) {
    for (size_t i = 0; i < bs->count; i++) {
        free(bs->tokens[i].recs);
    }
    free(bs->tokens);
    free(bs->slots);
    memset(bs, 0, sizeof(*bs));
}

static int bslice_init(BSlice *bs, uint32_t doc_first) {
    memset(bs, 0, sizeof(*bs));
    bs->slot_cap = 1u << 15;
    bs->slots = (uint32_t *)calloc(bs->slot_cap, sizeof(uint32_t));
    bs->cap = 1024;
    bs->tokens = (BToken *)calloc(bs->cap, sizeof(BToken));
    if (bs->slots == NULL || bs->tokens == NULL) {
        bslice_free(bs);
        return -1;
    }
    bs->doc_first = doc_first;
    bs->next_doc = doc_first;
    return 0;
}

static void bslice_clear(BSlice *bs, uint32_t doc_first) {
    for (size_t i = 0; i < bs->count; i++) {
        free(bs->tokens[i].recs);
    }
    bs->count = 0;
    if (bs->slots != NULL) {
        memset(bs->slots, 0, bs->slot_cap * sizeof(uint32_t));
    }
    bs->doc_first = doc_first;
    bs->next_doc = doc_first;
}

static int bslice_rehash(BSlice *bs, size_t next_cap) {
    uint32_t *slots = (uint32_t *)calloc(next_cap, sizeof(uint32_t));
    if (slots == NULL) {
        return -1;
    }
    size_t mask = next_cap - 1;
    for (size_t i = 0; i < bs->count; i++) {
        size_t at = (size_t)bs->tokens[i].hash & mask;
        while (slots[at] != 0) {
            at = (at + 1) & mask;
        }
        slots[at] = (uint32_t)(i + 1);
    }
    free(bs->slots);
    bs->slots = slots;
    bs->slot_cap = next_cap;
    return 0;
}

static int bslice_token(BSlice *bs, const char *key, size_t key_len,
                        uint64_t hash) {
    if ((bs->count + 1) * 2 >= bs->slot_cap) {
        if (bslice_rehash(bs, bs->slot_cap * 2) != 0) {
            return -1;
        }
    }
    size_t mask = bs->slot_cap - 1;
    size_t at = (size_t)hash & mask;
    while (bs->slots[at] != 0) {
        BToken *token = &bs->tokens[bs->slots[at] - 1];
        if (token->hash == hash && token->key_len == key_len &&
            memcmp(token->key, key, key_len) == 0) {
            return (int)(bs->slots[at] - 1);
        }
        at = (at + 1) & mask;
    }
    if (bs->count == bs->cap) {
        size_t next = bs->cap * 2;
        BToken *grown = (BToken *)realloc(bs->tokens, next * sizeof(BToken));
        if (grown == NULL) {
            return -1;
        }
        bs->tokens = grown;
        bs->cap = next;
    }
    BToken *token = &bs->tokens[bs->count];
    memset(token, 0, sizeof(*token));
    if (key_len > HOLO_INDEX_TOKEN_MAX - 1) {
        key_len = HOLO_INDEX_TOKEN_MAX - 1;
    }
    memcpy(token->key, key, key_len);
    token->key_len = (uint8_t)key_len;
    token->hash = hash;
    bs->slots[at] = (uint32_t)(bs->count + 1);
    return (int)bs->count++;
}

static int bslice_append(BSlice *bs, const char *key, size_t key_len,
                         uint32_t doc, uint32_t pos, uint32_t off) {
    uint64_t hash = holo_index_hash64(key, key_len);
    int index = bslice_token(bs, key, key_len, hash);
    if (index < 0) {
        return -1;
    }
    BToken *token = &bs->tokens[index];
    if (token->count == token->cap) {
        uint32_t next = token->cap == 0 ? 8 : token->cap * 2;
        BRec *grown = (BRec *)realloc(token->recs, next * sizeof(BRec));
        if (grown == NULL) {
            return -1;
        }
        token->recs = grown;
        token->cap = next;
    }
    token->recs[token->count].doc = doc;
    token->recs[token->count].pos = pos;
    token->recs[token->count].off = off;
    token->count++;
    return 0;
}

static int btoken_ptr_cmp(const void *a, const void *b) {
    const BToken *ta = *(const BToken *const *)a;
    const BToken *tb = *(const BToken *const *)b;
    return hidx_key_cmp((const uint8_t *)ta->key, ta->key_len,
                        (const uint8_t *)tb->key, tb->key_len);
}

/* Encodes the accumulated slice to `path` and fills meta. */
static int flush_slice(BSlice *bs, const char *path, HoloIndexSegmentMeta *meta,
                       char *error, size_t error_len) {
    size_t count = bs->count;
    uint32_t doc_count = bs->next_doc - bs->doc_first;
    if (count == 0) {
        return write_volume(path, bs->doc_first, doc_count, NULL, 0, NULL, 0,
                            meta, error, error_len);
    }
    const BToken **order = (const BToken **)malloc(count * sizeof(*order));
    EncToken *enc = (EncToken *)calloc(count, sizeof(EncToken));
    if (order == NULL || enc == NULL) {
        free(order);
        free(enc);
        snprintf(error, error_len, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        order[i] = &bs->tokens[i];
    }
    qsort(order, count, sizeof(*order), btoken_ptr_cmp);
    GBuf postings, gbuf, obuf, pbuf;
    memset(&postings, 0, sizeof(postings));
    memset(&gbuf, 0, sizeof(gbuf));
    memset(&obuf, 0, sizeof(obuf));
    memset(&pbuf, 0, sizeof(pbuf));
    int rc = -1;
    for (size_t i = 0; i < count; i++) {
        const BToken *token = order[i];
        gbuf.len = 0;
        obuf.len = 0;
        pbuf.len = 0;
        uint32_t groups = 0;
        uint32_t at = 0;
        uint32_t prev_doc = bs->doc_first - 1; /* wraps to UINT32_MAX only if
                                                * doc_first == 0; handled below */
        (void)prev_doc;
        while (at < token->count) {
            uint32_t doc = token->recs[at].doc;
            uint32_t freq = 0;
            uint32_t start = at;
            while (at < token->count && token->recs[at].doc == doc) {
                at++;
                freq++;
            }
            uint8_t var[16];
            uint64_t doc_delta;
            if (groups == 0) {
                doc_delta = (uint64_t)doc - (uint64_t)bs->doc_first + 1;
            } else {
                uint32_t pd = token->recs[start - 1].doc;
                doc_delta = (uint64_t)doc - (uint64_t)pd;
            }
            if (doc_delta == 0 || doc_delta > 0xFFFFFFFFULL) {
                snprintf(error, error_len, "internal: bad document delta");
                goto done;
            }
            size_t n = hidx_put_varint(var, doc_delta);
            if (gb_put(&gbuf, var, n) != 0) {
                goto oom;
            }
            n = hidx_put_varint(var, freq);
            if (gb_put(&gbuf, var, n) != 0) {
                goto oom;
            }
            n = hidx_put_varint(var, token->recs[start].off);
            if (gb_put(&obuf, var, n) != 0) {
                goto oom;
            }
            for (uint32_t k = 0; k < freq; k++) {
                uint32_t pos = token->recs[start + k].pos;
                uint64_t delta = k == 0 ? (uint64_t)pos + 1
                                        : (uint64_t)pos - token->recs[start + k - 1].pos;
                if (delta == 0 || delta > 0xFFFFFFFFULL) {
                    snprintf(error, error_len, "internal: bad position delta");
                    goto done;
                }
                n = hidx_put_varint(var, delta);
                if (gb_put(&pbuf, var, n) != 0) {
                    goto oom;
                }
            }
            groups++;
        }
        if (token->key_len >= 1 && token->count > 0 &&
            gbuf.len > 0xFFFFFFFFULL) {
            snprintf(error, error_len, "internal: group stream too large");
            goto done;
        }
        if (gbuf.len + obuf.len + pbuf.len > HIDX_SLICE_MAX ||
            gbuf.len + obuf.len + pbuf.len > 0xFFFFFFFFULL) {
            snprintf(error, error_len, "internal: posting slice too large");
            goto done;
        }
        EncToken *e = &enc[i];
        memcpy(e->key, token->key, token->key_len);
        e->key_len = token->key_len;
        e->groups = groups;
        e->occ = token->count;
        e->group_bytes = (uint32_t)gbuf.len;
        e->offset_bytes = (uint32_t)obuf.len;
        e->pos_bytes = (uint32_t)pbuf.len;
        e->slice_offset = postings.len;
        if (gb_put(&postings, gbuf.data, gbuf.len) != 0 ||
            gb_put(&postings, obuf.data, obuf.len) != 0 ||
            gb_put(&postings, pbuf.data, pbuf.len) != 0) {
            goto oom;
        }
    }
    rc = write_volume(path, bs->doc_first, doc_count, enc, count,
                      postings.data, postings.len, meta, error, error_len);
    goto done;
oom:
    snprintf(error, error_len, "out of memory");
done:
    gb_free(&postings);
    gb_free(&gbuf);
    gb_free(&obuf);
    gb_free(&pbuf);
    free(enc);
    free(order);
    return rc;
}

/* ---- merge ---------------------------------------------------------------- */
typedef struct MergeInput {
    HidxRawSeg raw;
    const char *path;
    size_t cursor;
} MergeInput;

/* Merges `count` input volumes (ordered by document range) into `out_path`. */
static int merge_group_meta(const char *staging_dir,
                            const HoloIndexSegmentMeta *inputs, size_t count,
                            const char *out_path, HoloIndexSegmentMeta *out_meta,
                            char *error, size_t error_len) {
    HidxRawSeg *raws = (HidxRawSeg *)calloc(count, sizeof(HidxRawSeg));
    size_t *cursor = (size_t *)calloc(count, sizeof(size_t));
    EncToken *enc = NULL;
    size_t enc_count = 0, enc_cap = 0;
    uint32_t *docs = NULL, *freqs = NULL;
    size_t docs_cap = 0;
    GBuf postings, gbuf, obuf, pbuf;
    memset(&postings, 0, sizeof(postings));
    memset(&gbuf, 0, sizeof(gbuf));
    memset(&obuf, 0, sizeof(obuf));
    memset(&pbuf, 0, sizeof(pbuf));
    int rc = -1;
    char why[256];
    uint32_t doc_first = 0, doc_count = 0;
    if (raws == NULL || cursor == NULL) {
        snprintf(error, error_len, "out of memory");
        goto done;
    }
    /* Validate document range ordering before reading any postings. */
    for (size_t i = 0; i < count; i++) {
        if (i == 0) {
            doc_first = inputs[i].doc_first;
            doc_count = inputs[i].doc_count;
        } else {
            if (inputs[i].doc_first != (uint32_t)(doc_first + doc_count)) {
                snprintf(error, error_len,
                         "internal: merge inputs do not cover contiguous documents");
                goto done;
            }
            doc_count += inputs[i].doc_count;
        }
        char path[2400];
        if (hidx_path_join(path, sizeof(path), staging_dir, inputs[i].file) != 0) {
            snprintf(error, error_len, "staging path is too long");
            goto done;
        }
        if (hidx_rawseg_open(path, &raws[i], why, sizeof(why)) != 0) {
            snprintf(error, error_len, "cannot read %s for merge: %s",
                     inputs[i].file, why);
            goto done;
        }
        if (raws[i].count != inputs[i].tokens ||
            raws[i].file_bytes != inputs[i].bytes) {
            snprintf(error, error_len,
                     "internal: merge input %s disagrees with its metadata",
                     inputs[i].file);
            goto done;
        }
    }
    for (;;) {
        const HidxDictEntry *first = NULL;
        for (size_t i = 0; i < count; i++) {
            if (cursor[i] >= raws[i].count) {
                continue;
            }
            const HidxDictEntry *e = &raws[i].entries[cursor[i]];
            if (first == NULL ||
                hidx_key_cmp((const uint8_t *)e->key, e->key_len,
                             (const uint8_t *)first->key, first->key_len) < 0) {
                first = e;
            }
        }
        if (first == NULL) {
            break;
        }
        gbuf.len = 0;
        obuf.len = 0;
        pbuf.len = 0;
        uint64_t groups = 0, occ = 0;
        uint64_t prev_doc = 0;
        int have_prev = 0;
        int contributors = 0;
        for (size_t i = 0; i < count; i++) {
            if (cursor[i] >= raws[i].count) {
                continue;
            }
            const HidxDictEntry *e = &raws[i].entries[cursor[i]];
            if (e->key_len != first->key_len ||
                memcmp(e->key, first->key, first->key_len) != 0) {
                continue;
            }
            uint8_t *slice = NULL;
            size_t slice_len = 0;
            if (hidx_rawseg_read_slice(&raws[i], e, &slice, &slice_len, why,
                                       sizeof(why)) != 0) {
                snprintf(error, error_len, "merge input %s slice: %s",
                         inputs[i].file, why);
                goto done;
            }
            (void)slice_len;
            if (e->groups > docs_cap) {
                size_t next = docs_cap == 0 ? 256 : docs_cap;
                while (next < e->groups) {
                    next *= 2;
                }
                uint32_t *grown_docs = (uint32_t *)realloc(docs, next * sizeof(uint32_t));
                uint32_t *grown_freqs = (uint32_t *)realloc(freqs, next * sizeof(uint32_t));
                if (grown_docs == NULL || grown_freqs == NULL) {
                    free(grown_docs);
                    free(grown_freqs);
                    free(slice);
                    snprintf(error, error_len, "out of memory");
                    goto done;
                }
                docs = grown_docs;
                freqs = grown_freqs;
                docs_cap = next;
            }
            uint32_t occ_here = 0;
            if (hidx_decode_groups(slice, e->group_bytes, e->groups,
                              inputs[i].doc_first, inputs[i].doc_count, docs,
                              freqs, &occ_here, why, sizeof(why)) != 0 ||
                occ_here != e->occ) {
                free(slice);
                snprintf(error, error_len, "merge input %s groups are malformed: %s",
                         inputs[i].file, why);
                goto done;
            }
            for (uint32_t g = 0; g < e->groups; g++) {
                uint64_t delta;
                uint8_t var[16];
                if (!have_prev) {
                    delta = (uint64_t)docs[g] - (uint64_t)doc_first + 1;
                    have_prev = 1;
                } else {
                    delta = (uint64_t)docs[g] - prev_doc;
                }
                if (delta == 0 || delta > 0xFFFFFFFFULL) {
                    free(slice);
                    snprintf(error, error_len, "merge: bad document delta");
                    goto done;
                }
                size_t n = hidx_put_varint(var, delta);
                if (gb_put(&gbuf, var, n) != 0) {
                    goto oom;
                }
                n = hidx_put_varint(var, freqs[g]);
                if (gb_put(&gbuf, var, n) != 0) {
                    goto oom;
                }
                prev_doc = docs[g];
            }
            if (gb_put(&obuf, slice + e->group_bytes, e->offset_bytes) != 0 ||
                gb_put(&pbuf, slice + e->group_bytes + e->offset_bytes,
                       e->pos_bytes) != 0) {
                free(slice);
                goto oom;
            }
            free(slice);
            groups += e->groups;
            occ += e->occ;
            cursor[i]++;
            contributors++;
        }
        if (contributors == 0 || gbuf.oom || obuf.oom || pbuf.oom) {
            goto oom;
        }
        if (gbuf.len > 0xFFFFFFFFULL || obuf.len > 0xFFFFFFFFULL ||
            pbuf.len > 0xFFFFFFFFULL || groups > 0xFFFFFFFFULL ||
            occ > 0xFFFFFFFFULL ||
            gbuf.len + obuf.len + pbuf.len > HIDX_SLICE_MAX) {
            snprintf(error, error_len, "merge: posting slice exceeds format limits");
            goto done;
        }
        if (enc_count == enc_cap) {
            size_t next = enc_cap == 0 ? 1024 : enc_cap * 2;
            EncToken *grown = (EncToken *)realloc(enc, next * sizeof(EncToken));
            if (grown == NULL) {
                goto oom;
            }
            enc = grown;
            enc_cap = next;
        }
        EncToken *e = &enc[enc_count];
        memset(e, 0, sizeof(*e));
        memcpy(e->key, first->key, first->key_len);
        e->key_len = first->key_len;
        e->groups = (uint32_t)groups;
        e->occ = (uint32_t)occ;
        e->group_bytes = (uint32_t)gbuf.len;
        e->offset_bytes = (uint32_t)obuf.len;
        e->pos_bytes = (uint32_t)pbuf.len;
        e->slice_offset = postings.len;
        if (gb_put(&postings, gbuf.data, gbuf.len) != 0 ||
            gb_put(&postings, obuf.data, obuf.len) != 0 ||
            gb_put(&postings, pbuf.data, pbuf.len) != 0) {
            goto oom;
        }
        enc_count++;
    }
    rc = write_volume(out_path, doc_first, doc_count, enc, enc_count,
                      postings.data, postings.len, out_meta, error, error_len);
    goto done;
oom:
    snprintf(error, error_len, "out of memory");
done:
    for (size_t i = 0; i < count; i++) {
        hidx_rawseg_close(&raws[i]);
    }
    free(raws);
    free(cursor);
    free(enc);
    free(docs);
    free(freqs);
    gb_free(&postings);
    gb_free(&gbuf);
    gb_free(&obuf);
    gb_free(&pbuf);
    return rc;
}

/* ---- manifest writing ----------------------------------------------------- */
static void fill_identity_arrays(const HoloIndexIdentityInput *base,
                                 const HoloIndexSegmentMeta *metas,
                                 size_t count, char **sha_out,
                                 unsigned long long **bytes_out,
                                 unsigned int **first_out, unsigned int **docs_out,
                                 unsigned long long **post_out,
                                 unsigned int **tok_out) {
    (void)base;
    char *sha = (char *)malloc((count == 0 ? 1 : count) * 65);
    unsigned long long *bytes = (unsigned long long *)malloc((count == 0 ? 1 : count) * sizeof(unsigned long long));
    unsigned int *first = (unsigned int *)malloc((count == 0 ? 1 : count) * sizeof(unsigned int));
    unsigned int *docs = (unsigned int *)malloc((count == 0 ? 1 : count) * sizeof(unsigned int));
    unsigned long long *post = (unsigned long long *)malloc((count == 0 ? 1 : count) * sizeof(unsigned long long));
    unsigned int *tok = (unsigned int *)malloc((count == 0 ? 1 : count) * sizeof(unsigned int));
    for (size_t i = 0; i < count; i++) {
        memcpy(sha + i * 65, metas[i].sha256, 65);
        bytes[i] = metas[i].bytes;
        first[i] = metas[i].doc_first;
        docs[i] = metas[i].doc_count;
        post[i] = metas[i].postings;
        tok[i] = metas[i].tokens;
    }
    *sha_out = sha;
    *bytes_out = bytes;
    *first_out = first;
    *docs_out = docs;
    *post_out = post;
    *tok_out = tok;
}

static void compute_identity(const char *model, int model_version,
                             const char *mapping, const char *field,
                             const char *content_sha256,
                             const HoloIndexSegmentMeta *metas, size_t count,
                             unsigned long long doc_count,
                             unsigned long long postings,
                             unsigned long long tokens, char out[65]) {
    char definition[65];
    holo_index_definition_id(field, HOLO_INDEX_TOKENIZER, HOLO_INDEX_ALGORITHM,
                             definition);
    char *sha = NULL;
    unsigned long long *bytes = NULL, *post = NULL;
    unsigned int *first = NULL, *docs = NULL, *tok = NULL;
    fill_identity_arrays(NULL, metas, count, &sha, &bytes, &first, &docs, &post,
                         &tok);
    HoloIndexIdentityInput input;
    memset(&input, 0, sizeof(input));
    input.format = HOLO_INDEX_FORMAT;
    input.version = HOLO_INDEX_VERSION;
    input.model = model;
    input.model_version = model_version;
    input.mapping = mapping;
    input.field = field;
    input.tokenizer = HOLO_INDEX_TOKENIZER;
    input.algorithm = HOLO_INDEX_ALGORITHM;
    input.definition_id = definition;
    input.content_sha256 = content_sha256;
    input.doc_count = doc_count;
    input.postings = postings;
    input.tokens = tokens;
    input.segment_sha256 = sha;
    input.segment_bytes = bytes;
    input.segment_doc_first = first;
    input.segment_doc_count = docs;
    input.segment_postings = post;
    input.segment_tokens = tok;
    input.segment_count = count;
    holo_index_identity(&input, out);
    free(sha);
    free(bytes);
    free(first);
    free(docs);
    free(post);
    free(tok);
}

static int write_manifest(const char *instance_dir, const char *model,
                          int model_version, const char *mapping,
                          const char *field, const char *content_sha256,
                          unsigned long long doc_count,
                          unsigned long long postings,
                          unsigned long long tokens,
                          const HoloIndexSegmentMeta *metas, size_t count,
                          unsigned long long source_size,
                          unsigned long long source_mtime_ns,
                          const char *source_sample_sha256,
                          const char *created_utc, const char *identity,
                          size_t *manifest_bytes, char *error,
                          size_t error_len) {
    GBuf out;
    memset(&out, 0, sizeof(out));
    char definition[65];
    holo_index_definition_id(field, HOLO_INDEX_TOKENIZER, HOLO_INDEX_ALGORITHM,
                             definition);
    int rc = -1;
    if (gb_puts(&out, "{\"format\":") != 0 ||
        gb_json_string(&out, HOLO_INDEX_FORMAT) != 0 ||
        gb_printf(&out, ",\"version\":%d,\"model\":", HOLO_INDEX_VERSION) != 0 ||
        gb_json_string(&out, model) != 0 ||
        gb_printf(&out, ",\"model_version\":%d,\"mapping\":", model_version) != 0 ||
        gb_json_string(&out, mapping) != 0 || gb_puts(&out, ",\"field\":") != 0 ||
        gb_json_string(&out, field) != 0 ||
        gb_printf(&out, ",\"tokenizer\":%d,\"algorithm\":", HOLO_INDEX_TOKENIZER) != 0 ||
        gb_json_string(&out, HOLO_INDEX_ALGORITHM) != 0 ||
        gb_puts(&out, ",\"definition_id\":") != 0 ||
        gb_json_string(&out, definition) != 0 ||
        gb_puts(&out, ",\"content_sha256\":") != 0 ||
        gb_json_string(&out, content_sha256) != 0 ||
        gb_printf(&out, ",\"doc_count\":%llu,\"postings\":%llu,\"tokens\":%llu,\"source\":{\"size\":%llu,\"mtime_ns\":%llu,\"sample_sha256\":",
                  doc_count, postings, tokens, source_size,
                  source_mtime_ns) != 0 ||
        gb_json_string(&out, source_sample_sha256) != 0 ||
        gb_puts(&out, "},\"segments\":[") != 0) {
        goto done;
    }
    for (size_t i = 0; i < count; i++) {
        if (i > 0 && gb_putc(&out, ',') != 0) {
            goto done;
        }
        if (gb_puts(&out, "{\"file\":") != 0 ||
            gb_json_string(&out, metas[i].file) != 0 ||
            gb_puts(&out, ",\"sha256\":") != 0 ||
            gb_json_string(&out, metas[i].sha256) != 0 ||
            gb_printf(&out, ",\"bytes\":%llu,\"doc_first\":%u,\"doc_count\":%u,"
                            "\"postings\":%llu,\"tokens\":%u}",
                      metas[i].bytes, metas[i].doc_first, metas[i].doc_count,
                      metas[i].postings, metas[i].tokens) != 0) {
            goto done;
        }
    }
    if (gb_puts(&out, "],\"identity_sha256\":") != 0 ||
        gb_json_string(&out, identity) != 0 ||
        gb_puts(&out, ",\"created_utc\":") != 0 ||
        gb_json_string(&out, created_utc) != 0 ||
        gb_puts(&out, ",\"generator\":\"holotheca-index-v1\"}\n") != 0) {
        goto done;
    }
    {
        char path[2300];
        if (hidx_path_join(path, sizeof(path), instance_dir, "manifest.json") != 0 ||
            hidx_write_file(path, out.data, out.len) != 0) {
            snprintf(error, error_len, "cannot write manifest.json");
            goto done;
        }
        if (manifest_bytes != NULL) {
            *manifest_bytes = out.len;
        }
    }
    rc = 0;
done:
    if (out.oom) {
        snprintf(error, error_len, "out of memory");
        rc = -1;
    }
    gb_free(&out);
    return rc;
}

/* ---- build ---------------------------------------------------------------- */
int holo_index_build(const char *store_dir, const HoloIndexBuildOptions *opts_in,
                     HoloIndexBuildStats *stats, char *error, size_t error_len) {
    HoloIndexBuildOptions opts;
    memset(&opts, 0, sizeof(opts));
    if (opts_in != NULL) {
        opts = *opts_in;
    }
    if (opts.field == NULL || opts.field[0] == '\0') {
        opts.field = "text";
    }
    if (opts.model == NULL || opts.model[0] == '\0') {
        opts.model = HOLO_INDEX_MODEL;
    }
    if (opts.model_version == 0) {
        opts.model_version = HOLO_INDEX_MODEL_VERSION;
    }
    if (opts.mapping == NULL || opts.mapping[0] == '\0') {
        opts.mapping = HOLO_INDEX_MAPPING;
    }
    if (opts.name == NULL || opts.name[0] == '\0') {
        opts.name = "default";
    }
    if (opts.slice_postings == 0) {
        unsigned long long env = 0;
        int rc = env_uint("HOLO_INDEX_SLICE_POSTINGS", &env);
        opts.slice_postings = rc == 1 && env > 0 ? env : HOLO_IDX_DEFAULT_SLICE_POSTINGS;
    }
    if (opts.fanin == 0) {
        unsigned long long env = 0;
        int rc = env_uint("HOLO_INDEX_FANIN", &env);
        opts.fanin = rc == 1 && env >= 2 && env <= HIDX_MERGE_FANIN_MAX
                         ? (unsigned int)env
                         : HOLO_IDX_DEFAULT_FANIN;
    }
    if (opts.fanin < 2 || opts.fanin > HIDX_MERGE_FANIN_MAX) {
        snprintf(error, error_len, "fanin must be in [2,%u]",
                 (unsigned)HIDX_MERGE_FANIN_MAX);
        return -1;
    }
    if (opts.target_segments == 0) {
        unsigned long long env = 0;
        int rc = env_uint("HOLO_INDEX_TARGET_SEGMENTS", &env);
        opts.target_segments = rc == 1 && env >= 1 && env <= HOLO_INDEX_MAX_SEGMENTS
                                   ? (unsigned int)env
                                   : HOLO_IDX_DEFAULT_TARGET_SEGMENTS;
    }
    if (opts.target_segments < 1 || opts.target_segments > HOLO_INDEX_MAX_SEGMENTS) {
        snprintf(error, error_len, "target segments must be in [1,%u]",
                 (unsigned)HOLO_INDEX_MAX_SEGMENTS);
        return -1;
    }
    if (store_dir == NULL) {
        snprintf(error, error_len, "invalid store path");
        return -1;
    }
    if (!mount_name_ok(opts.name) || strlen(opts.field) > 255 ||
        strlen(opts.model) > 63 || strlen(opts.mapping) > 63) {
        snprintf(error, error_len, "build options have invalid field/model/mapping/name");
        return -1;
    }
    if (opts.model_version < 0) {
        snprintf(error, error_len, "model_version must be non-negative");
        return -1;
    }
    if (stats != NULL) {
        memset(stats, 0, sizeof(*stats));
    }
    {
        char nodes_path[2400];
        if (hidx_path_join(nodes_path, sizeof(nodes_path), store_dir, "nodes.jsonl") != 0 ||
            !hidx_is_file(nodes_path)) {
            snprintf(error, error_len, "store nodes.jsonl is missing: %s", store_dir);
            return -1;
        }
    }
    enum { FAIL_NONE = 0, FAIL_SPACE, FAIL_CANCEL, FAIL_SWAP, FAIL_VERIFY } fail_mode = FAIL_NONE;
    {
        const char *fail_env = getenv("HOLO_INDEX_FAIL");
        if (fail_env != NULL && fail_env[0] != '\0') {
            if (strcmp(fail_env, "space") == 0) {
                fail_mode = FAIL_SPACE;
            } else if (strcmp(fail_env, "cancel") == 0) {
                fail_mode = FAIL_CANCEL;
            } else if (strcmp(fail_env, "swap") == 0) {
                fail_mode = FAIL_SWAP;
            } else if (strcmp(fail_env, "verify") == 0) {
                fail_mode = FAIL_VERIFY;
            } else {
                snprintf(error, error_len, "unknown HOLO_INDEX_FAIL value '%s'", fail_env);
                return -1;
            }
        }
    }
    double t_start = hidx_monotonic_seconds();
    double merge_seconds = 0.0;
    unsigned int merge_passes = 0;
    char root[2100];
    if (hidx_path_join(root, sizeof(root), store_dir, HOLO_INDEX_MOUNTS_DIR) != 0 ||
        hidx_make_dir_tree(root) != 0) {
        snprintf(error, error_len, "cannot create %s", HOLO_INDEX_MOUNTS_DIR);
        return -1;
    }
    Registry reg;
    int reg_exists = 0;
    char reason[HIDX_REASON_LEN];
    HoloIndexStatus status = HOLO_INDEX_OK;
    if (reg_load(store_dir, &reg, &reg_exists, reason, sizeof(reason), &status) != 0) {
        snprintf(error, error_len, "refusing to build over a broken registry: %s", reason);
        return -1;
    }
    unsigned long long gen = reg.next_gen == 0 ? 1 : reg.next_gen;
    char gen_name[32];
    for (;;) {
        snprintf(gen_name, sizeof(gen_name), "g-%04llu", gen);
        char probe[2400];
        if (hidx_path_join(probe, sizeof(probe), root, gen_name) != 0) {
            snprintf(error, error_len, "index path is too long");
            return -1;
        }
        if (!hidx_is_dir(probe) && !hidx_is_file(probe)) {
            break;
        }
        gen++;
        if (gen > 999999999ULL) {
            snprintf(error, error_len, "generation counter exhausted");
            return -1;
        }
    }
    char staging[2400];
    snprintf(staging, sizeof(staging), "%s/%s.staging-%d", root, gen_name,
             current_pid());
    if (hidx_is_dir(staging)) {
        hidx_remove_tree(staging);
    }
    if (hidx_make_dir(staging) != 0) {
        snprintf(error, error_len, "cannot create staging directory");
        return -1;
    }
    HoloStore *store = NULL;
    BSlice bs;
    memset(&bs, 0, sizeof(bs));
    HoloIndexSegmentMeta *raw_metas = NULL;
    HoloIndexBinding vbinding;
    memset(&vbinding, 0, sizeof(vbinding));
    size_t raw_count = 0, raw_cap = 0;
    HoloIndexSegmentMeta *metas = NULL;
    size_t meta_count = 0;
    unsigned long long stage_bytes = 0, temp_peak = 0;
    char content_sha[65] = {0};
    unsigned long long source_size = 0, source_mtime = 0;
    char sample_sha[65] = {0};
    int rc = -1;
    int staging_present = 1;
    int published_gen = 0;
    char gen_dir[2400];
    snprintf(gen_dir, sizeof(gen_dir), "%s/%s", root, gen_name);
    unsigned long long raw_written = 0;
    int fail_triggered = 0;

    store = holo_store_open(store_dir, error, error_len);
    if (store == NULL) {
        goto cleanup;
    }
    if (holo_store_content_digest(store, content_sha) != 0) {
        snprintf(error, error_len, "cannot compute the nodes.jsonl digest");
        goto cleanup;
    }
    {
        char nodes_path[2400];
        if (hidx_path_join(nodes_path, sizeof(nodes_path), store_dir, "nodes.jsonl") != 0 ||
            hidx_file_stat(nodes_path, &source_size, &source_mtime) != 0 ||
            hidx_source_fingerprint(nodes_path, source_size, sample_sha) != 0) {
            snprintf(error, error_len, "cannot fingerprint nodes.jsonl");
            goto cleanup;
        }
    }
    if (bslice_init(&bs, 0) != 0) {
        snprintf(error, error_len, "out of memory");
        goto cleanup;
    }
    size_t node_count = holo_store_node_count(store);
    if (node_count > 0xFFFFFFFFULL) {
        snprintf(error, error_len, "node count exceeds u32 document range");
        goto cleanup;
    }
    for (size_t i = 0; i < node_count; i++) {
        const char *text = holo_store_prop_string(store, i, opts.field);
        if (text != NULL && text[0] != '\0') {
            HoloIndexTokenList tokens;
            memset(&tokens, 0, sizeof(tokens));
            if (holo_index_tokenize_all(text, &tokens) != 0) {
                holo_index_token_list_free(&tokens);
                snprintf(error, error_len, "out of memory tokenizing document %lu",
                         (unsigned long)i);
                goto cleanup;
            }
            for (size_t k = 0; k < tokens.count; k++) {
                if (bslice_append(&bs, tokens.tokens[k], strlen(tokens.tokens[k]),
                                  (uint32_t)i, (uint32_t)k,
                                  (uint32_t)tokens.offsets[k]) != 0) {
                    holo_index_token_list_free(&tokens);
                    snprintf(error, error_len, "out of memory accumulating postings");
                    goto cleanup;
                }
            }
            holo_index_token_list_free(&tokens);
        }
        bs.next_doc = (uint32_t)i + 1;
        if ((unsigned long long)(bs.next_doc - bs.doc_first) > 0 &&
            bs.next_doc == (uint32_t)i + 1) {
            /* postings count is derived below from token recs: cheap enough to
             * track via sum of counts only when needed. */
        }
        if (i + 1 < node_count) {
            unsigned long long slice_postings = 0;
            for (size_t t = 0; t < bs.count; t++) {
                slice_postings += bs.tokens[t].count;
            }
            if (slice_postings >= opts.slice_postings) {
                if (fail_mode == FAIL_SPACE && raw_written >= 1) {
                    snprintf(error, error_len,
                             "simulated out of space while writing raw slice %llu "
                             "(HOLO_INDEX_FAIL=space)", raw_written);
                    fail_triggered = 1;
                    status = HOLO_INDEX_SPACE;
                    goto cleanup;
                }
                if (raw_count == raw_cap) {
                    size_t next = raw_cap == 0 ? 8 : raw_cap * 2;
                    HoloIndexSegmentMeta *grown = (HoloIndexSegmentMeta *)realloc(
                        raw_metas, next * sizeof(HoloIndexSegmentMeta));
                    if (grown == NULL) {
                        snprintf(error, error_len, "out of memory");
                        goto cleanup;
                    }
                    raw_metas = grown;
                    raw_cap = next;
                }
                char raw_name[64], raw_path[2400];
                snprintf(raw_name, sizeof(raw_name), "raw-%04llu.hidx", raw_written);
                if (hidx_path_join(raw_path, sizeof(raw_path), staging, raw_name) != 0) {
                    snprintf(error, error_len, "staging path is too long");
                    goto cleanup;
                }
                if (flush_slice(&bs, raw_path, &raw_metas[raw_count], error,
                                error_len) != 0) {
                    goto cleanup;
                }
                raw_count++;
                raw_written++;
                stage_bytes += raw_metas[raw_count - 1].bytes;
                if (stage_bytes > temp_peak) {
                    temp_peak = stage_bytes;
                }
                if (fail_mode == FAIL_CANCEL) {
                    snprintf(error, error_len,
                             "simulated cancellation after raw slice %llu "
                             "(HOLO_INDEX_FAIL=cancel)", raw_written);
                    fail_triggered = 1;
                    status = HOLO_INDEX_CANCELLED;
                    goto cleanup;
                }
                bslice_clear(&bs, (uint32_t)i + 1);
            }
        }
    }
    if (node_count > 0) {
        if (fail_mode == FAIL_SPACE && raw_written >= 1) {
            snprintf(error, error_len,
                     "simulated out of space before the final slice "
                     "(HOLO_INDEX_FAIL=space)");
            fail_triggered = 1;
            status = HOLO_INDEX_SPACE;
            goto cleanup;
        }
        if (raw_count == raw_cap) {
            size_t next = raw_cap == 0 ? 8 : raw_cap * 2;
            HoloIndexSegmentMeta *grown = (HoloIndexSegmentMeta *)realloc(
                raw_metas, next * sizeof(HoloIndexSegmentMeta));
            if (grown == NULL) {
                snprintf(error, error_len, "out of memory");
                goto cleanup;
            }
            raw_metas = grown;
            raw_cap = next;
        }
        char raw_name[64], raw_path[2400];
        snprintf(raw_name, sizeof(raw_name), "raw-%04llu.hidx", raw_written);
        if (hidx_path_join(raw_path, sizeof(raw_path), staging, raw_name) != 0) {
            snprintf(error, error_len, "staging path is too long");
            goto cleanup;
        }
        if (flush_slice(&bs, raw_path, &raw_metas[raw_count], error, error_len) != 0) {
            goto cleanup;
        }
        raw_count++;
        raw_written++;
        stage_bytes += raw_metas[raw_count - 1].bytes;
        if (stage_bytes > temp_peak) {
            temp_peak = stage_bytes;
        }
        if (fail_mode == FAIL_CANCEL) {
            snprintf(error, error_len,
                     "simulated cancellation after raw slice %llu "
                     "(HOLO_INDEX_FAIL=cancel)", raw_written);
            fail_triggered = 1;
            status = HOLO_INDEX_CANCELLED;
            goto cleanup;
        }
    }
    if (fail_mode == FAIL_SPACE) {
        snprintf(error, error_len,
                 "simulated out of space before publishing (HOLO_INDEX_FAIL=space)");
        fail_triggered = 1;
        status = HOLO_INDEX_SPACE;
        goto cleanup;
    }
    if (fail_mode == FAIL_CANCEL) {
        snprintf(error, error_len,
                 "simulated cancellation before publishing (HOLO_INDEX_FAIL=cancel)");
        fail_triggered = 1;
        status = HOLO_INDEX_CANCELLED;
        goto cleanup;
    }
    /* ---- merge passes -------------------------------------------------- */
    metas = raw_metas;
    raw_metas = NULL;
    meta_count = raw_count;
    raw_count = 0;
    {
        unsigned int pass = 0;
        while (meta_count > opts.target_segments) {
            double mt = hidx_monotonic_seconds();
            size_t out_cap = (meta_count + opts.fanin - 1) / opts.fanin;
            HoloIndexSegmentMeta *outputs = (HoloIndexSegmentMeta *)calloc(
                out_cap == 0 ? 1 : out_cap, sizeof(HoloIndexSegmentMeta));
            if (outputs == NULL) {
                snprintf(error, error_len, "out of memory");
                goto cleanup;
            }
            size_t out_count = 0;
            for (size_t first = 0; first < meta_count; first += opts.fanin) {
                size_t group = meta_count - first;
                if (group > opts.fanin) {
                    group = opts.fanin;
                }
                char out_name[64], out_path[2400];
                snprintf(out_name, sizeof(out_name), "mrg%02u-%04lu.hidx", pass,
                         (unsigned long)out_count);
                if (hidx_path_join(out_path, sizeof(out_path), staging, out_name) != 0) {
                    free(outputs);
                    snprintf(error, error_len, "staging path is too long");
                    goto cleanup;
                }
                if (merge_group_meta(staging, metas + first, group, out_path,
                                     &outputs[out_count], error, error_len) != 0) {
                    free(outputs);
                    goto cleanup;
                }
                stage_bytes += outputs[out_count].bytes;
                if (stage_bytes > temp_peak) {
                    temp_peak = stage_bytes;
                }
                out_count++;
                for (size_t g = 0; g < group; g++) {
                    char in_path[2400];
                    if (hidx_path_join(in_path, sizeof(in_path), staging,
                                       metas[first + g].file) == 0 &&
                        hidx_remove_file(in_path) == 0) {
                        stage_bytes -= metas[first + g].bytes;
                    }
                }
            }
            free(metas);
            metas = outputs;
            meta_count = out_count;
            pass++;
            merge_passes++;
            merge_seconds += hidx_monotonic_seconds() - mt;
            if (pass > 64) {
                snprintf(error, error_len, "merge did not converge");
                goto cleanup;
            }
        }
    }
    /* ---- final volume names -------------------------------------------- */
    for (size_t i = 0; i < meta_count; i++) {
        char final_name[64], src[2400], dst[2400];
        snprintf(final_name, sizeof(final_name), "vol-%04lu.hidx", (unsigned long)i);
        if (hidx_path_join(src, sizeof(src), staging, metas[i].file) != 0 ||
            hidx_path_join(dst, sizeof(dst), staging, final_name) != 0) {
            snprintf(error, error_len, "staging path is too long");
            goto cleanup;
        }
        if (strcmp(src, dst) != 0) {
            char move_err[256];
            if (holo_file_replace_atomic(src, dst, move_err, sizeof(move_err)) != 0) {
                snprintf(error, error_len, "cannot rename %s to %s: %s",
                         metas[i].file, final_name, move_err);
                goto cleanup;
            }
        }
        snprintf(metas[i].file, sizeof(metas[i].file), "%s", final_name);
    }
    {
        unsigned long long doc_count = node_count;
        unsigned long long postings_total = 0, tokens_total = 0;
        for (size_t i = 0; i < meta_count; i++) {
            postings_total += metas[i].postings;
            tokens_total += metas[i].tokens;
        }
        char created[32] = "2026-01-01T00:00:00Z";
        (void)hidx_now_utc(created);
        char identity[65];
        compute_identity(opts.model, opts.model_version, opts.mapping, opts.field,
                         content_sha, metas, meta_count, doc_count,
                         postings_total, tokens_total, identity);
        size_t manifest_bytes = 0;
        if (write_manifest(staging, opts.model, opts.model_version, opts.mapping,
                           opts.field, content_sha, doc_count, postings_total,
                           tokens_total, metas, meta_count, source_size,
                           source_mtime, sample_sha, created, identity,
                           &manifest_bytes, error, error_len) != 0) {
            goto cleanup;
        }
        stage_bytes += manifest_bytes;
        if (stage_bytes > temp_peak) {
            temp_peak = stage_bytes;
        }
        /* Verify the staged generation before publishing. */
        if (fail_mode == FAIL_VERIFY && meta_count > 0) {
            /* Test hook: corrupt the just-written staging volume so the
             * pre-publish verification must reject it and nothing is
             * published. Old generations and the registry stay untouched. */
            char tamper[2400];
            if (hidx_path_join(tamper, sizeof(tamper), staging, metas[0].file) != 0 ||
                !hidx_is_file(tamper)) {
                snprintf(error, error_len, "cannot apply verify-failure hook");
                goto cleanup;
            }
            FILE *tf = holo_fopen(tamper, "r+b");
            if (tf == NULL) {
                snprintf(error, error_len, "cannot apply verify-failure hook");
                goto cleanup;
            }
            int byte = fgetc(tf);
            if (byte == EOF || fseek(tf, 0, SEEK_SET) != 0) {
                fclose(tf);
                snprintf(error, error_len, "cannot apply verify-failure hook");
                goto cleanup;
            }
            fputc(byte ^ 0x01, tf);
            fclose(tf);
        }
        {
            HoloIndexInfo vinfo;
            HoloIndexStatus vst = HOLO_INDEX_OK;
            char vmsg[HIDX_REASON_LEN];
            memset(&vinfo, 0, sizeof(vinfo));
            if (hidx_validate_instance(store_dir, staging, opts.deep_verify, 1,
                                       &vbinding, &vinfo, &vst, vmsg,
                                       sizeof(vmsg)) != 0) {
                hidx_info_reset(&vinfo);
                snprintf(error, error_len,
                         "staged generation failed verification (%s): %s",
                         holo_index_status_name(vst), vmsg);
                status = vst;
                goto cleanup;
            }
            hidx_info_reset(&vinfo);
        }
        /* ---- publish ---------------------------------------------------- */
        if (fail_mode == FAIL_SWAP) {
            snprintf(error, error_len,
                     "simulated failure while publishing mounts.json "
                     "(HOLO_INDEX_FAIL=swap)");
            fail_triggered = 1;
            status = HOLO_INDEX_IO;
            goto cleanup;
        }
        if (hidx_is_dir(gen_dir) || hidx_is_file(gen_dir)) {
            snprintf(error, error_len, "generation directory %s already exists", gen_name);
            goto cleanup;
        }
        if (hidx_rename_dir(staging, gen_dir) != 0) {
            snprintf(error, error_len, "cannot publish generation directory %s", gen_name);
            goto cleanup;
        }
        staging_present = 0;
        published_gen = 1;
        {
            MountEntry *existing = reg_find(&reg, opts.name);
            MountEntry entry;
            memset(&entry, 0, sizeof(entry));
            snprintf(entry.binding.name, sizeof(entry.binding.name), "%s", opts.name);
            snprintf(entry.binding.field, sizeof(entry.binding.field), "%s", opts.field);
            snprintf(entry.binding.model, sizeof(entry.binding.model), "%s", opts.model);
            entry.binding.model_version = opts.model_version;
            snprintf(entry.binding.mapping, sizeof(entry.binding.mapping), "%s", opts.mapping);
            snprintf(entry.binding.format, sizeof(entry.binding.format), "%s", HOLO_INDEX_FORMAT);
            entry.binding.version = HOLO_INDEX_VERSION;
            entry.binding.tokenizer = HOLO_INDEX_TOKENIZER;
            snprintf(entry.binding.algorithm, sizeof(entry.binding.algorithm), "%s", HOLO_INDEX_ALGORITHM);
            snprintf(entry.binding.definition_id, sizeof(entry.binding.definition_id), "%s",
                     vbinding.definition_id);
            snprintf(entry.binding.identity_sha256, sizeof(entry.binding.identity_sha256), "%s",
                     vbinding.identity_sha256);
            snprintf(entry.dir, sizeof(entry.dir), "%s", gen_name);
            snprintf(entry.created_utc, sizeof(entry.created_utc), "%s", created);
            if (existing != NULL) {
                snprintf(entry.previous, sizeof(entry.previous), "%s", existing->dir);
                *existing = entry;
            } else {
                if (reg.count >= HOLO_INDEX_MAX_MOUNTS) {
                    snprintf(error, error_len, "too many mounts");
                    goto cleanup;
                }
                entry.previous[0] = '\0';
                reg.mounts[reg.count++] = entry;
            }
            if (opts.activate || reg.active[0] == '\0') {
                snprintf(reg.active, sizeof(reg.active), "%s", opts.name);
            }
            reg.next_gen = gen + 1;
            if (reg_write(store_dir, &reg, reason, sizeof(reason)) != 0) {
                snprintf(error, error_len, "cannot publish mounts.json: %s", reason);
                status = HOLO_INDEX_IO;
                goto cleanup;
            }
        }
        if (stats != NULL) {
            memset(stats, 0, sizeof(*stats));
            stats->doc_count = doc_count;
            stats->postings = postings_total;
            stats->tokens = tokens_total;
            stats->index_bytes = stage_bytes;
            stats->temp_peak_bytes = temp_peak;
            stats->raw_slices = raw_written;
            stats->merge_passes = merge_passes;
            stats->final_segments = (unsigned int)meta_count;
            stats->elapsed_seconds = hidx_monotonic_seconds() - t_start;
            stats->merge_seconds = merge_seconds;
            snprintf(stats->generation, sizeof(stats->generation), "%s", gen_name);
            snprintf(stats->identity_sha256, sizeof(stats->identity_sha256), "%s",
                     identity);
        }
        rc = 0;
    }
    goto cleanup;

cleanup:
    if (store != NULL) {
        holo_store_free(store);
    }
    bslice_free(&bs);
    if (staging_present && hidx_is_dir(staging)) {
        hidx_remove_tree(staging);
    }
    if (rc != 0) {
        if (published_gen && hidx_is_dir(gen_dir)) {
            /* The registry was not switched (write failed or hook): the new
             * generation is unreferenced, remove only the tree we created. */
            hidx_remove_tree(gen_dir);
        }
        if (!fail_triggered && error != NULL && error[0] == '\0') {
            snprintf(error, error_len, "index build failed");
        }
    }
    free(raw_metas);
    free(metas);
    if (stats != NULL && rc != 0) {
        /* Report how much scratch this failed attempt used so E04/E07 can
         * record the temporary-disk peak even when nothing was published. */
        memset(stats, 0, sizeof(*stats));
        stats->temp_peak_bytes = temp_peak;
        stats->raw_slices = raw_written;
        stats->merge_passes = merge_passes;
        stats->final_segments = (unsigned int)meta_count;
        stats->elapsed_seconds = hidx_monotonic_seconds() - t_start;
        stats->merge_seconds = merge_seconds;
    }
    return rc;
}

/* ---- mount / unmount / activate / rollback -------------------------------- */
static void expected_binding(const HoloIndexBinding *expect,
                             HoloIndexBinding *want) {
    memset(want, 0, sizeof(*want));
    want->model_version = HOLO_INDEX_MODEL_VERSION;
    want->version = HOLO_INDEX_VERSION;
    want->tokenizer = HOLO_INDEX_TOKENIZER;
    snprintf(want->field, sizeof(want->field), "text");
    snprintf(want->model, sizeof(want->model), "%s", HOLO_INDEX_MODEL);
    snprintf(want->mapping, sizeof(want->mapping), "%s", HOLO_INDEX_MAPPING);
    snprintf(want->format, sizeof(want->format), "%s", HOLO_INDEX_FORMAT);
    snprintf(want->algorithm, sizeof(want->algorithm), "%s", HOLO_INDEX_ALGORITHM);
    if (expect != NULL) {
        if (expect->field[0] != '\0') {
            snprintf(want->field, sizeof(want->field), "%s", expect->field);
        }
        if (expect->model[0] != '\0') {
            snprintf(want->model, sizeof(want->model), "%s", expect->model);
        }
        if (expect->model_version != 0) {
            want->model_version = expect->model_version;
        }
        if (expect->mapping[0] != '\0') {
            snprintf(want->mapping, sizeof(want->mapping), "%s", expect->mapping);
        }
        if (expect->format[0] != '\0') {
            snprintf(want->format, sizeof(want->format), "%s", expect->format);
        }
        if (expect->version != 0) {
            want->version = expect->version;
        }
        if (expect->tokenizer != 0) {
            want->tokenizer = expect->tokenizer;
        }
        if (expect->algorithm[0] != '\0') {
            snprintf(want->algorithm, sizeof(want->algorithm), "%s", expect->algorithm);
        }
    }
}

static int compare_binding(const HoloIndexBinding *got,
                           const HoloIndexBinding *want, char *error,
                           size_t error_len) {
    if (strcmp(got->field, want->field) != 0) {
        snprintf(error, error_len,
                 "field mismatch: index is bound to field '%s' but '%s' was expected",
                 got->field, want->field);
        return -1;
    }
    if (strcmp(got->model, want->model) != 0) {
        snprintf(error, error_len,
                 "model mismatch: index says '%s' (v%d) but '%s' (v%d) was expected",
                 got->model, got->model_version, want->model, want->model_version);
        return -1;
    }
    if (got->model_version != want->model_version) {
        snprintf(error, error_len,
                 "model version mismatch: index says '%s' v%d but v%d was expected",
                 got->model, got->model_version, want->model_version);
        return -1;
    }
    if (strcmp(got->mapping, want->mapping) != 0) {
        snprintf(error, error_len,
                 "mapping mismatch: index maps '%s' but '%s' was expected",
                 got->mapping, want->mapping);
        return -1;
    }
    if (strcmp(got->format, want->format) != 0 || got->version != want->version) {
        snprintf(error, error_len,
                 "format/version mismatch: index is %s v%d but %s v%d was expected",
                 got->format, got->version, want->format, want->version);
        return -1;
    }
    if (got->tokenizer != want->tokenizer || strcmp(got->algorithm, want->algorithm) != 0) {
        snprintf(error, error_len,
                 "tokenizer/algorithm mismatch: index is tokenizer %d/%s but %d/%s was expected",
                 got->tokenizer, got->algorithm, want->tokenizer, want->algorithm);
        return -1;
    }
    return 0;
}

static int copy_file(const char *src, const char *dst, char *error,
                     size_t error_len) {
    FILE *in = holo_fopen(src, "rb");
    if (in == NULL) {
        snprintf(error, error_len, "cannot open %s for copying", src);
        return -1;
    }
    FILE *out = holo_fopen(dst, "wb");
    if (out == NULL) {
        fclose(in);
        snprintf(error, error_len, "cannot create %s", dst);
        return -1;
    }
    uint8_t buffer[1 << 20];
    int ok = 1;
    for (;;) {
        size_t got = fread(buffer, 1, sizeof(buffer), in);
        if (got > 0 && fwrite(buffer, 1, got, out) != got) {
            ok = 0;
            break;
        }
        if (got < sizeof(buffer)) {
            if (ferror(in)) {
                ok = 0;
            }
            break;
        }
    }
    if (fclose(in) != 0) {
        ok = 0;
    }
    if (fclose(out) != 0) {
        ok = 0;
    }
    if (!ok) {
        hidx_remove_file(dst);
        snprintf(error, error_len, "copying %s to %s failed", src, dst);
        return -1;
    }
    return 0;
}

int holo_index_mount(const char *store_dir, const char *from_dir,
                     const HoloIndexBinding *expect, const char *name,
                     int activate, HoloIndexBinding *mounted, char *error,
                     size_t error_len) {
    char msg[HIDX_REASON_LEN];
    if (store_dir == NULL || from_dir == NULL) {
        snprintf(error, error_len, "invalid mount arguments");
        return -1;
    }
    if (name == NULL || name[0] == '\0') {
        name = "default";
    }
    if (!mount_name_ok(name)) {
        snprintf(error, error_len, "invalid mount name '%s'", name);
        return -1;
    }
    if (!hidx_is_dir(from_dir)) {
        snprintf(error, error_len, "index directory %s does not exist", from_dir);
        return -1;
    }
    {
        char nodes[2400];
        if (hidx_path_join(nodes, sizeof(nodes), store_dir, "nodes.jsonl") != 0 ||
            !hidx_is_file(nodes)) {
            snprintf(error, error_len, "target store has no nodes.jsonl: %s", store_dir);
            return -1;
        }
    }
    Registry reg;
    int reg_exists = 0;
    HoloIndexStatus status = HOLO_INDEX_OK;
    if (reg_load(store_dir, &reg, &reg_exists, msg, sizeof(msg), &status) != 0) {
        snprintf(error, error_len, "refusing to mount over a broken registry: %s", msg);
        return -1;
    }
    {
        char root[2100], root_abs[4096], from_abs[4096];
        if (hidx_path_join(root, sizeof(root), store_dir, HOLO_INDEX_MOUNTS_DIR) != 0 ||
            hidx_make_dir_tree(root) != 0 ||
            hidx_abs_path(root, root_abs, sizeof(root_abs)) != 0 ||
            hidx_abs_path(from_dir, from_abs, sizeof(from_abs)) != 0) {
            snprintf(error, error_len, "cannot resolve index paths");
            return -1;
        }
        /* Validate the incoming instance against the target store source. */
        HoloIndexBinding vb;
        HoloIndexInfo vinfo;
        memset(&vinfo, 0, sizeof(vinfo));
        if (hidx_validate_instance(store_dir, from_dir, 0, 1, &vb, &vinfo,
                                   &status, msg, sizeof(msg)) != 0) {
            hidx_info_reset(&vinfo);
            snprintf(error, error_len, "incoming index rejected (%s): %s",
                     holo_index_status_name(status), msg);
            return -1;
        }
        HoloIndexBinding want;
        expected_binding(expect, &want);
        if (compare_binding(&vb, &want, error, error_len) != 0) {
            hidx_info_reset(&vinfo);
            return -1;
        }
        /* Is from_dir already an instance dir under this store's index root? */
        char target_dir[32];
        target_dir[0] = '\0';
        int adopt = 0;
        size_t root_len = strlen(root_abs);
        if (strncmp(from_abs, root_abs, root_len) == 0 &&
            (from_abs[root_len] == '/' || from_abs[root_len] == '\\')) {
            const char *rest = from_abs + root_len + 1;
            if (gen_name_ok(rest) && strchr(rest, '/') == NULL &&
                strchr(rest, '\\') == NULL) {
                snprintf(target_dir, sizeof(target_dir), "%s", rest);
                adopt = 1;
            }
        }
        int copied_gen = 0;
        if (!adopt) {
            unsigned long long gen = reg.next_gen == 0 ? 1 : reg.next_gen;
            char gen_name[32];
            for (;;) {
                snprintf(gen_name, sizeof(gen_name), "g-%04llu", gen);
                char probe[2400];
                if (hidx_path_join(probe, sizeof(probe), root, gen_name) != 0) {
                    hidx_info_reset(&vinfo);
                    snprintf(error, error_len, "index path is too long");
                    return -1;
                }
                if (!hidx_is_dir(probe) && !hidx_is_file(probe)) {
                    break;
                }
                gen++;
            }
            char staging[2400], final_dir[2400], src[2500], dst[2500];
            snprintf(staging, sizeof(staging), "%s/%s.staging-%d", root, gen_name,
                     current_pid());
            snprintf(final_dir, sizeof(final_dir), "%s/%s", root, gen_name);
            if (hidx_is_dir(staging)) {
                hidx_remove_tree(staging);
            }
            if (hidx_make_dir(staging) != 0) {
                hidx_info_reset(&vinfo);
                snprintf(error, error_len, "cannot create mount staging directory");
                return -1;
            }
            int ok = 1;
            if (hidx_path_join(src, sizeof(src), from_dir, "manifest.json") != 0 ||
                hidx_path_join(dst, sizeof(dst), staging, "manifest.json") != 0 ||
                copy_file(src, dst, error, error_len) != 0) {
                ok = 0;
            }
            for (size_t i = 0; i < vinfo.segment_count && ok; i++) {
                if (hidx_path_join(src, sizeof(src), from_dir,
                                   vinfo.segments[i].file) != 0 ||
                    hidx_path_join(dst, sizeof(dst), staging,
                                   vinfo.segments[i].file) != 0 ||
                    copy_file(src, dst, error, error_len) != 0) {
                    ok = 0;
                }
            }
            if (ok && (hidx_is_dir(final_dir) || hidx_is_file(final_dir) ||
                       hidx_rename_dir(staging, final_dir) != 0)) {
                snprintf(error, error_len, "cannot place copied generation %s", gen_name);
                ok = 0;
            }
            if (!ok) {
                if (hidx_is_dir(staging)) {
                    hidx_remove_tree(staging);
                }
                if (hidx_is_dir(final_dir)) {
                    /* Only remove the generation this call just created. */
                    hidx_remove_tree(final_dir);
                }
                hidx_info_reset(&vinfo);
                return -1;
            }
            /* Validate the copy before registering it. */
            {
                HoloIndexBinding vb2;
                HoloIndexInfo vinfo2;
                memset(&vinfo2, 0, sizeof(vinfo2));
                if (hidx_validate_instance(store_dir, final_dir, 0, 0, &vb2,
                                           &vinfo2, &status, msg, sizeof(msg)) != 0) {
                    hidx_info_reset(&vinfo2);
                    hidx_remove_tree(final_dir);
                    hidx_info_reset(&vinfo);
                    snprintf(error, error_len, "copied index failed validation: %s", msg);
                    return -1;
                }
                hidx_info_reset(&vinfo2);
            }
            snprintf(target_dir, sizeof(target_dir), "%s", gen_name);
            copied_gen = 1;
            if ((unsigned long long)gen + 1 > reg.next_gen) {
                reg.next_gen = gen + 1;
            }
        }
        (void)copied_gen;
        {
            MountEntry *existing = reg_find(&reg, name);
            MountEntry entry;
            memset(&entry, 0, sizeof(entry));
            snprintf(entry.binding.name, sizeof(entry.binding.name), "%s", name);
            snprintf(entry.binding.field, sizeof(entry.binding.field), "%s", vb.field);
            snprintf(entry.binding.model, sizeof(entry.binding.model), "%s", vb.model);
            entry.binding.model_version = vb.model_version;
            snprintf(entry.binding.mapping, sizeof(entry.binding.mapping), "%s", vb.mapping);
            snprintf(entry.binding.format, sizeof(entry.binding.format), "%s", vb.format);
            entry.binding.version = vb.version;
            entry.binding.tokenizer = vb.tokenizer;
            snprintf(entry.binding.algorithm, sizeof(entry.binding.algorithm), "%s", vb.algorithm);
            snprintf(entry.binding.definition_id, sizeof(entry.binding.definition_id), "%s", vb.definition_id);
            snprintf(entry.binding.identity_sha256, sizeof(entry.binding.identity_sha256), "%s", vb.identity_sha256);
            snprintf(entry.dir, sizeof(entry.dir), "%s", target_dir);
            (void)hidx_now_utc(entry.created_utc);
            if (existing != NULL) {
                if (strcmp(existing->dir, target_dir) == 0) {
                    snprintf(entry.previous, sizeof(entry.previous), "%s", existing->previous);
                } else {
                    snprintf(entry.previous, sizeof(entry.previous), "%s", existing->dir);
                }
                *existing = entry;
            } else {
                if (reg.count >= HOLO_INDEX_MAX_MOUNTS) {
                    if (!adopt) {
                        char clean[2400];
                        if (hidx_path_join(clean, sizeof(clean), root, target_dir) == 0 &&
                            gen_name_ok(target_dir)) {
                            hidx_remove_tree(clean);
                        }
                    }
                    hidx_info_reset(&vinfo);
                    snprintf(error, error_len, "too many mounts");
                    return -1;
                }
                entry.previous[0] = '\0';
                reg.mounts[reg.count++] = entry;
            }
            if (activate || reg.active[0] == '\0') {
                snprintf(reg.active, sizeof(reg.active), "%s", name);
            }
            if (reg_write(store_dir, &reg, msg, sizeof(msg)) != 0) {
                if (!adopt) {
                    char t[2400];
                    if (hidx_path_join(t, sizeof(t), root, target_dir) == 0) {
                        hidx_remove_tree(t);
                    }
                }
                hidx_info_reset(&vinfo);
                snprintf(error, error_len, "cannot publish mounts.json: %s", msg);
                return -1;
            }
            if (mounted != NULL) {
                *mounted = entry.binding;
            }
        }
        hidx_info_reset(&vinfo);
    }
    return 0;
}

static int registry_mutate(const char *store_dir, const char *name,
                           int action /* 0 unmount, 1 activate, 2 rollback */,
                           char *error, size_t error_len) {
    Registry reg;
    int exists = 0;
    char msg[HIDX_REASON_LEN];
    HoloIndexStatus status = HOLO_INDEX_OK;
    if (reg_load(store_dir, &reg, &exists, msg, sizeof(msg), &status) != 0) {
        snprintf(error, error_len, "%s", msg);
        return -1;
    }
    if (!exists) {
        snprintf(error, error_len, "no mount registry in %s", store_dir);
        return -1;
    }
    const char *wanted = name;
    if (wanted == NULL || wanted[0] == '\0') {
        wanted = reg.active;
    }
    if (wanted == NULL || wanted[0] == '\0') {
        snprintf(error, error_len, "no active mount to use");
        return -1;
    }
    MountEntry *entry = reg_find(&reg, wanted);
    if (entry == NULL) {
        snprintf(error, error_len, "no mount named '%s'", wanted);
        return -1;
    }
    if (action == 0) {
        /* unmount: remove entry, keep files */
        size_t at = (size_t)(entry - reg.mounts);
        if (strcmp(reg.active, entry->binding.name) == 0) {
            reg.active[0] = '\0';
        }
        for (size_t i = at; i + 1 < reg.count; i++) {
            reg.mounts[i] = reg.mounts[i + 1];
        }
        reg.count--;
        if (reg.active[0] == '\0' && reg.count > 0) {
            /* No implicit active switch: the caller picks the next mount. */
        }
    } else if (action == 1) {
        snprintf(reg.active, sizeof(reg.active), "%s", entry->binding.name);
    } else {
        if (!gen_name_ok(entry->previous)) {
            snprintf(error, error_len, "mount '%s' has no previous generation to roll back to",
                     wanted);
            return -1;
        }
        char root[2100], inst[2400];
        if (hidx_path_join(root, sizeof(root), store_dir, HOLO_INDEX_MOUNTS_DIR) != 0 ||
            hidx_path_join(inst, sizeof(inst), root, entry->previous) != 0 ||
            !hidx_is_dir(inst)) {
            snprintf(error, error_len, "previous generation %s is missing", entry->previous);
            return -1;
        }
        {
            HoloIndexBinding vb;
            HoloIndexInfo vinfo;
            memset(&vinfo, 0, sizeof(vinfo));
            if (hidx_validate_instance(store_dir, inst, 0, 0, &vb, &vinfo, &status,
                                       msg, sizeof(msg)) != 0) {
                hidx_info_reset(&vinfo);
                snprintf(error, error_len, "previous generation %s is not usable: %s",
                         entry->previous, msg);
                return -1;
            }
            hidx_info_reset(&vinfo);
            if (strcmp(vb.identity_sha256, entry->binding.identity_sha256) != 0) {
                /* Previous generation was built from the same source; identity
                 * must differ only if it was a different build. Allow any
                 * valid generation that passes binding checks for the source. */
            }
        }
        char old[32];
        snprintf(old, sizeof(old), "%s", entry->dir);
        snprintf(entry->dir, sizeof(entry->dir), "%s", entry->previous);
        snprintf(entry->previous, sizeof(entry->previous), "%s", old);
        /* The binding fields now describe the rolled-back generation; re-read
         * its manifest binding so registry and manifest agree. */
        {
            HoloIndexBinding vb;
            HoloIndexInfo vinfo;
            memset(&vinfo, 0, sizeof(vinfo));
            char inst2[2400];
            if (hidx_path_join(root, sizeof(root), store_dir, HOLO_INDEX_MOUNTS_DIR) != 0 ||
                hidx_path_join(inst2, sizeof(inst2), root, entry->dir) != 0 ||
                hidx_validate_instance(store_dir, inst2, 0, 0, &vb, &vinfo, &status,
                                       msg, sizeof(msg)) != 0) {
                hidx_info_reset(&vinfo);
                snprintf(error, error_len, "previous generation became unusable: %s", msg);
                return -1;
            }
            hidx_info_reset(&vinfo);
            vb.name[0] = '\0';
            snprintf(entry->binding.field, sizeof(entry->binding.field), "%s", vb.field);
            snprintf(entry->binding.model, sizeof(entry->binding.model), "%s", vb.model);
            entry->binding.model_version = vb.model_version;
            snprintf(entry->binding.mapping, sizeof(entry->binding.mapping), "%s", vb.mapping);
            snprintf(entry->binding.format, sizeof(entry->binding.format), "%s", vb.format);
            entry->binding.version = vb.version;
            entry->binding.tokenizer = vb.tokenizer;
            snprintf(entry->binding.algorithm, sizeof(entry->binding.algorithm), "%s", vb.algorithm);
            snprintf(entry->binding.definition_id, sizeof(entry->binding.definition_id), "%s", vb.definition_id);
            snprintf(entry->binding.identity_sha256, sizeof(entry->binding.identity_sha256), "%s", vb.identity_sha256);
        }
    }
    if (reg_write(store_dir, &reg, msg, sizeof(msg)) != 0) {
        snprintf(error, error_len, "cannot write mounts.json: %s", msg);
        return -1;
    }
    return 0;
}

int holo_index_unmount(const char *store_dir, const char *name, char *error,
                       size_t error_len) {
    if (store_dir == NULL) {
        snprintf(error, error_len, "invalid store path");
        return -1;
    }
    return registry_mutate(store_dir, name, 0, error, error_len);
}

int holo_index_activate(const char *store_dir, const char *name, char *error,
                        size_t error_len) {
    if (store_dir == NULL || name == NULL) {
        snprintf(error, error_len, "invalid arguments");
        return -1;
    }
    return registry_mutate(store_dir, name, 1, error, error_len);
}

int holo_index_rollback(const char *store_dir, const char *name, char *error,
                        size_t error_len) {
    if (store_dir == NULL) {
        snprintf(error, error_len, "invalid store path");
        return -1;
    }
    return registry_mutate(store_dir, name, 2, error, error_len);
}

HoloIndexStatus holo_index_registry_active(const char *store_dir,
                                           HoloIndexBinding *binding,
                                           char *reason, size_t reason_len) {
    HoloIndexBinding local;
    char dir[64];
    HoloIndexStatus st = HOLO_INDEX_NO_INDEX;
    if (binding == NULL) {
        binding = &local;
    }
    if (hidx_registry_lookup(store_dir, NULL, binding, dir, sizeof(dir), &st,
                             reason, reason_len) != 0) {
        return st;
    }
    return HOLO_INDEX_OK;
}

int holo_index_registry_present(const char *store_dir) {
    char path[2400];
    if (store_dir == NULL || registry_path(store_dir, path, sizeof(path)) != 0) {
        return 0;
    }
    return hidx_is_file(path);
}

int holo_index_status_json(const char *store_dir, char *out, size_t out_cap,
                           char *error, size_t error_len) {
    if (store_dir == NULL || out == NULL || out_cap == 0) {
        snprintf(error, error_len, "invalid status arguments");
        return -1;
    }
    char regbuf[16384];
    char rerr[256] = {0};
    int mounts = holo_index_registry_json(store_dir, regbuf, sizeof(regbuf),
                                          rerr, sizeof(rerr));
    if (mounts < 0) {
        GBuf buf;
        memset(&buf, 0, sizeof(buf));
        int rc = -1;
        if (gb_puts(&buf, "{\"registry\":null,\"state\":\"corrupt\",\"reason\":") == 0 &&
            gb_json_string(&buf, rerr[0] != '\0' ? rerr : "registry unreadable") == 0 &&
            gb_puts(&buf, ",\"active_mount\":\"\",\"generation\":\"\",\"field\":\"\","
                          "\"model\":\"\",\"identity_sha256\":\"\"}\n") == 0 &&
            buf.len + 1 <= out_cap) {
            memcpy(out, buf.data, buf.len);
            out[buf.len] = '\0';
            rc = 0;
        }
        gb_free(&buf);
        if (rc != 0) {
            snprintf(error, error_len, "status report buffer is too small");
        }
        return rc;
    }
    size_t rl = strlen(regbuf);
    while (rl > 0 && (regbuf[rl - 1] == '\n' || regbuf[rl - 1] == '\r')) {
        regbuf[--rl] = '\0';
    }
    HoloIndexBinding binding;
    memset(&binding, 0, sizeof(binding));
    char dir[64] = "";
    HoloIndexStatus lst = HOLO_INDEX_NO_INDEX;
    char lr[512] = {0};
    int have = hidx_registry_lookup(store_dir, NULL, &binding, dir, sizeof(dir),
                                    &lst, lr, sizeof(lr)) == 0;
    if (!have) {
        lst = HOLO_INDEX_NO_INDEX;
    }
    HoloIndexStatus st = lst;
    char reason[640] = {0};
    snprintf(reason, sizeof(reason), "%s", lr);
    HoloIndex *ix = NULL;
    HoloIndexInfo info;
    memset(&info, 0, sizeof(info));
    int have_info = 0;
    if (have) {
        ix = holo_index_open(store_dir, NULL, &st, reason, sizeof(reason));
        if (ix != NULL) {
            have_info = holo_index_get_info(ix, &info) == 0;
        }
    } else {
        st = lst;
    }
    GBuf buf;
    memset(&buf, 0, sizeof(buf));
    int rc = -1;
    if (gb_puts(&buf, "{\"registry\":") == 0 && gb_puts(&buf, regbuf) == 0 &&
        gb_puts(&buf, ",\"state\":") == 0 &&
        gb_json_string(&buf, holo_index_status_name(st)) == 0 &&
        gb_puts(&buf, ",\"reason\":") == 0 && gb_json_string(&buf, reason) == 0 &&
        gb_puts(&buf, ",\"active_mount\":") == 0 &&
        gb_json_string(&buf, have ? binding.name : "") == 0 &&
        gb_puts(&buf, ",\"generation\":") == 0 &&
        gb_json_string(&buf, have_info ? info.generation : "") == 0 &&
        gb_puts(&buf, ",\"field\":") == 0 &&
        gb_json_string(&buf, have_info ? info.field : "") == 0 &&
        gb_puts(&buf, ",\"model\":") == 0 &&
        gb_json_string(&buf, have_info ? info.model : "") == 0 &&
        gb_puts(&buf, ",\"identity_sha256\":") == 0 &&
        gb_json_string(&buf, have_info ? info.identity_sha256 : "") == 0 &&
        gb_puts(&buf, "}\n") == 0) {
        if (buf.len + 1 <= out_cap) {
            memcpy(out, buf.data, buf.len);
            out[buf.len] = '\0';
            rc = 0;
        } else {
            snprintf(error, error_len, "status report buffer is too small");
        }
    } else {
        snprintf(error, error_len, "out of memory building status report");
    }
    gb_free(&buf);
    if (have_info) {
        hidx_info_reset(&info);
    }
    if (ix != NULL) {
        holo_index_close(ix);
    }
    return rc;
}

int holo_index_registry_json(const char *store_dir, char *out, size_t out_cap,
                             char *error, size_t error_len) {
    Registry reg;
    int exists = 0;
    char msg[HIDX_REASON_LEN];
    HoloIndexStatus status = HOLO_INDEX_OK;
    if (out == NULL || out_cap == 0) {
        snprintf(error, error_len, "invalid report buffer");
        return -1;
    }
    if (reg_load(store_dir, &reg, &exists, msg, sizeof(msg), &status) != 0) {
        snprintf(error, error_len, "%s", msg);
        return -1;
    }
    GBuf buf;
    memset(&buf, 0, sizeof(buf));
    int rc = -1;
    if (!exists) {
        if (gb_puts(&buf, "{\"registry\":false,\"active\":\"\",\"next_gen\":0,\"mounts\":[]}\n") != 0) {
            goto done;
        }
    } else {
        if (gb_printf(&buf, "{\"registry\":true,\"active\":") != 0 ||
            gb_json_string(&buf, reg.active) != 0 ||
            gb_printf(&buf, ",\"next_gen\":%llu,\"mounts\":[", reg.next_gen) != 0) {
            goto done;
        }
        for (size_t i = 0; i < reg.count; i++) {
            const MountEntry *e = &reg.mounts[i];
            char dirpath[2400];
            char root[2100];
            int dir_exists = 0;
            if (hidx_path_join(root, sizeof(root), store_dir, HOLO_INDEX_MOUNTS_DIR) == 0 &&
                hidx_path_join(dirpath, sizeof(dirpath), root, e->dir) == 0) {
                dir_exists = hidx_is_dir(dirpath);
            }
            if (i > 0 && gb_putc(&buf, ',') != 0) {
                goto done;
            }
            if (gb_puts(&buf, "{\"name\":") != 0 ||
                gb_json_string(&buf, e->binding.name) != 0 ||
                gb_printf(&buf, ",\"active\":%s,\"dir\":",
                          strcmp(reg.active, e->binding.name) == 0 ? "true" : "false") != 0 ||
                gb_json_string(&buf, e->dir) != 0 ||
                gb_puts(&buf, ",\"previous\":") != 0 ||
                gb_json_string(&buf, e->previous) != 0 ||
                gb_printf(&buf, ",\"exists\":%s,\"field\":", dir_exists ? "true" : "false") != 0 ||
                gb_json_string(&buf, e->binding.field) != 0 ||
                gb_puts(&buf, ",\"model\":") != 0 ||
                gb_json_string(&buf, e->binding.model) != 0 ||
                gb_printf(&buf, ",\"model_version\":%d,\"mapping\":", e->binding.model_version) != 0 ||
                gb_json_string(&buf, e->binding.mapping) != 0 ||
                gb_puts(&buf, ",\"identity_sha256\":") != 0 ||
                gb_json_string(&buf, e->binding.identity_sha256) != 0 ||
                gb_puts(&buf, ",\"created_utc\":") != 0 ||
                gb_json_string(&buf, e->created_utc) != 0 || gb_putc(&buf, '}') != 0) {
                goto done;
            }
        }
        if (gb_puts(&buf, "]}\n") != 0) {
            goto done;
        }
    }
    if (buf.len + 1 > out_cap) {
        snprintf(error, error_len, "report buffer is too small");
        goto done;
    }
    memcpy(out, buf.data, buf.len);
    out[buf.len] = '\0';
    rc = (int)reg.count;
done:
    if (buf.oom) {
        snprintf(error, error_len, "out of memory");
        rc = -1;
    }
    gb_free(&buf);
    if (rc != 0 && out_cap > 0 && out[0] != '\0') {
        /* keep deterministic on failure */
    }
    return rc;
}
