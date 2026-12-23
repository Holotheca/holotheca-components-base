/* SPDX-License-Identifier: Apache-2.0 */
/*
 * holo-composition: ordered compositions, recursive split / deep-chain
 * continuation and provenance tracing (M4.1, card A04).
 *
 * Design notes, storage layout, node identity and the K1 boundary are
 * documented in include/holo/composition.h.  This file is C99 and depends only
 * on the sibling components: holo-json (reader), holo-sha256, holo-io (UTF-8
 * paths and atomic replace) and holo-object-refs (A02 resolution of every
 * reference, object/facet/content/provenance ownership).  It never writes the
 * A02 registry, never runs a plugin and has no automatic trigger.
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#define comp_mkdir(path) _mkdir(path)
#else
#include <sys/stat.h>
#include <unistd.h>
#define comp_mkdir(path) mkdir(path, 0700)
#endif

#include "holo/composition.h"
#include "holo/io.h"
#include "holo/json.h"
#include "holo/object_refs.h"
#include "holo/sha256.h"

/* ------------------------------------------------------------------------- */
/* Caps (documented in the header; checked, never silently truncated)         */
/* ------------------------------------------------------------------------- */
#define C_REPO 65
#define C_OBJ 129
#define C_ROLE 32
#define C_SNAP 129
#define C_UNIT 65
#define C_GEN 128
#define C_ID 65
#define C_DEP 65
#define C_EDGE 129
#define C_SHA 65
#define C_VERSION 200
#define C_KEY HOLO_COMP_MAX_KEY
#define C_NOTE HOLO_COMP_MAX_NOTE
#define C_TITLE HOLO_COMP_MAX_TITLE
#define C_PATH HOLO_COMP_MAX_PATH
#define C_DETAIL 320
#define C_OPREF 128
#define C_TIME 64
#define C_OPER 64
#define C_READS 16
#define C_LABEL 256
#define MAX_MANIFEST_BYTES (64u * 1024u * 1024u)
#define C_MAX_STACK_FRAMES 4096
#define C_MAX_EXPANDED 8192
#define C_KEY_FILE HOLO_COMP_CURSOR_KEY_FILE
#define C_KEY_TMP HOLO_COMP_CURSOR_KEY_TMP
#define C_KEY_BYTES 32
#define C_KEY_FILE_MAX 128

#define C_DEP_KIND_LOCAL_TEXT "local-text"
#define C_DEP_KIND_LOCAL_IMAGE "local-image"
#define C_DEP_KIND_LOCAL_NOTE "local-note"
#define C_DEP_KIND_EXTERNAL "external"

/* ------------------------------------------------------------------------- */
/* Internal records                                                           */
/* ------------------------------------------------------------------------- */
typedef struct CompItem CompItem;

struct CompItem {
    long long order;
    char *note;          /* "" when absent */
    int has_ref;
    char *ref_json;      /* canonical holo.object-ref.v1 JSON when has_ref */
    char *comp_ref;      /* child composition id when !has_ref */
    int has_pinned;
    char pinned_sha[C_SHA];
    char **reads;        /* required read dependency ids */
    size_t read_count;
    char **optional_reads;
    size_t optional_read_count;
    CompItem *children;
    size_t child_count;
    int has_children;
    /* computed identity of the reference node */
    char node_key[C_KEY];
    char *label;
    char repo[C_REPO];
    char object[C_OBJ];
    char facet[C_ROLE];
    char version_kind[24];
    char version_value[C_VERSION];
    char version_token[C_VERSION + 16];
};

typedef struct {
    char *id;
    char *repo;
    char *snapshot;
    char *title;
    CompItem *items;
    size_t item_count;
} CompComposition;

typedef struct {
    char dep_id[C_DEP];
    char kind[24];
    char repo[C_REPO];
    char unit[C_UNIT];
    char generation[C_GEN];
    char source[128];
    char *anchor_ref; /* canonical holo.object-ref.v1 JSON */
    int has_content_pin;
    char content_pin[C_SHA];
} CompDependency;

typedef struct {
    char id[C_EDGE];
    char kind[32];
    char from_repo[C_REPO];
    char from_object[C_OBJ];
    char from_facet[C_ROLE];
    char *to_ref; /* canonical holo.object-ref.v1 JSON */
    char to_repo[C_REPO];
    char to_object[C_OBJ];
    char to_facet[C_ROLE];
    char to_version_kind[24];
    char to_version_value[C_VERSION];
    char to_token[C_VERSION + 16];
    int has_to_snapshot;
    char to_snapshot[C_SNAP];
    int has_to_sha;
    char to_sha[C_SHA];
    char operation_ref[C_OPREF];
    char recorded_at[C_TIME];
    char recorded_by[C_OPER];
} CompProvEdge;

typedef struct {
    char key[C_KEY];
    int is_comp;
    const CompItem *children; /* children slice (compositions or inline) */
    size_t child_count;
    char *label;
    size_t occurrences;
    int has_children;
} CompNode;

struct HoloCompositionStore {
    char dir[768];
    char *last_manifest;
    size_t last_manifest_len;
    char manifest_sha[65]; /* SHA-256 of the exact committed manifest bytes */
    char store_id[65];     /* SHA-256 of the resolved absolute store path */
    unsigned long generation;
    CompDependency *deps;
    size_t dep_count, dep_cap;
    CompComposition *comps;
    size_t comp_count, comp_cap;
    CompProvEdge *prov;
    size_t prov_count, prov_cap;
    CompNode *nodes;
    size_t node_count, node_cap;
    size_t total_items;
};

/* ------------------------------------------------------------------------- */
/* Error names / outcomes                                                     */
/* ------------------------------------------------------------------------- */
const char *holo_comp_error_name(HoloCompError error) {
    if (error == HOLO_COMP_OK) {
        return "OK";
    }
    if ((int)error >= 1 && (int)error <= 64) {
        return holo_objref_error_name((HoloObjRefError)error);
    }
    switch (error) {
    case HOLO_COMP_ERR_COMPOSITION_FORMAT_UNKNOWN:
        return "COMPOSITION_FORMAT_UNKNOWN";
    case HOLO_COMP_ERR_COMPOSITION_CORRUPT:
        return "COMPOSITION_CORRUPT";
    case HOLO_COMP_ERR_COMPOSITION_NOT_FOUND:
        return "COMPOSITION_NOT_FOUND";
    case HOLO_COMP_ERR_IO:
        return "IO_ERROR";
    case HOLO_COMP_ERR_INVALID_ARGUMENT:
        return "INVALID_ARGUMENT";
    case HOLO_COMP_ERR_OUT_OF_MEMORY:
        return "OUT_OF_MEMORY";
    case HOLO_COMP_ERR_CURSOR_INVALID:
        return "CURSOR_INVALID";
    default:
        return "UNKNOWN_ERROR";
    }
}

HoloCompOutcome holo_comp_error_outcome(HoloCompError error) {
    if (error == HOLO_COMP_OK) {
        return HOLO_COMP_OUTCOME_OK;
    }
    if ((int)error >= 1 && (int)error <= 64) {
        return (HoloCompOutcome)holo_objref_error_outcome((HoloObjRefError)error);
    }
    return HOLO_COMP_OUTCOME_REJECTED;
}

const char *holo_comp_outcome_name(HoloCompOutcome outcome) {
    switch (outcome) {
    case HOLO_COMP_OUTCOME_OK:
        return "ok";
    case HOLO_COMP_OUTCOME_DEGRADED:
        return "degraded";
    case HOLO_COMP_OUTCOME_UNAVAILABLE:
        return "unavailable";
    case HOLO_COMP_OUTCOME_PARTIAL:
        return "partial";
    case HOLO_COMP_OUTCOME_REJECTED:
        return "rejected";
    default:
        return "unknown";
    }
}

/* ------------------------------------------------------------------------- */
/* Small helpers                                                              */
/* ------------------------------------------------------------------------- */
static HoloCompError fail_msg(char *error, size_t error_len,
                              HoloCompError code, const char *fmt, ...) {
    if (error != NULL && error_len > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(error, error_len, fmt, ap);
        va_end(ap);
    }
    return code;
}

static char *xstrndup(const char *s, size_t n) {
    char *out = (char *)malloc(n + 1);
    if (out == NULL) {
        return NULL;
    }
    if (n > 0) {
        memcpy(out, s, n);
    }
    out[n] = '\0';
    return out;
}

static char *xstrdup(const char *s) {
    return s == NULL ? NULL : xstrndup(s, strlen(s));
}

static int copy_str(char *dst, size_t cap, const char *src) {
    size_t n;
    if (dst == NULL || cap == 0) {
        return -1;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return 0;
    }
    n = strlen(src);
    if (n >= cap) {
        return -1;
    }
    memcpy(dst, src, n + 1);
    return 0;
}

static int is_ident_start(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9');
}

static int is_ident_char(char c) {
    return is_ident_start(c) || c == '.' || c == '_' || c == '-';
}

static int valid_ident_n(const char *s, size_t n, size_t max_len) {
    size_t i;
    if (s == NULL || n == 0 || n > max_len || !is_ident_start(s[0])) {
        return 0;
    }
    for (i = 1; i < n; i++) {
        if (!is_ident_char(s[i])) {
            return 0;
        }
    }
    return 1;
}

static int valid_ident(const char *s, size_t max_len) {
    return s != NULL && valid_ident_n(s, strlen(s), max_len);
}

static int valid_repo(const char *s) { return valid_ident(s, 64); }
static int valid_object(const char *s) { return valid_ident(s, 128); }
static int valid_sha(const char *s) {
    size_t i;
    if (s == NULL || strlen(s) != 64) {
        return 0;
    }
    for (i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

/* Resolves a store directory to an absolute path.  Cursors bind to this
 * resolved path so a cursor issued for one store directory is not accepted by
 * a different directory that happens to hold the same manifest bytes. */
static int comp_absolute_path(const char *path, char *out, size_t out_len) {
    if (path == NULL || out == NULL || out_len == 0) {
        return -1;
    }
#ifdef _WIN32
    if (_fullpath(out, path, out_len) == NULL) {
        return -1;
    }
    return 0;
#else
    {
        char resolved[4096];
        size_t len;
        if (realpath(path, resolved) == NULL) {
            return -1;
        }
        len = strlen(resolved);
        if (len + 1 > out_len) {
            return -1;
        }
        memcpy(out, resolved, len + 1);
        return 0;
    }
#endif
}

/* Computes the persistent store identity (absolute path digest).  Falls back
 * to the caller-supplied path only when the filesystem cannot resolve it. */
static void compute_store_id(const char *dir, char out[65]) {
    char resolved[1024];
    if (comp_absolute_path(dir, resolved, sizeof(resolved)) == 0) {
        holo_sha256_hex(resolved, strlen(resolved), out);
        return;
    }
    holo_sha256_hex(dir, strlen(dir), out);
}

/* Strict UTF-8 (no overlongs, no surrogates, max U+10FFFF). */
static int utf8_valid(const unsigned char *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        unsigned char c = s[i];
        size_t extra;
        unsigned long cp;
        if (c < 0x80) {
            i++;
            continue;
        } else if ((c & 0xE0) == 0xC0) {
            extra = 1;
            cp = c & 0x1F;
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            cp = c & 0x0F;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            cp = c & 0x07;
        } else {
            return 0;
        }
        if (i + extra >= n) {
            return 0;
        }
        {
            size_t k;
            for (k = 1; k <= extra; k++) {
                unsigned char cc = s[i + k];
                if ((cc & 0xC0) != 0x80) {
                    return 0;
                }
                cp = (cp << 6) | (cp & 0x3F) | (cc & 0x3F);
            }
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) ||
            (extra == 3 && cp < 0x10000) || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF)) {
            return 0;
        }
        i += extra + 1;
    }
    return 1;
}

/* True for the K1 mutable pointer tokens (CURRENT/FALLBACK/latest or *). */
static int is_mutable_token(const char *s) {
    size_t i;
    if (s == NULL) {
        return 0;
    }
    for (i = 0; s[i] != '\0'; i++) {
        if (s[i] == '*') {
            return 1;
        }
    }
    {
        char low[16];
        size_t n = strlen(s);
        if (n >= sizeof(low)) {
            return 0;
        }
        for (i = 0; i < n; i++) {
            low[i] = (char)tolower((unsigned char)s[i]);
        }
        low[n] = '\0';
        return strcmp(low, "current") == 0 || strcmp(low, "fallback") == 0 ||
               strcmp(low, "latest") == 0;
    }
}

/* ------------------------------------------------------------------------- */
/* Growable string buffer + JSON emitter                                     */
/* ------------------------------------------------------------------------- */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} StrBuf;

static void sb_init(StrBuf *sb) { memset(sb, 0, sizeof(*sb)); }

static void sb_free(StrBuf *sb) {
    free(sb->data);
    memset(sb, 0, sizeof(*sb));
}

static int sb_reserve(StrBuf *sb, size_t extra) {
    size_t need, cap;
    char *next;
    if (sb->oom) {
        return -1;
    }
    need = sb->len + extra + 1;
    if (need <= sb->cap) {
        return 0;
    }
    cap = sb->cap ? sb->cap : 256;
    while (cap < need) {
        cap *= 2;
    }
    next = (char *)realloc(sb->data, cap);
    if (next == NULL) {
        sb->oom = 1;
        return -1;
    }
    sb->data = next;
    sb->cap = cap;
    return 0;
}

static int sb_append(StrBuf *sb, const char *s, size_t n) {
    if (sb_reserve(sb, n) != 0) {
        return -1;
    }
    if (n > 0) {
        memcpy(sb->data + sb->len, s, n);
    }
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

static int sb_puts(StrBuf *sb, const char *s) {
    return sb_append(sb, s, strlen(s));
}

static int sb_putc(StrBuf *sb, char c) { return sb_append(sb, &c, 1); }

static int sb_printf(StrBuf *sb, const char *fmt, ...) {
    char tmp[160];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) {
        sb->oom = 1;
        return -1;
    }
    if ((size_t)n < sizeof(tmp)) {
        return sb_append(sb, tmp, (size_t)n);
    }
    if (sb_reserve(sb, (size_t)n) != 0) {
        return -1;
    }
    va_start(ap, fmt);
    vsnprintf(sb->data + sb->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    sb->len += (size_t)n;
    return 0;
}

/* JSON string literal; escapes `"`, `\` and U+0000..U+001F; non-ASCII UTF-8
 * is emitted raw (same style as A02/K1 canonical encoding). */
static int sb_json_string(StrBuf *sb, const char *s) {
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    if (sb_putc(sb, '"') != 0) {
        return -1;
    }
    while (*p != '\0') {
        unsigned char c = *p++;
        if (c == '"' || c == '\\') {
            char esc[2];
            esc[0] = '\\';
            esc[1] = (char)c;
            if (sb_append(sb, esc, 2) != 0) {
                return -1;
            }
        } else if (c < 0x20) {
            if (sb_printf(sb, "\\u%04x", (unsigned)c) != 0) {
                return -1;
            }
        } else if (sb_append(sb, (const char *)&c, 1) != 0) {
            return -1;
        }
    }
    return sb_putc(sb, '"');
}

static int sb_kv_str(StrBuf *sb, const char *key, const char *value) {
    if (sb_putc(sb, ',') != 0 || sb_json_string(sb, key) != 0 ||
        sb_putc(sb, ':') != 0 || sb_json_string(sb, value) != 0) {
        return -1;
    }
    return 0;
}

/* Serializes a parsed JSON value back to compact JSON (object key order is
 * preserved; holo-json already rejects duplicate keys and floats). */
static int json_value_emit(StrBuf *sb, const HoloJsonValue *v) {
    HoloJsonType t;
    size_t i;
    if (v == NULL) {
        return sb_puts(sb, "null");
    }
    t = holo_json_type(v);
    switch (t) {
    case HOLO_JSON_NULL:
        return sb_puts(sb, "null");
    case HOLO_JSON_BOOL: {
        int b = 0;
        holo_json_get_bool(v, &b);
        return sb_puts(sb, b ? "true" : "false");
    }
    case HOLO_JSON_INTEGER: {
        long long n = 0;
        holo_json_get_integer(v, &n);
        return sb_printf(sb, "%lld", n);
    }
    case HOLO_JSON_REAL: {
        double real = 0;
        holo_json_get_real(v, &real);
        return sb_printf(sb, "%.17g", real);
    }
    case HOLO_JSON_STRING: {
        size_t len = 0;
        const char *s = holo_json_get_string(v, &len);
        return sb_json_string(sb, s ? s : "");
    }
    case HOLO_JSON_ARRAY:
        if (sb_putc(sb, '[') != 0) {
            return -1;
        }
        for (i = 0; i < holo_json_size(v); i++) {
            if (i > 0 && sb_putc(sb, ',') != 0) {
                return -1;
            }
            if (json_value_emit(sb, holo_json_at(v, i)) != 0) {
                return -1;
            }
        }
        return sb_putc(sb, ']');
    case HOLO_JSON_OBJECT:
        if (sb_putc(sb, '{') != 0) {
            return -1;
        }
        for (i = 0; i < holo_json_size(v); i++) {
            if (i > 0 && sb_putc(sb, ',') != 0) {
                return -1;
            }
            if (sb_json_string(sb, holo_json_key(v, i)) != 0 ||
                sb_putc(sb, ':') != 0 ||
                json_value_emit(sb, holo_json_at(v, i)) != 0) {
                return -1;
            }
        }
        return sb_putc(sb, '}');
    default:
        return -1;
    }
}

static int json_value_canonical(const HoloJsonValue *v, char **out) {
    StrBuf sb;
    *out = NULL;
    sb_init(&sb);
    if (json_value_emit(&sb, v) != 0) {
        sb_free(&sb);
        return -1;
    }
    *out = sb.data;
    return 0;
}

static int sha_hex_str(const char *data, size_t len, char out[C_SHA]) {
    holo_sha256_hex(data, len, out);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Filesystem helpers                                                         */
/* ------------------------------------------------------------------------- */
static int join_path(char *out, size_t cap, const char *dir, const char *name) {
    int n = snprintf(out, cap, "%s/%s", dir, name);
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* Reads a whole file.  *exists is 0 only when the path is definitely absent. */
static int read_file_optional(const char *path, char **out, size_t *out_len,
                              size_t max_len, int *exists, char *error,
                              size_t error_len) {
    FILE *file;
    long size;
    char *data;
    size_t got;
    *out = NULL;
    *out_len = 0;
    if (exists != NULL) {
        *exists = 0;
    }
    {
        int state = holo_path_state(path);
        if (state == 0) {
            return 0;
        }
        if (state < 0) {
            fail_msg(error, error_len, HOLO_COMP_ERR_IO,
                     "cannot determine state of %s", path);
            return -1;
        }
    }
    if (exists != NULL) {
        *exists = 1;
    }
    file = holo_fopen(path, "rb");
    if (file == NULL) {
        fail_msg(error, error_len, HOLO_COMP_ERR_IO, "cannot open %s", path);
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        fail_msg(error, error_len, HOLO_COMP_ERR_IO, "cannot seek %s", path);
        return -1;
    }
    size = ftell(file);
    if (size < 0 || (unsigned long)size > max_len) {
        fclose(file);
        fail_msg(error, error_len, HOLO_COMP_ERR_COMPOSITION_CORRUPT,
                 "%s is too large or unreadable", path);
        return -1;
    }
    rewind(file);
    data = (char *)malloc((size_t)size + 1);
    if (data == NULL) {
        fclose(file);
        fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                 "out of memory reading %s", path);
        return -1;
    }
    got = size > 0 ? fread(data, 1, (size_t)size, file) : 0;
    if (got != (size_t)size || ferror(file)) {
        free(data);
        fclose(file);
        fail_msg(error, error_len, HOLO_COMP_ERR_IO, "short read on %s", path);
        return -1;
    }
    fclose(file);
    data[got] = '\0';
    *out = data;
    *out_len = got;
    return 0;
}

static int write_whole_file(const char *path, const void *data, size_t len,
                            char *error, size_t error_len) {
    FILE *file = holo_fopen(path, "wb");
    int ok;
    if (file == NULL) {
        fail_msg(error, error_len, HOLO_COMP_ERR_ATOMIC_WRITE_FAILED,
                 "cannot open %s for writing", path);
        return -1;
    }
    ok = (len == 0 || fwrite(data, 1, len, file) == len) && fflush(file) == 0;
    if (fclose(file) != 0) {
        ok = 0;
    }
    if (!ok) {
        holo_remove(path);
        fail_msg(error, error_len, HOLO_COMP_ERR_ATOMIC_WRITE_FAILED,
                 "write failed for %s", path);
        return -1;
    }
    return 0;
}

/* Writes dir/<tmp_name> then atomically replaces dir/<final_name>.  The
 * destination is never absent; on failure the temp is removed and the old
 * destination (if any) stays intact. */
static int atomic_replace_file(const char *dir, const char *tmp_name,
                               const char *final_name, const void *data,
                               size_t len, char *error, size_t error_len) {
    char tmp[1024];
    char final[1024];
    char detail[256];
    if (join_path(tmp, sizeof(tmp), dir, tmp_name) != 0 ||
        join_path(final, sizeof(final), dir, final_name) != 0) {
        fail_msg(error, error_len, HOLO_COMP_ERR_ATOMIC_WRITE_FAILED,
                 "composition store path is too long");
        return -1;
    }
    if (write_whole_file(tmp, data, len, detail, sizeof(detail)) != 0) {
        fail_msg(error, error_len, HOLO_COMP_ERR_ATOMIC_WRITE_FAILED, "%s",
                 detail);
        return -1;
    }
    if (holo_file_replace_atomic(tmp, final, detail, sizeof(detail)) != 0) {
        holo_remove(tmp);
        fail_msg(error, error_len, HOLO_COMP_ERR_ATOMIC_WRITE_FAILED,
                 "cannot replace %s: %s", final, detail);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* JSON access helpers                                                        */
/* ------------------------------------------------------------------------- */
static int j_is_obj(const HoloJsonValue *v) {
    return v != NULL && holo_json_type(v) == HOLO_JSON_OBJECT;
}

static int j_is_arr(const HoloJsonValue *v) {
    return v != NULL && holo_json_type(v) == HOLO_JSON_ARRAY;
}

static int j_is_str(const HoloJsonValue *v) {
    return v != NULL && holo_json_type(v) == HOLO_JSON_STRING;
}

static int j_is_int(const HoloJsonValue *v) {
    return v != NULL && holo_json_type(v) == HOLO_JSON_INTEGER;
}

/* Returns 1 when every key of the object is in `allowed`; otherwise 0 and
 * *bad_key points at the first offender. */
static int j_only_keys(const HoloJsonValue *v, const char *const *allowed,
                       size_t allowed_count, const char **bad_key) {
    size_t i, j;
    if (bad_key != NULL) {
        *bad_key = NULL;
    }
    if (!j_is_obj(v)) {
        return 0;
    }
    for (i = 0; i < holo_json_size(v); i++) {
        const char *k = holo_json_key(v, i);
        int found = 0;
        for (j = 0; j < allowed_count; j++) {
            if (strcmp(k, allowed[j]) == 0) {
                found = 1;
                break;
            }
        }
        if (!found) {
            if (bad_key != NULL) {
                *bad_key = k;
            }
            return 0;
        }
    }
    return 1;
}

/* Copies an optional/required JSON string into `dst` (cap includes NUL).
 * Returns: 1 present+ok, 0 absent (when !required), -1 error (detail set). */
static int j_str_into(const HoloJsonValue *obj, const char *key, int required,
                      char *dst, size_t cap, const char *where,
                      char *detail, size_t detail_len) {
    const HoloJsonValue *v;
    const char *s;
    size_t len;
    if (dst != NULL && cap > 0) {
        dst[0] = '\0';
    }
    if (!j_is_obj(obj)) {
        snprintf(detail, detail_len, "%s is not an object", where);
        return -1;
    }
    v = holo_json_get(obj, key);
    if (v == NULL) {
        if (required) {
            snprintf(detail, detail_len, "%s is missing required field '%s'",
                     where, key);
            return -1;
        }
        return 0;
    }
    if (!j_is_str(v)) {
        snprintf(detail, detail_len, "%s field '%s' must be a string", where,
                 key);
        return -1;
    }
    s = holo_json_get_string(v, &len);
    if (s == NULL) {
        s = "";
        len = 0;
    }
    if (memchr(s, '\0', len) != NULL) {
        snprintf(detail, detail_len, "%s field '%s' contains a NUL", where,
                 key);
        return -1;
    }
    if (dst != NULL) {
        if (len >= cap) {
            snprintf(detail, detail_len, "%s field '%s' is too long", where,
                     key);
            return -1;
        }
        memcpy(dst, s, len);
        dst[len] = '\0';
    }
    return 1;
}

/* Duplicates an optional/required JSON string.  Same return convention. */
static int j_str_dup(const HoloJsonValue *obj, const char *key, int required,
                     char **out, const char *where, char *detail,
                     size_t detail_len) {
    const HoloJsonValue *v;
    const char *s;
    size_t len;
    *out = NULL;
    if (!j_is_obj(obj)) {
        snprintf(detail, detail_len, "%s is not an object", where);
        return -1;
    }
    v = holo_json_get(obj, key);
    if (v == NULL) {
        if (required) {
            snprintf(detail, detail_len, "%s is missing required field '%s'",
                     where, key);
            return -1;
        }
        return 0;
    }
    if (!j_is_str(v)) {
        snprintf(detail, detail_len, "%s field '%s' must be a string", where,
                 key);
        return -1;
    }
    s = holo_json_get_string(v, &len);
    if (s == NULL) {
        s = "";
        len = 0;
    }
    if (memchr(s, '\0', len) != NULL) {
        snprintf(detail, detail_len, "%s field '%s' contains a NUL", where,
                 key);
        return -1;
    }
    *out = xstrndup(s, len);
    if (*out == NULL) {
        snprintf(detail, detail_len, "out of memory");
        return -1;
    }
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Forbidden-field scan (K1 §8.2): auto triggers / orchestration / follow     */
/* ------------------------------------------------------------------------- */
static HoloCompError scan_forbidden(const HoloJsonValue *v, const char *path,
                                    char *detail, size_t detail_len) {
    size_t i;
    if (v == NULL) {
        return HOLO_COMP_OK;
    }
    if (j_is_obj(v)) {
        for (i = 0; i < holo_json_size(v); i++) {
            const char *k = holo_json_key(v, i);
            const HoloJsonValue *child = holo_json_at(v, i);
            char sub[192];
            if (strcmp(k, "trigger") == 0 || strcmp(k, "on_open") == 0 ||
                strcmp(k, "auto") == 0 || strcmp(k, "automatic") == 0 ||
                strcmp(k, "auto_trigger") == 0 || strcmp(k, "schedule") == 0) {
                snprintf(detail, detail_len,
                         "auto-trigger field '%s' at %s is forbidden (K1 §8.2)",
                         k, path);
                return HOLO_COMP_ERR_AUTO_TRIGGER_FORBIDDEN;
            }
            if (strcmp(k, "pipeline") == 0 || strcmp(k, "steps") == 0 ||
                strcmp(k, "workflow") == 0 || strcmp(k, "orchestration") == 0) {
                snprintf(detail, detail_len,
                         "orchestration field '%s' at %s is forbidden (K1 §8.2)",
                         k, path);
                return HOLO_COMP_ERR_ORCHESTRATION_FORBIDDEN;
            }
            if (strcmp(k, "follow") == 0) {
                snprintf(detail, detail_len,
                         "provenance 'follow' at %s is forbidden: provenance "
                         "targets must pin a content version and digest",
                         path);
                return HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN;
            }
            if (snprintf(sub, sizeof(sub), "%s.%s", path, k) >=
                (int)sizeof(sub)) {
                snprintf(sub, sizeof(sub), "%s.*", path);
            }
            {
                HoloCompError e = scan_forbidden(child, sub, detail, detail_len);
                if (e != HOLO_COMP_OK) {
                    return e;
                }
            }
        }
    } else if (j_is_arr(v)) {
        for (i = 0; i < holo_json_size(v); i++) {
            char sub[192];
            snprintf(sub, sizeof(sub), "%s[%zu]", path, i);
            {
                HoloCompError e =
                    scan_forbidden(holo_json_at(v, i), sub, detail, detail_len);
                if (e != HOLO_COMP_OK) {
                    return e;
                }
            }
        }
    }
    return HOLO_COMP_OK;
}

/* ------------------------------------------------------------------------- */
/* Reference identity (structural node key / label)                           */
/* ------------------------------------------------------------------------- */
/*
 * Structural node identity of a reference item is (repo, object, facet role,
 * pinned version).  The node key is "R:" + sha256 over those fields, so it
 * stays compact and collision-free in cursors; references whose identity
 * fields cannot be read get "R!:" + sha256(canonical JSON) and are rejected by
 * A02 when evaluated.  A composition node key is "C:<id>".
 */
static void ref_identity(const HoloJsonValue *ref, CompItem *item,
                         const char *where, char *detail, size_t detail_len) {
    const HoloJsonValue *v;
    const HoloJsonValue *ver;
    const HoloJsonValue *fac;
    const char *s;
    size_t len;
    int have_repo = 0, have_obj = 0, have_ver = 0;
    char token[C_VERSION + 16];
    token[0] = '\0';
    item->repo[0] = '\0';
    item->object[0] = '\0';
    item->facet[0] = '\0';
    item->version_kind[0] = '\0';
    item->version_value[0] = '\0';
    item->version_token[0] = '\0';
    item->node_key[0] = '\0';

    if (j_is_obj(ref)) {
        v = holo_json_get(ref, "repo");
        if (j_is_str(v)) {
            s = holo_json_get_string(v, &len);
            if (s != NULL && memchr(s, '\0', len) == NULL) {
                if (len < sizeof(item->repo)) {
                    memcpy(item->repo, s, len);
                    item->repo[len] = '\0';
                    have_repo = len > 0;
                }
            }
        }
        v = holo_json_get(ref, "object");
        if (j_is_str(v)) {
            s = holo_json_get_string(v, &len);
            if (s != NULL && memchr(s, '\0', len) == NULL) {
                if (len < sizeof(item->object)) {
                    memcpy(item->object, s, len);
                    item->object[len] = '\0';
                    have_obj = len > 0;
                }
            }
        }
        fac = holo_json_get(ref, "facet");
        if (j_is_obj(fac)) {
            v = holo_json_get(fac, "role");
            if (j_is_str(v)) {
                s = holo_json_get_string(v, &len);
                if (s != NULL && memchr(s, '\0', len) == NULL &&
                    len < sizeof(item->facet)) {
                    memcpy(item->facet, s, len);
                    item->facet[len] = '\0';
                }
            }
        }
        ver = holo_json_get(ref, "version");
        if (j_is_obj(ver)) {
            const char *kind = NULL;
            size_t kind_len = 0;
            v = holo_json_get(ver, "kind");
            if (j_is_str(v)) {
                kind = holo_json_get_string(v, &kind_len);
                if (kind != NULL && memchr(kind, '\0', kind_len) != NULL) {
                    kind = NULL;
                }
            }
            if (kind != NULL && kind_len < sizeof(item->version_kind)) {
                memcpy(item->version_kind, kind, kind_len);
                item->version_kind[kind_len] = '\0';
                if (kind_len == 8 && memcmp(kind, "snapshot", 8) == 0) {
                    v = holo_json_get(ver, "id");
                    if (j_is_str(v)) {
                        s = holo_json_get_string(v, &len);
                        if (s != NULL && memchr(s, '\0', len) == NULL &&
                            len > 0 && len < sizeof(item->version_value)) {
                            memcpy(item->version_value, s, len);
                            item->version_value[len] = '\0';
                            snprintf(token, sizeof(token), "snapshot:%s",
                                     item->version_value);
                            have_ver = 1;
                        }
                    }
                } else if (kind_len == 10 &&
                           memcmp(kind, "generation", 10) == 0) {
                    const char *unit = NULL;
                    const char *gen = NULL;
                    size_t unit_len = 0, gen_len = 0;
                    const HoloJsonValue *uv = holo_json_get(ver, "unit");
                    const HoloJsonValue *gv = holo_json_get(ver, "generation");
                    if (j_is_str(uv)) {
                        unit = holo_json_get_string(uv, &unit_len);
                    }
                    if (j_is_str(gv)) {
                        gen = holo_json_get_string(gv, &gen_len);
                    }
                    if (unit != NULL && gen != NULL && unit_len > 0 &&
                        gen_len > 0 &&
                        memchr(unit, '\0', unit_len) == NULL &&
                        memchr(gen, '\0', gen_len) == NULL &&
                        unit_len + gen_len + 2 < sizeof(token)) {
                        snprintf(token, sizeof(token), "generation:%.*s@%.*s",
                                 (int)unit_len, unit, (int)gen_len, gen);
                        snprintf(item->version_value,
                                 sizeof(item->version_value), "%.*s@%.*s",
                                 (int)unit_len, unit, (int)gen_len, gen);
                        have_ver = 1;
                    }
                } else if (kind_len > 0) {
                    snprintf(token, sizeof(token), "kind:%.*s", (int)kind_len,
                             kind);
                    have_ver = 1;
                }
            }
        }
    }

    /* Label: repo/object#facet or "ref". */
    {
        char label[C_LABEL];
        if (have_repo && have_obj) {
            snprintf(label, sizeof(label), "%s/%s#%s", item->repo,
                     item->object,
                     item->facet[0] != '\0' ? item->facet : "default");
        } else {
            snprintf(label, sizeof(label), "ref");
        }
        item->label = xstrdup(label);
        if (item->label == NULL) {
            snprintf(detail, detail_len, "out of memory");
            return;
        }
    }
    copy_str(item->version_token, sizeof(item->version_token), token);

    if (have_repo && have_obj && have_ver) {
        StrBuf id;
        char sha[C_SHA];
        sb_init(&id);
        if (sb_puts(&id, item->repo) != 0 || sb_putc(&id, '\n') != 0 ||
            sb_puts(&id, item->object) != 0 || sb_putc(&id, '\n') != 0 ||
            sb_puts(&id, item->facet) != 0 || sb_putc(&id, '\n') != 0 ||
            sb_puts(&id, token) != 0) {
            sb_free(&id);
            snprintf(detail, detail_len, "out of memory");
            return;
        }
        sha_hex_str(id.data, id.len, sha);
        sb_free(&id);
        snprintf(item->node_key, sizeof(item->node_key), "R:%s", sha);
    } else {
        char *canon = NULL;
        char sha[C_SHA];
        StrBuf id;
        if (json_value_canonical(ref, &canon) != 0) {
            snprintf(detail, detail_len, "out of memory");
            return;
        }
        sb_init(&id);
        if (sb_puts(&id, "invalid\n") != 0 || sb_puts(&id, canon) != 0) {
            sb_free(&id);
            free(canon);
            snprintf(detail, detail_len, "out of memory");
            return;
        }
        sha_hex_str(id.data, id.len, sha);
        sb_free(&id);
        free(canon);
        snprintf(item->node_key, sizeof(item->node_key), "R!:%s", sha);
    }
    (void)where;
}

/* ------------------------------------------------------------------------- */
/* Item / composition / dependency / provenance-edge parsers                  */
/* ------------------------------------------------------------------------- */
static void item_free(CompItem *item) {
    size_t i;
    if (item == NULL) {
        return;
    }
    free(item->note);
    free(item->ref_json);
    free(item->comp_ref);
    free(item->label);
    for (i = 0; i < item->read_count; i++) {
        free(item->reads[i]);
    }
    free(item->reads);
    for (i = 0; i < item->optional_read_count; i++) {
        free(item->optional_reads[i]);
    }
    free(item->optional_reads);
    for (i = 0; i < item->child_count; i++) {
        item_free(&item->children[i]);
    }
    free(item->children);
    memset(item, 0, sizeof(*item));
}

static HoloCompError parse_item(const HoloJsonValue *v, const char *path,
                                long long expect_order, CompItem **out,
                                char *detail, size_t detail_len);

static HoloCompError parse_read_list(const HoloJsonValue *obj, const char *key,
                                     const char *path, char ***out_ids,
                                     size_t *out_count, char *detail,
                                     size_t detail_len) {
    const HoloJsonValue *arr = holo_json_get(obj, key);
    *out_ids = NULL;
    *out_count = 0;
    if (arr == NULL) {
        return HOLO_COMP_OK;
    }
    if (!j_is_arr(arr)) {
        snprintf(detail, detail_len, "%s.%s must be an array", path, key);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (holo_json_size(arr) > C_READS) {
        snprintf(detail, detail_len,
                 "%s.%s has %zu entries (max %d)", path, key,
                 holo_json_size(arr), C_READS);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    {
        size_t n = holo_json_size(arr);
        size_t i, j;
        char **ids;
        if (n == 0) {
            return HOLO_COMP_OK;
        }
        ids = (char **)calloc(n, sizeof(char *));
        if (ids == NULL) {
            snprintf(detail, detail_len, "out of memory");
            return HOLO_COMP_ERR_OUT_OF_MEMORY;
        }
        for (i = 0; i < n; i++) {
            const HoloJsonValue *e = holo_json_at(arr, i);
            const char *s;
            size_t len;
            if (!j_is_str(e)) {
                snprintf(detail, detail_len, "%s.%s[%zu] must be a string",
                         path, key, i);
                goto bad;
            }
            s = holo_json_get_string(e, &len);
            if (s == NULL || memchr(s, '\0', len) != NULL ||
                !valid_ident_n(s, len, 64)) {
                snprintf(detail, detail_len,
                         "%s.%s[%zu] is not a valid dependency id", path, key,
                         i);
                goto bad;
            }
            for (j = 0; j < i; j++) {
                if (strlen(ids[j]) == len && memcmp(ids[j], s, len) == 0) {
                    snprintf(detail, detail_len,
                             "%s.%s[%zu] duplicates dependency '%s'", path,
                             key, i, ids[j]);
                    goto bad;
                }
            }
            ids[i] = xstrndup(s, len);
            if (ids[i] == NULL) {
                snprintf(detail, detail_len, "out of memory");
                goto bad;
            }
        }
        *out_ids = ids;
        *out_count = n;
        return HOLO_COMP_OK;
    bad:
        for (j = 0; j < i; j++) {
            free(ids[j]);
        }
        free(ids);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
}

static HoloCompError parse_item(const HoloJsonValue *v, const char *path,
                                long long expect_order, CompItem **out,
                                char *detail, size_t detail_len) {
    static const char *const allowed[] = {
        "order",       "note",  "reads", "optional_reads",
        "pinned_sha256", "ref", "composition", "children"};
    const char *bad = NULL;
    CompItem *item;
    long long order = 0;
    const HoloJsonValue *hv;
    *out = NULL;
    if (!j_is_obj(v)) {
        snprintf(detail, detail_len, "%s must be an object", path);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (!j_only_keys(v, allowed, sizeof(allowed) / sizeof(allowed[0]), &bad)) {
        snprintf(detail, detail_len, "%s has unknown field '%s'", path,
                 bad ? bad : "?");
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    item = (CompItem *)calloc(1, sizeof(CompItem));
    if (item == NULL) {
        snprintf(detail, detail_len, "out of memory");
        return HOLO_COMP_ERR_OUT_OF_MEMORY;
    }
    hv = holo_json_get(v, "order");
    if (hv == NULL || !j_is_int(hv)) {
        snprintf(detail, detail_len, "%s.order must be an integer", path);
        goto corrupt;
    }
    holo_json_get_integer(hv, &order);
    if (order != expect_order) {
        snprintf(detail, detail_len,
                 "%s.order is %lld; items must be numbered 1..N in order "
                 "(expected %lld)",
                 path, order, expect_order);
        goto corrupt;
    }
    item->order = order;

    /* note */
    if (holo_json_get(v, "note") != NULL) {
        char *note = NULL;
        int r = j_str_dup(v, "note", 0, &note, path, detail, detail_len);
        if (r < 0) {
            goto corrupt;
        }
        if (strlen(note) > C_NOTE - 1) {
            snprintf(detail, detail_len, "%s.note is longer than %d bytes",
                     path, C_NOTE - 1);
            free(note);
            goto corrupt;
        }
        if (!utf8_valid((const unsigned char *)note, strlen(note))) {
            snprintf(detail, detail_len, "%s.note is not valid UTF-8", path);
            free(note);
            goto corrupt;
        }
        item->note = note;
    } else {
        item->note = xstrdup("");
    }
    if (item->note == NULL) {
        snprintf(detail, detail_len, "out of memory");
        goto oom;
    }

    /* pinned_sha256 */
    if (holo_json_get(v, "pinned_sha256") != NULL) {
        char pin[C_SHA];
        if (j_str_into(v, "pinned_sha256", 1, pin, sizeof(pin), path, detail,
                       detail_len) < 0) {
            goto corrupt;
        }
        if (!valid_sha(pin)) {
            snprintf(detail, detail_len,
                     "%s.pinned_sha256 must be 64 lowercase hex", path);
            goto corrupt;
        }
        item->has_pinned = 1;
        copy_str(item->pinned_sha, sizeof(item->pinned_sha), pin);
    }

    /* reads / optional_reads */
    {
        HoloCompError e = parse_read_list(v, "reads", path, &item->reads,
                                          &item->read_count, detail,
                                          detail_len);
        if (e != HOLO_COMP_OK) {
            goto fail_code;
        }
        e = parse_read_list(v, "optional_reads", path, &item->optional_reads,
                            &item->optional_read_count, detail, detail_len);
        if (e != HOLO_COMP_OK) {
            goto fail_code;
        }
    }

    {
        const HoloJsonValue *ref = holo_json_get(v, "ref");
        const HoloJsonValue *comp = holo_json_get(v, "composition");
        if (ref != NULL && comp != NULL) {
            snprintf(detail, detail_len,
                     "%s must not have both 'ref' and 'composition'", path);
            goto corrupt;
        }
        if (ref == NULL && comp == NULL) {
            snprintf(detail, detail_len,
                     "%s must have exactly one of 'ref' or 'composition'",
                     path);
            goto corrupt;
        }
        if (comp != NULL) {
            char comp_id[C_ID];
            const char *s;
            size_t len;
            if (!j_is_str(comp)) {
                snprintf(detail, detail_len, "%s.composition must be a string",
                         path);
                goto corrupt;
            }
            s = holo_json_get_string(comp, &len);
            if (s == NULL || memchr(s, '\0', len) != NULL ||
                !valid_ident_n(s, len, 64)) {
                snprintf(detail, detail_len,
                         "%s.composition is not a valid composition id", path);
                goto corrupt;
            }
            memcpy(comp_id, s, len);
            comp_id[len] = '\0';
            if (holo_json_get(v, "children") != NULL) {
                snprintf(detail, detail_len,
                         "%s: 'children' is only allowed on a 'ref' item",
                         path);
                goto corrupt;
            }
            item->has_ref = 0;
            item->comp_ref = xstrdup(comp_id);
            if (item->comp_ref == NULL) {
                snprintf(detail, detail_len, "out of memory");
                goto oom;
            }
            snprintf(item->node_key, sizeof(item->node_key), "C:%s", comp_id);
            item->label = xstrdup(comp_id);
            if (item->label == NULL) {
                snprintf(detail, detail_len, "out of memory");
                goto oom;
            }
        } else {
            char *canon = NULL;
            const HoloJsonValue *children;
            item->has_ref = 1;
            if (!j_is_obj(ref)) {
                snprintf(detail, detail_len, "%s.ref must be an object", path);
                goto corrupt;
            }
            if (json_value_canonical(ref, &canon) != 0) {
                snprintf(detail, detail_len, "out of memory");
                goto oom;
            }
            item->ref_json = canon;
            ref_identity(ref, item, path, detail, detail_len);
            if (item->node_key[0] == '\0') {
                if (strstr(detail, "out of memory") != NULL) {
                    goto oom;
                }
                if (detail[0] == '\0') {
                    snprintf(detail, detail_len,
                             "%s: cannot derive a structural node key from "
                             "the reference",
                             path);
                }
                goto fail_code;
            }
            children = holo_json_get(v, "children");
            if (children != NULL) {
                size_t n, i;
                if (!j_is_arr(children)) {
                    snprintf(detail, detail_len,
                             "%s.children must be an array", path);
                    goto corrupt;
                }
                n = holo_json_size(children);
                if (n > 0) {
                    item->children =
                        (CompItem *)calloc(n, sizeof(CompItem));
                    if (item->children == NULL) {
                        snprintf(detail, detail_len, "out of memory");
                        goto oom;
                    }
                    item->child_count = n;
                    item->has_children = 1;
                    for (i = 0; i < n; i++) {
                        char cpath[256];
                        CompItem *child = NULL;
                        HoloCompError e;
                        snprintf(cpath, sizeof(cpath), "%s.children[%zu]", path,
                                 i);
                        e = parse_item(holo_json_at(children, i), cpath,
                                       (long long)i + 1, &child, detail,
                                       detail_len);
                        if (e != HOLO_COMP_OK) {
                            size_t k;
                            for (k = 0; k < i; k++) {
                                item_free(&item->children[k]);
                            }
                            item->child_count = 0;
                            goto fail_code;
                        }
                        item->children[i] = *child;
                        free(child);
                    }
                }
            }
        }
    }
    *out = item;
    return HOLO_COMP_OK;

corrupt:
    item_free(item);
    return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
oom:
    item_free(item);
    return HOLO_COMP_ERR_OUT_OF_MEMORY;
fail_code:
    {
        int oom = strstr(detail, "out of memory") != NULL;
        item_free(item);
        return oom ? HOLO_COMP_ERR_OUT_OF_MEMORY
                   : HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
}

static void comp_free(CompComposition *c) {
    size_t i;
    if (c == NULL) {
        return;
    }
    free(c->id);
    free(c->repo);
    free(c->snapshot);
    free(c->title);
    for (i = 0; i < c->item_count; i++) {
        item_free(&c->items[i]);
    }
    free(c->items);
    memset(c, 0, sizeof(*c));
}

/* Parses one composition object.  `path` is used in details. */
static HoloCompError parse_composition(const HoloJsonValue *v, const char *path,
                                       CompComposition *out, char *detail,
                                       size_t detail_len) {
    static const char *const allowed[] = {"id", "repo", "snapshot", "title",
                                          "items"};
    const char *bad = NULL;
    const HoloJsonValue *items;
    size_t n, i;
    memset(out, 0, sizeof(*out));
    if (!j_is_obj(v)) {
        snprintf(detail, detail_len, "%s must be an object", path);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (!j_only_keys(v, allowed, sizeof(allowed) / sizeof(allowed[0]), &bad)) {
        snprintf(detail, detail_len, "%s has unknown field '%s'", path,
                 bad ? bad : "?");
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (j_str_dup(v, "id", 1, &out->id, path, detail, detail_len) < 0) {
        goto corrupt;
    }
    if (!valid_ident(out->id, 64)) {
        snprintf(detail, detail_len,
                 "%s.id '%s' is not a valid composition id", path, out->id);
        goto corrupt;
    }
    if (j_str_dup(v, "repo", 1, &out->repo, path, detail, detail_len) < 0) {
        goto corrupt;
    }
    if (!valid_repo(out->repo)) {
        snprintf(detail, detail_len, "%s.repo '%s' is not a valid repo id",
                 path, out->repo);
        goto corrupt;
    }
    if (j_str_dup(v, "snapshot", 1, &out->snapshot, path, detail,
                  detail_len) < 0) {
        goto corrupt;
    }
    if (is_mutable_token(out->snapshot) || !valid_ident(out->snapshot, 128)) {
        if (is_mutable_token(out->snapshot)) {
            snprintf(detail, detail_len,
                     "%s.snapshot '%s' is a mutable pointer; a composition "
                     "must name a fixed snapshot",
                     path, out->snapshot);
            goto fail_code;
        }
        snprintf(detail, detail_len, "%s.snapshot '%s' is not a valid snapshot id",
                 path, out->snapshot);
        goto corrupt;
    }
    if (holo_json_get(v, "title") != NULL) {
        if (j_str_dup(v, "title", 0, &out->title, path, detail,
                      detail_len) < 0) {
            goto corrupt;
        }
        if (strlen(out->title) > C_TITLE - 1) {
            snprintf(detail, detail_len, "%s.title is longer than %d bytes",
                     path, C_TITLE - 1);
            goto corrupt;
        }
        if (!utf8_valid((const unsigned char *)out->title,
                        strlen(out->title))) {
            snprintf(detail, detail_len, "%s.title is not valid UTF-8", path);
            goto corrupt;
        }
    }
    items = holo_json_get(v, "items");
    if (items == NULL || !j_is_arr(items)) {
        snprintf(detail, detail_len, "%s.items must be an array", path);
        goto corrupt;
    }
    n = holo_json_size(items);
    if (n > 0) {
        out->items = (CompItem *)calloc(n, sizeof(CompItem));
        if (out->items == NULL) {
            snprintf(detail, detail_len, "out of memory");
            goto oom;
        }
        out->item_count = n;
        for (i = 0; i < n; i++) {
            char ipath[160];
            CompItem *it = NULL;
            HoloCompError e;
            snprintf(ipath, sizeof(ipath), "%s.items[%zu]", path, i);
            e = parse_item(holo_json_at(items, i), ipath, (long long)i + 1,
                           &it, detail, detail_len);
            if (e != HOLO_COMP_OK) {
                comp_free(out);
                return e;
            }
            out->items[i] = *it;
            free(it);
        }
    }
    return HOLO_COMP_OK;

corrupt:
    comp_free(out);
    return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
fail_code:
    comp_free(out);
    return HOLO_COMP_ERR_MUTABLE_CURRENT_FORBIDDEN;
oom:
    comp_free(out);
    return HOLO_COMP_ERR_OUT_OF_MEMORY;
}

static int dep_kind_valid(const char *kind) {
    return strcmp(kind, C_DEP_KIND_LOCAL_TEXT) == 0 ||
           strcmp(kind, C_DEP_KIND_LOCAL_IMAGE) == 0 ||
           strcmp(kind, C_DEP_KIND_LOCAL_NOTE) == 0 ||
           strcmp(kind, C_DEP_KIND_EXTERNAL) == 0;
}

static void dep_free(CompDependency *d) {
    free(d->anchor_ref);
    memset(d, 0, sizeof(*d));
}

static HoloCompError parse_dependency(const HoloJsonValue *v, const char *path,
                                      CompDependency *out, char *detail,
                                      size_t detail_len) {
    static const char *const allowed[] = {
        "dep_id", "kind", "repo", "unit", "generation", "source",
        "anchor_ref", "content_sha256"};
    const char *bad = NULL;
    const HoloJsonValue *anchor;
    memset(out, 0, sizeof(*out));
    if (!j_is_obj(v)) {
        snprintf(detail, detail_len, "%s must be an object", path);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (!j_only_keys(v, allowed, sizeof(allowed) / sizeof(allowed[0]), &bad)) {
        snprintf(detail, detail_len, "%s has unknown field '%s'", path,
                 bad ? bad : "?");
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (j_str_into(v, "dep_id", 1, out->dep_id, sizeof(out->dep_id), path,
                   detail, detail_len) < 0) {
        goto corrupt;
    }
    if (!valid_ident(out->dep_id, 64)) {
        snprintf(detail, detail_len, "%s.dep_id '%s' is not valid", path,
                 out->dep_id);
        goto corrupt;
    }
    if (j_str_into(v, "kind", 1, out->kind, sizeof(out->kind), path, detail,
                   detail_len) < 0) {
        goto corrupt;
    }
    if (!dep_kind_valid(out->kind)) {
        snprintf(detail, detail_len,
                 "%s.kind '%s' is not one of local-text, local-image, "
                 "local-note, external",
                 path, out->kind);
        goto corrupt;
    }
    if (j_str_into(v, "repo", 1, out->repo, sizeof(out->repo), path, detail,
                   detail_len) < 0) {
        goto corrupt;
    }
    if (!valid_repo(out->repo)) {
        snprintf(detail, detail_len, "%s.repo '%s' is not a valid repo id",
                 path, out->repo);
        goto corrupt;
    }
    if (holo_json_get(v, "unit") != NULL) {
        if (j_str_into(v, "unit", 0, out->unit, sizeof(out->unit), path,
                       detail, detail_len) < 0) {
            goto corrupt;
        }
        if (out->unit[0] != '\0' && !valid_ident(out->unit, 64)) {
            snprintf(detail, detail_len, "%s.unit '%s' is not valid", path,
                     out->unit);
            goto corrupt;
        }
    }
    if (holo_json_get(v, "generation") != NULL) {
        if (j_str_into(v, "generation", 0, out->generation,
                       sizeof(out->generation), path, detail, detail_len) < 0) {
            goto corrupt;
        }
        if (out->generation[0] != '\0' &&
            !valid_ident(out->generation, 127)) {
            snprintf(detail, detail_len, "%s.generation '%s' is not valid",
                     path, out->generation);
            goto corrupt;
        }
    }
    if (holo_json_get(v, "source") != NULL) {
        if (j_str_into(v, "source", 0, out->source, sizeof(out->source), path,
                       detail, detail_len) < 0) {
            goto corrupt;
        }
        if (strlen(out->source) > sizeof(out->source) - 1) {
            snprintf(detail, detail_len, "%s.source is too long", path);
            goto corrupt;
        }
    }
    anchor = holo_json_get(v, "anchor_ref");
    if (anchor == NULL || !j_is_obj(anchor)) {
        snprintf(detail, detail_len,
                 "%s.anchor_ref is required and must be a holo.object-ref.v1 "
                 "object",
                 path);
        goto corrupt;
    }
    if (json_value_canonical(anchor, &out->anchor_ref) != 0) {
        snprintf(detail, detail_len, "out of memory");
        goto oom;
    }
    if (holo_json_get(v, "content_sha256") != NULL) {
        if (j_str_into(v, "content_sha256", 1, out->content_pin,
                       sizeof(out->content_pin), path, detail, detail_len) <
            0) {
            goto corrupt;
        }
        if (!valid_sha(out->content_pin)) {
            snprintf(detail, detail_len,
                     "%s.content_sha256 must be 64 lowercase hex", path);
            goto corrupt;
        }
        out->has_content_pin = 1;
    }
    return HOLO_COMP_OK;

corrupt:
    dep_free(out);
    return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
oom:
    dep_free(out);
    return HOLO_COMP_ERR_OUT_OF_MEMORY;
}

static void prov_free(CompProvEdge *e) {
    free(e->to_ref);
    memset(e, 0, sizeof(*e));
}

/* Extracts to_repo/to_object/to_facet/version snapshot/sha from a fixed
 * holo.object-ref.v1 target.  Mutable targets are PROVENANCE_FOLLOW_FORBIDDEN. */
static HoloCompError parse_prov_target(const HoloJsonValue *to,
                                       CompProvEdge *out, const char *path,
                                       char *detail, size_t detail_len) {
    const HoloJsonValue *v;
    const HoloJsonValue *ver;
    const HoloJsonValue *fac;
    const char *s;
    size_t len;
    char fmt[64];
    if (!j_is_obj(to)) {
        snprintf(detail, detail_len, "%s.to must be a holo.object-ref.v1 object",
                 path);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (j_str_into(to, "format", 1, fmt, sizeof(fmt), path, detail,
                   detail_len) < 0) {
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (strcmp(fmt, "holo.object-ref.v1") != 0) {
        snprintf(detail, detail_len, "%s.to format must be holo.object-ref.v1",
                 path);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (j_str_into(to, "repo", 1, out->to_repo, sizeof(out->to_repo), path,
                   detail, detail_len) < 0) {
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (j_str_into(to, "object", 1, out->to_object, sizeof(out->to_object),
                   path, detail, detail_len) < 0) {
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (!valid_repo(out->to_repo)) {
        snprintf(detail, detail_len, "%s.to.repo is not a valid repo id", path);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (!valid_object(out->to_object)) {
        snprintf(detail, detail_len, "%s.to.object is not a valid object id",
                 path);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    fac = holo_json_get(to, "facet");
    if (fac != NULL) {
        if (!j_is_obj(fac)) {
            snprintf(detail, detail_len, "%s.to.facet must be an object", path);
            return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
        }
        v = holo_json_get(fac, "role");
        if (v != NULL) {
            if (!j_is_str(v)) {
                snprintf(detail, detail_len,
                         "%s.to.facet.role must be a string", path);
                return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
            }
            s = holo_json_get_string(v, &len);
            if (s == NULL || len >= sizeof(out->to_facet)) {
                snprintf(detail, detail_len, "%s.to.facet.role is invalid",
                         path);
                return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
            }
            memcpy(out->to_facet, s, len);
            out->to_facet[len] = '\0';
        }
    }
    ver = holo_json_get(to, "version");
    if (!j_is_obj(ver)) {
        snprintf(detail, detail_len,
                 "%s.to.version is required (a pinned snapshot or generation)",
                 path);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (j_str_into(ver, "kind", 1, out->to_version_kind,
                   sizeof(out->to_version_kind), path, detail, detail_len) <
        0) {
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (strcmp(out->to_version_kind, "snapshot") == 0) {
        if (j_str_into(ver, "id", 1, out->to_snapshot, sizeof(out->to_snapshot),
                       path, detail, detail_len) < 0) {
            return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
        }
        if (is_mutable_token(out->to_snapshot)) {
            snprintf(detail, detail_len,
                     "%s.to pins mutable snapshot '%s'; provenance must not "
                     "follow CURRENT/latest",
                     path, out->to_snapshot);
            return HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN;
        }
        if (!valid_ident(out->to_snapshot, 128)) {
            snprintf(detail, detail_len, "%s.to snapshot id is invalid", path);
            return HOLO_COMP_ERR_REFERENCE_UNKNOWN;
        }
        out->has_to_snapshot = 1;
        snprintf(out->to_token, sizeof(out->to_token), "snapshot:%s",
                 out->to_snapshot);
        snprintf(out->to_version_value, sizeof(out->to_version_value), "%s",
                 out->to_snapshot);
    } else if (strcmp(out->to_version_kind, "generation") == 0) {
        char unit[C_UNIT];
        char gen[C_GEN];
        if (j_str_into(ver, "unit", 1, unit, sizeof(unit), path, detail,
                       detail_len) < 0) {
            return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
        }
        if (j_str_into(ver, "generation", 1, gen, sizeof(gen), path, detail,
                       detail_len) < 0) {
            return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
        }
        if (is_mutable_token(gen)) {
            snprintf(detail, detail_len,
                     "%s.to pins mutable generation '%s'", path, gen);
            return HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN;
        }
        snprintf(out->to_token, sizeof(out->to_token), "generation:%s@%s",
                 unit, gen);
        snprintf(out->to_version_value, sizeof(out->to_version_value), "%s@%s",
                 unit, gen);
    } else {
        /* Only a fixed snapshot or generation is a provenance target.
         * Kind-level pointers (current/latest/fallback/FALLBACK, the "*"
         * token, cursor, volume, ...) are not supported version kinds: 14.
         * A mutable token
         * in a valid kind's id/generation field is a "follow" attempt: 53
         * (handled above in the snapshot/generation branches). */
        snprintf(detail, detail_len,
                 "%s.to.version.kind '%s' is not supported; a provenance "
                 "target must pin a snapshot or generation",
                 path, out->to_version_kind);
        return HOLO_COMP_ERR_VERSION_KIND_FORBIDDEN;
    }
    v = holo_json_get(to, "check");
    if (v != NULL) {
        if (!j_is_obj(v)) {
            snprintf(detail, detail_len, "%s.to.check must be an object", path);
            return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
        }
        if (holo_json_get(v, "content_sha256") != NULL) {
            char sha[C_SHA];
            if (j_str_into(v, "content_sha256", 1, sha, sizeof(sha), path,
                           detail, detail_len) < 0) {
                return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
            }
            if (!valid_sha(sha)) {
                snprintf(detail, detail_len,
                         "%s.to.check.content_sha256 must be 64 lowercase hex",
                         path);
                return HOLO_COMP_ERR_DIGEST_FORMAT_INVALID;
            }
            out->has_to_sha = 1;
            copy_str(out->to_sha, sizeof(out->to_sha), sha);
        }
    }
    return HOLO_COMP_OK;
}

static HoloCompError parse_prov_edge(const HoloJsonValue *v, const char *path,
                                     CompProvEdge *out, char *detail,
                                     size_t detail_len) {
    static const char *const allowed[] = {
        "id", "kind", "from", "to", "operation_ref", "recorded_at",
        "recorded_by"};
    static const char *const from_allowed[] = {"repo", "object", "facet"};
    const char *bad = NULL;
    const HoloJsonValue *from;
    const HoloJsonValue *to;
    memset(out, 0, sizeof(*out));
    if (!j_is_obj(v)) {
        snprintf(detail, detail_len, "%s must be an object", path);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (!j_only_keys(v, allowed, sizeof(allowed) / sizeof(allowed[0]), &bad)) {
        snprintf(detail, detail_len, "%s has unknown field '%s'", path,
                 bad ? bad : "?");
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    if (j_str_into(v, "id", 1, out->id, sizeof(out->id), path, detail,
                   detail_len) < 0) {
        goto corrupt;
    }
    if (!valid_ident(out->id, 128)) {
        snprintf(detail, detail_len, "%s.id '%s' is not valid", path, out->id);
        goto corrupt;
    }
    if (j_str_into(v, "kind", 1, out->kind, sizeof(out->kind), path, detail,
                   detail_len) < 0) {
        goto corrupt;
    }
    if (!valid_ident(out->kind, 31)) {
        snprintf(detail, detail_len, "%s.kind '%s' is not valid", path,
                 out->kind);
        goto corrupt;
    }
    if (strcmp(out->kind, "composed_of") == 0 ||
        strcmp(out->kind, "part_of") == 0) {
        snprintf(detail, detail_len,
                 "%s.kind '%s' is a structural label; structural edges belong "
                 "to items, not provenance",
                 path, out->kind);
        goto corrupt;
    }
    from = holo_json_get(v, "from");
    if (from == NULL || !j_is_obj(from)) {
        snprintf(detail, detail_len, "%s.from is required and must be an object",
                 path);
        goto corrupt;
    }
    if (!j_only_keys(from, from_allowed,
                     sizeof(from_allowed) / sizeof(from_allowed[0]), &bad)) {
        snprintf(detail, detail_len, "%s.from has unknown field '%s'", path,
                 bad ? bad : "?");
        goto corrupt;
    }
    if (j_str_into(from, "repo", 1, out->from_repo, sizeof(out->from_repo),
                   path, detail, detail_len) < 0) {
        goto corrupt;
    }
    if (j_str_into(from, "object", 1, out->from_object,
                   sizeof(out->from_object), path, detail, detail_len) < 0) {
        goto corrupt;
    }
    if (!valid_repo(out->from_repo) || !valid_object(out->from_object)) {
        snprintf(detail, detail_len, "%s.from repo/object is invalid", path);
        goto corrupt;
    }
    if (holo_json_get(from, "facet") != NULL) {
        if (j_str_into(from, "facet", 0, out->from_facet,
                       sizeof(out->from_facet), path, detail, detail_len) < 0) {
            goto corrupt;
        }
        if (out->from_facet[0] != '\0' && !valid_ident(out->from_facet, 31)) {
            snprintf(detail, detail_len, "%s.from.facet is invalid", path);
            goto corrupt;
        }
    }
    to = holo_json_get(v, "to");
    if (to == NULL) {
        snprintf(detail, detail_len, "%s.to is required", path);
        goto corrupt;
    }
    {
        HoloCompError e = parse_prov_target(to, out, path, detail, detail_len);
        if (e != HOLO_COMP_OK) {
            prov_free(out);
            return e;
        }
    }
    if (json_value_canonical(to, &out->to_ref) != 0) {
        snprintf(detail, detail_len, "out of memory");
        goto oom;
    }
    if (holo_json_get(v, "operation_ref") != NULL) {
        if (j_str_into(v, "operation_ref", 0, out->operation_ref,
                       sizeof(out->operation_ref), path, detail, detail_len) <
            0) {
            goto corrupt;
        }
    }
    if (holo_json_get(v, "recorded_at") != NULL) {
        if (j_str_into(v, "recorded_at", 0, out->recorded_at,
                       sizeof(out->recorded_at), path, detail, detail_len) <
            0) {
            goto corrupt;
        }
    }
    if (holo_json_get(v, "recorded_by") != NULL) {
        if (j_str_into(v, "recorded_by", 0, out->recorded_by,
                       sizeof(out->recorded_by), path, detail, detail_len) <
            0) {
            goto corrupt;
        }
    }
    return HOLO_COMP_OK;

corrupt:
    prov_free(out);
    return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
oom:
    prov_free(out);
    return HOLO_COMP_ERR_OUT_OF_MEMORY;
}

/* ------------------------------------------------------------------------- */
/* Store state reset / node registry                                          */
/* ------------------------------------------------------------------------- */
static void store_reset(HoloCompositionStore *store) {
    size_t i;
    for (i = 0; i < store->dep_count; i++) {
        dep_free(&store->deps[i]);
    }
    free(store->deps);
    store->deps = NULL;
    store->dep_count = 0;
    store->dep_cap = 0;
    for (i = 0; i < store->comp_count; i++) {
        comp_free(&store->comps[i]);
    }
    free(store->comps);
    store->comps = NULL;
    store->comp_count = 0;
    store->comp_cap = 0;
    for (i = 0; i < store->prov_count; i++) {
        prov_free(&store->prov[i]);
    }
    free(store->prov);
    store->prov = NULL;
    store->prov_count = 0;
    store->prov_cap = 0;
    for (i = 0; i < store->node_count; i++) {
        free(store->nodes[i].label);
    }
    free(store->nodes);
    store->nodes = NULL;
    store->node_count = 0;
    store->node_cap = 0;
    store->total_items = 0;
}

static CompNode *node_find(const HoloCompositionStore *store, const char *key) {
    size_t i;
    for (i = 0; i < store->node_count; i++) {
        if (strcmp(store->nodes[i].key, key) == 0) {
            return &store->nodes[i];
        }
    }
    return NULL;
}

static const CompComposition *comp_find(const HoloCompositionStore *store,
                                        const char *id) {
    size_t i;
    for (i = 0; i < store->comp_count; i++) {
        if (strcmp(store->comps[i].id, id) == 0) {
            return &store->comps[i];
        }
    }
    return NULL;
}

static CompNode *node_upsert(HoloCompositionStore *store, const char *key,
                             int is_comp, const CompItem *children,
                             size_t child_count, const char *label,
                             char *detail, size_t detail_len) {
    CompNode *n = node_find(store, key);
    if (n == NULL) {
        if (store->node_count == store->node_cap) {
            size_t cap = store->node_cap ? store->node_cap * 2 : 64;
            CompNode *next =
                (CompNode *)realloc(store->nodes, cap * sizeof(CompNode));
            if (next == NULL) {
                snprintf(detail, detail_len, "out of memory");
                return NULL;
            }
            store->nodes = next;
            store->node_cap = cap;
        }
        n = &store->nodes[store->node_count++];
        memset(n, 0, sizeof(*n));
        copy_str(n->key, sizeof(n->key), key);
        n->is_comp = is_comp;
        n->children = children;
        n->child_count = child_count;
        n->has_children = child_count > 0;
        n->label = xstrdup(label);
        if (n->label == NULL) {
            snprintf(detail, detail_len, "out of memory");
            return NULL;
        }
    } else {
        if (n->is_comp != is_comp) {
            snprintf(detail, detail_len,
                     "node key collision between composition and reference");
            return NULL;
        }
        if (child_count > 0) {
            n->has_children = 1;
            n->children = children;
            n->child_count = child_count;
        }
    }
    n->occurrences++;
    return n;
}

/* Walks every item occurrence to build the node registry and enforce the
 * "inline children only on a reference node that occurs once" rule. */
static HoloCompError walk_items(HoloCompositionStore *store, CompItem *items,
                                size_t count, char *detail,
                                size_t detail_len) {
    size_t i;
    for (i = 0; i < count; i++) {
        CompItem *it = &items[i];
        store->total_items++;
        if (it->has_ref) {
            CompNode *n = node_upsert(store, it->node_key, 0,
                                      it->has_children ? it->children : NULL,
                                      it->has_children ? it->child_count : 0,
                                      it->label ? it->label : "ref", detail,
                                      detail_len);
            if (n == NULL) {
                return detail[0] != '\0' &&
                               strstr(detail, "out of memory") != NULL
                           ? HOLO_COMP_ERR_OUT_OF_MEMORY
                           : HOLO_COMP_ERR_COMPOSITION_CORRUPT;
            }
            if (it->has_children) {
                HoloCompError e =
                    walk_items(store, it->children, it->child_count, detail,
                               detail_len);
                if (e != HOLO_COMP_OK) {
                    return e;
                }
            }
        }
    }
    return HOLO_COMP_OK;
}

static HoloCompError build_nodes(HoloCompositionStore *store, char *detail,
                                 size_t detail_len) {
    size_t i;
    HoloCompError e;
    for (i = 0; i < store->node_count; i++) {
        free(store->nodes[i].label);
    }
    free(store->nodes);
    store->nodes = NULL;
    store->node_count = 0;
    store->node_cap = 0;
    store->total_items = 0;

    for (i = 0; i < store->comp_count; i++) {
        CompComposition *c = &store->comps[i];
        char key[C_KEY];
        char label[C_LABEL];
        snprintf(key, sizeof(key), "C:%s", c->id);
        snprintf(label, sizeof(label), "%s", c->id);
        if (node_upsert(store, key, 1, c->items, c->item_count, label, detail,
                        detail_len) == NULL) {
            return strstr(detail, "out of memory") != NULL
                       ? HOLO_COMP_ERR_OUT_OF_MEMORY
                       : HOLO_COMP_ERR_COMPOSITION_CORRUPT;
        }
        e = walk_items(store, c->items, c->item_count, detail, detail_len);
        if (e != HOLO_COMP_OK) {
            return e;
        }
    }
    for (i = 0; i < store->node_count; i++) {
        CompNode *n = &store->nodes[i];
        if (!n->is_comp && n->occurrences > 1 && n->has_children) {
            snprintf(detail, detail_len,
                     "reference node %s occurs %zu times and carries inline "
                     "children; inline children are only allowed on a "
                     "reference node that occurs exactly once (use a named "
                     "child composition for shared subtrees)",
                     n->label ? n->label : "?", n->occurrences);
            return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
        }
    }
    return HOLO_COMP_OK;
}

/* ------------------------------------------------------------------------- */
/* Store parsing                                                              */
/* ------------------------------------------------------------------------- */
static HoloCompError store_parse(HoloCompositionStore *store, const char *bytes,
                                 size_t len, char *error, size_t error_len) {
    static const char *const root_allowed[] = {"format", "dependencies",
                                               "compositions",
                                               "provenance_edges"};
    const char *bad = NULL;
    HoloJson *doc = NULL;
    const HoloJsonValue *root;
    char detail[C_DETAIL];
    char jerr[200];
    char fmt[64];
    const HoloJsonValue *arr;
    size_t i;
    HoloCompError e = HOLO_COMP_OK;
    detail[0] = '\0';
    jerr[0] = '\0';
    store->total_items = 0;

    doc = holo_json_parse(bytes, len, jerr, sizeof(jerr));
    if (doc == NULL) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_COMPOSITION_CORRUPT,
                        "compositions.json is not valid JSON: %s", jerr);
    }
    root = holo_json_root(doc);
    if (!j_is_obj(root)) {
        holo_json_free(doc);
        return fail_msg(error, error_len, HOLO_COMP_ERR_COMPOSITION_CORRUPT,
                        "compositions.json root must be an object");
    }
    e = scan_forbidden(root, "store", detail, sizeof(detail));
    if (e != HOLO_COMP_OK) {
        holo_json_free(doc);
        return fail_msg(error, error_len, e, "%s", detail);
    }
    if (!j_only_keys(root, root_allowed,
                     sizeof(root_allowed) / sizeof(root_allowed[0]), &bad)) {
        /* Copy the offending field before freeing the JSON document (UAF
         * fix) and keep up to 511 bytes of the real name so long unknown
         * fields are reported without truncation. */
        char badcopy[512];
        snprintf(badcopy, sizeof(badcopy), "%s", bad ? bad : "?");
        holo_json_free(doc);
        return fail_msg(error, error_len, HOLO_COMP_ERR_COMPOSITION_CORRUPT,
                        "compositions.json has unknown field '%s'",
                        badcopy);
    }
    if (j_str_into(root, "format", 1, fmt, sizeof(fmt), "store", detail,
                   sizeof(detail)) < 0) {
        holo_json_free(doc);
        return fail_msg(error, error_len, HOLO_COMP_ERR_COMPOSITION_CORRUPT,
                        "%s", detail);
    }
    if (strcmp(fmt, HOLO_COMP_STORE_FORMAT) != 0) {
        holo_json_free(doc);
        return fail_msg(error, error_len,
                        HOLO_COMP_ERR_COMPOSITION_FORMAT_UNKNOWN,
                        "unsupported composition store format '%s' (want %s)",
                        fmt, HOLO_COMP_STORE_FORMAT);
    }

    arr = holo_json_get(root, "dependencies");
    if (arr != NULL) {
        if (!j_is_arr(arr)) {
            holo_json_free(doc);
            return fail_msg(error, error_len,
                            HOLO_COMP_ERR_COMPOSITION_CORRUPT,
                            "dependencies must be an array");
        }
        for (i = 0; i < holo_json_size(arr); i++) {
            CompDependency d;
            char path[64];
            size_t j;
            snprintf(path, sizeof(path), "dependencies[%zu]", i);
            e = parse_dependency(holo_json_at(arr, i), path, &d, detail,
                                 sizeof(detail));
            if (e != HOLO_COMP_OK) {
                holo_json_free(doc);
                return fail_msg(error, error_len, e, "%s", detail);
            }
            for (j = 0; j < store->dep_count; j++) {
                if (strcmp(store->deps[j].dep_id, d.dep_id) == 0) {
                    snprintf(detail, sizeof(detail),
                             "duplicate dependency id '%s'", d.dep_id);
                    dep_free(&d);
                    holo_json_free(doc);
                    return fail_msg(error, error_len,
                                    HOLO_COMP_ERR_COMPOSITION_CORRUPT, "%s",
                                    detail);
                }
            }
            if (store->dep_count == store->dep_cap) {
                size_t cap = store->dep_cap ? store->dep_cap * 2 : 8;
                CompDependency *next = (CompDependency *)realloc(
                    store->deps, cap * sizeof(CompDependency));
                if (next == NULL) {
                    dep_free(&d);
                    holo_json_free(doc);
                    return fail_msg(error, error_len,
                                    HOLO_COMP_ERR_OUT_OF_MEMORY, "out of memory");
                }
                store->deps = next;
                store->dep_cap = cap;
            }
            store->deps[store->dep_count++] = d;
        }
    }

    arr = holo_json_get(root, "compositions");
    if (arr != NULL) {
        if (!j_is_arr(arr)) {
            holo_json_free(doc);
            return fail_msg(error, error_len,
                            HOLO_COMP_ERR_COMPOSITION_CORRUPT,
                            "compositions must be an array");
        }
        for (i = 0; i < holo_json_size(arr); i++) {
            CompComposition c;
            char path[64];
            size_t j;
            snprintf(path, sizeof(path), "compositions[%zu]", i);
            e = parse_composition(holo_json_at(arr, i), path, &c, detail,
                                  sizeof(detail));
            if (e != HOLO_COMP_OK) {
                holo_json_free(doc);
                return fail_msg(error, error_len, e, "%s", detail);
            }
            for (j = 0; j < store->comp_count; j++) {
                if (strcmp(store->comps[j].id, c.id) == 0) {
                    snprintf(detail, sizeof(detail),
                             "duplicate composition id '%s'", c.id);
                    comp_free(&c);
                    holo_json_free(doc);
                    return fail_msg(error, error_len,
                                    HOLO_COMP_ERR_COMPOSITION_CORRUPT, "%s",
                                    detail);
                }
            }
            if (store->comp_count == store->comp_cap) {
                size_t cap = store->comp_cap ? store->comp_cap * 2 : 8;
                CompComposition *next = (CompComposition *)realloc(
                    store->comps, cap * sizeof(CompComposition));
                if (next == NULL) {
                    comp_free(&c);
                    holo_json_free(doc);
                    return fail_msg(error, error_len,
                                    HOLO_COMP_ERR_OUT_OF_MEMORY, "out of memory");
                }
                store->comps = next;
                store->comp_cap = cap;
            }
            store->comps[store->comp_count++] = c;
        }
    }

    arr = holo_json_get(root, "provenance_edges");
    if (arr != NULL) {
        if (!j_is_arr(arr)) {
            holo_json_free(doc);
            return fail_msg(error, error_len,
                            HOLO_COMP_ERR_COMPOSITION_CORRUPT,
                            "provenance_edges must be an array");
        }
        for (i = 0; i < holo_json_size(arr); i++) {
            CompProvEdge pe;
            char path[64];
            size_t j;
            snprintf(path, sizeof(path), "provenance_edges[%zu]", i);
            e = parse_prov_edge(holo_json_at(arr, i), path, &pe, detail,
                                sizeof(detail));
            if (e != HOLO_COMP_OK) {
                holo_json_free(doc);
                return fail_msg(error, error_len, e, "%s", detail);
            }
            for (j = 0; j < store->prov_count; j++) {
                if (strcmp(store->prov[j].id, pe.id) == 0) {
                    snprintf(detail, sizeof(detail),
                             "duplicate provenance edge id '%s'", pe.id);
                    prov_free(&pe);
                    holo_json_free(doc);
                    return fail_msg(error, error_len,
                                    HOLO_COMP_ERR_COMPOSITION_CORRUPT, "%s",
                                    detail);
                }
            }
            if (store->prov_count == store->prov_cap) {
                size_t cap = store->prov_cap ? store->prov_cap * 2 : 8;
                CompProvEdge *next = (CompProvEdge *)realloc(
                    store->prov, cap * sizeof(CompProvEdge));
                if (next == NULL) {
                    prov_free(&pe);
                    holo_json_free(doc);
                    return fail_msg(error, error_len,
                                    HOLO_COMP_ERR_OUT_OF_MEMORY, "out of memory");
                }
                store->prov = next;
                store->prov_cap = cap;
            }
            store->prov[store->prov_count++] = pe;
        }
    }

    holo_json_free(doc);
    e = build_nodes(store, detail, sizeof(detail));
    if (e != HOLO_COMP_OK) {
        return fail_msg(error, error_len, e, "%s", detail);
    }
    return HOLO_COMP_OK;
}

/* ------------------------------------------------------------------------- */
/* Store serialization                                                        */
/* ------------------------------------------------------------------------- */
static int serialize_items(StrBuf *sb, const CompItem *items, size_t count) {
    size_t i, k;
    if (sb_putc(sb, '[') != 0) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        const CompItem *it = &items[i];
        if (i > 0 && sb_putc(sb, ',') != 0) {
            return -1;
        }
        if (sb_puts(sb, "{\"order\":") != 0 ||
            sb_printf(sb, "%lld", it->order) != 0) {
            return -1;
        }
        if (it->note != NULL && it->note[0] != '\0' &&
            sb_kv_str(sb, "note", it->note) != 0) {
            return -1;
        }
        if (it->has_pinned &&
            sb_kv_str(sb, "pinned_sha256", it->pinned_sha) != 0) {
            return -1;
        }
        if (it->read_count > 0) {
            if (sb_puts(sb, ",\"reads\":[") != 0) {
                return -1;
            }
            for (k = 0; k < it->read_count; k++) {
                if (k > 0 && sb_putc(sb, ',') != 0) {
                    return -1;
                }
                if (sb_json_string(sb, it->reads[k]) != 0) {
                    return -1;
                }
            }
            if (sb_putc(sb, ']') != 0) {
                return -1;
            }
        }
        if (it->optional_read_count > 0) {
            if (sb_puts(sb, ",\"optional_reads\":[") != 0) {
                return -1;
            }
            for (k = 0; k < it->optional_read_count; k++) {
                if (k > 0 && sb_putc(sb, ',') != 0) {
                    return -1;
                }
                if (sb_json_string(sb, it->optional_reads[k]) != 0) {
                    return -1;
                }
            }
            if (sb_putc(sb, ']') != 0) {
                return -1;
            }
        }
        if (it->has_ref) {
            if (sb_puts(sb, ",\"ref\":") != 0 ||
                sb_puts(sb, it->ref_json) != 0) {
                return -1;
            }
        } else {
            if (sb_kv_str(sb, "composition", it->comp_ref) != 0) {
                return -1;
            }
        }
        if (it->has_children) {
            if (sb_puts(sb, ",\"children\":") != 0 ||
                serialize_items(sb, it->children, it->child_count) != 0) {
                return -1;
            }
        }
        if (sb_putc(sb, '}') != 0) {
            return -1;
        }
    }
    return sb_putc(sb, ']');
}

static int serialize_store(const HoloCompositionStore *store, char **out,
                           size_t *out_len) {
    StrBuf sb;
    size_t i;
    sb_init(&sb);
    if (sb_puts(&sb, "{\"format\":\"") != 0 ||
        sb_puts(&sb, HOLO_COMP_STORE_FORMAT) != 0 ||
        sb_puts(&sb, "\",\"dependencies\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < store->dep_count; i++) {
        const CompDependency *d = &store->deps[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"dep_id\":") != 0 ||
            sb_json_string(&sb, d->dep_id) != 0 ||
            sb_kv_str(&sb, "kind", d->kind) != 0 ||
            sb_kv_str(&sb, "repo", d->repo) != 0) {
            goto oom;
        }
        if (d->unit[0] != '\0' && sb_kv_str(&sb, "unit", d->unit) != 0) {
            goto oom;
        }
        if (d->generation[0] != '\0' &&
            sb_kv_str(&sb, "generation", d->generation) != 0) {
            goto oom;
        }
        if (d->source[0] != '\0' && sb_kv_str(&sb, "source", d->source) != 0) {
            goto oom;
        }
        if (sb_puts(&sb, ",\"anchor_ref\":") != 0 ||
            sb_puts(&sb, d->anchor_ref) != 0) {
            goto oom;
        }
        if (d->has_content_pin &&
            sb_kv_str(&sb, "content_sha256", d->content_pin) != 0) {
            goto oom;
        }
        if (sb_putc(&sb, '}') != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "],\"compositions\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < store->comp_count; i++) {
        const CompComposition *c = &store->comps[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"id\":") != 0 || sb_json_string(&sb, c->id) != 0 ||
            sb_kv_str(&sb, "repo", c->repo) != 0 ||
            sb_kv_str(&sb, "snapshot", c->snapshot) != 0) {
            goto oom;
        }
        if (c->title != NULL && c->title[0] != '\0' &&
            sb_kv_str(&sb, "title", c->title) != 0) {
            goto oom;
        }
        if (sb_puts(&sb, ",\"items\":") != 0 ||
            serialize_items(&sb, c->items, c->item_count) != 0) {
            goto oom;
        }
        if (sb_putc(&sb, '}') != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "],\"provenance_edges\":[") != 0) {
        goto oom;
    }
    for (i = 0; i < store->prov_count; i++) {
        const CompProvEdge *e = &store->prov[i];
        if (i > 0 && sb_putc(&sb, ',') != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "{\"id\":") != 0 || sb_json_string(&sb, e->id) != 0 ||
            sb_kv_str(&sb, "kind", e->kind) != 0 ||
            sb_puts(&sb, ",\"from\":{\"repo\":") != 0 ||
            sb_json_string(&sb, e->from_repo) != 0 ||
            sb_puts(&sb, ",\"object\":") != 0 ||
            sb_json_string(&sb, e->from_object) != 0) {
            goto oom;
        }
        if (e->from_facet[0] != '\0' &&
            sb_kv_str(&sb, "facet", e->from_facet) != 0) {
            goto oom;
        }
        if (sb_puts(&sb, "},\"to\":") != 0 || sb_puts(&sb, e->to_ref) != 0) {
            goto oom;
        }
        if (e->operation_ref[0] != '\0' &&
            sb_kv_str(&sb, "operation_ref", e->operation_ref) != 0) {
            goto oom;
        }
        if (e->recorded_at[0] != '\0' &&
            sb_kv_str(&sb, "recorded_at", e->recorded_at) != 0) {
            goto oom;
        }
        if (e->recorded_by[0] != '\0' &&
            sb_kv_str(&sb, "recorded_by", e->recorded_by) != 0) {
            goto oom;
        }
        if (sb_putc(&sb, '}') != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "]}\n") != 0) {
        goto oom;
    }
    *out = sb.data;
    *out_len = sb.len;
    return 0;
oom:
    sb_free(&sb);
    return -1;
}

/* ------------------------------------------------------------------------- */
/* Open / close / put / stats                                                 */
/* ------------------------------------------------------------------------- */
static const char empty_manifest[] =
    "{\"format\":\"holo.composition-store.v1\",\"dependencies\":[],"
    "\"compositions\":[],\"provenance_edges\":[]}\n";

/* Cursor key helpers (defined with the cursor code below). */
static HoloCompError cursor_key_create(const char *dir, char *error,
                                       size_t error_len);
static void cursor_key_rollback(const char *dir, int created_dir,
                                int remove_key);

HoloCompError holo_comp_open(const char *dir, int create,
                             HoloCompositionStore **out, char *error,
                             size_t error_len) {
    char fmt_path[1024];
    char manifest_path[1024];
    char *fmt_data = NULL;
    size_t fmt_len = 0;
    char *manifest_data = NULL;
    size_t manifest_len = 0;
    int fmt_exists = 0;
    int manifest_exists = 0;
    int has_format = 0;
    int created_dir = 0;
    HoloCompositionStore *store = NULL;
    HoloCompError e;

    if (out != NULL) {
        *out = NULL;
    }
    if (dir == NULL || dir[0] == '\0' || out == NULL) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "composition store directory is required");
    }
    if (strlen(dir) + 32 >= sizeof(store->dir)) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "composition store directory path is too long");
    }
    if (join_path(fmt_path, sizeof(fmt_path), dir, HOLO_COMP_FORMAT_FILE) != 0 ||
        join_path(manifest_path, sizeof(manifest_path), dir,
                  HOLO_COMP_MANIFEST_FILE) != 0) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "composition store directory path is too long");
    }
    {
        int state = holo_path_state(dir);
        if (state == 0) {
            if (!create) {
                return fail_msg(error, error_len,
                                HOLO_COMP_ERR_COMPOSITION_NOT_FOUND,
                                "composition store directory %s does not exist",
                                dir);
            }
            if (comp_mkdir(dir) != 0) {
                return fail_msg(error, error_len, HOLO_COMP_ERR_IO,
                                "cannot create composition store directory %s",
                                dir);
            }
            created_dir = 1;
        } else if (state < 0) {
            return fail_msg(error, error_len, HOLO_COMP_ERR_IO,
                            "cannot determine state of composition store "
                            "directory %s",
                            dir);
        }
    }

    if (read_file_optional(fmt_path, &fmt_data, &fmt_len, 64, &fmt_exists,
                           error, error_len) != 0) {
        free(fmt_data);
        return HOLO_COMP_ERR_IO;
    }
    if (fmt_exists) {
        size_t n = fmt_len;
        while (n > 0 && (fmt_data[n - 1] == '\n' || fmt_data[n - 1] == '\r' ||
                         fmt_data[n - 1] == ' ' || fmt_data[n - 1] == '\t')) {
            n--;
        }
        if (n != strlen(HOLO_COMP_STORE_MARKER) ||
            memcmp(fmt_data, HOLO_COMP_STORE_MARKER, n) != 0) {
            free(fmt_data);
            return fail_msg(error, error_len,
                            HOLO_COMP_ERR_COMPOSITION_FORMAT_UNKNOWN,
                            "unsupported composition store FORMAT (want %s)",
                            HOLO_COMP_STORE_MARKER);
        }
        has_format = 1;
        free(fmt_data);
    }

    if (read_file_optional(manifest_path, &manifest_data, &manifest_len,
                           MAX_MANIFEST_BYTES, &manifest_exists, error,
                           error_len) != 0) {
        free(manifest_data);
        return HOLO_COMP_ERR_IO;
    }
    if (!manifest_exists) {
        if (has_format) {
            free(manifest_data);
            return fail_msg(error, error_len,
                            HOLO_COMP_ERR_COMPOSITION_CORRUPT,
                            "FORMAT is present but compositions.json is "
                            "missing");
        }
        if (!create) {
            free(manifest_data);
            return fail_msg(error, error_len,
                            HOLO_COMP_ERR_COMPOSITION_NOT_FOUND,
                            "no composition store in %s", dir);
        }
        /* A brand-new store gets its cursor authentication key exactly once,
         * before FORMAT / compositions.json are written.  An existing store
         * (manifest present) never enters this branch: a missing or damaged
         * cursor.key is never created or repaired by open, so read-only and
         * replay opens cannot change the key. */
        e = cursor_key_create(dir, error, error_len);
        if (e != HOLO_COMP_OK) {
            cursor_key_rollback(dir, created_dir, 0);
            return e;
        }
        if (write_whole_file(fmt_path, HOLO_COMP_STORE_MARKER "\n",
                             strlen(HOLO_COMP_STORE_MARKER) + 1, error,
                             error_len) != 0) {
            cursor_key_rollback(dir, created_dir, 1);
            return fail_msg(error, error_len,
                            HOLO_COMP_ERR_ATOMIC_WRITE_FAILED,
                            "cannot write composition store FORMAT");
        }
        if (atomic_replace_file(dir, HOLO_COMP_MANIFEST_TMP,
                                HOLO_COMP_MANIFEST_FILE, empty_manifest,
                                sizeof(empty_manifest) - 1, error,
                                error_len) != 0) {
            holo_remove(fmt_path);
            cursor_key_rollback(dir, created_dir, 1);
            return HOLO_COMP_ERR_ATOMIC_WRITE_FAILED;
        }
        manifest_data = xstrdup(empty_manifest);
        if (manifest_data == NULL) {
            return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                            "out of memory");
        }
        manifest_len = sizeof(empty_manifest) - 1;
    } else if (!has_format) {
        free(manifest_data);
        return fail_msg(error, error_len,
                        HOLO_COMP_ERR_COMPOSITION_FORMAT_UNKNOWN,
                        "compositions.json is present but the FORMAT marker "
                        "is missing");
    }

    store = (HoloCompositionStore *)calloc(1, sizeof(HoloCompositionStore));
    if (store == NULL) {
        free(manifest_data);
        return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                        "out of memory");
    }
    copy_str(store->dir, sizeof(store->dir), dir);
    store->generation = 1;
    e = store_parse(store, manifest_data, manifest_len, error, error_len);
    if (e != HOLO_COMP_OK) {
        store_reset(store);
        free(manifest_data);
        free(store);
        return e;
    }
    store->last_manifest = manifest_data;
    store->last_manifest_len = manifest_len;
    holo_sha256_hex(manifest_data, manifest_len, store->manifest_sha);
    compute_store_id(dir, store->store_id);
    *out = store;
    return HOLO_COMP_OK;
}

void holo_comp_close(HoloCompositionStore *store) {
    if (store == NULL) {
        return;
    }
    store_reset(store);
    free(store->last_manifest);
    free(store);
}

/* Parses a single JSON object string (put API) after scanning forbidden
 * fields.  *doc_out owns the document. */
static HoloCompError parse_single(const char *json, const char *what,
                                  HoloJson **doc_out,
                                  const HoloJsonValue **root_out,
                                  char *detail, size_t detail_len) {
    char jerr[200];
    HoloJson *doc;
    const HoloJsonValue *root;
    HoloCompError e;
    char where[64];
    *doc_out = NULL;
    *root_out = NULL;
    if (json == NULL) {
        snprintf(detail, detail_len, "%s JSON is required", what);
        return HOLO_COMP_ERR_INVALID_ARGUMENT;
    }
    jerr[0] = '\0';
    doc = holo_json_parse(json, strlen(json), jerr, sizeof(jerr));
    if (doc == NULL) {
        snprintf(detail, detail_len, "%s is not valid JSON: %s", what, jerr);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    root = holo_json_root(doc);
    if (!j_is_obj(root)) {
        holo_json_free(doc);
        snprintf(detail, detail_len, "%s must be a JSON object", what);
        return HOLO_COMP_ERR_COMPOSITION_CORRUPT;
    }
    snprintf(where, sizeof(where), "%s", what);
    e = scan_forbidden(root, where, detail, detail_len);
    if (e != HOLO_COMP_OK) {
        holo_json_free(doc);
        return e;
    }
    *doc_out = doc;
    *root_out = root;
    return HOLO_COMP_OK;
}

/* Commits an in-memory mutation: serialize, write atomically, and on any
 * failure restore the last committed manifest (old state complete). */
static HoloCompError store_commit(HoloCompositionStore *store,
                                  const char *old_manifest,
                                  size_t old_manifest_len, char *error,
                                  size_t error_len) {
    char *bytes = NULL;
    size_t bytes_len = 0;
    char detail[C_DETAIL];
    detail[0] = '\0';
    if (serialize_store(store, &bytes, &bytes_len) != 0) {
        store_reset(store);
        if (old_manifest != NULL) {
            store_parse(store, old_manifest, old_manifest_len, detail,
                        sizeof(detail));
        }
        return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                        "out of memory serializing composition store");
    }
    if (atomic_replace_file(store->dir, HOLO_COMP_MANIFEST_TMP,
                            HOLO_COMP_MANIFEST_FILE, bytes, bytes_len, detail,
                            sizeof(detail)) != 0) {
        free(bytes);
        store_reset(store);
        if (old_manifest != NULL) {
            store_parse(store, old_manifest, old_manifest_len, detail,
                        sizeof(detail));
        }
        return fail_msg(error, error_len,
                        HOLO_COMP_ERR_ATOMIC_WRITE_FAILED,
                        "composition store write failed: %s", detail);
    }
    free(store->last_manifest);
    store->last_manifest = bytes;
    store->last_manifest_len = bytes_len;
    holo_sha256_hex(bytes, bytes_len, store->manifest_sha);
    store->generation++;
    return HOLO_COMP_OK;
}

HoloCompError holo_comp_put_composition(HoloCompositionStore *store,
                                        const char *comp_json, char *error,
                                        size_t error_len) {
    HoloJson *doc = NULL;
    const HoloJsonValue *root = NULL;
    CompComposition c;
    char detail[C_DETAIL];
    char *old = NULL;
    size_t old_len = 0;
    HoloCompError e;
    size_t i, idx = (size_t)-1;
    detail[0] = '\0';
    if (store == NULL || comp_json == NULL) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "store and composition JSON are required");
    }
    e = parse_single(comp_json, "composition", &doc, &root, detail,
                     sizeof(detail));
    if (e != HOLO_COMP_OK) {
        return fail_msg(error, error_len, e, "%s", detail);
    }
    e = parse_composition(root, "composition", &c, detail, sizeof(detail));
    holo_json_free(doc);
    if (e != HOLO_COMP_OK) {
        return fail_msg(error, error_len, e, "%s", detail);
    }
    /* Snapshot the old manifest so a failed commit can restore it. */
    if (store->last_manifest != NULL) {
        old = xstrndup(store->last_manifest, store->last_manifest_len);
        old_len = store->last_manifest_len;
        if (old == NULL) {
            comp_free(&c);
            return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                            "out of memory");
        }
    }
    for (i = 0; i < store->comp_count; i++) {
        if (strcmp(store->comps[i].id, c.id) == 0) {
            idx = i;
            break;
        }
    }
    if (idx != (size_t)-1) {
        comp_free(&store->comps[idx]);
        store->comps[idx] = c;
    } else {
        if (store->comp_count == store->comp_cap) {
            size_t cap = store->comp_cap ? store->comp_cap * 2 : 8;
            CompComposition *next = (CompComposition *)realloc(
                store->comps, cap * sizeof(CompComposition));
            if (next == NULL) {
                free(old);
                comp_free(&c);
                return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                                "out of memory");
            }
            store->comps = next;
            store->comp_cap = cap;
        }
        store->comps[store->comp_count++] = c;
    }
    e = build_nodes(store, detail, sizeof(detail));
    if (e != HOLO_COMP_OK) {
        free(old);
        store_reset(store);
        if (store->last_manifest != NULL) {
            char tmp[C_DETAIL];
            store_parse(store, store->last_manifest, store->last_manifest_len,
                        tmp, sizeof(tmp));
        }
        return fail_msg(error, error_len, e, "%s", detail);
    }
    e = store_commit(store, old, old_len, error, error_len);
    free(old);
    return e;
}

HoloCompError holo_comp_put_dependency(HoloCompositionStore *store,
                                       const char *dep_json, char *error,
                                       size_t error_len) {
    HoloJson *doc = NULL;
    const HoloJsonValue *root = NULL;
    CompDependency d;
    char detail[C_DETAIL];
    char *old = NULL;
    size_t old_len = 0;
    HoloCompError e;
    size_t i, idx = (size_t)-1;
    detail[0] = '\0';
    if (store == NULL || dep_json == NULL) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "store and dependency JSON are required");
    }
    e = parse_single(dep_json, "dependency", &doc, &root, detail,
                     sizeof(detail));
    if (e != HOLO_COMP_OK) {
        return fail_msg(error, error_len, e, "%s", detail);
    }
    e = parse_dependency(root, "dependency", &d, detail, sizeof(detail));
    holo_json_free(doc);
    if (e != HOLO_COMP_OK) {
        return fail_msg(error, error_len, e, "%s", detail);
    }
    if (store->last_manifest != NULL) {
        old = xstrndup(store->last_manifest, store->last_manifest_len);
        old_len = store->last_manifest_len;
        if (old == NULL) {
            dep_free(&d);
            return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                            "out of memory");
        }
    }
    for (i = 0; i < store->dep_count; i++) {
        if (strcmp(store->deps[i].dep_id, d.dep_id) == 0) {
            idx = i;
            break;
        }
    }
    if (idx != (size_t)-1) {
        dep_free(&store->deps[idx]);
        store->deps[idx] = d;
    } else {
        if (store->dep_count == store->dep_cap) {
            size_t cap = store->dep_cap ? store->dep_cap * 2 : 8;
            CompDependency *next =
                (CompDependency *)realloc(store->deps,
                                          cap * sizeof(CompDependency));
            if (next == NULL) {
                free(old);
                dep_free(&d);
                return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                                "out of memory");
            }
            store->deps = next;
            store->dep_cap = cap;
        }
        store->deps[store->dep_count++] = d;
    }
    e = store_commit(store, old, old_len, error, error_len);
    free(old);
    return e;
}

HoloCompError holo_comp_put_provenance_edge(HoloCompositionStore *store,
                                            const char *edge_json, char *error,
                                            size_t error_len) {
    HoloJson *doc = NULL;
    const HoloJsonValue *root = NULL;
    CompProvEdge pe;
    char detail[C_DETAIL];
    char *old = NULL;
    size_t old_len = 0;
    HoloCompError e;
    size_t i, idx = (size_t)-1;
    detail[0] = '\0';
    if (store == NULL || edge_json == NULL) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "store and provenance edge JSON are required");
    }
    e = parse_single(edge_json, "provenance edge", &doc, &root, detail,
                     sizeof(detail));
    if (e != HOLO_COMP_OK) {
        return fail_msg(error, error_len, e, "%s", detail);
    }
    e = parse_prov_edge(root, "provenance edge", &pe, detail, sizeof(detail));
    holo_json_free(doc);
    if (e != HOLO_COMP_OK) {
        return fail_msg(error, error_len, e, "%s", detail);
    }
    if (store->last_manifest != NULL) {
        old = xstrndup(store->last_manifest, store->last_manifest_len);
        old_len = store->last_manifest_len;
        if (old == NULL) {
            prov_free(&pe);
            return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                            "out of memory");
        }
    }
    for (i = 0; i < store->prov_count; i++) {
        if (strcmp(store->prov[i].id, pe.id) == 0) {
            idx = i;
            break;
        }
    }
    if (idx != (size_t)-1) {
        prov_free(&store->prov[idx]);
        store->prov[idx] = pe;
    } else {
        if (store->prov_count == store->prov_cap) {
            size_t cap = store->prov_cap ? store->prov_cap * 2 : 8;
            CompProvEdge *next = (CompProvEdge *)realloc(
                store->prov, cap * sizeof(CompProvEdge));
            if (next == NULL) {
                free(old);
                prov_free(&pe);
                return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                                "out of memory");
            }
            store->prov = next;
            store->prov_cap = cap;
        }
        store->prov[store->prov_count++] = pe;
    }
    e = store_commit(store, old, old_len, error, error_len);
    free(old);
    return e;
}

HoloCompError holo_comp_stats(const HoloCompositionStore *store,
                              HoloCompStats *out) {
    size_t i;
    if (store == NULL || out == NULL) {
        return HOLO_COMP_ERR_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    out->compositions = store->comp_count;
    out->dependencies = store->dep_count;
    out->provenance_edges = store->prov_count;
    out->items = store->total_items;
    for (i = 0; i < store->node_count; i++) {
        if (store->nodes[i].is_comp) {
            out->comp_nodes++;
        } else {
            out->ref_nodes++;
        }
    }
    return HOLO_COMP_OK;
}

/* ------------------------------------------------------------------------- */
/* Result helpers                                                             */
/* ------------------------------------------------------------------------- */
static void occ_init(HoloCompOccurrence *occ) {
    memset(occ, 0, sizeof(*occ));
    occ->pinned_matches = -1;
}

static void occ_free(HoloCompOccurrence *occ) {
    if (occ == NULL) {
        return;
    }
    free(occ->path);
    free(occ->selected);
    free(occ->deps);
    memset(occ, 0, sizeof(*occ));
}

void holo_comp_compose_result_clear(HoloCompComposeResult *result) {
    size_t i;
    if (result == NULL) {
        return;
    }
    for (i = 0; i < result->item_count; i++) {
        occ_free(&result->items[i]);
    }
    free(result->items);
    free(result->missing_optional);
    memset(result, 0, sizeof(*result));
}

void holo_comp_traverse_result_clear(HoloCompTraverseResult *result) {
    size_t i;
    if (result == NULL) {
        return;
    }
    for (i = 0; i < result->occurrence_count; i++) {
        occ_free(&result->occurrences[i]);
    }
    free(result->occurrences);
    for (i = 0; i < result->duplicate_reach_count; i++) {
        free(result->duplicate_reaches[i]);
    }
    free(result->duplicate_reaches);
    free(result->missing_optional);
    free(result->next_cursor);
    free(result->cycle_path);
    memset(result, 0, sizeof(*result));
}

void holo_comp_provenance_result_clear(HoloCompProvenanceResult *result) {
    size_t i;
    if (result == NULL) {
        return;
    }
    free(result->cycle_path);
    for (i = 0; i < result->cycle_edge_count; i++) {
        free(result->cycle_edges[i]);
    }
    free(result->cycle_edges);
    for (i = 0; i < result->cycle_contains_count; i++) {
        free(result->cycle_contains[i]);
    }
    free(result->cycle_contains);
    for (i = 0; i < result->unknown_target_count; i++) {
        free(result->unknown_targets[i]);
    }
    free(result->unknown_targets);
    free(result->edges);
    for (i = 0; i < result->visited_count; i++) {
        free(result->visited[i]);
    }
    free(result->visited);
    memset(result, 0, sizeof(*result));
}

static void status_for_error(HoloCompOutcome outcome, HoloCompError e,
                             char *dst, size_t cap) {
    const char *s;
    if (outcome == HOLO_COMP_OUTCOME_OK) {
        s = "ok";
    } else if (outcome == HOLO_COMP_OUTCOME_REJECTED) {
        s = "rejected";
    } else {
        switch (e) {
        case HOLO_COMP_ERR_EXTERNAL_REPO_OFFLINE:
            s = "external_repo_offline";
            break;
        case HOLO_COMP_ERR_REQUIRED_DEPENDENCY_MISSING:
            s = "required_dependency_missing";
            break;
        case HOLO_COMP_ERR_REPO_NOT_MOUNTED:
            s = "repo_not_mounted";
            break;
        case HOLO_COMP_ERR_VERSION_NOT_RETAINED:
            s = "version_not_retained";
            break;
        case HOLO_COMP_ERR_IMAGE_MISSING_PAGE_IMAGE:
            s = "missing_page_image";
            break;
        case HOLO_COMP_ERR_IMAGE_TEXT_ONLY_VARIANT:
            s = "text_only_variant";
            break;
        case HOLO_COMP_ERR_PLUGIN_NOT_INSTALLED:
            s = "plugin_not_installed";
            break;
        default:
            s = "unavailable";
            break;
        }
    }
    copy_str(dst, cap, s);
}

/* Target-unknown class of A02 rejections: a structural reference whose target
 * object/facet/version/repo does not exist.  In compose the concrete K1 error
 * is kept; in traverse it is reported as REFERENCE_UNKNOWN (K1 §7.3/N68), and
 * in a dependency it becomes REQUIRED_DEPENDENCY_MISSING. */
static int is_missing_target(HoloCompError e) {
    switch (e) {
    case HOLO_COMP_ERR_REPO_UNKNOWN:
    case HOLO_COMP_ERR_VERSION_NOT_FOUND:
    case HOLO_COMP_ERR_UNIT_UNKNOWN:
    case HOLO_COMP_ERR_OBJECT_NOT_FOUND:
    case HOLO_COMP_ERR_OBJECT_NOT_IN_VERSION:
    case HOLO_COMP_ERR_FACET_NOT_FOUND:
    case HOLO_COMP_ERR_FACET_REQUIRED:
        return 1;
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------------- */
/* Read-dependency evaluation                                                 */
/* ------------------------------------------------------------------------- */
typedef struct {
    int state; /* 0 available, 1 unavailable, 2 rejected definition error */
    HoloCompError error;
    char detail[160];
} DepResult;

static HoloCompError dep_resolve(const HoloCompositionStore *store,
                                 const HoloObjRefRegistry *reg,
                                 const char *dep_id, DepResult *out,
                                 char *detail, size_t detail_len) {
    const CompDependency *dep = NULL;
    size_t i;
    HoloObjRefResult res;
    HoloObjRefError aerr;
    memset(out, 0, sizeof(*out));
    out->error = HOLO_COMP_OK;
    out->detail[0] = '\0';
    for (i = 0; i < store->dep_count; i++) {
        if (strcmp(store->deps[i].dep_id, dep_id) == 0) {
            dep = &store->deps[i];
            break;
        }
    }
    if (dep == NULL) {
        out->state = 2;
        out->error = HOLO_COMP_ERR_DEPENDENCY_UNKNOWN;
        snprintf(detail, detail_len, "dependency '%s' is not declared", dep_id);
        return HOLO_COMP_ERR_DEPENDENCY_UNKNOWN;
    }
    memset(&res, 0, sizeof(res));
    aerr = holo_objref_resolve(reg, dep->anchor_ref, &res, NULL, 0);
    if (aerr == HOLO_OBJREF_OK && res.outcome == HOLO_OBJREF_OUTCOME_OK) {
        if (strcmp(dep->repo, res.repo) != 0) {
            out->state = 2;
            out->error = HOLO_COMP_ERR_COMPOSITION_CORRUPT;
            snprintf(detail, detail_len,
                     "dependency '%s' declares repo %s but its anchor "
                     "resolves in repo %s",
                     dep_id, dep->repo, res.repo);
            holo_objref_result_clear(&res);
            return HOLO_COMP_OK;
        }
        if (dep->unit[0] != '\0' && strcmp(dep->unit, res.unit) != 0) {
            out->state = 2;
            out->error = HOLO_COMP_ERR_COMPOSITION_CORRUPT;
            snprintf(detail, detail_len,
                     "dependency '%s' declares unit %s but its anchor "
                     "resolves in unit %s",
                     dep_id, dep->unit, res.unit);
            holo_objref_result_clear(&res);
            return HOLO_COMP_OK;
        }
        if (dep->generation[0] != '\0' &&
            strcmp(dep->generation, res.resolved_generation) != 0) {
            out->state = 2;
            out->error = HOLO_COMP_ERR_COMPOSITION_CORRUPT;
            snprintf(detail, detail_len,
                     "dependency '%s' declares generation %s but its anchor "
                     "resolves to generation %s",
                     dep_id, dep->generation, res.resolved_generation);
            holo_objref_result_clear(&res);
            return HOLO_COMP_OK;
        }
        if (dep->has_content_pin &&
            strcmp(dep->content_pin, res.selected_sha256) != 0) {
            out->state = 2;
            out->error = HOLO_COMP_ERR_DIGEST_MISMATCH;
            snprintf(detail, detail_len,
                     "dependency '%s' content pin %s does not match the "
                     "selected digest %s",
                     dep_id, dep->content_pin, res.selected_sha256);
            holo_objref_result_clear(&res);
            return HOLO_COMP_OK;
        }
        out->state = 0;
        out->error = HOLO_COMP_OK;
        holo_objref_result_clear(&res);
        return HOLO_COMP_OK;
    }
    if (res.outcome == HOLO_OBJREF_OUTCOME_UNAVAILABLE ||
        holo_comp_error_outcome((HoloCompError)aerr) ==
            HOLO_COMP_OUTCOME_UNAVAILABLE) {
        out->state = 1;
        out->error = (HoloCompError)aerr;
        snprintf(detail, detail_len, "dependency '%s' is unavailable (%s)",
                 dep_id, holo_objref_error_name(aerr));
    } else if (is_missing_target((HoloCompError)aerr)) {
        out->state = 1;
        out->error = HOLO_COMP_ERR_REQUIRED_DEPENDENCY_MISSING;
        snprintf(detail, detail_len,
                 "dependency '%s' anchor target is missing or unknown (%s)",
                 dep_id, holo_objref_error_name(aerr));
    } else {
        out->state = 2;
        out->error = (HoloCompError)aerr;
        snprintf(detail, detail_len, "dependency '%s' anchor rejected (%s): %s",
                 dep_id, holo_objref_error_name(aerr), res.error_detail);
    }
    holo_objref_result_clear(&res);
    return HOLO_COMP_OK;
}

/* ------------------------------------------------------------------------- */
/* Occurrence evaluation                                                      */
/* ------------------------------------------------------------------------- */
static void fill_occ_identity(HoloCompOccurrence *occ, const CompItem *item,
                              int order, int depth, size_t visit,
                              const char *path) {
    occ_init(occ);
    occ->visit = visit;
    occ->depth = depth;
    occ->order = order;
    occ->kind =
        item->has_ref ? HOLO_COMP_NODE_REF : HOLO_COMP_NODE_COMPOSITION;
    copy_str(occ->node_key, sizeof(occ->node_key), item->node_key);
    if (!item->has_ref) {
        copy_str(occ->comp_id, sizeof(occ->comp_id), item->comp_ref);
    }
    copy_str(occ->repo, sizeof(occ->repo), item->repo);
    copy_str(occ->object, sizeof(occ->object), item->object);
    copy_str(occ->facet, sizeof(occ->facet), item->facet);
    copy_str(occ->version_kind, sizeof(occ->version_kind),
             item->version_kind);
    copy_str(occ->version_value, sizeof(occ->version_value),
             item->version_value);
    copy_str(occ->note, sizeof(occ->note), item->note ? item->note : "");
    occ->has_pinned = item->has_pinned;
    if (item->has_pinned) {
        copy_str(occ->pinned_sha256, sizeof(occ->pinned_sha256),
                 item->pinned_sha);
    }
    occ->pinned_matches = -1;
    if (path != NULL) {
        occ->path = xstrdup(path);
    } else if (item->label != NULL) {
        occ->path = xstrdup(item->label);
    } else {
        occ->path = xstrdup("item");
    }
}

static void fill_occ_rejected(HoloCompOccurrence *occ, HoloCompError e) {
    occ->outcome = HOLO_COMP_OUTCOME_REJECTED;
    occ->error = e;
    copy_str(occ->error_name, sizeof(occ->error_name), holo_comp_error_name(e));
    copy_str(occ->source_status, sizeof(occ->source_status), "rejected");
}

static int occ_append_dep(HoloCompOccurrence *occ, size_t cap, size_t *used,
                          const char *dep_id, int optional, int order,
                          int available, HoloCompError error) {
    HoloCompDepStatus *d;
    if (*used >= cap) {
        return -1;
    }
    d = &occ->deps[*used];
    memset(d, 0, sizeof(*d));
    copy_str(d->dep_id, sizeof(d->dep_id), dep_id);
    d->optional = optional;
    d->available = available;
    d->error = available ? HOLO_COMP_OK : error;
    copy_str(d->error_name, sizeof(d->error_name),
             holo_comp_error_name(d->error));
    d->item_order = order;
    (*used)++;
    occ->dep_count = *used;
    return 0;
}

/*
 * Returns the fixed content digest recorded on the A02 `promoted_from` edge
 * for (repo, object).  This is the K1 §7.1 source content digest
 * (`to_content_sha256`), independent of any byte-range/selector narrowing.
 */
static int promoted_edge_digest(const HoloObjRefRegistry *reg, const char *repo,
                                const char *object, char out[65]) {
    size_t n = holo_objref_provenance_count(reg);
    size_t i;
    if (out != NULL) {
        out[0] = '\0';
    }
    for (i = 0; i < n; i++) {
        HoloObjRefProvenanceEdge pe;
        memset(&pe, 0, sizeof(pe));
        if (holo_objref_provenance_get(reg, i, &pe) != HOLO_OBJREF_OK) {
            continue;
        }
        if (strcmp(pe.kind, "promoted_from") == 0 &&
            strcmp(pe.from_repo, repo) == 0 &&
            strcmp(pe.from_object, object) == 0) {
            copy_str(out, 65, pe.to_content_sha256);
            return 1;
        }
    }
    return 0;
}

/*
 * Evaluates one item occurrence.  Returns HOLO_COMP_OK when the occurrence
 * was evaluated (ok/unavailable/rejected); returns a non-OK code only for a
 * hard definition error (undeclared dependency id, dependency whose anchor
 * definition is malformed / content pin mismatched / metadata inconsistent).
 * `*target_unknown` is set when the target does not exist (missing
 * composition or missing A02 target).  `*hard_error` is set when the return
 * value is non-OK.
 */
static HoloCompError occ_eval(const HoloCompositionStore *store,
                              const HoloObjRefRegistry *reg,
                              const CompItem *item, int order, int depth,
                              size_t visit, const char *path,
                              HoloCompOccurrence *occ, int *target_unknown,
                              int *hard_error, char *detail,
                              size_t detail_len) {
    size_t cap = item->read_count + item->optional_read_count;
    size_t used = 0;
    size_t k;
    int first_unavail = 0;
    HoloCompError first_unavail_err = HOLO_COMP_OK;

    *target_unknown = 0;
    *hard_error = 0;
    fill_occ_identity(occ, item, order, depth, visit, path);
    if (occ->path == NULL) {
        snprintf(detail, detail_len, "out of memory");
        *hard_error = 1;
        return HOLO_COMP_ERR_OUT_OF_MEMORY;
    }
    if (cap > 0) {
        occ->deps =
            (HoloCompDepStatus *)calloc(cap, sizeof(HoloCompDepStatus));
        if (occ->deps == NULL) {
            snprintf(detail, detail_len, "out of memory");
            *hard_error = 1;
            return HOLO_COMP_ERR_OUT_OF_MEMORY;
        }
    }

    /* 1. Required reads gate the item. */
    for (k = 0; k < item->read_count; k++) {
        DepResult dr;
        HoloCompError de =
            dep_resolve(store, reg, item->reads[k], &dr, detail, detail_len);
        if (de == HOLO_COMP_ERR_DEPENDENCY_UNKNOWN) {
            occ_append_dep(occ, cap, &used, item->reads[k], 0, order, 0,
                           HOLO_COMP_ERR_DEPENDENCY_UNKNOWN);
            fill_occ_rejected(occ, HOLO_COMP_ERR_DEPENDENCY_UNKNOWN);
            *hard_error = 1;
            return HOLO_COMP_ERR_DEPENDENCY_UNKNOWN;
        }
        if (dr.state == 2) {
            occ_append_dep(occ, cap, &used, item->reads[k], 0, order, 0,
                           dr.error);
            fill_occ_rejected(occ, dr.error);
            *hard_error = 1;
            snprintf(detail, detail_len, "%s", dr.detail);
            return dr.error;
        }
        occ_append_dep(occ, cap, &used, item->reads[k], 0, order,
                       dr.state == 0, dr.error);
        if (dr.state == 1 && !first_unavail) {
            first_unavail = 1;
            first_unavail_err = dr.error;
        }
    }
    if (first_unavail) {
        occ->outcome = HOLO_COMP_OUTCOME_UNAVAILABLE;
        occ->error = first_unavail_err;
        copy_str(occ->error_name, sizeof(occ->error_name),
                 holo_comp_error_name(first_unavail_err));
        status_for_error(occ->outcome, occ->error, occ->source_status,
                         sizeof(occ->source_status));
        return HOLO_COMP_OK;
    }

    /* 2. Resolve the reference (or verify the child composition exists). */
    if (!item->has_ref) {
        if (comp_find(store, item->comp_ref) == NULL) {
            fill_occ_rejected(occ, HOLO_COMP_ERR_REFERENCE_UNKNOWN);
            *target_unknown = 1;
            return HOLO_COMP_OK;
        }
        occ->outcome = HOLO_COMP_OUTCOME_OK;
        occ->error = HOLO_COMP_OK;
        copy_str(occ->error_name, sizeof(occ->error_name), "OK");
        copy_str(occ->source_status, sizeof(occ->source_status), "ok");
    } else {
        HoloObjRefResult res;
        HoloObjRefError aerr;
        memset(&res, 0, sizeof(res));
        aerr = holo_objref_resolve(reg, item->ref_json, &res, NULL, 0);
        if (aerr == HOLO_OBJREF_OK &&
            res.outcome == HOLO_OBJREF_OUTCOME_OK) {
            occ->outcome = HOLO_COMP_OUTCOME_OK;
            occ->error = HOLO_COMP_OK;
            copy_str(occ->error_name, sizeof(occ->error_name), "OK");
            copy_str(occ->source_status, sizeof(occ->source_status), "ok");
            copy_str(occ->resolved_snapshot, sizeof(occ->resolved_snapshot),
                     res.resolved_snapshot);
            copy_str(occ->resolved_generation, sizeof(occ->resolved_generation),
                     res.resolved_generation);
            copy_str(occ->content_sha256, sizeof(occ->content_sha256),
                     res.content_sha256);
            copy_str(occ->selected_sha256, sizeof(occ->selected_sha256),
                     res.selected_sha256);
            if (item->has_pinned) {
                occ->pinned_matches =
                    strcmp(item->pinned_sha, res.selected_sha256) == 0 ? 1 : 0;
                if (!occ->pinned_matches) {
                    fill_occ_rejected(occ, HOLO_COMP_ERR_DIGEST_MISMATCH);
                }
            }
            if (res.selected != NULL) {
                occ->selected = (unsigned char *)malloc(res.selected_len + 1);
                if (occ->selected == NULL) {
                    holo_objref_result_clear(&res);
                    snprintf(detail, detail_len, "out of memory");
                    *hard_error = 1;
                    return HOLO_COMP_ERR_OUT_OF_MEMORY;
                }
                if (res.selected_len > 0) {
                    memcpy(occ->selected, res.selected, res.selected_len);
                }
                occ->selected[res.selected_len] = '\0';
                occ->selected_len = res.selected_len;
            }
            {
                HoloObjRefPromotedFrom pf;
                memset(&pf, 0, sizeof(pf));
                if (holo_objref_promoted_from(reg, item->repo, item->object,
                                              &pf) == HOLO_OBJREF_OK &&
                    pf.present) {
                    occ->has_promoted_from = 1;
                    copy_str(occ->promoted_repo, sizeof(occ->promoted_repo),
                             pf.repo);
                    copy_str(occ->promoted_object,
                             sizeof(occ->promoted_object), pf.object);
                    copy_str(occ->promoted_facet, sizeof(occ->promoted_facet),
                             pf.facet);
                    copy_str(occ->promoted_snapshot,
                             sizeof(occ->promoted_snapshot), pf.snapshot);
                    {
                        char psha[65];
                        if (!promoted_edge_digest(reg, item->repo,
                                                  item->object, psha) ||
                            psha[0] == '\0') {
                            /* Fallback: the promoted object's full content
                             * digest is the source content digest (the
                             * selector-narrowed selected digest is not). */
                            copy_str(psha, sizeof(psha), res.content_sha256);
                        }
                        copy_str(occ->promoted_sha256,
                                 sizeof(occ->promoted_sha256), psha);
                    }
                }
            }
        } else {
            HoloCompError e = (HoloCompError)aerr;
            occ->outcome = res.outcome == HOLO_OBJREF_OUTCOME_UNAVAILABLE
                               ? HOLO_COMP_OUTCOME_UNAVAILABLE
                               : HOLO_COMP_OUTCOME_REJECTED;
            occ->error = e;
            copy_str(occ->error_name, sizeof(occ->error_name),
                     holo_objref_error_name(aerr));
            status_for_error(occ->outcome, e, occ->source_status,
                             sizeof(occ->source_status));
            if (occ->outcome == HOLO_COMP_OUTCOME_REJECTED &&
                is_missing_target(e)) {
                *target_unknown = 1;
            }
        }
        holo_objref_result_clear(&res);
        if (occ->outcome == HOLO_COMP_OUTCOME_UNAVAILABLE) {
            return HOLO_COMP_OK;
        }
    }

    /* 3. Optional reads never block the item; hard definition errors do. */
    for (k = 0; k < item->optional_read_count; k++) {
        DepResult dr;
        HoloCompError de = dep_resolve(store, reg, item->optional_reads[k], &dr,
                                       detail, detail_len);
        if (de == HOLO_COMP_ERR_DEPENDENCY_UNKNOWN) {
            occ_append_dep(occ, cap, &used, item->optional_reads[k], 1, order,
                           0, HOLO_COMP_ERR_DEPENDENCY_UNKNOWN);
            fill_occ_rejected(occ, HOLO_COMP_ERR_DEPENDENCY_UNKNOWN);
            *hard_error = 1;
            return HOLO_COMP_ERR_DEPENDENCY_UNKNOWN;
        }
        if (dr.state == 2) {
            occ_append_dep(occ, cap, &used, item->optional_reads[k], 1, order,
                           0, dr.error);
            fill_occ_rejected(occ, dr.error);
            *hard_error = 1;
            snprintf(detail, detail_len, "%s", dr.detail);
            return dr.error;
        }
        occ_append_dep(occ, cap, &used, item->optional_reads[k], 1, order,
                       dr.state == 0, dr.error);
    }
    return HOLO_COMP_OK;
}

/* Appends ownership of `occ` to an occurrence array. */
static int occ_array_append(HoloCompOccurrence **arr, size_t *count,
                            HoloCompOccurrence *occ) {
    HoloCompOccurrence *next =
        (HoloCompOccurrence *)realloc(*arr, (*count + 1) * sizeof(**arr));
    if (next == NULL) {
        return -1;
    }
    *arr = next;
    next[*count] = *occ;
    (*count)++;
    memset(occ, 0, sizeof(*occ));
    return 0;
}

/* Appends the unavailable optional deps of `occ` to a flat list. */
static int missing_opt_append(HoloCompDepStatus **arr, size_t *count,
                              const HoloCompOccurrence *occ) {
    size_t i;
    for (i = 0; i < occ->dep_count; i++) {
        const HoloCompDepStatus *d = &occ->deps[i];
        HoloCompDepStatus *next;
        if (!d->optional || d->available) {
            continue;
        }
        next =
            (HoloCompDepStatus *)realloc(*arr, (*count + 1) * sizeof(**arr));
        if (next == NULL) {
            return -1;
        }
        *arr = next;
        next[*count] = *d;
        (*count)++;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Compose (one level, ordered)                                               */
/* ------------------------------------------------------------------------- */
HoloCompError holo_comp_compose(const HoloCompositionStore *store,
                                const HoloObjRefRegistry *reg,
                                const char *composition_id,
                                HoloCompComposeResult *result, char *error,
                                size_t error_len) {
    const CompComposition *c;
    size_t i;
    HoloCompError first_rejected = HOLO_COMP_OK;
    int any_unavailable = 0;
    int any_rejected = 0;
    char detail[C_DETAIL];
    detail[0] = '\0';

    if (result == NULL) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "result is required");
    }
    holo_comp_compose_result_clear(result);
    if (store == NULL || reg == NULL || composition_id == NULL ||
        composition_id[0] == '\0') {
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_INVALID_ARGUMENT;
        copy_str(result->error_name, sizeof(result->error_name),
                 "INVALID_ARGUMENT");
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "store, registry and composition id are required");
    }
    c = comp_find(store, composition_id);
    if (c == NULL) {
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_COMPOSITION_NOT_FOUND;
        copy_str(result->error_name, sizeof(result->error_name),
                 "COMPOSITION_NOT_FOUND");
        snprintf(result->error_detail, sizeof(result->error_detail),
                 "composition '%s' is not in the store", composition_id);
        return fail_msg(error, error_len,
                        HOLO_COMP_ERR_COMPOSITION_NOT_FOUND,
                        "composition '%s' is not in the store",
                        composition_id);
    }
    copy_str(result->composition, sizeof(result->composition), c->id);
    copy_str(result->repo, sizeof(result->repo), c->repo);
    copy_str(result->snapshot, sizeof(result->snapshot), c->snapshot);
    copy_str(result->title, sizeof(result->title), c->title ? c->title : "");
    if (c->item_count > 0) {
        result->items = (HoloCompOccurrence *)calloc(
            c->item_count, sizeof(HoloCompOccurrence));
        if (result->items == NULL) {
            result->outcome = HOLO_COMP_OUTCOME_REJECTED;
            result->error = HOLO_COMP_ERR_OUT_OF_MEMORY;
            copy_str(result->error_name, sizeof(result->error_name),
                     "OUT_OF_MEMORY");
            return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                            "out of memory");
        }
    }
    for (i = 0; i < c->item_count; i++) {
        const CompItem *item = &c->items[i];
        HoloCompOccurrence *occ = &result->items[i];
        int tunk = 0, hard = 0;
        HoloCompError r;
        detail[0] = '\0';
        r = occ_eval(store, reg, item, (int)item->order, 0,
                     (size_t)item->order, NULL, occ, &tunk, &hard, detail,
                     sizeof(detail));
        result->item_count = i + 1;
        if (occ->outcome == HOLO_COMP_OUTCOME_REJECTED) {
            any_rejected = 1;
            if (first_rejected == HOLO_COMP_OK) {
                first_rejected = occ->error;
            }
        } else if (occ->outcome == HOLO_COMP_OUTCOME_UNAVAILABLE) {
            any_unavailable = 1;
        }
        if (occ->outcome == HOLO_COMP_OUTCOME_OK && occ->selected != NULL) {
            result->local_readable = 1;
        }
        if (missing_opt_append(&result->missing_optional,
                               &result->missing_optional_count, occ) != 0) {
            result->outcome = HOLO_COMP_OUTCOME_REJECTED;
            result->error = HOLO_COMP_ERR_OUT_OF_MEMORY;
            copy_str(result->error_name, sizeof(result->error_name),
                     "OUT_OF_MEMORY");
            return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                            "out of memory");
        }
        if (r != HOLO_COMP_OK) {
            /* Hard definition error: the occurrence is already rejected. */
            any_rejected = 1;
            if (first_rejected == HOLO_COMP_OK) {
                first_rejected = r;
            }
            if (result->error_detail[0] == '\0') {
                snprintf(result->error_detail, sizeof(result->error_detail),
                         "%s", detail);
            }
            /* Keep evaluating later items so the ordered list is complete. */
        }
    }
    if (any_rejected) {
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = first_rejected;
        copy_str(result->error_name, sizeof(result->error_name),
                 holo_comp_error_name(first_rejected));
        if (result->error_detail[0] == '\0') {
            snprintf(result->error_detail, sizeof(result->error_detail),
                     "composition item rejected: %s",
                     holo_comp_error_name(first_rejected));
        }
        return fail_msg(error, error_len, first_rejected, "%s",
                        result->error_detail);
    }
    result->error = HOLO_COMP_OK;
    copy_str(result->error_name, sizeof(result->error_name), "OK");
    if (any_unavailable) {
        result->outcome = HOLO_COMP_OUTCOME_PARTIAL;
    } else if (result->missing_optional_count > 0) {
        result->outcome = HOLO_COMP_OUTCOME_DEGRADED;
    } else {
        result->outcome = HOLO_COMP_OUTCOME_OK;
    }
    return HOLO_COMP_OK;
}

/* ------------------------------------------------------------------------- */
/* Traversal state and helpers                                                */
/* ------------------------------------------------------------------------- */
typedef struct TravFrame {
    char node_key[C_KEY];
    int is_comp;
    int emitted;
    int dup;
    size_t next_child;
    /* transient, re-derivable after a cursor resume */
    const CompItem *incoming;
    int incoming_ready;
    const CompItem *children;
    size_t child_count;
    int children_ready;
} TravFrame;

typedef struct TravState {
    char start[C_ID];
    long long max_depth;
    int has_max_nodes;
    long long max_nodes;
    long long visits;
    int done;
    TravFrame *stack;
    size_t sp;
    size_t stack_cap;
    char **expanded;
    size_t expanded_count;
    size_t expanded_cap;
} TravState;

static void trav_state_free(TravState *st) {
    size_t i;
    if (st == NULL) {
        return;
    }
    free(st->stack);
    for (i = 0; i < st->expanded_count; i++) {
        free(st->expanded[i]);
    }
    free(st->expanded);
    memset(st, 0, sizeof(*st));
}

static int trav_expanded_has(const TravState *st, const char *key) {
    size_t i;
    for (i = 0; i < st->expanded_count; i++) {
        if (strcmp(st->expanded[i], key) == 0) {
            return 1;
        }
    }
    return 0;
}

static int trav_expanded_add(TravState *st, const char *key) {
    char *copy;
    if (trav_expanded_has(st, key)) {
        return 0;
    }
    if (st->expanded_count == st->expanded_cap) {
        size_t cap = st->expanded_cap ? st->expanded_cap * 2 : 16;
        char **next =
            (char **)realloc(st->expanded, cap * sizeof(char *));
        if (next == NULL) {
            return -1;
        }
        st->expanded = next;
        st->expanded_cap = cap;
    }
    copy = xstrdup(key);
    if (copy == NULL) {
        return -1;
    }
    st->expanded[st->expanded_count++] = copy;
    return 0;
}

static int trav_push(TravState *st, const char *node_key, int is_comp,
                     int dup, const CompItem *incoming) {
    TravFrame *f;
    if (st->sp == st->stack_cap) {
        size_t cap = st->stack_cap ? st->stack_cap * 2 : 16;
        TravFrame *next =
            (TravFrame *)realloc(st->stack, cap * sizeof(TravFrame));
        if (next == NULL) {
            return -1;
        }
        st->stack = next;
        st->stack_cap = cap;
    }
    f = &st->stack[st->sp++];
    memset(f, 0, sizeof(*f));
    copy_str(f->node_key, sizeof(f->node_key), node_key);
    f->is_comp = is_comp;
    f->dup = dup;
    f->emitted = 0;
    f->next_child = 0;
    f->incoming = incoming;
    f->incoming_ready = 1;
    f->children = NULL;
    f->child_count = 0;
    f->children_ready = 0;
    return 0;
}

/* Resolves the ordered child list of stack[i]. */
static HoloCompError frame_children(const HoloCompositionStore *store,
                                    TravState *st, size_t i, char *detail,
                                    size_t detail_len) {
    TravFrame *f = &st->stack[i];
    if (f->children_ready) {
        return HOLO_COMP_OK;
    }
    if (f->dup) {
        f->children = NULL;
        f->child_count = 0;
        f->children_ready = 1;
        return HOLO_COMP_OK;
    }
    if (f->is_comp) {
        const CompComposition *c;
        if (strncmp(f->node_key, "C:", 2) != 0) {
            snprintf(detail, detail_len, "malformed composition node key");
            return HOLO_COMP_ERR_CURSOR_INVALID;
        }
        c = comp_find(store, f->node_key + 2);
        if (c == NULL) {
            snprintf(detail, detail_len,
                     "composition '%s' is not in the store", f->node_key + 2);
            return HOLO_COMP_ERR_REFERENCE_UNKNOWN;
        }
        f->children = c->items;
        f->child_count = c->item_count;
    } else {
        CompNode *n = node_find(store, f->node_key);
        if (n != NULL) {
            f->children = n->children;
            f->child_count = n->child_count;
        } else {
            f->children = NULL;
            f->child_count = 0;
        }
    }
    f->children_ready = 1;
    return HOLO_COMP_OK;
}

/* Resolves the item that led to stack[i] (NULL for the start node). */
static HoloCompError frame_incoming(const HoloCompositionStore *store,
                                    TravState *st, size_t i, char *detail,
                                    size_t detail_len) {
    TravFrame *f = &st->stack[i];
    TravFrame *parent;
    HoloCompError e;
    if (f->incoming_ready) {
        return HOLO_COMP_OK;
    }
    if (i == 0) {
        f->incoming = NULL;
        f->incoming_ready = 1;
        return HOLO_COMP_OK;
    }
    parent = &st->stack[i - 1];
    e = frame_children(store, st, i - 1, detail, detail_len);
    if (e != HOLO_COMP_OK) {
        return e;
    }
    if (parent->next_child == 0 || parent->next_child > parent->child_count) {
        snprintf(detail, detail_len, "cursor frame child index is out of range");
        return HOLO_COMP_ERR_CURSOR_INVALID;
    }
    f->incoming = &parent->children[parent->next_child - 1];
    f->incoming_ready = 1;
    return HOLO_COMP_OK;
}

static void node_label(const HoloCompositionStore *store, const char *node_key,
                       int is_comp, char *out, size_t cap) {
    if (is_comp) {
        if (strncmp(node_key, "C:", 2) == 0) {
            copy_str(out, cap, node_key + 2);
        } else {
            copy_str(out, cap, node_key);
        }
        return;
    }
    {
        CompNode *n = node_find(store, node_key);
        if (n != NULL && n->label != NULL) {
            copy_str(out, cap, n->label);
        } else {
            copy_str(out, cap, node_key);
        }
    }
}

/* Builds "label0 > label1 > ... [> extra]" for the current stack. */
static int state_path(const HoloCompositionStore *store, const TravState *st,
                      const char *extra_key, int extra_is_comp,
                      char *out, size_t out_cap) {
    StrBuf sb;
    size_t i;
    sb_init(&sb);
    for (i = 0; i < st->sp; i++) {
        char label[C_LABEL];
        node_label(store, st->stack[i].node_key, st->stack[i].is_comp, label,
                   sizeof(label));
        if (i > 0 && sb_puts(&sb, " > ") != 0) {
            goto oom;
        }
        if (sb_puts(&sb, label) != 0) {
            goto oom;
        }
    }
    if (extra_key != NULL) {
        char label[C_LABEL];
        node_label(store, extra_key, extra_is_comp, label, sizeof(label));
        if (sb_puts(&sb, " > ") != 0 || sb_puts(&sb, label) != 0) {
            goto oom;
        }
    }
    if (sb.len + 1 > out_cap) {
        sb_free(&sb);
        return -1;
    }
    memcpy(out, sb.data ? sb.data : "", sb.len);
    out[sb.len] = '\0';
    sb_free(&sb);
    return 0;
oom:
    sb_free(&sb);
    return -1;
}

/* ------------------------------------------------------------------------- */
/* Cursor encoding (opaque string; versioned)                                 */
/* ------------------------------------------------------------------------- */
static int hex_encode(StrBuf *sb, const char *in, size_t n) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        char pair[2];
        pair[0] = digits[c >> 4];
        pair[1] = digits[c & 0x0F];
        if (sb_append(sb, pair, 2) != 0) {
            return -1;
        }
    }
    return 0;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int hex_decode(const char *s, size_t n, char **out, size_t *out_len) {
    char *buf;
    size_t i;
    *out = NULL;
    *out_len = 0;
    if (n % 2 != 0) {
        return -1;
    }
    buf = (char *)malloc(n / 2 + 1);
    if (buf == NULL) {
        return -1;
    }
    for (i = 0; i < n / 2; i++) {
        int hi = hex_val(s[i * 2]);
        int lo = hex_val(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            free(buf);
            return -1;
        }
        buf[i] = (char)((hi << 4) | lo);
    }
    buf[n / 2] = '\0';
    *out = buf;
    *out_len = n / 2;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Cursor authentication key and HMAC-SHA256                                  */
/* ------------------------------------------------------------------------- */

/*
 * A composition store keeps a random 32-byte cursor authentication key in
 * <store>/cursor.key (64 lowercase hex characters plus LF, mode 0600 where
 * the platform has POSIX permissions).  The key is written once when the
 * store is created and is never created, repaired or rotated by open/read/
 * replay: an existing store whose key is missing or damaged can still be
 * opened, composed, reordered and traversed, but cannot issue or accept a
 * pagination cursor (CURSOR_INVALID).
 *
 * Threat model (key holder = fully trusted): the store directory, including
 * cursor.key, is the trust domain.  An attacker who can read or modify the
 * store directory (including cursor.key, FORMAT or compositions.json) is
 * outside the cursor anti-forgery scope - they can derive the key or rewrite
 * the store data.  The keyed tag stops a caller that can only supply or
 * alter an opaque cursor string (a remote client, a different process, a
 * persisted cursor fed back through an API/CLI/IPC boundary) from forging a
 * consistent-looking traversal state.  It is NOT a page-order guard against
 * a key holder: with cursor.key one can re-sign any genuinely reachable DFS
 * prefix state, including a later page boundary or a near-completion state,
 * which omits items the caller has not received while returning complete=1.
 * See the threat model in composition.h; A05 must enforce its own
 * session/page-order state.
 */
static int hex64_lower(const char *s) {
    size_t i;
    if (s == NULL || strlen(s) != 64) {
        return 0;
    }
    for (i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

#ifdef _WIN32
static long comp_process_id(void) { return (long)_getpid(); }
#else
static long comp_process_id(void) { return (long)getpid(); }
#endif

/*
 * 32 random bytes from the OS generator when available.  Fallback (only when
 * /dev/urandom and BCryptGenRandom are both unavailable): a documented
 * best-effort mix of time / clock / pid / ASLR addresses / a counter chained
 * through SHA-256; this fallback has less entropy than an OS CSPRNG.
 */
static int cursor_random_bytes(uint8_t out[32]) {
#ifdef _WIN32
    {
        HMODULE mod = LoadLibraryA("bcrypt.dll");
        if (mod != NULL) {
            typedef LONG(WINAPI *CursorBcryptGenRandomFn)(
                void *, unsigned char *, unsigned long, unsigned long);
            CursorBcryptGenRandomFn fn =
                (CursorBcryptGenRandomFn)GetProcAddress(mod,
                                                        "BCryptGenRandom");
            if (fn != NULL) {
                LONG st = fn(NULL, out, (unsigned long)C_KEY_BYTES, 0x00000002u);
                FreeLibrary(mod);
                if (st == 0) {
                    return 0;
                }
            } else {
                FreeLibrary(mod);
            }
        }
    }
#else
    {
        FILE *file = fopen("/dev/urandom", "rb");
        if (file != NULL) {
            size_t got = fread(out, 1, C_KEY_BYTES, file);
            int bad = ferror(file);
            fclose(file);
            if (got == C_KEY_BYTES && !bad) {
                return 0;
            }
        }
    }
#endif
    {
        static unsigned long counter = 0;
        uint64_t seed[8];
        uint8_t digest[32];
        uint8_t msg[32 + 64 + 1];
        HoloSha256 ctx;
        int round;
        seed[0] = (uint64_t)time(NULL);
        seed[1] = (uint64_t)clock();
        seed[2] = (uint64_t)comp_process_id();
        seed[3] = (uint64_t)++counter;
        seed[4] = (uint64_t)(uintptr_t)&counter;
        seed[5] = (uint64_t)(uintptr_t)out;
        seed[6] = (uint64_t)(uintptr_t)&seed;
        seed[7] = (uint64_t)(uintptr_t)&round;
        holo_sha256_init(&ctx);
        holo_sha256_update(&ctx, seed, sizeof(seed));
        holo_sha256_final(&ctx, digest);
        for (round = 0; round < 8; round++) {
            memcpy(msg, digest, 32);
            memcpy(msg + 32, seed, sizeof(seed));
            msg[96] = (uint8_t)round;
            holo_sha256_init(&ctx);
            holo_sha256_update(&ctx, msg, sizeof(msg));
            holo_sha256_final(&ctx, digest);
        }
        memcpy(out, digest, 32);
        return 0;
    }
}

/* Loads and validates the store key.  Always reads the file: a key file that
 * changed on disk invalidates cursors issued under the old key even within
 * one open handle.  Never writes. */
static int cursor_key_load(const HoloCompositionStore *store, uint8_t key[32],
                           char *detail, size_t detail_len) {
    char path[1024];
    char *data = NULL;
    size_t len = 0;
    int exists = 0;
    size_t i;
    if (join_path(path, sizeof(path), store->dir, C_KEY_FILE) != 0) {
        snprintf(detail, detail_len,
                 "composition store cursor key path is too long");
        return -1;
    }
    if (read_file_optional(path, &data, &len, C_KEY_FILE_MAX, &exists, NULL,
                           0) != 0) {
        free(data);
        snprintf(detail, detail_len,
                 "composition store cursor key is unreadable or malformed");
        return -1;
    }
    if (!exists) {
        free(data);
        snprintf(detail, detail_len,
                 "composition store has no cursor.key; authenticated cursors "
                 "are unavailable (recreate the store or restart the "
                 "traversal without pagination)");
        return -1;
    }
    while (len > 0 && (data[len - 1] == '\n' || data[len - 1] == '\r')) {
        len--;
    }
    data[len] = '\0';
    if (len != 64 || !hex64_lower(data)) {
        free(data);
        snprintf(detail, detail_len,
                 "composition store cursor key is malformed (expected 64 "
                 "lowercase hex characters)");
        return -1;
    }
    for (i = 0; i < C_KEY_BYTES; i++) {
        key[i] = (uint8_t)((hex_val(data[i * 2]) << 4) |
                           hex_val(data[i * 2 + 1]));
    }
    free(data);
    return 0;
}

/* HMAC-SHA256(key, "holo.composition.cursor.v3\n" || payload) -> 64 hex.
 * Implemented here with the component's SHA-256 (RFC 2104): the 32-byte key
 * is shorter than the 64-byte block, so no key pre-hashing is needed. */
static void cursor_hmac_hex(const uint8_t key[32], const char *cursor,
                            size_t cursor_len, char out[65]) {
    static const char domain[] = "holo.composition.cursor.v3\n";
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];
    uint8_t raw[32];
    HoloSha256 ctx;
    size_t i;
    for (i = 0; i < 64; i++) {
        uint8_t kb = i < C_KEY_BYTES ? key[i] : 0u;
        ipad[i] = (uint8_t)(kb ^ 0x36u);
        opad[i] = (uint8_t)(kb ^ 0x5cu);
    }
    holo_sha256_init(&ctx);
    holo_sha256_update(&ctx, ipad, sizeof(ipad));
    holo_sha256_update(&ctx, domain, sizeof(domain) - 1);
    holo_sha256_update(&ctx, cursor, cursor_len);
    holo_sha256_final(&ctx, inner);
    holo_sha256_init(&ctx);
    holo_sha256_update(&ctx, opad, sizeof(opad));
    holo_sha256_update(&ctx, inner, sizeof(inner));
    holo_sha256_final(&ctx, raw);
    holo_sha256_hex_digest(raw, out);
}

/* Constant-time comparison of two 64-char lowercase hex tags. */
static int cursor_tag_eq(const char *a, const char *b) {
    volatile unsigned char diff = 0;
    size_t i;
    for (i = 0; i < 64; i++) {
        diff = (unsigned char)(diff | (unsigned char)(a[i] ^ b[i]));
    }
    return diff == 0;
}

/* Creates <dir>/cursor.key atomically (cursor.key.tmp -> cursor.key).  Only
 * called for brand-new stores. */
static HoloCompError cursor_key_create(const char *dir, char *error,
                                       size_t error_len) {
    uint8_t key[C_KEY_BYTES];
    char hex[C_KEY_BYTES * 2 + 2];
    char detail[256];
    static const char digits[] = "0123456789abcdef";
    size_t i;
    detail[0] = '\0';
    if (cursor_random_bytes(key) != 0) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_IO,
                        "cannot obtain random bytes for the composition store "
                        "cursor key");
    }
    for (i = 0; i < C_KEY_BYTES; i++) {
        hex[i * 2] = digits[key[i] >> 4];
        hex[i * 2 + 1] = digits[key[i] & 0x0FU];
    }
    hex[C_KEY_BYTES * 2] = '\n';
    hex[C_KEY_BYTES * 2 + 1] = '\0';
    if (atomic_replace_file(dir, C_KEY_TMP, C_KEY_FILE, hex,
                            C_KEY_BYTES * 2 + 1, detail, sizeof(detail)) != 0) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_ATOMIC_WRITE_FAILED,
                        "cannot write the composition store cursor key: %s",
                        detail[0] ? detail : "atomic write failed");
    }
#ifndef _WIN32
    {
        char path[1024];
        if (join_path(path, sizeof(path), dir, C_KEY_FILE) == 0) {
            (void)chmod(path, 0600);
        }
    }
#endif
    return HOLO_COMP_OK;
}

/* Rolls back a failed brand-new-store initialisation. */
static void cursor_key_rollback(const char *dir, int created_dir,
                                int remove_key) {
    char path[1024];
    if (remove_key) {
        if (join_path(path, sizeof(path), dir, C_KEY_TMP) == 0) {
            (void)holo_remove(path);
        }
        if (join_path(path, sizeof(path), dir, C_KEY_FILE) == 0) {
            (void)holo_remove(path);
        }
    }
    if (created_dir) {
        if (join_path(path, sizeof(path), dir, HOLO_COMP_FORMAT_FILE) == 0) {
            (void)holo_remove(path);
        }
        if (join_path(path, sizeof(path), dir,
                      HOLO_COMP_MANIFEST_FILE) == 0) {
            (void)holo_remove(path);
        }
#ifdef _WIN32
        (void)_rmdir(dir);
#else
        (void)rmdir(dir);
#endif
    }
}

/*
 * Cursor format (opaque, versioned, authenticated):
 *
 *   HCUR3|m=<manifest sha256>|i=<store path sha256>|g=<generation>|s=<hex start>
 *        |d=<max_depth>|hn=<0/1>|n=<max_nodes>|v=<visits>|done=0
 *        |k=<hex node key>,<is_comp>,<emitted>,<dup>,<next_child>;...
 *        |e=<hex expanded node key>;...|h=<hmac-sha256 hex>
 *
 * `|h=` is HMAC-SHA256(store cursor.key, "holo.composition.cursor.v3\n" ||
 * every byte before `|h=`).  parse_cursor checks the format, the length caps
 * and the tag (constant-time) before parsing any field, so editing,
 * truncating, appending, flipping bytes, or re-signing with a public hash or
 * a wrong key is CURSOR_INVALID.  Legacy HCUR1/HCUR2 tokens are rejected.
 *
 * The tag only protects against callers who do not hold cursor.key (see the
 * threat model above).  Behind it, parse_cursor still validates field ranges,
 * the store/request binding, and the full structural state: the stack and
 * `next_child` indices are replayed through the store's deterministic DFS and
 * the cursor's `expanded` set and `visits` count must equal that prefix
 * exactly.  That constrains a key holder to genuinely reachable prefix
 * states, but it cannot tell an earlier state from a later one: re-signing a
 * later page boundary or a near-completion state is accepted and silently
 * skips not-yet-delivered items while still returning complete=1.  Only
 * callers without the key are prevented from forging any cursor at all.
 *
 * A cursor is bound to (a) the resolved absolute store path and (b) the exact
 * manifest bytes that were live when the page was produced.  Reopening the
 * same, unmodified store keeps a cursor valid; any content change (including
 * across close/open, where the in-memory generation restarts at 1) or a
 * cursor issued for another store directory is rejected as CURSOR_INVALID.
 */
#define C_CURSOR_VERSION "HCUR3"
#define C_CURSOR_TAG "|h="

static int cursor_encode(const TravState *st, const HoloCompositionStore *store,
                         char **out, char *detail, size_t detail_len) {
    StrBuf sb;
    size_t i;
    char tag[65];
    uint8_t key[C_KEY_BYTES];
    sb_init(&sb);
    *out = NULL;
    if (st->sp == 0 || st->done) {
        return -1; /* a completed/unstarted traversal needs no cursor */
    }
    if (sb_puts(&sb, C_CURSOR_VERSION "|m=") != 0 ||
        sb_puts(&sb, store->manifest_sha) != 0 || sb_puts(&sb, "|i=") != 0 ||
        sb_puts(&sb, store->store_id) != 0 ||
        sb_printf(&sb, "|g=%lu", store->generation) != 0 ||
        sb_puts(&sb, "|s=") != 0 ||
        hex_encode(&sb, st->start, strlen(st->start)) != 0 ||
        sb_printf(&sb, "|d=%lld|hn=%d|n=%lld|v=%lld|done=%d|k=",
                  st->max_depth, st->has_max_nodes, st->max_nodes,
                  st->visits, st->done) != 0) {
        goto oom;
    }
    for (i = 0; i < st->sp; i++) {
        const TravFrame *f = &st->stack[i];
        if (i > 0 && sb_putc(&sb, ';') != 0) {
            goto oom;
        }
        if (hex_encode(&sb, f->node_key, strlen(f->node_key)) != 0 ||
            sb_printf(&sb, ",%d,%d,%d,%zu", f->is_comp, f->emitted, f->dup,
                      f->next_child) != 0) {
            goto oom;
        }
    }
    if (sb_puts(&sb, "|e=") != 0) {
        goto oom;
    }
    for (i = 0; i < st->expanded_count; i++) {
        if (i > 0 && sb_putc(&sb, ';') != 0) {
            goto oom;
        }
        if (hex_encode(&sb, st->expanded[i], strlen(st->expanded[i])) != 0) {
            goto oom;
        }
    }
    /* Leave room for "|h=" plus the 64-hex tag and NUL. */
    if (sb.len + 3 + 64 + 1 > HOLO_COMP_CURSOR_MAX) {
        goto oom;
    }
    if (cursor_key_load(store, key, detail, detail_len) != 0) {
        sb_free(&sb);
        return -2; /* cursor authentication key unavailable */
    }
    cursor_hmac_hex(key, sb.data, sb.len, tag);
    if (sb_puts(&sb, C_CURSOR_TAG) != 0 || sb_puts(&sb, tag) != 0) {
        goto oom;
    }
    if (sb.len > HOLO_COMP_CURSOR_MAX) {
        goto oom;
    }
    *out = sb.data;
    return 0;
oom:
    sb_free(&sb);
    return -1;
}

static int parse_ll_field(const char *s, long long *out) {
    char *end = NULL;
    long long v;
    if (s == NULL || s[0] == '\0') {
        return -1;
    }
    if (!(s[0] >= '0' && s[0] <= '9') && s[0] != '-') {
        return -1; /* no leading whitespace, '+', or junk */
    }
    errno = 0;
    v = strtoll(s, &end, 10);
    if (errno == ERANGE || end == NULL || *end != '\0') {
        return -1;
    }
    *out = v;
    return 0;
}

static int parse_ulong_field(const char *s, unsigned long *out) {
    char *end = NULL;
    unsigned long v;
    if (s == NULL || s[0] == '\0' || s[0] < '0' || s[0] > '9') {
        return -1;
    }
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno == ERANGE || end == NULL || *end != '\0') {
        return -1;
    }
    *out = v;
    return 0;
}

static size_t split_segments(const char *s, char sep, char **parts,
                             size_t max_parts) {
    size_t n = 0;
    const char *p = s;
    for (;;) {
        const char *e;
        if (n == max_parts) {
            return max_parts + 1; /* more parts remain than the caller allows */
        }
        e = strchr(p, sep);
        if (e == NULL) {
            parts[n++] = xstrdup(p);
            break;
        }
        parts[n++] = xstrndup(p, (size_t)(e - p));
        p = e + 1;
        if (*p == '\0') {
            break;
        }
    }
    return n;
}

/* List values are ";"-separated non-empty items; empty items are rejected
 * instead of silently skipped. */
static int cursor_list_syntax_ok(const char *s) {
    size_t len;
    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    len = strlen(s);
    if (s[0] == ';' || s[len - 1] == ';' || strstr(s, ";;") != NULL) {
        return 0;
    }
    return 1;
}

/* Node keys are exactly "C:<composition id>", "R:<hex>" or "R!:<hex>". */
static int cursor_key_valid(const char *key, int *is_comp) {
    size_t len;
    if (key == NULL) {
        return 0;
    }
    len = strlen(key);
    if (len < 3 || len >= C_KEY) {
        return 0;
    }
    if (strncmp(key, "C:", 2) == 0) {
        if (!valid_ident(key + 2, 64)) {
            return 0;
        }
        *is_comp = 1;
        return 1;
    }
    if (strncmp(key, "R:", 2) == 0) {
        if (!hex64_lower(key + 2)) {
            return 0;
        }
        *is_comp = 0;
        return 1;
    }
    if (strncmp(key, "R!:", 3) == 0) {
        if (!hex64_lower(key + 3)) {
            return 0;
        }
        *is_comp = 0;
        return 1;
    }
    return 0;
}

static int parse_cursor_frames(TravState *st, const char *val, char *detail,
                               size_t detail_len) {
    char *frames[C_MAX_STACK_FRAMES];
    size_t nf, fi;
    int rc = -1;
    memset(frames, 0, sizeof(frames));
    if (!cursor_list_syntax_ok(val)) {
        snprintf(detail, detail_len, "cursor stack list is empty or malformed");
        return -1;
    }
    nf = split_segments(val, ';', frames, C_MAX_STACK_FRAMES);
    if (nf > C_MAX_STACK_FRAMES) {
        for (fi = 0; fi < C_MAX_STACK_FRAMES; fi++) {
            free(frames[fi]);
        }
        snprintf(detail, detail_len, "cursor has too many stack frames");
        return -1;
    }
    for (fi = 0; fi < nf; fi++) {
        char *fields[6];
        size_t nfields, k;
        char *keyhex = NULL;
        size_t keylen = 0;
        long long f_is_comp = 0, f_emitted = 0, f_dup = 0, f_next = 0;
        int key_is_comp = 0;
        memset(fields, 0, sizeof(fields));
        if (frames[fi] == NULL || frames[fi][0] == '\0') {
            snprintf(detail, detail_len, "cursor stack has an empty frame");
            goto cleanup;
        }
        nfields = split_segments(frames[fi], ',', fields, 6);
        if (nfields != 5) {
            for (k = 0; k < nfields && k < 6; k++) {
                free(fields[k]);
            }
            snprintf(detail, detail_len, "cursor stack frame is malformed");
            goto cleanup;
        }
        if (hex_decode(fields[0], strlen(fields[0]), &keyhex, &keylen) != 0 ||
            keylen == 0 || keylen >= C_KEY ||
            memchr(keyhex, '\0', keylen) != NULL ||
            !cursor_key_valid(keyhex, &key_is_comp) ||
            parse_ll_field(fields[1], &f_is_comp) != 0 ||
            parse_ll_field(fields[2], &f_emitted) != 0 ||
            parse_ll_field(fields[3], &f_dup) != 0 ||
            parse_ll_field(fields[4], &f_next) != 0 ||
            (f_is_comp != 0 && f_is_comp != 1) ||
            (int)f_is_comp != key_is_comp ||
            (f_emitted != 0 && f_emitted != 1) ||
            (f_dup != 0 && f_dup != 1) || f_next < 0) {
            free(keyhex);
            for (k = 0; k < nfields && k < 6; k++) {
                free(fields[k]);
            }
            snprintf(detail, detail_len, "cursor stack frame is invalid");
            goto cleanup;
        }
        for (k = 0; k < nfields; k++) {
            free(fields[k]);
        }
        {
            TravFrame *f;
            if (st->sp == st->stack_cap) {
                size_t cap = st->stack_cap ? st->stack_cap * 2 : 16;
                TravFrame *next = (TravFrame *)realloc(
                    st->stack, cap * sizeof(TravFrame));
                if (next == NULL) {
                    free(keyhex);
                    snprintf(detail, detail_len, "out of memory");
                    goto cleanup;
                }
                st->stack = next;
                st->stack_cap = cap;
            }
            f = &st->stack[st->sp++];
            memset(f, 0, sizeof(*f));
            memcpy(f->node_key, keyhex, keylen);
            f->node_key[keylen] = '\0';
            f->is_comp = (int)f_is_comp;
            f->emitted = (int)f_emitted;
            f->dup = (int)f_dup;
            f->next_child = (size_t)f_next;
            f->incoming = NULL;
            f->incoming_ready = 0;
            f->children = NULL;
            f->child_count = 0;
            f->children_ready = 0;
        }
        free(keyhex);
    }
    rc = 0;
cleanup:
    for (fi = 0; fi < nf && fi < C_MAX_STACK_FRAMES; fi++) {
        free(frames[fi]);
    }
    return rc;
}

static int parse_cursor_expanded(TravState *st, const char *val, char *detail,
                                 size_t detail_len) {
    char *keys[C_MAX_EXPANDED];
    size_t nk, ki;
    int rc = -1;
    memset(keys, 0, sizeof(keys));
    if (!cursor_list_syntax_ok(val)) {
        snprintf(detail, detail_len,
                 "cursor expanded list is empty or malformed");
        return -1;
    }
    nk = split_segments(val, ';', keys, C_MAX_EXPANDED);
    if (nk > C_MAX_EXPANDED) {
        for (ki = 0; ki < C_MAX_EXPANDED; ki++) {
            free(keys[ki]);
        }
        snprintf(detail, detail_len, "cursor has too many expanded nodes");
        return -1;
    }
    for (ki = 0; ki < nk; ki++) {
        char *key = NULL;
        size_t klen = 0;
        int key_is_comp = 0;
        if (keys[ki] == NULL || keys[ki][0] == '\0') {
            snprintf(detail, detail_len, "cursor expanded set has an empty key");
            goto cleanup;
        }
        if (hex_decode(keys[ki], strlen(keys[ki]), &key, &klen) != 0 ||
            klen == 0 || klen >= C_KEY ||
            memchr(key, '\0', klen) != NULL ||
            strlen(key) != klen || !cursor_key_valid(key, &key_is_comp)) {
            free(key);
            snprintf(detail, detail_len, "cursor expanded node key is invalid");
            goto cleanup;
        }
        if (trav_expanded_has(st, key)) {
            free(key);
            snprintf(detail, detail_len,
                     "cursor expanded set contains a duplicate node");
            goto cleanup;
        }
        if (trav_expanded_add(st, key) != 0) {
            free(key);
            snprintf(detail, detail_len, "out of memory");
            goto cleanup;
        }
        free(key);
    }
    rc = 0;
cleanup:
    for (ki = 0; ki < nk && ki < C_MAX_EXPANDED; ki++) {
        free(keys[ki]);
    }
    return rc;
}

/* True when `dry` is exactly the resumed state described by `want`: same
 * stack frames (key, kind, emitted, dup, next_child), same expanded set and
 * same visit count. */
static int cursor_dry_state_match(const TravState *dry, const TravState *want) {
    size_t i;
    if (dry->sp != want->sp || dry->visits != want->visits ||
        dry->expanded_count != want->expanded_count) {
        return 0;
    }
    for (i = 0; i < dry->sp; i++) {
        if (strcmp(dry->stack[i].node_key, want->stack[i].node_key) != 0 ||
            dry->stack[i].is_comp != want->stack[i].is_comp ||
            dry->stack[i].emitted != want->stack[i].emitted ||
            dry->stack[i].dup != want->stack[i].dup ||
            dry->stack[i].next_child != want->stack[i].next_child) {
            return 0;
        }
    }
    for (i = 0; i < dry->expanded_count; i++) {
        if (!trav_expanded_has(want, dry->expanded[i])) {
            return 0;
        }
    }
    return 1;
}

/*
 * Replays the store's deterministic DFS from the start composition until it
 * reaches the state described by `want`, using the same structural control
 * flow as holo_comp_traverse (budgets, cycle detection, duplicate handling).
 * The cursor's expanded set and visits count must equal that prefix exactly.
 *
 * This is defence in depth behind the keyed tag: a key holder cannot rewrite
 * the cursor into an inconsistent DFS state (for example dropping a stack
 * frame, advancing next_child past an unexpanded subtree, or adding future
 * nodes to `expanded`).  It does not establish page order: ANY genuinely
 * reachable prefix state is accepted, so a key holder can also present a
 * *later* page boundary or a near-completion state, which omits items the
 * caller has not received and still completes (complete=1).  Presenting an
 * *earlier* state merely re-emits already delivered occurrences.  Both
 * require the store key (or store write access) and are part of the
 * documented threat model; a stateless cursor cannot distinguish them.
 */
static int validate_cursor_prefix(const HoloCompositionStore *store,
                                  const TravState *want, char *detail,
                                  size_t detail_len) {
    TravState dry;
    char edetail[C_DETAIL];
    size_t steps = 0;
    const size_t max_steps = 16000000u;
    int matched = 0;
    memset(&dry, 0, sizeof(dry));
    memcpy(dry.start, want->start, sizeof(dry.start));
    dry.max_depth = want->max_depth;
    dry.has_max_nodes = want->has_max_nodes;
    dry.max_nodes = want->max_nodes;
    edetail[0] = '\0';
    for (;;) {
        TravFrame *top;
        if (cursor_dry_state_match(&dry, want)) {
            matched = 1;
            break;
        }
        if (dry.done || ++steps > max_steps) {
            break;
        }
        if (dry.sp == 0) {
            char key[C_KEY];
            if (dry.has_max_nodes && dry.visits + 1 > dry.max_nodes) {
                break;
            }
            if (comp_find(store, dry.start) == NULL) {
                break;
            }
            dry.visits++;
            snprintf(key, sizeof(key), "C:%s", dry.start);
            if (trav_expanded_add(&dry, key) != 0 ||
                trav_push(&dry, key, 1, 0, NULL) != 0) {
                snprintf(detail, detail_len, "out of memory");
                trav_state_free(&dry);
                return -1;
            }
            continue;
        }
        top = &dry.stack[dry.sp - 1];
        if (!top->emitted) {
            top->emitted = 1;
            continue;
        }
        if (!top->dup) {
            if (frame_children(store, &dry, dry.sp - 1, edetail,
                               sizeof(edetail)) != HOLO_COMP_OK) {
                break;
            }
            if (top->next_child < top->child_count) {
                const CompItem *child = &top->children[top->next_child];
                const char *ckey = child->node_key;
                int ciscomp = child->has_ref ? 0 : 1;
                int onstack = 0;
                int dup;
                size_t k;
                top->next_child++;
                if ((long long)dry.sp > dry.max_depth) {
                    break;
                }
                for (k = 0; k < dry.sp; k++) {
                    if (strcmp(dry.stack[k].node_key, ckey) == 0) {
                        onstack = 1;
                        break;
                    }
                }
                if (onstack) {
                    break;
                }
                if (dry.has_max_nodes && dry.visits + 1 > dry.max_nodes) {
                    break;
                }
                if (ciscomp && comp_find(store, child->comp_ref) == NULL) {
                    break;
                }
                dry.visits++;
                dup = trav_expanded_has(&dry, ckey);
                if (!dup && trav_expanded_add(&dry, ckey) != 0) {
                    snprintf(detail, detail_len, "out of memory");
                    trav_state_free(&dry);
                    return -1;
                }
                if (trav_push(&dry, ckey, ciscomp, dup, child) != 0) {
                    snprintf(detail, detail_len, "out of memory");
                    trav_state_free(&dry);
                    return -1;
                }
                continue;
            }
        }
        dry.sp--;
        if (dry.sp == 0) {
            dry.done = 1;
        }
    }
    trav_state_free(&dry);
    if (matched) {
        return 0;
    }
    snprintf(detail, detail_len,
             "cursor stack/expanded/visit state is not a valid prefix of this "
             "store's deterministic traversal");
    return -1;
}

/*
 * Validates the structural invariants of a resumed state:
 *   - a cursor always describes an in-progress traversal (a completed
 *     traversal returns no cursor), so done is never 1 and a frame is pending;
 *   - the stack depth fits the requested max_depth; the first (start) frame
 *     can never be a duplicate reach;
 *   - visits cover every stack frame and every expanded node; a node-visit
 *     budget is not exceeded;
 *   - the start composition key is expanded, every frame key is expanded and
 *     stack keys are unique;
 *   - every frame's node key/kind matches the store, non-top frames are
 *     emitted, and each child frame is exactly the item its parent's
 *     next_child points past (DFS consistency);
 *   - finally the stack/next_child state is replayed through the store's
 *     deterministic DFS and `expanded`/`visits` must equal that prefix.  This
 *     rejects inconsistent cursors even if a caller holds the cursor key, but
 *     (being stateless) it accepts every reachable prefix - including later
 *     page boundaries that skip not-yet-delivered items (see composition.h).
 */
static int validate_cursor_state(const HoloCompositionStore *store,
                                 TravState *st, long long visits, char *detail,
                                 size_t detail_len) {
    char startkey[C_KEY];
    size_t i, j;
    if (st->sp == 0 || st->sp > C_MAX_STACK_FRAMES) {
        snprintf(detail, detail_len, "cursor has no pending traversal frame");
        return -1;
    }
    if (st->expanded_count == 0 || st->expanded_count > C_MAX_EXPANDED) {
        snprintf(detail, detail_len, "cursor expanded set is out of range");
        return -1;
    }
    if (visits < 1 || visits < (long long)st->sp ||
        visits < (long long)st->expanded_count) {
        snprintf(detail, detail_len,
                 "cursor visit count is inconsistent with its state");
        return -1;
    }
    if (st->has_max_nodes && visits > st->max_nodes) {
        snprintf(detail, detail_len,
                 "cursor visit count exceeds the requested max_nodes");
        return -1;
    }
    if ((long long)(st->sp - 1) > st->max_depth) {
        snprintf(detail, detail_len,
                 "cursor stack depth exceeds the requested max_depth");
        return -1;
    }
    if (!valid_ident(st->start, 64) ||
        comp_find(store, st->start) == NULL) {
        snprintf(detail, detail_len,
                 "cursor start composition is not in the store");
        return -1;
    }
    snprintf(startkey, sizeof(startkey), "C:%s", st->start);
    if (!trav_expanded_has(st, startkey)) {
        snprintf(detail, detail_len,
                 "cursor expanded set does not contain the start composition");
        return -1;
    }
    for (i = 0; i < st->sp; i++) {
        TravFrame *f = &st->stack[i];
        int key_is_comp = 0;
        if (!cursor_key_valid(f->node_key, &key_is_comp) ||
            key_is_comp != f->is_comp) {
            snprintf(detail, detail_len,
                     "cursor stack contains an invalid node key");
            return -1;
        }
        if (i == 0) {
            if (!f->is_comp || strcmp(f->node_key, startkey) != 0) {
                snprintf(detail, detail_len,
                         "cursor stack does not start at the requested "
                         "composition");
                return -1;
            }
            if (f->dup) {
                snprintf(detail, detail_len,
                         "cursor start frame cannot be a duplicate reach");
                return -1;
            }
        } else {
            TravFrame *parent = &st->stack[i - 1];
            const CompItem *cit;
            if (parent->next_child == 0 ||
                parent->next_child > parent->child_count) {
                snprintf(detail, detail_len,
                         "cursor stack child link is out of range");
                return -1;
            }
            cit = &parent->children[parent->next_child - 1];
            if (strcmp(cit->node_key, f->node_key) != 0 ||
                (cit->has_ref ? 0 : 1) != f->is_comp) {
                snprintf(detail, detail_len,
                         "cursor stack child does not match its parent item");
                return -1;
            }
        }
        if (i + 1 < st->sp && !f->emitted) {
            snprintf(detail, detail_len,
                     "cursor stack has an unemitted ancestor frame");
            return -1;
        }
        if (!f->emitted && f->next_child != 0) {
            snprintf(detail, detail_len,
                     "cursor stack frame has children before it is emitted");
            return -1;
        }
        if (f->dup && f->next_child != 0) {
            snprintf(detail, detail_len,
                     "cursor duplicate frame cannot have children");
            return -1;
        }
        if (frame_children(store, st, i, detail, detail_len) != HOLO_COMP_OK) {
            return -1;
        }
        if (f->next_child > f->child_count) {
            snprintf(detail, detail_len,
                     "cursor stack child index is out of range");
            return -1;
        }
        if (!trav_expanded_has(st, f->node_key)) {
            snprintf(detail, detail_len,
                     "cursor stack node is missing from the expanded set");
            return -1;
        }
        for (j = 0; j < i; j++) {
            if (strcmp(st->stack[j].node_key, f->node_key) == 0) {
                snprintf(detail, detail_len,
                         "cursor stack contains a duplicate node");
                return -1;
            }
        }
    }
    return validate_cursor_prefix(store, st, detail, detail_len);
}

static int parse_cursor(const char *cursor, const HoloCompositionStore *store,
                        const HoloCompTraverseRequest *request,
                        TravState *st, char *detail, size_t detail_len) {
    static const char *const keys[11] = {"m", "i", "g", "s",  "d", "hn",
                                         "n", "v", "done", "k", "e"};
    const char *vals[11];
    char *segs[12];
    char *payload = NULL;
    const char *last;
    unsigned long g = 0;
    long long d = 0, n = 0, v = 0, done = 0, hn = 0;
    char *start = NULL;
    size_t clen, plen, nseg, i;
    int seen[11];
    int ok = 0;
    memset(st, 0, sizeof(*st));
    memset(segs, 0, sizeof(segs));
    memset(seen, 0, sizeof(seen));
    memset(vals, 0, sizeof(vals));
    if (cursor == NULL) {
        snprintf(detail, detail_len, "cursor is null");
        return -1;
    }
    if (strncmp(cursor, C_CURSOR_VERSION "|", 6) != 0) {
        if (strncmp(cursor, "HCUR2|", 6) == 0) {
            snprintf(detail, detail_len,
                     "legacy HCUR2 cursor is no longer accepted (HCUR3 with "
                     "HMAC-SHA256 authentication is required); restart the "
                     "traversal");
        } else if (strncmp(cursor, "HCUR1|", 6) == 0) {
            snprintf(detail, detail_len,
                     "legacy HCUR1 cursor is no longer accepted; restart the "
                     "traversal");
        } else {
            snprintf(detail, detail_len,
                     "cursor is not an HCUR3 composition cursor");
        }
        return -1;
    }
    clen = strlen(cursor);
    if (clen > HOLO_COMP_CURSOR_MAX) {
        snprintf(detail, detail_len, "cursor is too long");
        return -1;
    }
    /* The tag is the final "|h=<64 lowercase hex>" segment and covers every
     * preceding byte (plus the fixed domain prefix).  Format, length and tag
     * are verified before any field is parsed. */
    last = strrchr(cursor, '|');
    if (last == NULL || strncmp(last, C_CURSOR_TAG, 3) != 0 ||
        !hex64_lower(last + 3)) {
        snprintf(detail, detail_len,
                 "cursor is truncated, has trailing data, or is missing its "
                 "authentication tag");
        return -1;
    }
    plen = (size_t)(last - cursor);
    if (plen > HOLO_COMP_CURSOR_MAX) {
        snprintf(detail, detail_len, "cursor is too long");
        return -1;
    }
    {
        uint8_t key[C_KEY_BYTES];
        char tag[65];
        if (cursor_key_load(store, key, detail, detail_len) != 0) {
            return -1;
        }
        cursor_hmac_hex(key, cursor, plen, tag);
        if (!cursor_tag_eq(tag, last + 3)) {
            snprintf(detail, detail_len,
                     "cursor authentication failed (HMAC-SHA256 mismatch); "
                     "the cursor was modified, forged or issued under a "
                     "different key");
            return -1;
        }
    }
    payload = xstrndup(cursor, plen);
    if (payload == NULL) {
        snprintf(detail, detail_len, "out of memory");
        return -1;
    }
    nseg = split_segments(payload + 6, '|', segs, 11);
    if (nseg != 11) {
        snprintf(detail, detail_len,
                 "cursor does not have the 11 required fields");
        goto fail;
    }
    for (i = 0; i < nseg; i++) {
        char *eq;
        size_t k;
        int idx = -1;
        if (segs[i] == NULL || segs[i][0] == '\0') {
            snprintf(detail, detail_len, "cursor has an empty field");
            goto fail;
        }
        eq = strchr(segs[i], '=');
        if (eq == NULL) {
            snprintf(detail, detail_len, "cursor has a field without '='");
            goto fail;
        }
        *eq = '\0';
        for (k = 0; k < 11; k++) {
            if (strcmp(segs[i], keys[k]) == 0) {
                idx = (int)k;
                break;
            }
        }
        if (idx < 0) {
            snprintf(detail, detail_len,
                     "cursor has an unknown field '%s'", segs[i]);
            goto fail;
        }
        if (seen[idx]) {
            snprintf(detail, detail_len,
                     "cursor has a duplicate field '%s'", keys[idx]);
            goto fail;
        }
        seen[idx] = 1;
        vals[idx] = eq + 1;
    }
    for (i = 0; i < 11; i++) {
        if (!seen[i]) {
            snprintf(detail, detail_len, "cursor is missing field '%s'",
                     keys[i]);
            goto fail;
        }
    }
    if (parse_ulong_field(vals[2], &g) != 0) {
        snprintf(detail, detail_len, "cursor generation field is invalid");
        goto fail;
    }
    if (g != store->generation) {
        snprintf(detail, detail_len,
                 "cursor belongs to store generation %lu, current is %lu; "
                 "re-open or restart the traversal",
                 g, store->generation);
        goto fail;
    }
    if (strcmp(vals[0], store->manifest_sha) != 0) {
        snprintf(detail, detail_len,
                 "cursor was issued for different store content (manifest "
                 "digest mismatch); the store changed or was closed and "
                 "modified; restart the traversal");
        goto fail;
    }
    if (strcmp(vals[1], store->store_id) != 0) {
        snprintf(detail, detail_len,
                 "cursor was issued for a different composition store "
                 "directory");
        goto fail;
    }
    {
        size_t slen = 0;
        if (hex_decode(vals[3], strlen(vals[3]), &start, &slen) != 0 ||
            slen == 0 || slen >= sizeof(st->start) ||
            memchr(start, '\0', slen) != NULL) {
            snprintf(detail, detail_len, "cursor start field is invalid");
            goto fail;
        }
        memcpy(st->start, start, slen);
        st->start[slen] = '\0';
    }
    if (parse_ll_field(vals[4], &d) != 0 || d < 0 ||
        parse_ll_field(vals[5], &hn) != 0 || (hn != 0 && hn != 1) ||
        parse_ll_field(vals[6], &n) != 0 || n < 0 ||
        parse_ll_field(vals[7], &v) != 0 || v < 0 ||
        parse_ll_field(vals[8], &done) != 0) {
        snprintf(detail, detail_len, "cursor numeric field is invalid");
        goto fail;
    }
    if (done != 0) {
        snprintf(detail, detail_len,
                 "cursor claims the traversal is complete; a completed "
                 "traversal returns no cursor");
        goto fail;
    }
    if (request->start == NULL || strcmp(st->start, request->start) != 0 ||
        d != request->max_depth || (int)hn != request->has_max_nodes ||
        n != request->max_nodes) {
        snprintf(detail, detail_len,
                 "cursor does not match request start/max_depth/max_nodes");
        goto fail;
    }
    st->max_depth = d;
    st->has_max_nodes = (int)hn;
    st->max_nodes = n;
    st->visits = v;
    st->done = 0;
    if (parse_cursor_frames(st, vals[9], detail, detail_len) != 0) {
        goto fail;
    }
    if (parse_cursor_expanded(st, vals[10], detail, detail_len) != 0) {
        goto fail;
    }
    if (validate_cursor_state(store, st, v, detail, detail_len) != 0) {
        goto fail;
    }
    ok = 1;
fail:
    for (i = 0; i < nseg && i < 11; i++) {
        free(segs[i]);
    }
    free(start);
    free(payload);
    if (!ok) {
        trav_state_free(st);
        return -1;
    }
    return 0;
}

static int str_list_add_unique(char ***arr, size_t *count, const char *s) {
    size_t i;
    char *copy;
    char **next;
    for (i = 0; i < *count; i++) {
        if (strcmp((*arr)[i], s) == 0) {
            return 0;
        }
    }
    copy = xstrdup(s);
    if (copy == NULL) {
        return -1;
    }
    next = (char **)realloc(*arr, (*count + 1) * sizeof(char *));
    if (next == NULL) {
        free(copy);
        return -1;
    }
    *arr = next;
    next[*count] = copy;
    (*count)++;
    return 0;
}

void holo_comp_traverse_request_default(HoloCompTraverseRequest *request) {
    if (request == NULL) {
        return;
    }
    memset(request, 0, sizeof(*request));
    request->max_depth = 64;
}

HoloCompError holo_comp_traverse(const HoloCompositionStore *store,
                                 const HoloObjRefRegistry *reg,
                                 const HoloCompTraverseRequest *request,
                                 HoloCompTraverseResult *result, char *error,
                                 size_t error_len) {
    TravState st;
    size_t emitted_page = 0;
    long long bytes_page = 0;
    int any_rejected = 0;
    int any_unavailable = 0;
    int any_missing_opt = 0;
    HoloCompError first_rejected = HOLO_COMP_OK;
    HoloCompError err = HOLO_COMP_OK;
    int budget_kind = 0;
    char edetail[C_DETAIL];
    char err_detail[C_DETAIL];
    char pathbuf[HOLO_COMP_MAX_PATH];
    char cyclebuf[HOLO_COMP_MAX_PATH];
    int rc;

    memset(&st, 0, sizeof(st));
    edetail[0] = '\0';
    err_detail[0] = '\0';
    pathbuf[0] = '\0';
    cyclebuf[0] = '\0';
    if (result == NULL) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "result is required");
    }
    holo_comp_traverse_result_clear(result);
    if (store == NULL || reg == NULL || request == NULL ||
        request->start == NULL || request->start[0] == '\0') {
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_INVALID_ARGUMENT;
        copy_str(result->error_name, sizeof(result->error_name),
                 "INVALID_ARGUMENT");
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "store, registry, request and start are required");
    }
    if (request->max_depth < 0 || request->page_nodes < 0 ||
        request->page_bytes < 0 ||
        (request->has_max_nodes && request->max_nodes < 0)) {
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_INVALID_ARGUMENT;
        copy_str(result->error_name, sizeof(result->error_name),
                 "INVALID_ARGUMENT");
        snprintf(result->error_detail, sizeof(result->error_detail),
                 "max_depth, max_nodes, page_nodes and page_bytes must be "
                 "non-negative");
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "max_depth, max_nodes, page_nodes and page_bytes must "
                        "be non-negative");
    }

    if (request->cursor == NULL || request->cursor[0] == '\0') {
        if (comp_find(store, request->start) == NULL) {
            result->outcome = HOLO_COMP_OUTCOME_REJECTED;
            result->error = HOLO_COMP_ERR_COMPOSITION_NOT_FOUND;
            copy_str(result->error_name, sizeof(result->error_name),
                     "COMPOSITION_NOT_FOUND");
            snprintf(result->error_detail, sizeof(result->error_detail),
                     "composition '%s' is not in the store", request->start);
            return fail_msg(error, error_len,
                            HOLO_COMP_ERR_COMPOSITION_NOT_FOUND,
                            "composition '%s' is not in the store",
                            request->start);
        }
        copy_str(st.start, sizeof(st.start), request->start);
        st.max_depth = request->max_depth;
        st.has_max_nodes = request->has_max_nodes;
        st.max_nodes = request->max_nodes;
        st.visits = 0;
        st.done = 0;
    } else {
        if (parse_cursor(request->cursor, store, request, &st, edetail,
                         sizeof(edetail)) != 0) {
            result->outcome = HOLO_COMP_OUTCOME_REJECTED;
            result->error = HOLO_COMP_ERR_CURSOR_INVALID;
            copy_str(result->error_name, sizeof(result->error_name),
                     "CURSOR_INVALID");
            snprintf(result->error_detail, sizeof(result->error_detail), "%s",
                     edetail[0] ? edetail : "invalid cursor");
            trav_state_free(&st);
            return fail_msg(error, error_len, HOLO_COMP_ERR_CURSOR_INVALID,
                            "%s", result->error_detail);
        }
    }
    result->max_depth = st.max_depth;
    result->has_max_nodes = st.has_max_nodes;
    result->max_nodes = st.max_nodes;

    for (;;) {
        TravFrame *top;
        if (st.done) {
            break;
        }
        if (st.sp == 0) {
            /* Enter the start composition node (depth 0). */
            char key[C_KEY];
            if (request->page_nodes > 0 &&
                emitted_page >= (size_t)request->page_nodes) {
                break;
            }
            if (st.has_max_nodes && st.visits + 1 > st.max_nodes) {
                err = HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED;
                budget_kind = 2;
                snprintf(err_detail, sizeof(err_detail),
                         "traversal exceeded max_nodes=%lld at visit %lld (%s)",
                         st.max_nodes, st.visits + 1, st.start);
                break;
            }
            if (comp_find(store, st.start) == NULL) {
                err = HOLO_COMP_ERR_COMPOSITION_NOT_FOUND;
                snprintf(err_detail, sizeof(err_detail),
                         "composition '%s' is not in the store", st.start);
                break;
            }
            st.visits++;
            snprintf(key, sizeof(key), "C:%s", st.start);
            if (trav_expanded_add(&st, key) != 0 ||
                trav_push(&st, key, 1, 0, NULL) != 0) {
                err = HOLO_COMP_ERR_OUT_OF_MEMORY;
                snprintf(err_detail, sizeof(err_detail), "out of memory");
                break;
            }
            continue;
        }
        top = &st.stack[st.sp - 1];
        if (!top->emitted) {
            HoloCompOccurrence occ;
            int tunk = 0, hard = 0;
            int oc_outcome;
            HoloCompError oc_error;
            int has_sel;
            long long sel_len = 0;
            if (request->page_nodes > 0 &&
                emitted_page >= (size_t)request->page_nodes) {
                break;
            }
            occ_init(&occ);
            if (st.sp == 1) {
                const CompComposition *c = comp_find(store, st.start);
                if (c == NULL) {
                    err = HOLO_COMP_ERR_COMPOSITION_NOT_FOUND;
                    snprintf(err_detail, sizeof(err_detail),
                             "composition '%s' is not in the store", st.start);
                    break;
                }
                occ.visit = (size_t)st.visits;
                occ.depth = 0;
                occ.order = 0;
                occ.kind = HOLO_COMP_NODE_COMPOSITION;
                copy_str(occ.node_key, sizeof(occ.node_key), top->node_key);
                copy_str(occ.comp_id, sizeof(occ.comp_id), st.start);
                copy_str(occ.note, sizeof(occ.note),
                         c->title ? c->title : "");
                occ.path = xstrdup(st.start);
                if (occ.path == NULL) {
                    err = HOLO_COMP_ERR_OUT_OF_MEMORY;
                    snprintf(err_detail, sizeof(err_detail), "out of memory");
                    break;
                }
                occ.outcome = HOLO_COMP_OUTCOME_OK;
                occ.error = HOLO_COMP_OK;
                copy_str(occ.error_name, sizeof(occ.error_name), "OK");
                copy_str(occ.source_status, sizeof(occ.source_status), "ok");
                oc_outcome = occ.outcome;
                oc_error = occ.error;
                has_sel = 0;
            } else {
                const CompItem *item;
                HoloCompError fe = frame_incoming(store, &st, st.sp - 1,
                                                  edetail, sizeof(edetail));
                if (fe != HOLO_COMP_OK) {
                    err = fe;
                    snprintf(err_detail, sizeof(err_detail), "%s",
                             edetail[0] ? edetail : "cannot resolve item");
                    break;
                }
                item = top->incoming;
                if (state_path(store, &st, NULL, 0, pathbuf,
                               sizeof(pathbuf)) != 0) {
                    snprintf(pathbuf, sizeof(pathbuf), "(path too long)");
                }
                edetail[0] = '\0';
                rc = (int)occ_eval(store, reg, item, (int)item->order,
                                   (int)(st.sp - 1), (size_t)st.visits, pathbuf,
                                   &occ, &tunk, &hard, edetail,
                                   sizeof(edetail));
                if (rc != HOLO_COMP_OK) {
                    /* Hard definition error: keep the rejected occurrence and
                     * continue the structural pass so nothing is omitted. */
                    oc_outcome = occ.outcome;
                    oc_error = occ.error;
                    has_sel = 0;
                    if (missing_opt_append(&result->missing_optional,
                                           &result->missing_optional_count,
                                           &occ) != 0 ||
                        occ_array_append(&result->occurrences,
                                         &result->occurrence_count,
                                         &occ) != 0) {
                        occ_free(&occ);
                        err = HOLO_COMP_ERR_OUT_OF_MEMORY;
                        snprintf(err_detail, sizeof(err_detail),
                                 "out of memory");
                        break;
                    }
                    if (oc_outcome == HOLO_COMP_OUTCOME_REJECTED) {
                        any_rejected = 1;
                        if (first_rejected == HOLO_COMP_OK) {
                            first_rejected = oc_error;
                        }
                    }
                    top->emitted = 1;
                    emitted_page++;
                    continue;
                }
                if (tunk && occ.outcome == HOLO_COMP_OUTCOME_REJECTED) {
                    /* K1 §7.3/N68: structural target unknown -> REFERENCE_UNKNOWN.
                     * Keep the rejected occurrence for diagnosis, then abort. */
                    oc_error = occ.error;
                    if (missing_opt_append(&result->missing_optional,
                                           &result->missing_optional_count,
                                           &occ) == 0) {
                        occ_array_append(&result->occurrences,
                                         &result->occurrence_count, &occ);
                    }
                    occ_free(&occ);
                    snprintf(err_detail, sizeof(err_detail),
                             "composition item references an unknown target "
                             "(%s at depth %d, item order %d)",
                             holo_comp_error_name(oc_error),
                             (int)(st.sp - 1), (int)item->order);
                    err = HOLO_COMP_ERR_REFERENCE_UNKNOWN;
                    break;
                }
                oc_outcome = occ.outcome;
                oc_error = occ.error;
                has_sel = occ.selected != NULL;
            }
            sel_len = (long long)occ.selected_len;
            occ.duplicate = top->dup;
            if (request->page_bytes > 0 &&
                sel_len > request->page_bytes - bytes_page) {
                /* Page byte budget: do not emit this occurrence; the cursor
                 * keeps it pending for the next call. */
                occ_free(&occ);
                break;
            }
            if (missing_opt_append(&result->missing_optional,
                                   &result->missing_optional_count, &occ) !=
                    0 ||
                occ_array_append(&result->occurrences,
                                 &result->occurrence_count, &occ) != 0) {
                occ_free(&occ);
                err = HOLO_COMP_ERR_OUT_OF_MEMORY;
                snprintf(err_detail, sizeof(err_detail), "out of memory");
                break;
            }
            if (oc_outcome == HOLO_COMP_OUTCOME_REJECTED) {
                any_rejected = 1;
                if (first_rejected == HOLO_COMP_OK) {
                    first_rejected = oc_error;
                }
            } else if (oc_outcome == HOLO_COMP_OUTCOME_UNAVAILABLE) {
                any_unavailable = 1;
            }
            if (oc_outcome == HOLO_COMP_OUTCOME_OK && has_sel) {
                /* bytes returned are locally readable */
            }
            if (result->missing_optional_count > 0) {
                any_missing_opt = 1;
            }
            bytes_page += sel_len;
            top->emitted = 1;
            emitted_page++;
            continue;
        }
        /* Frame emitted: descend into the next child, or pop it. */
        if (!top->dup) {
            HoloCompError fe =
                frame_children(store, &st, st.sp - 1, edetail, sizeof(edetail));
            if (fe != HOLO_COMP_OK) {
                err = fe;
                snprintf(err_detail, sizeof(err_detail), "%s", edetail);
                break;
            }
            if (top->next_child < top->child_count) {
                const CompItem *child = &top->children[top->next_child];
                const char *ckey;
                int ciscomp;
                int onstack = 0;
                size_t k;
                int dup;
                if (request->page_nodes > 0 &&
                    emitted_page >= (size_t)request->page_nodes) {
                    break;
                }
                top->next_child++;
                ckey = child->node_key;
                ciscomp = child->has_ref ? 0 : 1;
                if ((long long)st.sp > st.max_depth) {
                    err = HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED;
                    budget_kind = 1;
                    if (state_path(store, &st, ckey, ciscomp, pathbuf,
                                   sizeof(pathbuf)) != 0) {
                        snprintf(pathbuf, sizeof(pathbuf), "(path too long)");
                    }
                    snprintf(err_detail, sizeof(err_detail),
                             "traversal exceeded max_depth=%lld at depth %zu "
                             "(%s)",
                             st.max_depth, st.sp, pathbuf);
                    break;
                }
                for (k = 0; k < st.sp; k++) {
                    if (strcmp(st.stack[k].node_key, ckey) == 0) {
                        onstack = 1;
                        break;
                    }
                }
                if (onstack) {
                    HoloCompOccurrence occ;
                    const char *clabel;
                    char labelbuf[C_LABEL];
                    if (state_path(store, &st, ckey, ciscomp, cyclebuf,
                                   sizeof(cyclebuf)) != 0) {
                        snprintf(cyclebuf, sizeof(cyclebuf),
                                 "(cycle path too long)");
                    }
                    node_label(store, ckey, ciscomp, labelbuf,
                               sizeof(labelbuf));
                    clabel = labelbuf;
                    occ_init(&occ);
                    occ.visit = (size_t)st.visits + 1;
                    occ.depth = (int)st.sp;
                    occ.order = (int)child->order;
                    occ.kind = child->has_ref ? HOLO_COMP_NODE_REF
                                              : HOLO_COMP_NODE_COMPOSITION;
                    copy_str(occ.node_key, sizeof(occ.node_key), ckey);
                    if (!child->has_ref) {
                        copy_str(occ.comp_id, sizeof(occ.comp_id),
                                 child->comp_ref);
                    }
                    copy_str(occ.repo, sizeof(occ.repo), child->repo);
                    copy_str(occ.object, sizeof(occ.object), child->object);
                    copy_str(occ.facet, sizeof(occ.facet), child->facet);
                    copy_str(occ.version_kind, sizeof(occ.version_kind),
                             child->version_kind);
                    copy_str(occ.version_value, sizeof(occ.version_value),
                             child->version_value);
                    copy_str(occ.note, sizeof(occ.note),
                             child->note ? child->note : "");
                    occ.has_pinned = child->has_pinned;
                    if (child->has_pinned) {
                        copy_str(occ.pinned_sha256,
                                 sizeof(occ.pinned_sha256), child->pinned_sha);
                    }
                    occ.path = xstrdup(cyclebuf);
                    if (occ.path == NULL ||
                        occ_array_append(&result->occurrences,
                                         &result->occurrence_count,
                                         &occ) != 0) {
                        occ_free(&occ);
                        err = HOLO_COMP_ERR_OUT_OF_MEMORY;
                        snprintf(err_detail, sizeof(err_detail),
                                 "out of memory");
                        break;
                    }
                    {
                        HoloCompOccurrence *last =
                            &result->occurrences[result->occurrence_count - 1];
                        last->outcome = HOLO_COMP_OUTCOME_REJECTED;
                        last->error = HOLO_COMP_ERR_REFERENCE_CYCLE;
                        copy_str(last->error_name, sizeof(last->error_name),
                                 "REFERENCE_CYCLE");
                        copy_str(last->source_status,
                                 sizeof(last->source_status), "rejected");
                        last->cycle_back_edge = 1;
                    }
                    result->cycle_found = 1;
                    free(result->cycle_path);
                    result->cycle_path = xstrdup(cyclebuf);
                    if (result->cycle_path == NULL) {
                        err = HOLO_COMP_ERR_OUT_OF_MEMORY;
                        snprintf(err_detail, sizeof(err_detail),
                                 "out of memory");
                        break;
                    }
                    (void)clabel;
                    err = HOLO_COMP_ERR_REFERENCE_CYCLE;
                    snprintf(err_detail, sizeof(err_detail),
                             "structural cycle reached: %s", cyclebuf);
                    break;
                }
                if (st.has_max_nodes && st.visits + 1 > st.max_nodes) {
                    err = HOLO_COMP_ERR_DEPTH_BUDGET_EXCEEDED;
                    budget_kind = 2;
                    if (state_path(store, &st, ckey, ciscomp, pathbuf,
                                   sizeof(pathbuf)) != 0) {
                        snprintf(pathbuf, sizeof(pathbuf), "(path too long)");
                    }
                    snprintf(err_detail, sizeof(err_detail),
                             "traversal exceeded max_nodes=%lld at visit %lld "
                             "(%s)",
                             st.max_nodes, st.visits + 1, pathbuf);
                    break;
                }
                if (ciscomp && comp_find(store, child->comp_ref) == NULL) {
                    if (state_path(store, &st, ckey, ciscomp, pathbuf,
                                   sizeof(pathbuf)) != 0) {
                        snprintf(pathbuf, sizeof(pathbuf), "(path too long)");
                    }
                    err = HOLO_COMP_ERR_REFERENCE_UNKNOWN;
                    snprintf(err_detail, sizeof(err_detail),
                             "composition item references unknown composition "
                             "'%s' (%s)",
                             child->comp_ref, pathbuf);
                    break;
                }
                st.visits++;
                dup = trav_expanded_has(&st, ckey);
                if (dup) {
                    char labelbuf[C_LABEL];
                    node_label(store, ckey, ciscomp, labelbuf,
                               sizeof(labelbuf));
                    if (str_list_add_unique(&result->duplicate_reaches,
                                            &result->duplicate_reach_count,
                                            labelbuf) != 0) {
                        err = HOLO_COMP_ERR_OUT_OF_MEMORY;
                        snprintf(err_detail, sizeof(err_detail),
                                 "out of memory");
                        break;
                    }
                } else if (trav_expanded_add(&st, ckey) != 0) {
                    err = HOLO_COMP_ERR_OUT_OF_MEMORY;
                    snprintf(err_detail, sizeof(err_detail), "out of memory");
                    break;
                }
                if (trav_push(&st, ckey, ciscomp, dup, child) != 0) {
                    err = HOLO_COMP_ERR_OUT_OF_MEMORY;
                    snprintf(err_detail, sizeof(err_detail), "out of memory");
                    break;
                }
                continue;
            }
        }
        st.sp--;
        if (st.sp == 0) {
            st.done = 1;
        }
    }

    result->visits = st.visits;
    result->max_depth = st.max_depth;
    result->has_max_nodes = st.has_max_nodes;
    result->max_nodes = st.max_nodes;

    if (err != HOLO_COMP_OK) {
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = err;
        copy_str(result->error_name, sizeof(result->error_name),
                 holo_comp_error_name(err));
        snprintf(result->error_detail, sizeof(result->error_detail), "%s",
                 err_detail);
        result->complete = 0;
        result->has_more = 0;
        result->next_cursor = NULL;
        result->budget_kind = budget_kind;
        trav_state_free(&st);
        return fail_msg(error, error_len, err, "%s", err_detail);
    }
    if (any_rejected) {
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = first_rejected;
        copy_str(result->error_name, sizeof(result->error_name),
                 holo_comp_error_name(first_rejected));
        snprintf(result->error_detail, sizeof(result->error_detail),
                 "traversal item rejected: %s",
                 holo_comp_error_name(first_rejected));
    } else {
        result->error = HOLO_COMP_OK;
        copy_str(result->error_name, sizeof(result->error_name), "OK");
        if (any_unavailable) {
            result->outcome = HOLO_COMP_OUTCOME_PARTIAL;
        } else if (any_missing_opt) {
            result->outcome = HOLO_COMP_OUTCOME_DEGRADED;
        } else {
            result->outcome = HOLO_COMP_OUTCOME_OK;
        }
    }
    result->complete = st.done ? 1 : 0;
    result->has_more = result->complete ? 0 : 1;
    if (result->has_more) {
        char *cursor = NULL;
        int crc;
        if (st.sp > 4096 || st.expanded_count > 8192) {
            trav_state_free(&st);
            result->outcome = HOLO_COMP_OUTCOME_REJECTED;
            result->error = HOLO_COMP_ERR_CURSOR_INVALID;
            copy_str(result->error_name, sizeof(result->error_name),
                     "CURSOR_INVALID");
            snprintf(result->error_detail, sizeof(result->error_detail),
                     "traversal state exceeds cursor capacity (4096 stack "
                     "frames / 8192 expanded nodes)");
            result->has_more = 0;
            result->complete = 0;
            return fail_msg(error, error_len,
                            HOLO_COMP_ERR_CURSOR_INVALID, "%s",
                            result->error_detail);
        }
        crc = cursor_encode(&st, store, &cursor, edetail, sizeof(edetail));
        trav_state_free(&st);
        if (crc != 0) {
            if (crc == -2) {
                /* No usable cursor authentication key: a page split cannot
                 * issue a cursor.  Report CURSOR_INVALID with no partial
                 * output, mirroring an invalid cursor. */
                holo_comp_traverse_result_clear(result);
                result->outcome = HOLO_COMP_OUTCOME_REJECTED;
                result->error = HOLO_COMP_ERR_CURSOR_INVALID;
                copy_str(result->error_name, sizeof(result->error_name),
                         "CURSOR_INVALID");
                snprintf(result->error_detail, sizeof(result->error_detail),
                         "%s", edetail[0]
                                   ? edetail
                                   : "cannot authenticate traversal cursor");
                return fail_msg(error, error_len,
                                HOLO_COMP_ERR_CURSOR_INVALID, "%s",
                                result->error_detail);
            }
            result->outcome = HOLO_COMP_OUTCOME_REJECTED;
            result->error = HOLO_COMP_ERR_OUT_OF_MEMORY;
            copy_str(result->error_name, sizeof(result->error_name),
                     "OUT_OF_MEMORY");
            snprintf(result->error_detail, sizeof(result->error_detail),
                     "cannot encode traversal cursor");
            result->has_more = 0;
            result->complete = 0;
            return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                            "cannot encode traversal cursor");
        }
        result->next_cursor = cursor;
    } else {
        trav_state_free(&st);
    }
    if (any_rejected) {
        return fail_msg(error, error_len, first_rejected, "%s",
                        result->error_detail);
    }
    return HOLO_COMP_OK;
}

/* ------------------------------------------------------------------------- */
/* Provenance trace (K1 §7.1)                                                 */
/* ------------------------------------------------------------------------- */
typedef struct {
    char edge_id[129];
    char kind[32];
    char from_repo[C_REPO];
    char from_object[C_OBJ];
    char from_facet[C_ROLE];
    char to_repo[C_REPO];
    char to_object[C_OBJ];
    char to_facet[C_ROLE];
    char to_snapshot[C_SNAP];
    char to_sha[C_SHA];
    char operation_ref[C_OPREF];
    int is_a02;
    const CompProvEdge *store_edge;
} ProvAdj;

typedef struct {
    const ProvAdj *adj;
    size_t adj_count;
    const HoloObjRefRegistry *reg;
    HoloCompProvenanceResult *res;
    char **stack_nodes;
    char **stack_edges;
    size_t sp;
    size_t sep;
    int failed;
} ProvDfs;

static int str_cmp_qsort(const void *a, const void *b) {
    const char *const *sa = (const char *const *)a;
    const char *const *sb = (const char *const *)b;
    return strcmp(*sa, *sb);
}

static int prov_list_add(char ***arr, size_t *count, const char *s) {
    char *copy = xstrdup(s);
    char **next;
    if (copy == NULL) {
        return -1;
    }
    next = (char **)realloc(*arr, (*count + 1) * sizeof(char *));
    if (next == NULL) {
        free(copy);
        return -1;
    }
    *arr = next;
    next[*count] = copy;
    (*count)++;
    return 0;
}

static int prov_add_unique(char ***arr, size_t *count, const char *s) {
    size_t i;
    for (i = 0; i < *count; i++) {
        if (strcmp((*arr)[i], s) == 0) {
            return 0;
        }
    }
    return prov_list_add(arr, count, s);
}

static int prov_stack_has(const ProvDfs *ctx, const char *node) {
    size_t i;
    for (i = 0; i < ctx->sp; i++) {
        if (strcmp(ctx->stack_nodes[i], node) == 0) {
            return 1;
        }
    }
    return 0;
}

static int prov_seen_has(const HoloCompProvenanceResult *res,
                         const char *node) {
    size_t i;
    for (i = 0; i < res->visited_count; i++) {
        if (strcmp(res->visited[i], node) == 0) {
            return 1;
        }
    }
    return 0;
}

static int prov_add_edge_view(ProvDfs *ctx, const ProvAdj *e,
                              size_t *view_index) {
    HoloCompProvenanceEdgeView *next;
    HoloCompProvenanceEdgeView *view;
    next = (HoloCompProvenanceEdgeView *)realloc(
        ctx->res->edges,
        (ctx->res->edge_count + 1) * sizeof(HoloCompProvenanceEdgeView));
    if (next == NULL) {
        ctx->failed = 1;
        return -1;
    }
    ctx->res->edges = next;
    view = &next[ctx->res->edge_count];
    memset(view, 0, sizeof(*view));
    copy_str(view->edge_id, sizeof(view->edge_id), e->edge_id);
    copy_str(view->kind, sizeof(view->kind), e->kind);
    copy_str(view->from_repo, sizeof(view->from_repo), e->from_repo);
    copy_str(view->from_object, sizeof(view->from_object), e->from_object);
    copy_str(view->from_facet, sizeof(view->from_facet), e->from_facet);
    copy_str(view->to_repo, sizeof(view->to_repo), e->to_repo);
    copy_str(view->to_object, sizeof(view->to_object), e->to_object);
    copy_str(view->to_facet, sizeof(view->to_facet), e->to_facet);
    copy_str(view->to_snapshot, sizeof(view->to_snapshot), e->to_snapshot);
    copy_str(view->to_sha256, sizeof(view->to_sha256), e->to_sha);
    copy_str(view->operation_ref, sizeof(view->operation_ref),
             e->operation_ref);
    *view_index = ctx->res->edge_count;
    ctx->res->edge_count++;
    return 0;
}

/* Returns 1 when a cycle was found (DFS stops), 0 otherwise. */
static int prov_dfs(ProvDfs *ctx, const char *repo, const char *object) {
    char node[C_REPO + C_OBJ + 4];
    size_t i;
    snprintf(node, sizeof(node), "%s/%s", repo, object);
    if (ctx->sp >= 4096) {
        ctx->failed = 1;
        return 0;
    }
    ctx->stack_nodes[ctx->sp] = xstrdup(node);
    if (ctx->stack_nodes[ctx->sp] == NULL) {
        ctx->failed = 1;
        return 0;
    }
    ctx->sp++;
    for (i = 0; i < ctx->adj_count; i++) {
        const ProvAdj *e = &ctx->adj[i];
        char tgt[C_REPO + C_OBJ + 4];
        size_t view_index = 0;
        int on_stack;
        int known = 1;
        if (strcmp(e->from_repo, repo) != 0 ||
            strcmp(e->from_object, object) != 0) {
            continue;
        }
        if (prov_add_edge_view(ctx, e, &view_index) != 0) {
            break;
        }
        snprintf(tgt, sizeof(tgt), "%s/%s", e->to_repo, e->to_object);
        on_stack = prov_stack_has(ctx, tgt);
        if (on_stack) {
            size_t start = 0;
            size_t k;
            StrBuf sb;
            sb_init(&sb);
            for (k = 0; k < ctx->sp; k++) {
                if (strcmp(ctx->stack_nodes[k], tgt) == 0) {
                    start = k;
                    break;
                }
            }
            for (k = start; k < ctx->sp && !ctx->failed; k++) {
                if (k > start && sb_puts(&sb, " > ") != 0) {
                    ctx->failed = 1;
                    break;
                }
                if (sb_puts(&sb, ctx->stack_nodes[k]) != 0) {
                    ctx->failed = 1;
                }
            }
            if (!ctx->failed &&
                (sb_puts(&sb, " > ") != 0 || sb_puts(&sb, tgt) != 0)) {
                ctx->failed = 1;
            }
            if (!ctx->failed) {
                free(ctx->res->cycle_path);
                ctx->res->cycle_path = xstrdup(sb.data ? sb.data : "");
                if (ctx->res->cycle_path == NULL) {
                    ctx->failed = 1;
                }
            }
            sb_free(&sb);
            if (!ctx->failed) {
                ctx->res->provenance_cycle = 1;
                ctx->res->blocked = 0;
                for (k = start; k < ctx->sp; k++) {
                    if (prov_add_unique(&ctx->res->cycle_contains,
                                        &ctx->res->cycle_contains_count,
                                        ctx->stack_nodes[k]) != 0) {
                        ctx->failed = 1;
                    }
                }
                if (prov_add_unique(&ctx->res->cycle_contains,
                                    &ctx->res->cycle_contains_count, tgt) !=
                    0) {
                    ctx->failed = 1;
                }
                for (k = start; k < ctx->sep; k++) {
                    if (prov_list_add(&ctx->res->cycle_edges,
                                      &ctx->res->cycle_edge_count,
                                      ctx->stack_edges[k]) != 0) {
                        ctx->failed = 1;
                    }
                }
                if (prov_list_add(&ctx->res->cycle_edges,
                                  &ctx->res->cycle_edge_count,
                                  e->edge_id) != 0) {
                    ctx->failed = 1;
                }
            }
            if (!ctx->failed) {
                size_t a, b;
                for (a = 0; a < ctx->res->edge_count; a++) {
                    for (b = 0; b < ctx->res->cycle_edge_count; b++) {
                        if (strcmp(ctx->res->edges[a].edge_id,
                                   ctx->res->cycle_edges[b]) == 0) {
                            ctx->res->edges[a].cycle_edge = 1;
                        }
                    }
                }
                if (ctx->res->cycle_edge_count > 1) {
                    qsort(ctx->res->cycle_edges,
                          ctx->res->cycle_edge_count, sizeof(char *),
                          str_cmp_qsort);
                }
                if (ctx->res->cycle_contains_count > 1) {
                    qsort(ctx->res->cycle_contains,
                          ctx->res->cycle_contains_count, sizeof(char *),
                          str_cmp_qsort);
                }
            }
            free(ctx->stack_nodes[--ctx->sp]);
            return 1;
        }
        if (prov_seen_has(ctx->res, tgt)) {
            continue;
        }
        if (!e->is_a02 && e->store_edge != NULL) {
            HoloObjRefResult r;
            HoloObjRefError aerr;
            memset(&r, 0, sizeof(r));
            aerr = holo_objref_resolve(ctx->reg, e->store_edge->to_ref, &r,
                                       NULL, 0);
            known = !(aerr != HOLO_OBJREF_OK &&
                      r.outcome == HOLO_OBJREF_OUTCOME_REJECTED);
            holo_objref_result_clear(&r);
        }
        if (!known) {
            if (prov_add_unique(&ctx->res->unknown_targets,
                                &ctx->res->unknown_target_count, tgt) != 0) {
                ctx->failed = 1;
                break;
            }
            ctx->res->edges[view_index].unknown_target = 1;
            continue;
        }
        if (prov_add_unique(&ctx->res->visited, &ctx->res->visited_count,
                            tgt) != 0) {
            ctx->failed = 1;
            break;
        }
        if (ctx->sep >= 4096) {
            ctx->failed = 1;
            break;
        }
        ctx->stack_edges[ctx->sep] = xstrdup(e->edge_id);
        if (ctx->stack_edges[ctx->sep] == NULL) {
            ctx->failed = 1;
            break;
        }
        ctx->sep++;
        {
            int found = prov_dfs(ctx, e->to_repo, e->to_object);
            free(ctx->stack_edges[--ctx->sep]);
            if (found) {
                free(ctx->stack_nodes[--ctx->sp]);
                return 1;
            }
        }
    }
    free(ctx->stack_nodes[--ctx->sp]);
    return 0;
}

static int valid_lower_ident_n(const char *s, size_t n, size_t max_len) {
    size_t i;
    if (s == NULL || n == 0 || n > max_len) {
        return 0;
    }
    if (!((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= '0' && s[0] <= '9'))) {
        return 0;
    }
    for (i = 1; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
              c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

/* A generation identity is "gen-" + at least one digit (A02 grammar). */
static int valid_generation_n(const char *s, size_t n) {
    size_t i;
    if (s == NULL || n < 8 || memcmp(s, "gen-", 4) != 0) {
        return 0;
    }
    for (i = 4; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
    }
    return 1;
}

/* A02 errors raised while validating a reference (before any world lookup):
 * these are malformed references and must be reported by provenance_trace
 * instead of being mistaken for an unreadable (but valid) start. */
static int objref_validation_error(HoloObjRefError e) {
    int n = (int)e;
    return (n >= 1 && n <= 20) || n == 32 || n == 37 || n == 39 || n == 40 ||
           n == 41;
}

/*
 * Validates the version of a provenance start reference with the same rule as
 * a stored provenance target:
 *   - version.kind must be "snapshot" or "generation" (anything else -> 14);
 *   - a mutable token in a valid kind's id/generation is "following" -> 53;
 *   - malformed/missing fields return the matching A02 identity error.
 */
static HoloCompError validate_prov_start_version(const HoloJsonValue *root,
                                                 char *detail,
                                                 size_t detail_len) {
    const HoloJsonValue *ver = holo_json_get(root, "version");
    const HoloJsonValue *kv;
    const HoloJsonValue *v;
    const char *s;
    size_t len = 0;
    if (ver == NULL) {
        snprintf(detail, detail_len,
                 "start reference is missing required field 'version'");
        return HOLO_COMP_ERR_REF_FIELD_REQUIRED;
    }
    if (!j_is_obj(ver)) {
        snprintf(detail, detail_len,
                 "start reference.version must be an object");
        return HOLO_COMP_ERR_REF_TYPE_INVALID;
    }
    kv = holo_json_get(ver, "kind");
    if (kv == NULL) {
        snprintf(detail, detail_len,
                 "start reference.version.kind is required");
        return HOLO_COMP_ERR_REF_FIELD_REQUIRED;
    }
    if (!j_is_str(kv)) {
        snprintf(detail, detail_len,
                 "start reference.version.kind must be a string");
        return HOLO_COMP_ERR_REF_TYPE_INVALID;
    }
    s = holo_json_get_string(kv, &len);
    if (s == NULL) {
        s = "";
        len = 0;
    }
    if (len == 8 && memcmp(s, "snapshot", 8) == 0) {
        static const char *const allowed[] = {"kind", "id"};
        const char *bad = NULL;
        if (!j_only_keys(ver, allowed, sizeof(allowed) / sizeof(allowed[0]),
                         &bad)) {
            snprintf(detail, detail_len,
                     "start reference.version has unknown field '%s'",
                     bad ? bad : "?");
            return HOLO_COMP_ERR_REF_FIELD_UNKNOWN;
        }
        v = holo_json_get(ver, "id");
        if (v == NULL) {
            snprintf(detail, detail_len,
                     "start reference.version.id is required");
            return HOLO_COMP_ERR_REF_FIELD_REQUIRED;
        }
        if (!j_is_str(v)) {
            snprintf(detail, detail_len,
                     "start reference.version.id must be a string");
            return HOLO_COMP_ERR_REF_TYPE_INVALID;
        }
        s = holo_json_get_string(v, &len);
        if (s == NULL || memchr(s, '\0', len) != NULL) {
            snprintf(detail, detail_len,
                     "start reference.version.id is not valid UTF-8 text");
            return HOLO_COMP_ERR_SNAPSHOT_ID_INVALID;
        }
        if (is_mutable_token(s)) {
            snprintf(detail, detail_len,
                     "start reference pins mutable snapshot '%.*s'; "
                     "provenance must not follow CURRENT/latest/fallback",
                     (int)len, s);
            return HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN;
        }
        if (!valid_ident_n(s, len, 128)) {
            snprintf(detail, detail_len,
                     "start reference snapshot id is invalid");
            return HOLO_COMP_ERR_SNAPSHOT_ID_INVALID;
        }
        return HOLO_COMP_OK;
    }
    if (len == 10 && memcmp(s, "generation", 10) == 0) {
        static const char *const allowed[] = {"kind", "unit", "generation"};
        const char *bad = NULL;
        const HoloJsonValue *uv;
        const HoloJsonValue *gv;
        const char *unit;
        const char *gen;
        size_t ulen = 0, glen = 0;
        if (!j_only_keys(ver, allowed, sizeof(allowed) / sizeof(allowed[0]),
                         &bad)) {
            snprintf(detail, detail_len,
                     "start reference.version has unknown field '%s'",
                     bad ? bad : "?");
            return HOLO_COMP_ERR_REF_FIELD_UNKNOWN;
        }
        uv = holo_json_get(ver, "unit");
        gv = holo_json_get(ver, "generation");
        if (uv == NULL || gv == NULL) {
            snprintf(detail, detail_len,
                     "start reference.version.unit and .generation are "
                     "required");
            return HOLO_COMP_ERR_REF_FIELD_REQUIRED;
        }
        if (!j_is_str(uv) || !j_is_str(gv)) {
            snprintf(detail, detail_len,
                     "start reference.version.unit and .generation must be "
                     "strings");
            return HOLO_COMP_ERR_REF_TYPE_INVALID;
        }
        unit = holo_json_get_string(uv, &ulen);
        gen = holo_json_get_string(gv, &glen);
        if (gen == NULL || memchr(gen, '\0', glen) != NULL) {
            snprintf(detail, detail_len,
                     "start reference.version.generation is invalid");
            return HOLO_COMP_ERR_GENERATION_ID_INVALID;
        }
        if (is_mutable_token(gen)) {
            snprintf(detail, detail_len,
                     "start reference pins mutable generation '%.*s'; "
                     "provenance must not follow CURRENT/latest/fallback",
                     (int)glen, gen);
            return HOLO_COMP_ERR_PROVENANCE_FOLLOW_FORBIDDEN;
        }
        if (unit == NULL || !valid_lower_ident_n(unit, ulen, 64)) {
            snprintf(detail, detail_len,
                     "start reference.version.unit is not a valid unit id");
            return HOLO_COMP_ERR_UNIT_UNKNOWN;
        }
        if (!valid_generation_n(gen, glen)) {
            snprintf(detail, detail_len,
                     "start reference generation is not a valid generation "
                     "id");
            return HOLO_COMP_ERR_GENERATION_ID_INVALID;
        }
        return HOLO_COMP_OK;
    }
    snprintf(detail, detail_len,
             "start reference.version.kind '%.*s' is not supported; "
             "provenance requires a snapshot or generation pin",
             (int)len, s);
    return HOLO_COMP_ERR_VERSION_KIND_FORBIDDEN;
}

HoloCompError holo_comp_provenance_trace(const HoloCompositionStore *store,
                                         const HoloObjRefRegistry *reg,
                                         const char *start_ref_json,
                                         HoloCompProvenanceResult *result,
                                         char *error, size_t error_len) {
    HoloJson *doc = NULL;
    const HoloJsonValue *root;
    char jerr[200];
    char detail[C_DETAIL];
    char repo[C_REPO];
    char object[C_OBJ];
    char facet[C_ROLE];
    char fmt[64];
    char *from_json_follow = NULL;
    ProvAdj *adj = NULL;
    size_t adj_count = 0;
    size_t a02_count = 0;
    size_t i;
    ProvDfs ctx;
    char label[C_REPO + C_OBJ + 4];
    HoloCompError e = HOLO_COMP_OK;

    detail[0] = '\0';
    jerr[0] = '\0';
    if (result == NULL) {
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "result is required");
    }
    holo_comp_provenance_result_clear(result);
    result->outcome = HOLO_COMP_OUTCOME_OK;
    result->error = HOLO_COMP_OK;
    copy_str(result->error_name, sizeof(result->error_name), "OK");
    if (store == NULL || reg == NULL || start_ref_json == NULL ||
        start_ref_json[0] == '\0') {
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_INVALID_ARGUMENT;
        copy_str(result->error_name, sizeof(result->error_name),
                 "INVALID_ARGUMENT");
        return fail_msg(error, error_len, HOLO_COMP_ERR_INVALID_ARGUMENT,
                        "store, registry and start reference are required");
    }
    doc = holo_json_parse(start_ref_json, strlen(start_ref_json), jerr,
                          sizeof(jerr));
    if (doc == NULL) {
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_REF_FORMAT_INVALID;
        copy_str(result->error_name, sizeof(result->error_name),
                 "REF_FORMAT_INVALID");
        snprintf(result->error_detail, sizeof(result->error_detail),
                 "start reference is not valid JSON: %s", jerr);
        return fail_msg(error, error_len, HOLO_COMP_ERR_REF_FORMAT_INVALID,
                        "%s", result->error_detail);
    }
    root = holo_json_root(doc);
    if (!j_is_obj(root)) {
        holo_json_free(doc);
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_REF_FORMAT_INVALID;
        copy_str(result->error_name, sizeof(result->error_name),
                 "REF_FORMAT_INVALID");
        snprintf(result->error_detail, sizeof(result->error_detail),
                 "start reference must be a JSON object");
        return fail_msg(error, error_len, HOLO_COMP_ERR_REF_FORMAT_INVALID,
                        "%s", result->error_detail);
    }
    if (j_str_into(root, "format", 1, fmt, sizeof(fmt), "start reference",
                   detail, sizeof(detail)) < 0) {
        holo_json_free(doc);
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_REF_FORMAT_INVALID;
        copy_str(result->error_name, sizeof(result->error_name),
                 "REF_FORMAT_INVALID");
        snprintf(result->error_detail, sizeof(result->error_detail), "%s",
                 detail);
        return fail_msg(error, error_len, HOLO_COMP_ERR_REF_FORMAT_INVALID,
                        "%s", detail);
    }
    if (strcmp(fmt, "holo.object-ref.v1") != 0) {
        holo_json_free(doc);
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_UNKNOWN_REF_VERSION;
        copy_str(result->error_name, sizeof(result->error_name),
                 "UNKNOWN_REF_VERSION");
        snprintf(result->error_detail, sizeof(result->error_detail),
                 "start reference format '%s' is not holo.object-ref.v1", fmt);
        return fail_msg(error, error_len, HOLO_COMP_ERR_UNKNOWN_REF_VERSION,
                        "%s", result->error_detail);
    }

    repo[0] = '\0';
    object[0] = '\0';
    facet[0] = '\0';
    if (j_str_into(root, "repo", 0, repo, sizeof(repo), "start reference",
                   detail, sizeof(detail)) < 0 ||
        j_str_into(root, "object", 0, object, sizeof(object),
                   "start reference", detail, sizeof(detail)) < 0) {
        holo_json_free(doc);
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_PROVENANCE_TARGET_UNKNOWN;
        copy_str(result->error_name, sizeof(result->error_name),
                 "PROVENANCE_TARGET_UNKNOWN");
        snprintf(result->error_detail, sizeof(result->error_detail),
                 "start reference has no usable repo/object identity");
        return fail_msg(error, error_len,
                        HOLO_COMP_ERR_PROVENANCE_TARGET_UNKNOWN, "%s",
                        result->error_detail);
    }
    if (repo[0] == '\0' || object[0] == '\0') {
        holo_json_free(doc);
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_PROVENANCE_TARGET_UNKNOWN;
        copy_str(result->error_name, sizeof(result->error_name),
                 "PROVENANCE_TARGET_UNKNOWN");
        snprintf(result->error_detail, sizeof(result->error_detail),
                 "start reference repo/object is empty");
        return fail_msg(error, error_len,
                        HOLO_COMP_ERR_PROVENANCE_TARGET_UNKNOWN, "%s",
                        result->error_detail);
    }
    {
        const HoloJsonValue *fac = holo_json_get(root, "facet");
        if (j_is_obj(fac)) {
            j_str_into(fac, "role", 0, facet, sizeof(facet), "start reference",
                       detail, sizeof(detail));
        }
    }
    /* Validate the start reference like any pinned reference: only
     * snapshot/generation kinds are allowed (other kinds -> 14); a mutable
     * id/generation under a valid kind is a "follow" attempt -> 53.  Remaining
     * malformed-reference errors surface from A02 below with their own codes. */
    {
        HoloCompError ve =
            validate_prov_start_version(root, detail, sizeof(detail));
        if (ve != HOLO_COMP_OK) {
            holo_json_free(doc);
            result->outcome = HOLO_COMP_OUTCOME_REJECTED;
            result->error = ve;
            copy_str(result->error_name, sizeof(result->error_name),
                     holo_comp_error_name(ve));
            snprintf(result->error_detail, sizeof(result->error_detail), "%s",
                     detail);
            return fail_msg(error, error_len, ve, "%s", detail);
        }
    }
    {
        static const char *const ref_allowed[] = {
            "format", "repo",   "object", "version",
            "facet",  "selector", "check"};
        const char *bad = NULL;
        if (!j_only_keys(root, ref_allowed,
                         sizeof(ref_allowed) / sizeof(ref_allowed[0]), &bad)) {
            holo_json_free(doc);
            result->outcome = HOLO_COMP_OUTCOME_REJECTED;
            result->error = HOLO_COMP_ERR_REF_FIELD_UNKNOWN;
            copy_str(result->error_name, sizeof(result->error_name),
                     "REF_FIELD_UNKNOWN");
            snprintf(result->error_detail, sizeof(result->error_detail),
                     "start reference has unknown field '%s'",
                     bad ? bad : "?");
            return fail_msg(error, error_len,
                            HOLO_COMP_ERR_REF_FIELD_UNKNOWN, "%s",
                            result->error_detail);
        }
    }
    holo_json_free(doc);

    /* readable: the start reference resolves ok right now.  A valid but
     * unknown/unavailable start is not an error (readable=0, tracing still
     * proceeds); a malformed start is rejected with the matching code. */
    {
        HoloObjRefResult r;
        HoloObjRefError aerr;
        char aerr_detail[256];
        aerr_detail[0] = '\0';
        memset(&r, 0, sizeof(r));
        aerr = holo_objref_resolve(reg, start_ref_json, &r, aerr_detail,
                                   sizeof(aerr_detail));
        if (aerr != HOLO_OBJREF_OK && objref_validation_error(aerr)) {
            HoloCompError code = (HoloCompError)aerr;
            holo_objref_result_clear(&r);
            result->outcome = HOLO_COMP_OUTCOME_REJECTED;
            result->error = code;
            copy_str(result->error_name, sizeof(result->error_name),
                     holo_comp_error_name(code));
            snprintf(result->error_detail, sizeof(result->error_detail), "%s",
                     aerr_detail[0] ? aerr_detail
                                    : holo_comp_error_name(code));
            return fail_msg(error, error_len, code, "%s",
                            result->error_detail);
        }
        result->readable =
            (aerr == HOLO_OBJREF_OK && r.outcome == HOLO_OBJREF_OUTCOME_OK) ? 1
                                                                          : 0;
        holo_objref_result_clear(&r);
    }

    /* Build adjacency: A02 promoted_from edges first, then store edges. */
    a02_count = holo_objref_provenance_count(reg);
    adj_count = a02_count + store->prov_count;
    if (adj_count > 0) {
        adj = (ProvAdj *)calloc(adj_count, sizeof(ProvAdj));
        if (adj == NULL) {
            result->outcome = HOLO_COMP_OUTCOME_REJECTED;
            result->error = HOLO_COMP_ERR_OUT_OF_MEMORY;
            copy_str(result->error_name, sizeof(result->error_name),
                     "OUT_OF_MEMORY");
            return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                            "out of memory");
        }
        for (i = 0; i < a02_count; i++) {
            HoloObjRefProvenanceEdge pe;
            memset(&pe, 0, sizeof(pe));
            if (holo_objref_provenance_get(reg, i, &pe) != HOLO_OBJREF_OK) {
                continue;
            }
            snprintf(adj[i].edge_id, sizeof(adj[i].edge_id),
                     "promoted_from#%zu", i);
            copy_str(adj[i].kind, sizeof(adj[i].kind), pe.kind);
            copy_str(adj[i].from_repo, sizeof(adj[i].from_repo),
                     pe.from_repo);
            copy_str(adj[i].from_object, sizeof(adj[i].from_object),
                     pe.from_object);
            copy_str(adj[i].from_facet, sizeof(adj[i].from_facet),
                     pe.from_facet);
            copy_str(adj[i].to_repo, sizeof(adj[i].to_repo), pe.to_repo);
            copy_str(adj[i].to_object, sizeof(adj[i].to_object), pe.to_object);
            copy_str(adj[i].to_facet, sizeof(adj[i].to_facet), pe.to_facet);
            copy_str(adj[i].to_snapshot, sizeof(adj[i].to_snapshot),
                     pe.snapshot);
            copy_str(adj[i].to_sha, sizeof(adj[i].to_sha),
                     pe.to_content_sha256);
            copy_str(adj[i].operation_ref, sizeof(adj[i].operation_ref),
                     pe.operation_ref);
            adj[i].is_a02 = 1;
        }
        for (i = 0; i < store->prov_count; i++) {
            const CompProvEdge *se = &store->prov[i];
            ProvAdj *a = &adj[a02_count + i];
            copy_str(a->edge_id, sizeof(a->edge_id), se->id);
            copy_str(a->kind, sizeof(a->kind), se->kind);
            copy_str(a->from_repo, sizeof(a->from_repo), se->from_repo);
            copy_str(a->from_object, sizeof(a->from_object), se->from_object);
            copy_str(a->from_facet, sizeof(a->from_facet), se->from_facet);
            copy_str(a->to_repo, sizeof(a->to_repo), se->to_repo);
            copy_str(a->to_object, sizeof(a->to_object), se->to_object);
            copy_str(a->to_facet, sizeof(a->to_facet), se->to_facet);
            copy_str(a->to_snapshot, sizeof(a->to_snapshot), se->to_snapshot);
            copy_str(a->to_sha, sizeof(a->to_sha), se->to_sha);
            copy_str(a->operation_ref, sizeof(a->operation_ref),
                     se->operation_ref);
            a->is_a02 = 0;
            a->store_edge = se;
        }
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.adj = adj;
    ctx.adj_count = adj_count;
    ctx.reg = reg;
    ctx.res = result;
    ctx.stack_nodes = (char **)calloc(4096, sizeof(char *));
    ctx.stack_edges = (char **)calloc(4096, sizeof(char *));
    if (ctx.stack_nodes == NULL || ctx.stack_edges == NULL) {
        free(ctx.stack_nodes);
        free(ctx.stack_edges);
        for (i = 0; i < adj_count; i++) {
            (void)adj[i];
        }
        free(adj);
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_OUT_OF_MEMORY;
        copy_str(result->error_name, sizeof(result->error_name),
                 "OUT_OF_MEMORY");
        return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY,
                        "out of memory");
    }
    snprintf(label, sizeof(label), "%s/%s", repo, object);
    if (prov_add_unique(&result->visited, &result->visited_count, label) !=
        0) {
        ctx.failed = 1;
    }
    if (!ctx.failed) {
        prov_dfs(&ctx, repo, object);
    }
    free(ctx.stack_nodes);
    free(ctx.stack_edges);
    free(adj);
    result->blocked = 0;
    if (ctx.failed) {
        result->outcome = HOLO_COMP_OUTCOME_REJECTED;
        result->error = HOLO_COMP_ERR_OUT_OF_MEMORY;
        copy_str(result->error_name, sizeof(result->error_name),
                 "OUT_OF_MEMORY");
        snprintf(result->error_detail, sizeof(result->error_detail),
                 "out of memory or provenance chain deeper than 4096 nodes");
        return fail_msg(error, error_len, HOLO_COMP_ERR_OUT_OF_MEMORY, "%s",
                        result->error_detail);
    }
    if (result->unknown_target_count > 1) {
        qsort(result->unknown_targets, result->unknown_target_count,
              sizeof(char *), str_cmp_qsort);
    }
    result->outcome = HOLO_COMP_OUTCOME_OK;
    result->error = HOLO_COMP_OK;
    copy_str(result->error_name, sizeof(result->error_name), "OK");
    (void)e;
    (void)from_json_follow;
    return HOLO_COMP_OK;
}
