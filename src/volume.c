/* SPDX-License-Identifier: Apache-2.0 */
/*
 * holo-volume: volume sets for `.holoset` stores.
 *
 * The single implementation file has four sections (see holo/volume.h):
 *   A. planning              (B04)
 *   B. transactions          (B05)
 *   C. availability / read   (B06, and the core B03 reader)
 *   D. repack / reclaim      (B07)
 *
 * On-disk format: docs/volume-set-v1.md in holotheca-spec.
 */
#include "holo/volume.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "holo/io.h"
#include "holo/json.h"
#include "holo/set.h"
#include "holo/sha256.h"

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#include <wchar.h>
#include <windows.h>
#define VOL_MKDIR(path) _mkdir(path)
#define VOL_GETPID() _getpid()
#else
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#define VOL_MKDIR(path) mkdir((path), 0777)
#define VOL_GETPID() getpid()
#endif

/* Set states. */
#define VS_OK 0
#define VS_EMPTY 1
#define VS_OFFLINE 2
#define VS_CORRUPT 3
#define VS_UNTRUSTED 4

/* Volume states. */
#define VVS_OK 0
#define VVS_OFFLINE 1
#define VVS_CORRUPT 2
#define VVS_UNTRUSTED 3

#define VOL_SET_FILE "volume-set.json"
#define VOL_LOCK_FILE "volume-set.lock"

static void set_error(char *error, size_t error_len, const char *fmt, ...) {
    if (error == NULL || error_len == 0) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    vsnprintf(error, error_len, fmt, args);
    va_end(args);
}

static char *dup_str(const char *text) {
    if (text == NULL) {
        return NULL;
    }
    size_t n = strlen(text);
    char *copy = (char *)malloc(n + 1);
    if (copy != NULL) {
        memcpy(copy, text, n + 1);
    }
    return copy;
}

/* ---- dynamic strings ----------------------------------------------------- */

typedef struct {
    char *p;
    size_t len;
    size_t cap;
    int ok;
} SB;

static void sb_init(SB *b) {
    b->cap = 256;
    b->p = (char *)malloc(b->cap);
    b->len = 0;
    b->ok = b->p != NULL;
    if (b->ok) {
        b->p[0] = '\0';
    }
}

static void sb_free(SB *b) {
    free(b->p);
    b->p = NULL;
    b->len = b->cap = 0;
}

static void sb_reserve(SB *b, size_t extra) {
    if (!b->ok) {
        return;
    }
    if (b->len + extra + 1 <= b->cap) {
        return;
    }
    size_t cap = b->cap;
    while (cap < b->len + extra + 1) {
        cap *= 2;
    }
    char *next = (char *)realloc(b->p, cap);
    if (next == NULL) {
        b->ok = 0;
        return;
    }
    b->p = next;
    b->cap = cap;
}

static void sb_add(SB *b, const char *s, size_t n) {
    if (!b->ok) {
        return;
    }
    sb_reserve(b, n);
    if (!b->ok) {
        return;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void sb_puts(SB *b, const char *s) { sb_add(b, s, strlen(s)); }
static void sb_ch(SB *b, char c) { sb_add(b, &c, 1); }

static void sb_printf(SB *b, const char *fmt, ...) {
    if (!b->ok) {
        return;
    }
    char small[512];
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(small, sizeof(small), fmt, args);
    va_end(args);
    if (n < 0) {
        b->ok = 0;
        return;
    }
    if ((size_t)n < sizeof(small)) {
        sb_add(b, small, (size_t)n);
        return;
    }
    char *big = (char *)malloc((size_t)n + 1);
    if (big == NULL) {
        b->ok = 0;
        return;
    }
    va_start(args, fmt);
    vsnprintf(big, (size_t)n + 1, fmt, args);
    va_end(args);
    sb_add(b, big, (size_t)n);
    free(big);
}

/* JSON string with control escaping; n bytes (may include 0). */
static void sb_jstr(SB *b, const char *s, size_t n) {
    sb_ch(b, '"');
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"': sb_puts(b, "\\\""); break;
            case '\\': sb_puts(b, "\\\\"); break;
            case '\n': sb_puts(b, "\\n"); break;
            case '\r': sb_puts(b, "\\r"); break;
            case '\t': sb_puts(b, "\\t"); break;
            default:
                if (c < 0x20) {
                    sb_printf(b, "\\u%04x", (unsigned)c);
                } else {
                    sb_ch(b, (char)c);
                }
        }
    }
    sb_ch(b, '"');
}

/* ---- small helpers ------------------------------------------------------- */

static int is_hex64(const char *text) {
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

static int safe_rel_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return 0;
    }
    if (name[0] == '/' || name[0] == '\\' || strstr(name, "..") != NULL ||
        strchr(name, '\\') != NULL || strchr(name, ':') != NULL) {
        return 0;
    }
    return 1;
}

static void sha_hex(const uint8_t *data, size_t len, char out[65]) {
    holo_sha256_hex(data, len, out);
}

static int vjoin(char *out, size_t cap, const char *a, const char *b) {
    int n = snprintf(out, cap, "%s/%s", a, b);
    return n > 0 && (size_t)n < cap;
}

static int vread(const char *path, uint8_t **data, size_t *len, char *error,
                 size_t error_len) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        set_error(error, error_len, "cannot open %s", path);
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        set_error(error, error_len, "cannot seek %s", path);
        return -1;
    }
    long size = ftell(file);
    if (size < 0) {
        fclose(file);
        set_error(error, error_len, "cannot measure %s", path);
        return -1;
    }
    rewind(file);
    uint8_t *buf = (uint8_t *)malloc((size_t)size + 1);
    if (buf == NULL) {
        fclose(file);
        set_error(error, error_len, "out of memory");
        return -1;
    }
    if (size > 0 && fread(buf, 1, (size_t)size, file) != (size_t)size) {
        free(buf);
        fclose(file);
        set_error(error, error_len, "cannot read %s", path);
        return -1;
    }
    fclose(file);
    buf[size] = 0;
    *data = buf;
    *len = (size_t)size;
    return 0;
}

static int vwrite(const char *path, const uint8_t *data, size_t len, char *error,
                  size_t error_len) {
    FILE *file = holo_fopen(path, "wb");
    if (file == NULL) {
        set_error(error, error_len, "cannot write %s", path);
        return -1;
    }
    int ok = (len == 0 || fwrite(data, 1, len, file) == len);
    if (fclose(file) != 0) {
        ok = 0;
    }
    if (!ok) {
        holo_remove(path);
        set_error(error, error_len, "cannot write %s", path);
        return -1;
    }
    return 0;
}

static int file_exists(const char *path) {
    return holo_path_state(path) == 1;
}

static int file_sha(const char *path, char out[65], unsigned long long *size,
                    char *error, size_t error_len) {
    uint8_t *data = NULL;
    size_t len = 0;
    if (vread(path, &data, &len, error, error_len) != 0) {
        return -1;
    }
    sha_hex(data, len, out);
    if (size != NULL) {
        *size = (unsigned long long)len;
    }
    free(data);
    return 0;
}

static int ensure_dir(const char *path) {
    if (holo_path_state(path) == 1) {
        return 0;
    }
    if (VOL_MKDIR(path) == 0) {
        return 0;
    }
    return file_exists(path) ? 0 : -1;
}

static int pid_alive(long pid) {
    if (pid <= 0) {
        return 0;
    }
#ifdef _WIN32
    HANDLE handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (handle == NULL) {
        return 0;
    }
    DWORD code = 0;
    int alive = GetExitCodeProcess(handle, &code) && code == STILL_ACTIVE;
    CloseHandle(handle);
    return alive;
#else
    if (kill((pid_t)pid, 0) == 0) {
        return 1;
    }
    return errno == EPERM;
#endif
}

static void kill_now(void) {
#ifdef _WIN32
    ExitProcess(86);
#else
    _exit(86);
#endif
}

static int kill_at(const HoloVolumePlanOptions *options, const char *stage) {
    if (options != NULL && options->kill_at != NULL &&
        strcmp(options->kill_at, stage) == 0) {
        kill_now();
        return 1;
    }
    return 0;
}

/* ---- catalog structures -------------------------------------------------- */

typedef struct VPart {
    char *path;
    unsigned long long bytes;
    unsigned long long plain_bytes;
    char sha[65];
} VPart;

typedef struct VBlob {
    char sha[65];
    int chunk;
    unsigned long long offset;
    unsigned long long length;
} VBlob;

typedef struct VVolume {
    char id[64];
    char purpose[64];
    char manifest[512];
    char manifest_sha[65];
    VPart *parts;
    size_t part_count;
    VBlob *blobs;
    size_t blob_count;
    int codec;
    int state;
    char detail[256];
    unsigned long long bytes;
    unsigned long long plain_bytes;
    unsigned int objects;
} VVolume;

typedef struct VSeg {
    char volume[64];
    int chunk;
    unsigned long long offset;
    unsigned long long length;
    char sha[65];
} VSeg;

typedef struct VObject {
    char sha[65];
    char **names;
    size_t name_count;
    unsigned long long bytes;
    char kind[64];
    char purpose[64];
    char **deps;
    size_t dep_count;
    VSeg *segs;
    size_t seg_count;
} VObject;

typedef struct VIndexEntry {
    char sha[65];
    char **names;
    size_t name_count;
    char *text;
    size_t text_len;
} VIndexEntry;

typedef struct VCatalog {
    char set_dir[1024];
    char set_id[128];
    int generation;
    int codec;
    int next_volume;
    VVolume *vols;
    size_t vol_count;
    VVolume *retired;
    size_t retired_count;
    VObject *objs;
    size_t obj_count;
    int has_index;
    char index_path[512];
    char index_sha[65];
    int index_complete;
    int index_state; /* 0 none, 1 ok, 2 missing, 3 mismatch */
    VIndexEntry *idx;
    size_t idx_count;
    int state;
    char detail[512];
} VCatalog;

static void free_part(VPart *p) { free(p->path); }

static void free_volume(VVolume *v) {
    for (size_t i = 0; i < v->part_count; i++) {
        free_part(&v->parts[i]);
    }
    free(v->parts);
    free(v->blobs);
    v->parts = NULL;
    v->blobs = NULL;
    v->part_count = v->blob_count = 0;
}

static void free_object(VObject *o) {
    for (size_t i = 0; i < o->name_count; i++) {
        free(o->names[i]);
    }
    free(o->names);
    for (size_t i = 0; i < o->dep_count; i++) {
        free(o->deps[i]);
    }
    free(o->deps);
    free(o->segs);
    o->names = NULL;
    o->deps = NULL;
    o->segs = NULL;
    o->name_count = o->dep_count = o->seg_count = 0;
}

static void free_index_entry(VIndexEntry *e) {
    for (size_t i = 0; i < e->name_count; i++) {
        free(e->names[i]);
    }
    free(e->names);
    free(e->text);
}

static void vc_free(VCatalog *cat) {
    if (cat == NULL) {
        return;
    }
    for (size_t i = 0; i < cat->vol_count; i++) {
        free_volume(&cat->vols[i]);
    }
    free(cat->vols);
    for (size_t i = 0; i < cat->retired_count; i++) {
        free_volume(&cat->retired[i]);
    }
    free(cat->retired);
    for (size_t i = 0; i < cat->obj_count; i++) {
        free_object(&cat->objs[i]);
    }
    free(cat->objs);
    for (size_t i = 0; i < cat->idx_count; i++) {
        free_index_entry(&cat->idx[i]);
    }
    free(cat->idx);
    free(cat);
}

static VVolume *find_volume(VCatalog *cat, const char *id) {
    for (size_t i = 0; i < cat->vol_count; i++) {
        if (strcmp(cat->vols[i].id, id) == 0) {
            return &cat->vols[i];
        }
    }
    return NULL;
}

static VObject *find_object_by_sha(VCatalog *cat, const char *sha) {
    for (size_t i = 0; i < cat->obj_count; i++) {
        if (strcmp(cat->objs[i].sha, sha) == 0) {
            return &cat->objs[i];
        }
    }
    return NULL;
}

static VObject *find_object_by_name(VCatalog *cat, const char *name) {
    for (size_t i = 0; i < cat->obj_count; i++) {
        for (size_t j = 0; j < cat->objs[i].name_count; j++) {
            if (strcmp(cat->objs[i].names[j], name) == 0) {
                return &cat->objs[i];
            }
        }
    }
    return NULL;
}

static const char *state_name(int state) {
    switch (state) {
        case VS_OK: return "ok";
        case VS_EMPTY: return "empty";
        case VS_OFFLINE: return "offline";
        case VS_CORRUPT: return "corrupt";
        case VS_UNTRUSTED: return "untrusted";
        default: return "unknown";
    }
}

static const char *volume_state_name(int state) {
    switch (state) {
        case VVS_OK: return "ok";
        case VVS_OFFLINE: return "offline";
        case VVS_CORRUPT: return "corrupt";
        case VVS_UNTRUSTED: return "untrusted";
        default: return "unknown";
    }
}

/* Strict UTF-8 (RFC 3629: no overlongs, no surrogates, <= U+10FFFF).
 * Textual objects (kind text/collation) are indexed as JSON strings, so their
 * bytes must be valid UTF-8; anything else would make the index snapshot an
 * invalid JSON document (QB F3). */
static int utf8_valid(const uint8_t *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        if (c < 0x80) {
            i++;
            continue;
        }
        size_t extra;
        unsigned int cp;
        if ((c & 0xE0) == 0xC0) {
            extra = 1;
            cp = (unsigned int)(c & 0x1F);
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            cp = (unsigned int)(c & 0x0F);
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            cp = (unsigned int)(c & 0x07);
        } else {
            return 0;
        }
        if (extra > n - i - 1) {
            return 0;
        }
        for (size_t k = 1; k <= extra; k++) {
            uint8_t cc = s[i + k];
            if ((cc & 0xC0) != 0x80) {
                return 0;
            }
            cp = (cp << 6) | (unsigned int)(cc & 0x3F);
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

static int kind_is_searchable(const char *kind) {
    /* Textual objects: plain text and collation notes are searchable. */
    return kind != NULL &&
           (strcmp(kind, "text") == 0 || strcmp(kind, "collation") == 0);
}

static int state_code(int state) {
    switch (state) {
        case VS_OK:
        case VS_EMPTY: return HOLO_VOLUME_OK;
        case VS_OFFLINE: return HOLO_VOLUME_EOFFLINE;
        case VS_CORRUPT: return HOLO_VOLUME_ECORRUPT;
        case VS_UNTRUSTED: return HOLO_VOLUME_EUNTRUSTED;
        default: return HOLO_VOLUME_EFORMAT;
    }
}

static void parse_string_list(const HoloJsonValue *array, char ***out,
                              size_t *out_count) {
    *out = NULL;
    *out_count = 0;
    if (array == NULL || holo_json_type(array) != HOLO_JSON_ARRAY) {
        return;
    }
    size_t n = holo_json_size(array);
    char **list = (char **)calloc(n == 0 ? 1 : n, sizeof(char *));
    if (list == NULL) {
        return;
    }
    size_t used = 0;
    for (size_t i = 0; i < n; i++) {
        const char *text = holo_json_get_string(holo_json_at(array, i), NULL);
        if (text == NULL) {
            continue;
        }
        list[used++] = dup_str(text);
    }
    *out = list;
    *out_count = used;
}

/* ---- catalog loading / validation --------------------------------------- */

static int parse_volume_entry(const HoloJsonValue *v, VVolume *out, int retired,
                              char *error, size_t error_len) {
    memset(out, 0, sizeof(*out));
    out->state = VVS_OK;
    const char *id = holo_json_get_string(holo_json_get(v, "id"), NULL);
    const char *purpose = holo_json_get_string(holo_json_get(v, "purpose"), NULL);
    const char *manifest = holo_json_get_string(holo_json_get(v, "manifest"), NULL);
    const char *msha = holo_json_get_string(holo_json_get(v, "manifest_sha256"), NULL);
    long long bytes = 0, plain = 0, objects = 0, chunks = 0;
    if (id == NULL || purpose == NULL || manifest == NULL || msha == NULL ||
        !is_hex64(msha) || !safe_rel_name(id) || !safe_rel_name(manifest) ||
        !holo_json_get_integer(holo_json_get(v, "bytes"), &bytes) ||
        !holo_json_get_integer(holo_json_get(v, "plain_bytes"), &plain) ||
        !holo_json_get_integer(holo_json_get(v, "objects"), &objects) || objects < 0 ||
        bytes < 0 || plain < 0) {
        set_error(error, error_len,
                  "volume entry is incomplete or has negative sizes");
        return -1;
    }
    if (strlen(id) >= sizeof(out->id) || strlen(purpose) >= sizeof(out->purpose) ||
        strlen(manifest) >= sizeof(out->manifest)) {
        set_error(error, error_len, "volume entry string is too long");
        return -1;
    }
    strcpy(out->id, id);
    strcpy(out->purpose, purpose);
    strcpy(out->manifest, manifest);
    strcpy(out->manifest_sha, msha);
    out->bytes = (unsigned long long)bytes;
    out->plain_bytes = (unsigned long long)plain;
    out->objects = (unsigned int)(objects < 0 ? 0 : objects);
    out->codec = 0;
    const HoloJsonValue *parts = holo_json_get(v, "parts");
    if (parts == NULL || holo_json_type(parts) != HOLO_JSON_ARRAY ||
        holo_json_size(parts) == 0) {
        set_error(error, error_len, "volume %s has no parts", id);
        return -1;
    }
    size_t n = holo_json_size(parts);
    out->parts = (VPart *)calloc(n, sizeof(VPart));
    if (out->parts == NULL) {
        set_error(error, error_len, "out of memory");
        return -1;
    }
    out->part_count = n;
    for (size_t i = 0; i < n; i++) {
        const HoloJsonValue *p = holo_json_at(parts, i);
        const char *ppath = holo_json_get_string(holo_json_get(p, "path"), NULL);
        const char *psha = holo_json_get_string(holo_json_get(p, "sha256"), NULL);
        long long pbytes = 0, pplain = 0;
        if (ppath == NULL || psha == NULL || !is_hex64(psha) ||
            !safe_rel_name(ppath) ||
            !holo_json_get_integer(holo_json_get(p, "bytes"), &pbytes) ||
            !holo_json_get_integer(holo_json_get(p, "plain_bytes"), &pplain) ||
            pbytes < 0 || pplain < 0 || strlen(ppath) >= 256) {
            set_error(error, error_len, "volume %s part %lu is malformed", id,
                      (unsigned long)i);
            return -1;
        }
        out->parts[i].path = dup_str(ppath);
        out->parts[i].bytes = (unsigned long long)pbytes;
        out->parts[i].plain_bytes = (unsigned long long)pplain;
        memcpy(out->parts[i].sha, psha, 65);
    }
    if (!retired) {
        if (holo_json_get_integer(holo_json_get(v, "chunks"), &chunks)) {
            if (chunks != (long long)n) {
                set_error(error, error_len, "volume %s chunk count mismatch", id);
                return -1;
            }
        }
    }
    return 0;
}

/* Validates one active volume's manifest pin, part digests, chunk headers and
 * manifest blobs. Sets out->state / detail; returns 0 even for offline (the
 * state carries the classification). */
static void validate_volume_files(const char *set_dir, VVolume *v) {
    char mpath[1400];
    if (!vjoin(mpath, sizeof(mpath), set_dir, v->manifest)) {
        v->state = VVS_UNTRUSTED;
        snprintf(v->detail, sizeof(v->detail), "manifest path too long");
        return;
    }
    if (!file_exists(mpath)) {
        v->state = VVS_OFFLINE;
        snprintf(v->detail, sizeof(v->detail), "manifest %s is missing", v->manifest);
        return;
    }
    uint8_t *mbytes = NULL;
    size_t mlen = 0;
    char ierror[256] = {0};
    if (vread(mpath, &mbytes, &mlen, ierror, sizeof(ierror)) != 0) {
        v->state = VVS_OFFLINE;
        snprintf(v->detail, sizeof(v->detail), "cannot read manifest: %s", ierror);
        return;
    }
    char msha[65];
    sha_hex(mbytes, mlen, msha);
    if (strcmp(msha, v->manifest_sha) != 0) {
        free(mbytes);
        v->state = VVS_UNTRUSTED;
        snprintf(v->detail, sizeof(v->detail),
                 "manifest sha256 does not match the catalog pin");
        return;
    }
    HoloJson *doc = holo_json_parse((const char *)mbytes, mlen, ierror,
                                    sizeof(ierror));
    free(mbytes);
    if (doc == NULL) {
        v->state = VVS_UNTRUSTED;
        snprintf(v->detail, sizeof(v->detail), "manifest is not valid JSON: %s", ierror);
        return;
    }
    const HoloJsonValue *root = holo_json_root(doc);
    long long version = 0, codec = -1;
    const char *kind = holo_json_get_string(holo_json_get(root, "kind"), NULL);
    if (holo_json_type(root) != HOLO_JSON_OBJECT ||
        !holo_json_get_integer(holo_json_get(root, "version"), &version) ||
        version != 2 || kind == NULL || strcmp(kind, "holoset") != 0) {
        v->state = VVS_UNTRUSTED;
        snprintf(v->detail, sizeof(v->detail),
                 "volume manifest is not a holoset v2 manifest");
        holo_json_free(doc);
        return;
    }
    if (!holo_json_get_integer(holo_json_get(root, "codec"), &codec) ||
        (codec != 0 && codec != 1)) {
        v->state = VVS_CORRUPT;
        snprintf(v->detail, sizeof(v->detail), "unsupported volume codec");
        holo_json_free(doc);
        return;
    }
    v->codec = (int)codec;
    const HoloJsonValue *chunks = holo_json_get(root, "chunks");
    if (chunks == NULL || holo_json_type(chunks) != HOLO_JSON_ARRAY ||
        holo_json_size(chunks) != v->part_count) {
        v->state = VVS_UNTRUSTED;
        snprintf(v->detail, sizeof(v->detail),
                 "manifest chunk count does not match the catalog parts");
        holo_json_free(doc);
        return;
    }
    for (size_t i = 0; i < v->part_count; i++) {
        const HoloJsonValue *c = holo_json_at(chunks, i);
        const char *cpath = holo_json_get_string(holo_json_get(c, "path"), NULL);
        const char *csha = holo_json_get_string(holo_json_get(c, "sha256"), NULL);
        long long cbytes = -1, cplain = -1;
        const char *basename = strrchr(v->parts[i].path, '/');
        basename = basename == NULL ? v->parts[i].path : basename + 1;
        if (cpath == NULL || csha == NULL ||
            strcmp(cpath, basename) != 0 ||
            strcmp(csha, v->parts[i].sha) != 0 ||
            !holo_json_get_integer(holo_json_get(c, "bytes"), &cbytes) ||
            !holo_json_get_integer(holo_json_get(c, "plain_bytes"), &cplain) ||
            (unsigned long long)cbytes != v->parts[i].bytes ||
            (unsigned long long)cplain != v->parts[i].plain_bytes) {
            v->state = VVS_UNTRUSTED;
            snprintf(v->detail, sizeof(v->detail),
                     "manifest chunk %lu does not match the catalog pin",
                     (unsigned long)i);
            holo_json_free(doc);
            return;
        }
    }
    /* blobs */
    const HoloJsonValue *blobs = holo_json_get(root, "blobs");
    if (blobs != NULL && holo_json_type(blobs) == HOLO_JSON_OBJECT) {
        size_t bn = holo_json_size(blobs);
        v->blobs = (VBlob *)calloc(bn == 0 ? 1 : bn, sizeof(VBlob));
        if (v->blobs == NULL) {
            v->state = VVS_CORRUPT;
            snprintf(v->detail, sizeof(v->detail), "out of memory");
            holo_json_free(doc);
            return;
        }
        for (size_t i = 0; i < bn; i++) {
            const char *key = holo_json_key(blobs, i);
            const HoloJsonValue *val = holo_json_at(blobs, i);
            long long chunk = -1, offset = -1, length = -1;
            if (!is_hex64(key) || val == NULL ||
                !holo_json_get_integer(holo_json_get(val, "chunk"), &chunk) ||
                !holo_json_get_integer(holo_json_get(val, "offset"), &offset) ||
                !holo_json_get_integer(holo_json_get(val, "length"), &length) ||
                chunk < 0 || (size_t)chunk >= v->part_count || offset < 0 ||
                length < 0 ||
                (unsigned long long)offset + (unsigned long long)length >
                    v->parts[chunk].plain_bytes) {
                v->state = VVS_UNTRUSTED;
                snprintf(v->detail, sizeof(v->detail),
                         "manifest blob %lu is malformed", (unsigned long)i);
                holo_json_free(doc);
                return;
            }
            memcpy(v->blobs[v->blob_count].sha, key, 65);
            v->blobs[v->blob_count].chunk = (int)chunk;
            v->blobs[v->blob_count].offset = (unsigned long long)offset;
            v->blobs[v->blob_count].length = (unsigned long long)length;
            v->blob_count++;
        }
    }
    holo_json_free(doc);
    /* part files: existence, digest, chunk header */
    int offline = 0, corrupt = 0;
    for (size_t i = 0; i < v->part_count; i++) {
        char ppath[1400];
        if (!vjoin(ppath, sizeof(ppath), set_dir, v->parts[i].path)) {
            corrupt = 1;
            snprintf(v->detail, sizeof(v->detail), "part path too long");
            continue;
        }
        if (!file_exists(ppath)) {
            offline = 1;
            snprintf(v->detail, sizeof(v->detail), "part %s is missing",
                     v->parts[i].path);
            continue;
        }
        char psha[65];
        unsigned long long psize = 0;
        char perr[256] = {0};
        if (file_sha(ppath, psha, &psize, perr, sizeof(perr)) != 0) {
            corrupt = 1;
            snprintf(v->detail, sizeof(v->detail), "part %s: %s", v->parts[i].path,
                     perr);
            continue;
        }
        if (strcmp(psha, v->parts[i].sha) != 0 || psize != v->parts[i].bytes) {
            corrupt = 1;
            snprintf(v->detail, sizeof(v->detail),
                     "part %s digest/size does not match the catalog pin",
                     v->parts[i].path);
            continue;
        }
        HoloChunkMeta meta;
        if (holo_chunk_meta(ppath, &meta, perr, sizeof(perr)) != 0) {
            corrupt = 1;
            snprintf(v->detail, sizeof(v->detail), "part %s: %s", v->parts[i].path,
                     perr);
            continue;
        }
        if (meta.version != 2 || meta.codec != v->codec ||
            meta.logical_bytes != v->parts[i].plain_bytes) {
            corrupt = 1;
            snprintf(v->detail, sizeof(v->detail),
                     "part %s header (version/codec/logical size) disagrees with the catalog",
                     v->parts[i].path);
            continue;
        }
    }
    if (corrupt) {
        v->state = VVS_CORRUPT;
    } else if (offline) {
        v->state = VVS_OFFLINE;
    } else {
        v->state = VVS_OK;
        v->detail[0] = '\0';
    }
}

static int parse_objects(VCatalog *cat, const HoloJsonValue *objects, char *error,
                         size_t error_len) {
    size_t n = holo_json_size(objects);
    cat->objs = (VObject *)calloc(n == 0 ? 1 : n, sizeof(VObject));
    if (cat->objs == NULL) {
        set_error(error, error_len, "out of memory");
        return -1;
    }
    cat->obj_count = n;
    for (size_t i = 0; i < n; i++) {
        const char *key = holo_json_key(objects, i);
        const HoloJsonValue *value = holo_json_at(objects, i);
        VObject *o = &cat->objs[i];
        if (!is_hex64(key) || value == NULL || holo_json_type(value) != HOLO_JSON_OBJECT) {
            set_error(error, error_len, "object %lu is malformed", (unsigned long)i);
            return -1;
        }
        memcpy(o->sha, key, 65);
        long long bytes = -1;
        const char *kind = holo_json_get_string(holo_json_get(value, "kind"), NULL);
        const char *purpose =
            holo_json_get_string(holo_json_get(value, "purpose"), NULL);
        const HoloJsonValue *names = holo_json_get(value, "names");
        const HoloJsonValue *deps = holo_json_get(value, "deps");
        const HoloJsonValue *segs = holo_json_get(value, "segments");
        if (!holo_json_get_integer(holo_json_get(value, "bytes"), &bytes) || bytes < 0 ||
            kind == NULL || purpose == NULL || names == NULL ||
            holo_json_type(names) != HOLO_JSON_ARRAY || holo_json_size(names) == 0 ||
            segs == NULL || holo_json_type(segs) != HOLO_JSON_ARRAY ||
            holo_json_size(segs) == 0) {
            set_error(error, error_len, "object %s is incomplete", key);
            return -1;
        }
        o->bytes = (unsigned long long)bytes;
        snprintf(o->kind, sizeof(o->kind), "%s", kind);
        snprintf(o->purpose, sizeof(o->purpose), "%s", purpose);
        parse_string_list(names, &o->names, &o->name_count);
        parse_string_list(deps, &o->deps, &o->dep_count);
        for (size_t j = 0; j < o->name_count; j++) {
            if (!safe_rel_name(o->names[j])) {
                set_error(error, error_len, "object %s has an unsafe name", key);
                return -1;
            }
        }
        size_t sn = holo_json_size(segs);
        o->segs = (VSeg *)calloc(sn, sizeof(VSeg));
        if (o->segs == NULL) {
            set_error(error, error_len, "out of memory");
            return -1;
        }
        o->seg_count = sn;
        unsigned long long total = 0;
        for (size_t j = 0; j < sn; j++) {
            const HoloJsonValue *seg = holo_json_at(segs, j);
            const char *vol = holo_json_get_string(holo_json_get(seg, "volume"), NULL);
            const char *ssha = holo_json_get_string(holo_json_get(seg, "sha256"), NULL);
            long long chunk = -1, offset = -1, length = -1;
            if (vol == NULL || ssha == NULL || !is_hex64(ssha) ||
                !holo_json_get_integer(holo_json_get(seg, "chunk"), &chunk) ||
                !holo_json_get_integer(holo_json_get(seg, "offset"), &offset) ||
                !holo_json_get_integer(holo_json_get(seg, "length"), &length) ||
                chunk < 0 || offset < 0 || length < 0 || strlen(vol) >= sizeof(o->segs[j].volume)) {
                set_error(error, error_len, "object %s segment %lu is malformed", key,
                          (unsigned long)j);
                return -1;
            }
            strcpy(o->segs[j].volume, vol);
            o->segs[j].chunk = (int)chunk;
            o->segs[j].offset = (unsigned long long)offset;
            o->segs[j].length = (unsigned long long)length;
            memcpy(o->segs[j].sha, ssha, 65);
            total += (unsigned long long)length;
        }
        if (total != o->bytes) {
            set_error(error, error_len,
                      "object %s segment lengths do not add up to bytes", key);
            return -1;
        }
        if (sn == 1 && strcmp(o->segs[0].sha, o->sha) != 0) {
            set_error(error, error_len,
                      "single-segment object %s has a different segment hash", key);
            return -1;
        }
        for (size_t j = 0; j < sn; j++) {
            VVolume *vol = find_volume(cat, o->segs[j].volume);
            if (vol == NULL) {
                set_error(error, error_len,
                          "object %s references unknown volume %s", key,
                          o->segs[j].volume);
                return -1;
            }
            if ((size_t)o->segs[j].chunk >= vol->part_count ||
                o->segs[j].offset + o->segs[j].length >
                    vol->parts[o->segs[j].chunk].plain_bytes) {
                set_error(error, error_len,
                          "object %s segment %lu exceeds volume %s part %d", key,
                          (unsigned long)j, vol->id, o->segs[j].chunk);
                return -1;
            }
        }
    }
    /* duplicate names, dangling deps */
    for (size_t i = 0; i < cat->obj_count; i++) {
        for (size_t j = 0; j < cat->obj_count; j++) {
            if (i == j) {
                continue;
            }
            for (size_t a = 0; a < cat->objs[i].name_count; a++) {
                for (size_t b = 0; b < cat->objs[j].name_count; b++) {
                    if (strcmp(cat->objs[i].names[a], cat->objs[j].names[b]) == 0) {
                        set_error(error, error_len,
                                  "duplicate object name %s in the catalog",
                                  cat->objs[i].names[a]);
                        return -1;
                    }
                }
            }
        }
        for (size_t d = 0; d < cat->objs[i].dep_count; d++) {
            if (!is_hex64(cat->objs[i].deps[d]) ||
                find_object_by_sha(cat, cat->objs[i].deps[d]) == NULL) {
                set_error(error, error_len, "object %s has a dangling dependency %s",
                          cat->objs[i].sha, cat->objs[i].deps[d]);
                return -1;
            }
        }
    }
    return 0;
}

static int parse_index(VCatalog *cat, const HoloJsonValue *index, char *error,
                       size_t error_len) {
    if (index == NULL) {
        cat->index_state = 0;
        return 0;
    }
    if (holo_json_type(index) != HOLO_JSON_OBJECT) {
        set_error(error, error_len, "catalog index is not an object");
        return -1;
    }
    const char *path = holo_json_get_string(holo_json_get(index, "path"), NULL);
    const char *sha = holo_json_get_string(holo_json_get(index, "sha256"), NULL);
    if (path == NULL || sha == NULL || !is_hex64(sha) || !safe_rel_name(path)) {
        set_error(error, error_len, "catalog index pin is malformed");
        return -1;
    }
    int complete = 1;
    holo_json_get_bool(holo_json_get(index, "complete"), &complete);
    cat->has_index = 1;
    snprintf(cat->index_path, sizeof(cat->index_path), "%s", path);
    memcpy(cat->index_sha, sha, 65);
    cat->index_complete = complete;
    char ipath[1400];
    if (!vjoin(ipath, sizeof(ipath), cat->set_dir, path)) {
        set_error(error, error_len, "index path is too long");
        return -1;
    }
    if (!file_exists(ipath)) {
        cat->index_state = 2;
        return 0;
    }
    uint8_t *bytes = NULL;
    size_t len = 0;
    char ierror[256];
    if (vread(ipath, &bytes, &len, ierror, sizeof(ierror)) != 0) {
        cat->index_state = 2;
        return 0;
    }
    char digest[65];
    sha_hex(bytes, len, digest);
    if (strcmp(digest, cat->index_sha) != 0) {
        free(bytes);
        cat->index_state = 3;
        return 0;
    }
    HoloJson *doc = holo_json_parse((const char *)bytes, len, ierror, sizeof(ierror));
    free(bytes);
    if (doc == NULL) {
        cat->index_state = 3;
        return 0;
    }
    const HoloJsonValue *root = holo_json_root(doc);
    long long version = 0;
    const char *kind = holo_json_get_string(holo_json_get(root, "kind"), NULL);
    const HoloJsonValue *entries = holo_json_get(root, "entries");
    if (!holo_json_get_integer(holo_json_get(root, "version"), &version) ||
        version != 1 || kind == NULL || strcmp(kind, "holo.text-index") != 0 ||
        entries == NULL || holo_json_type(entries) != HOLO_JSON_ARRAY) {
        holo_json_free(doc);
        cat->index_state = 3;
        return 0;
    }
    size_t n = holo_json_size(entries);
    cat->idx = (VIndexEntry *)calloc(n == 0 ? 1 : n, sizeof(VIndexEntry));
    if (cat->idx == NULL) {
        holo_json_free(doc);
        set_error(error, error_len, "out of memory");
        return -1;
    }
    cat->idx_count = n;
    for (size_t i = 0; i < n; i++) {
        const HoloJsonValue *e = holo_json_at(entries, i);
        const char *esha = holo_json_get_string(holo_json_get(e, "sha"), NULL);
        const char *text = holo_json_get_string(holo_json_get(e, "text"), NULL);
        const HoloJsonValue *names = holo_json_get(e, "names");
        if (!is_hex64(esha) || text == NULL) {
            holo_json_free(doc);
            cat->index_state = 3;
            return 0;
        }
        memcpy(cat->idx[i].sha, esha, 65);
        parse_string_list(names, &cat->idx[i].names, &cat->idx[i].name_count);
        size_t tlen = 0;
        const char *t = holo_json_get_string(holo_json_get(e, "text"), &tlen);
        cat->idx[i].text = (char *)malloc(tlen + 1);
        if (cat->idx[i].text == NULL) {
            holo_json_free(doc);
            set_error(error, error_len, "out of memory");
            return -1;
        }
        memcpy(cat->idx[i].text, t, tlen);
        cat->idx[i].text[tlen] = '\0';
        cat->idx[i].text_len = tlen;
    }
    holo_json_free(doc);
    cat->index_state = 1;
    return 0;
}

/*
 * Loads and validates a set. Returns 0 when the catalog was parsed; the
 * classification lives in (*out)->state/detail. Returns nonzero only when no
 * trustworthy catalog could be parsed at all (ENOTFOUND / EFORMAT).
 */
static int vc_load(const char *set_dir, VCatalog **out, char *error,
                   size_t error_len) {
    *out = NULL;
    if (set_dir == NULL || set_dir[0] == '\0') {
        set_error(error, error_len, "invalid volume set directory");
        return HOLO_VOLUME_EINVAL;
    }
    VCatalog *cat = (VCatalog *)calloc(1, sizeof(VCatalog));
    if (cat == NULL) {
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    snprintf(cat->set_dir, sizeof(cat->set_dir), "%s", set_dir);
    char cpath[1400];
    if (!vjoin(cpath, sizeof(cpath), set_dir, VOL_SET_FILE)) {
        set_error(error, error_len, "set path is too long");
        vc_free(cat);
        return HOLO_VOLUME_EINVAL;
    }
    if (!file_exists(cpath)) {
        set_error(error, error_len, "volume set not found: %s has no %s", set_dir,
                  VOL_SET_FILE);
        vc_free(cat);
        return HOLO_VOLUME_ENOTFOUND;
    }
    uint8_t *bytes = NULL;
    size_t len = 0;
    char ierror[256];
    if (vread(cpath, &bytes, &len, ierror, sizeof(ierror)) != 0) {
        set_error(error, error_len, "cannot read %s: %s", VOL_SET_FILE, ierror);
        vc_free(cat);
        return HOLO_VOLUME_EFORMAT;
    }
    HoloJson *doc = holo_json_parse((const char *)bytes, len, ierror, sizeof(ierror));
    free(bytes);
    if (doc == NULL) {
        set_error(error, error_len, "volume-set.json is not valid JSON: %s", ierror);
        vc_free(cat);
        return HOLO_VOLUME_EFORMAT;
    }
    const HoloJsonValue *root = holo_json_root(doc);
    long long version = 0, generation = 0, codec = 0, next_volume = 0;
    const char *kind = holo_json_get_string(holo_json_get(root, "kind"), NULL);
    const char *set_id = holo_json_get_string(holo_json_get(root, "set_id"), NULL);
    if (holo_json_type(root) != HOLO_JSON_OBJECT ||
        !holo_json_get_integer(holo_json_get(root, "version"), &version) ||
        version != HOLO_VOLUME_FORMAT_VERSION) {
        set_error(error, error_len,
                  "unsupported volume-set version (this reader accepts %d)",
                  HOLO_VOLUME_FORMAT_VERSION);
        holo_json_free(doc);
        vc_free(cat);
        return HOLO_VOLUME_EUNTRUSTED;
    }
    if (kind == NULL || strcmp(kind, "holovolume") != 0 || set_id == NULL ||
        !holo_json_get_integer(holo_json_get(root, "generation"), &generation) ||
        generation < 1 || !holo_json_get_integer(holo_json_get(root, "codec"), &codec) ||
        (codec != 0 && codec != 1)) {
        set_error(error, error_len, "volume-set.json has an invalid header");
        holo_json_free(doc);
        vc_free(cat);
        return HOLO_VOLUME_EFORMAT;
    }
    snprintf(cat->set_id, sizeof(cat->set_id), "%s", set_id);
    cat->generation = (int)generation;
    cat->codec = (int)codec;
    cat->next_volume = holo_json_get_integer(holo_json_get(root, "next_volume"),
                                             &next_volume) && next_volume > 0
                           ? (int)next_volume
                           : 1;
    const HoloJsonValue *volumes = holo_json_get(root, "volumes");
    if (volumes == NULL || holo_json_type(volumes) != HOLO_JSON_ARRAY) {
        set_error(error, error_len, "volume-set.json has no volumes array");
        holo_json_free(doc);
        vc_free(cat);
        return HOLO_VOLUME_EFORMAT;
    }
    size_t vn = holo_json_size(volumes);
    cat->vols = (VVolume *)calloc(vn == 0 ? 1 : vn, sizeof(VVolume));
    if (cat->vols == NULL) {
        set_error(error, error_len, "out of memory");
        holo_json_free(doc);
        vc_free(cat);
        return HOLO_VOLUME_EIO;
    }
    cat->vol_count = vn;
    for (size_t i = 0; i < vn; i++) {
        if (parse_volume_entry(holo_json_at(volumes, i), &cat->vols[i], 0, error,
                               error_len) != 0) {
            cat->vol_count = i;
            holo_json_free(doc);
            vc_free(cat);
            return HOLO_VOLUME_EFORMAT;
        }
    }
    const HoloJsonValue *retired = holo_json_get(root, "retired");
    if (retired != NULL && holo_json_type(retired) == HOLO_JSON_ARRAY) {
        size_t rn = holo_json_size(retired);
        cat->retired = (VVolume *)calloc(rn == 0 ? 1 : rn, sizeof(VVolume));
        if (cat->retired == NULL) {
            set_error(error, error_len, "out of memory");
            holo_json_free(doc);
            vc_free(cat);
            return HOLO_VOLUME_EIO;
        }
        cat->retired_count = rn;
        for (size_t i = 0; i < rn; i++) {
            if (parse_volume_entry(holo_json_at(retired, i), &cat->retired[i], 1,
                                   error, error_len) != 0) {
                cat->retired_count = i;
                holo_json_free(doc);
                vc_free(cat);
                return HOLO_VOLUME_EFORMAT;
            }
        }
    }
    /* volume totals must agree with the sum of their parts; a contradiction
     * is untrusted, not a harmless number (QB F6). */
    for (int ri = 0; ri < 2; ri++) {
        VVolume *arr = ri ? cat->retired : cat->vols;
        size_t cnt = ri ? cat->retired_count : cat->vol_count;
        for (size_t i = 0; i < cnt; i++) {
            unsigned long long sb = 0, sp = 0;
            for (size_t p = 0; p < arr[i].part_count; p++) {
                sb += arr[i].parts[p].bytes;
                sp += arr[i].parts[p].plain_bytes;
            }
            if (sb != arr[i].bytes || sp != arr[i].plain_bytes) {
                set_error(error, error_len,
                          "volume %s size totals disagree with its parts", arr[i].id);
                holo_json_free(doc);
                vc_free(cat);
                return HOLO_VOLUME_EUNTRUSTED;
            }
        }
    }
    const HoloJsonValue *objects = holo_json_get(root, "objects");
    if (objects == NULL || holo_json_type(objects) != HOLO_JSON_OBJECT) {
        set_error(error, error_len, "volume-set.json has no objects table");
        holo_json_free(doc);
        vc_free(cat);
        return HOLO_VOLUME_EFORMAT;
    }
    if (parse_objects(cat, objects, error, error_len) != 0) {
        holo_json_free(doc);
        vc_free(cat);
        return HOLO_VOLUME_EUNTRUSTED;
    }
    if (parse_index(cat, holo_json_get(root, "index"), error, error_len) != 0) {
        holo_json_free(doc);
        vc_free(cat);
        return HOLO_VOLUME_EUNTRUSTED;
    }
    /* counts, if present, must agree with what was parsed */
    const HoloJsonValue *counts = holo_json_get(root, "counts");
    if (counts != NULL && holo_json_type(counts) == HOLO_JSON_OBJECT) {
        long long cv = -1, co = -1, cb = -1;
        if (holo_json_get_integer(holo_json_get(counts, "volumes"), &cv) &&
            cv != (long long)cat->vol_count) {
            set_error(error, error_len, "catalog counts.volumes is inconsistent");
            holo_json_free(doc);
            vc_free(cat);
            return HOLO_VOLUME_EUNTRUSTED;
        }
        if (holo_json_get_integer(holo_json_get(counts, "objects"), &co) &&
            co != (long long)cat->obj_count) {
            set_error(error, error_len, "catalog counts.objects is inconsistent");
            holo_json_free(doc);
            vc_free(cat);
            return HOLO_VOLUME_EUNTRUSTED;
        }
        unsigned long long sum = 0;
        for (size_t i = 0; i < cat->obj_count; i++) {
            sum += cat->objs[i].bytes;
        }
        if (holo_json_get_integer(holo_json_get(counts, "bytes"), &cb) &&
            (unsigned long long)cb != sum) {
            set_error(error, error_len, "catalog counts.bytes is inconsistent");
            holo_json_free(doc);
            vc_free(cat);
            return HOLO_VOLUME_EUNTRUSTED;
        }
    }
    holo_json_free(doc);

    /* validate each active volume's files (after all structural checks) */
    int any_untrusted = 0, any_corrupt = 0, any_offline = 0;
    for (size_t i = 0; i < cat->vol_count; i++) {
        VVolume *v = &cat->vols[i];
        validate_volume_files(set_dir, v);
        if (v->state == VVS_UNTRUSTED) {
            any_untrusted = 1;
            if (cat->detail[0] == '\0') {
                snprintf(cat->detail, sizeof(cat->detail), "volume %s: %s", v->id,
                         v->detail);
            }
        } else if (v->state == VVS_CORRUPT) {
            any_corrupt = 1;
            if (cat->detail[0] == '\0') {
                snprintf(cat->detail, sizeof(cat->detail), "volume %s: %s", v->id,
                         v->detail);
            }
        } else if (v->state == VVS_OFFLINE) {
            any_offline = 1;
        }
    }
    /* manifest blobs cross-check for every catalog segment (only for volumes
     * whose manifest could be parsed) */
    for (size_t i = 0; i < cat->obj_count; i++) {
        VObject *o = &cat->objs[i];
        for (size_t j = 0; j < o->seg_count; j++) {
            VVolume *v = find_volume(cat, o->segs[j].volume);
            if (v == NULL || v->state == VVS_OFFLINE ||
                v->state == VVS_UNTRUSTED || v->state == VVS_CORRUPT) {
                continue;
            }
            int found = 0;
            for (size_t b = 0; b < v->blob_count; b++) {
                if (strcmp(v->blobs[b].sha, o->segs[j].sha) == 0) {
                    if (v->blobs[b].length != o->segs[j].length ||
                        v->blobs[b].chunk >= (int)v->part_count ||
                        (unsigned long long)v->blobs[b].offset +
                                (unsigned long long)v->blobs[b].length >
                            v->parts[v->blobs[b].chunk].plain_bytes) {
                        any_untrusted = 1;
                        if (cat->detail[0] == '\0') {
                            snprintf(cat->detail, sizeof(cat->detail),
                                     "manifest blob for object %s disagrees with the catalog",
                                     o->sha);
                        }
                    }
                    found = 1;
                    break;
                }
            }
            if (!found) {
                any_untrusted = 1;
                if (cat->detail[0] == '\0') {
                    snprintf(cat->detail, sizeof(cat->detail),
                             "volume %s manifest lacks blob %s of object %s", v->id,
                             o->segs[j].sha, o->sha);
                }
            }
        }
    }
    if (any_untrusted) {
        cat->state = VS_UNTRUSTED;
    } else if (any_corrupt) {
        cat->state = VS_CORRUPT;
    } else if (any_offline) {
        cat->state = VS_OFFLINE;
    } else if (cat->obj_count == 0 && cat->vol_count == 0) {
        cat->state = VS_EMPTY;
    } else {
        cat->state = VS_OK;
    }
    *out = cat;
    return 0;
}

/* ---- catalog / manifest / index serialisation ---------------------------- */

static void sb_volume_json(SB *sb, const VVolume *v) {
    sb_puts(sb, "{\"id\":");
    sb_jstr(sb, v->id, strlen(v->id));
    sb_puts(sb, ",\"purpose\":");
    sb_jstr(sb, v->purpose, strlen(v->purpose));
    sb_puts(sb, ",\"manifest\":");
    sb_jstr(sb, v->manifest, strlen(v->manifest));
    sb_printf(sb, ",\"manifest_sha256\":\"%s\",\"parts\":[", v->manifest_sha);
    for (size_t i = 0; i < v->part_count; i++) {
        if (i > 0) {
            sb_ch(sb, ',');
        }
        sb_puts(sb, "{\"path\":");
        sb_jstr(sb, v->parts[i].path, strlen(v->parts[i].path));
        sb_printf(sb,
                  ",\"bytes\":%llu,\"plain_bytes\":%llu,\"sha256\":\"%s\"}",
                  v->parts[i].bytes, v->parts[i].plain_bytes, v->parts[i].sha);
    }
    sb_printf(sb,
              "],\"chunks\":%lu,\"objects\":%u,\"bytes\":%llu,\"plain_bytes\":%llu}",
              (unsigned long)v->part_count, v->objects, v->bytes, v->plain_bytes);
}

static void vc_serialize(const VCatalog *cat, SB *sb) {
    sb_printf(sb,
              "{\"version\":%d,\"kind\":\"holovolume\",\"set_id\":",
              HOLO_VOLUME_FORMAT_VERSION);
    sb_jstr(sb, cat->set_id, strlen(cat->set_id));
    sb_printf(sb, ",\"generation\":%d,\"codec\":%d,\"next_volume\":%d,\"volumes\":[",
              cat->generation, cat->codec, cat->next_volume);
    for (size_t i = 0; i < cat->vol_count; i++) {
        if (i > 0) {
            sb_ch(sb, ',');
        }
        sb_volume_json(sb, &cat->vols[i]);
    }
    sb_puts(sb, "],\"retired\":[");
    for (size_t i = 0; i < cat->retired_count; i++) {
        if (i > 0) {
            sb_ch(sb, ',');
        }
        sb_volume_json(sb, &cat->retired[i]);
    }
    sb_puts(sb, "],\"objects\":{");
    unsigned long long total = 0;
    for (size_t i = 0; i < cat->obj_count; i++) {
        const VObject *o = &cat->objs[i];
        total += o->bytes;
        if (i > 0) {
            sb_ch(sb, ',');
        }
        sb_printf(sb, "\"%s\":{\"names\":[", o->sha);
        for (size_t j = 0; j < o->name_count; j++) {
            if (j > 0) {
                sb_ch(sb, ',');
            }
            sb_jstr(sb, o->names[j], strlen(o->names[j]));
        }
        sb_printf(sb, "],\"bytes\":%llu,\"kind\":", o->bytes);
        sb_jstr(sb, o->kind, strlen(o->kind));
        sb_puts(sb, ",\"purpose\":");
        sb_jstr(sb, o->purpose, strlen(o->purpose));
        sb_puts(sb, ",\"deps\":[");
        for (size_t j = 0; j < o->dep_count; j++) {
            if (j > 0) {
                sb_ch(sb, ',');
            }
            sb_jstr(sb, o->deps[j], strlen(o->deps[j]));
        }
        sb_puts(sb, "],\"segments\":[");
        for (size_t j = 0; j < o->seg_count; j++) {
            if (j > 0) {
                sb_ch(sb, ',');
            }
            sb_printf(sb, "{\"volume\":\"%s\",\"chunk\":%d,\"offset\":%llu,\"length\":%llu,\"sha256\":\"%s\"}",
                      o->segs[j].volume, o->segs[j].chunk, o->segs[j].offset,
                      o->segs[j].length, o->segs[j].sha);
        }
        sb_puts(sb, "]}");
    }
    sb_puts(sb, "}");
    if (cat->has_index) {
        sb_puts(sb, ",\"index\":{\"path\":");
        sb_jstr(sb, cat->index_path, strlen(cat->index_path));
        sb_printf(sb, ",\"sha256\":\"%s\",\"complete\":%s,\"covers\":[",
                  cat->index_sha, cat->index_complete ? "true" : "false");
        int first = 1;
        for (size_t i = 0; i < cat->idx_count; i++) {
            if (!first) {
                sb_ch(sb, ',');
            }
            first = 0;
            sb_printf(sb, "\"%s\"", cat->idx[i].sha);
        }
        sb_puts(sb, "]}");
    }
    sb_printf(sb,
              ",\"counts\":{\"volumes\":%lu,\"objects\":%lu,\"bytes\":%llu,\"retired\":%lu}}\n",
              (unsigned long)cat->vol_count, (unsigned long)cat->obj_count, total,
              (unsigned long)cat->retired_count);
}

/* ---- availability: status / verify / read / search ----------------------- */

static int revalidate_catalog(const char *set_dir, VCatalog **cat_out, char *error,
                              size_t error_len) {
    return vc_load(set_dir, cat_out, error, error_len);
}

static void status_json(const VCatalog *cat, SB *sb) {
    sb_puts(sb, "{\"kind\":\"holo.volume-status\",\"version\":1,\"set_id\":");
    sb_jstr(sb, cat->set_id, strlen(cat->set_id));
    sb_printf(sb,
              ",\"generation\":%d,\"status\":\"%s\",\"state\":%d,\"writable\":%s,"
              "\"detail\":",
              cat->generation, state_name(cat->state), cat->state,
              (cat->state == VS_OK || cat->state == VS_EMPTY ||
               cat->state == VS_OFFLINE)
                  ? "true"
                  : "false");
    sb_jstr(sb, cat->detail, strlen(cat->detail));
    sb_puts(sb, ",\"volumes\":[");
    for (size_t i = 0; i < cat->vol_count; i++) {
        const VVolume *v = &cat->vols[i];
        if (i > 0) {
            sb_ch(sb, ',');
        }
        sb_printf(sb, "{\"id\":\"%s\",\"purpose\":", v->id);
        sb_jstr(sb, v->purpose, strlen(v->purpose));
        sb_printf(sb,
                  ",\"state\":\"%s\",\"codec\":%d,\"chunks\":%lu,\"objects\":%u,"
                  "\"bytes\":%llu,\"plain_bytes\":%llu,\"detail\":",
                  volume_state_name(v->state), v->codec,
                  (unsigned long)v->part_count, v->objects, v->bytes, v->plain_bytes);
        sb_jstr(sb, v->detail, strlen(v->detail));
        sb_puts(sb, "}");
    }
    sb_printf(sb, "],\"retired\":%lu,\"objects\":%lu,\"bytes\":",
              (unsigned long)cat->retired_count, (unsigned long)cat->obj_count);
    unsigned long long total = 0;
    unsigned long text_objects = 0;
    for (size_t i = 0; i < cat->obj_count; i++) {
        total += cat->objs[i].bytes;
        if (kind_is_searchable(cat->objs[i].kind)) {
            text_objects++;
        }
    }
    sb_printf(sb, "%llu,\"text_objects\":%lu,\"index\":\"%s\",\"index_complete\":%s,"
                  "\"index_state\":%d,\"counts\":{\"volumes\":%lu,\"objects\":%lu,"
                  "\"bytes\":%llu}}",
              total, text_objects,
              cat->index_state == 0 ? "none"
              : cat->index_state == 1 ? "ok"
              : cat->index_state == 2 ? "missing"
                                      : "mismatch",
              cat->index_complete ? "true" : "false", cat->index_state,
              (unsigned long)cat->vol_count, (unsigned long)cat->obj_count, total);
}

int holo_volume_status(const char *set_dir, char **json, char *error,
                       size_t error_len) {
    if (json == NULL) {
        set_error(error, error_len, "invalid status out-param");
        return HOLO_VOLUME_EINVAL;
    }
    *json = NULL;
    VCatalog *cat = NULL;
    int rc = vc_load(set_dir, &cat, error, error_len);
    if (rc != 0) {
        return rc;
    }
    SB sb;
    sb_init(&sb);
    status_json(cat, &sb);
    int state = cat->state;
    vc_free(cat);
    if (!sb.ok) {
        sb_free(&sb);
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    *json = sb.p;
    if (state == VS_CORRUPT) {
        set_error(error, error_len, "volume set is corrupt");
        return HOLO_VOLUME_ECORRUPT;
    }
    if (state == VS_UNTRUSTED) {
        set_error(error, error_len, "volume set metadata is not trusted");
        return HOLO_VOLUME_EUNTRUSTED;
    }
    return HOLO_VOLUME_OK;
}

/* Reads one object using the loaded catalog; verifies segment and full hashes. */
static int read_object_loaded(const VCatalog *cat, const VObject *o,
                              uint8_t **data, size_t *out_len, char *error,
                              size_t error_len) {
    if (o->bytes > (unsigned long long)SIZE_MAX) {
        set_error(error, error_len, "object %s is too large for this host", o->sha);
        return HOLO_VOLUME_EOVERSIZE;
    }
    uint8_t *out = (uint8_t *)malloc(o->bytes == 0 ? 1 : (size_t)o->bytes);
    if (out == NULL) {
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    size_t fill = 0;
    for (size_t i = 0; i < o->seg_count; i++) {
        const VSeg *seg = &o->segs[i];
        const VVolume *v = NULL;
        for (size_t k = 0; k < cat->vol_count; k++) {
            if (strcmp(cat->vols[k].id, seg->volume) == 0) {
                v = &cat->vols[k];
                break;
            }
        }
        if (v == NULL) {
            free(out);
            set_error(error, error_len, "object %s references unknown volume %s",
                      o->sha, seg->volume);
            return HOLO_VOLUME_EUNTRUSTED;
        }
        if (v->state == VVS_OFFLINE) {
            free(out);
            set_error(error, error_len,
                      "object %s needs offline volume %s", o->sha, v->id);
            return HOLO_VOLUME_EOFFLINE;
        }
        if (v->state == VVS_UNTRUSTED) {
            free(out);
            set_error(error, error_len, "object %s: volume %s metadata is untrusted",
                      o->sha, v->id);
            return HOLO_VOLUME_EUNTRUSTED;
        }
        if (v->state == VVS_CORRUPT) {
            free(out);
            set_error(error, error_len, "object %s: volume %s is corrupt", o->sha,
                      v->id);
            return HOLO_VOLUME_ECORRUPT;
        }
        char ppath[1400];
        if (!vjoin(ppath, sizeof(ppath), cat->set_dir,
                   v->parts[seg->chunk].path)) {
            free(out);
            set_error(error, error_len, "part path is too long");
            return HOLO_VOLUME_EIO;
        }
        uint8_t *segdata = NULL;
        size_t seglen = 0;
        char rerr[512] = {0};
        if (holo_chunk_read_at(ppath, (size_t)seg->offset, (size_t)seg->length,
                               &segdata, &seglen, rerr, sizeof(rerr)) != 0) {
            free(out);
            set_error(error, error_len, "object %s: %s", o->sha, rerr);
            return HOLO_VOLUME_ECORRUPT;
        }
        char digest[65];
        sha_hex(segdata, seglen, digest);
        if (strcmp(digest, seg->sha) != 0) {
            free(segdata);
            free(out);
            set_error(error, error_len,
                      "object %s segment %lu plaintext hash does not match",
                      o->sha, (unsigned long)i);
            return HOLO_VOLUME_ECORRUPT;
        }
        memcpy(out + fill, segdata, seglen);
        fill += seglen;
        free(segdata);
    }
    char full[65];
    sha_hex(out, fill, full);
    if (strcmp(full, o->sha) != 0) {
        free(out);
        set_error(error, error_len, "object %s content hash does not match", o->sha);
        return HOLO_VOLUME_ECORRUPT;
    }
    *data = out;
    *out_len = fill;
    return HOLO_VOLUME_OK;
}

static int pick_object(VCatalog *cat, const char *ref, VObject **out) {
    VObject *o = NULL;
    if (is_hex64(ref)) {
        o = find_object_by_sha(cat, ref);
    }
    if (o == NULL) {
        o = find_object_by_name(cat, ref);
    }
    *out = o;
    return o != NULL ? 0 : -1;
}

int holo_volume_read(const char *set_dir, const char *object_ref, uint8_t **data,
                     size_t *out_len, char *error, size_t error_len) {
    if (data == NULL || out_len == NULL || object_ref == NULL || object_ref[0] == '\0') {
        set_error(error, error_len, "invalid read arguments");
        return HOLO_VOLUME_EINVAL;
    }
    *data = NULL;
    *out_len = 0;
    VCatalog *cat = NULL;
    int rc = vc_load(set_dir, &cat, error, error_len);
    if (rc != 0) {
        return rc;
    }
    if (cat->state == VS_UNTRUSTED) {
        set_error(error, error_len, "volume set metadata is untrusted: %s", cat->detail);
        vc_free(cat);
        return HOLO_VOLUME_EUNTRUSTED;
    }
    if (cat->state == VS_CORRUPT) {
        set_error(error, error_len, "volume set is corrupt: %s", cat->detail);
        vc_free(cat);
        return HOLO_VOLUME_ECORRUPT;
    }
    VObject *o = NULL;
    if (pick_object(cat, object_ref, &o) != 0) {
        set_error(error, error_len, "no object %s in the volume set", object_ref);
        vc_free(cat);
        return HOLO_VOLUME_ENOTFOUND;
    }
    rc = read_object_loaded(cat, o, data, out_len, error, error_len);
    vc_free(cat);
    return rc;
}

/* ---- text search --------------------------------------------------------- */

static const VIndexEntry *find_index_entry(const VCatalog *cat, const char *sha) {
    for (size_t i = 0; i < cat->idx_count; i++) {
        if (strcmp(cat->idx[i].sha, sha) == 0) {
            return &cat->idx[i];
        }
    }
    return NULL;
}

static size_t count_substring(const char *text, size_t text_len, const char *needle,
                              size_t needle_len, size_t *first_offset) {
    size_t count = 0;
    if (needle_len == 0 || text_len < needle_len) {
        return 0;
    }
    for (size_t i = 0; i + needle_len <= text_len; i++) {
        if (memcmp(text + i, needle, needle_len) == 0) {
            if (count == 0 && first_offset != NULL) {
                *first_offset = i;
            }
            count++;
        }
    }
    return count;
}

int holo_volume_search(const char *set_dir, const char *needle, char **json,
                       char *error, size_t error_len) {
    if (json == NULL || needle == NULL || needle[0] == '\0') {
        set_error(error, error_len, "invalid search arguments");
        return HOLO_VOLUME_EINVAL;
    }
    *json = NULL;
    VCatalog *cat = NULL;
    int rc = vc_load(set_dir, &cat, error, error_len);
    if (rc != 0) {
        return rc;
    }
    if (cat->state == VS_UNTRUSTED) {
        set_error(error, error_len, "volume set metadata is untrusted: %s", cat->detail);
        vc_free(cat);
        return HOLO_VOLUME_EUNTRUSTED;
    }
    if (cat->state == VS_CORRUPT) {
        set_error(error, error_len, "volume set is corrupt: %s", cat->detail);
        vc_free(cat);
        return HOLO_VOLUME_ECORRUPT;
    }
    if (cat->index_state == 3) {
        set_error(error, error_len,
                  "text index does not match its catalog pin (untrusted)");
        vc_free(cat);
        return HOLO_VOLUME_EUNTRUSTED;
    }
    size_t needle_len = strlen(needle);
    size_t total_text = 0, scanned = 0, missing = 0;
    int used_index = 0, rebuilt = 0;
    for (size_t i = 0; i < cat->obj_count; i++) {
        if (kind_is_searchable(cat->objs[i].kind)) {
            total_text++;
        }
    }
    SB hits;
    sb_init(&hits);
    sb_puts(&hits, "[");
    int hit_first = 1;
    SB miss;
    sb_init(&miss);
    sb_puts(&miss, "[");
    int miss_first = 1;
    for (size_t i = 0; i < cat->obj_count; i++) {
        VObject *o = &cat->objs[i];
        if (!kind_is_searchable(o->kind)) {
            continue;
        }
        const char *text = NULL;
        size_t text_len = 0;
        char *owned = NULL;
        const VIndexEntry *entry = find_index_entry(cat, o->sha);
        if (entry != NULL) {
            text = entry->text;
            text_len = entry->text_len;
            used_index = 1;
        } else if (cat->index_state == 1) {
            /* index is present but does not cover this object: try a rescan */
            uint8_t *data = NULL;
            size_t len = 0;
            char rerr[512] = {0};
            int rrc = read_object_loaded(cat, o, &data, &len, rerr, sizeof(rerr));
            if (rrc == HOLO_VOLUME_EOFFLINE) {
                missing++;
                if (!miss_first) {
                    sb_ch(&miss, ',');
                }
                miss_first = 0;
                sb_printf(&miss, "\"%s\"", o->sha);
                continue;
            }
            if (rrc != HOLO_VOLUME_OK) {
                set_error(error, error_len, "search rescan failed: %s", rerr);
                vc_free(cat);
                sb_free(&hits);
                sb_free(&miss);
                return rrc;
            }
            owned = (char *)data;
            text = owned;
            text_len = len;
        } else {
            /* no usable index: rescan available text objects */
            rebuilt = 1;
            uint8_t *data = NULL;
            size_t len = 0;
            char rerr[512] = {0};
            int rrc = read_object_loaded(cat, o, &data, &len, rerr, sizeof(rerr));
            if (rrc == HOLO_VOLUME_EOFFLINE) {
                missing++;
                if (!miss_first) {
                    sb_ch(&miss, ',');
                }
                miss_first = 0;
                sb_printf(&miss, "\"%s\"", o->sha);
                continue;
            }
            if (rrc != HOLO_VOLUME_OK) {
                set_error(error, error_len, "search rescan failed: %s", rerr);
                vc_free(cat);
                sb_free(&hits);
                sb_free(&miss);
                return rrc;
            }
            owned = (char *)data;
            text = owned;
            text_len = len;
        }
        scanned++;
        size_t first_offset = 0;
        size_t count = count_substring(text, text_len, needle, needle_len, &first_offset);
        if (count > 0) {
            if (!hit_first) {
                sb_ch(&hits, ',');
            }
            hit_first = 0;
            sb_printf(&hits, "{\"sha\":\"%s\",\"offset\":%lu,\"count\":%lu,\"names\":[",
                      o->sha, (unsigned long)first_offset, (unsigned long)count);
            for (size_t j = 0; j < o->name_count; j++) {
                if (j > 0) {
                    sb_ch(&hits, ',');
                }
                sb_jstr(&hits, o->names[j], strlen(o->names[j]));
            }
            sb_puts(&hits, "]}");
        }
        free(owned);
    }
    sb_puts(&hits, "]");
    sb_puts(&miss, "]");
    int complete = (missing == 0) && (total_text == scanned);
    SB sb;
    sb_init(&sb);
    sb_printf(&sb,
              "{\"kind\":\"holo.volume-search\",\"version\":1,\"needle\":");
    sb_jstr(&sb, needle, needle_len);
    sb_printf(&sb,
              ",\"status\":\"%s\",\"complete\":%s,\"hits\":",
              complete ? "ok" : "incomplete", complete ? "true" : "false");
    sb_add(&sb, hits.p, hits.len);
    sb_printf(&sb,
              ",\"scanned\":%lu,\"text_objects\":%lu,\"missing\":",
              (unsigned long)scanned, (unsigned long)total_text);
    sb_add(&sb, miss.p, miss.len);
    sb_printf(&sb,
              ",\"index\":\"%s\",\"index_state\":\"%s\",\"generation\":%d}",
              used_index && !rebuilt ? "used" : rebuilt ? "rescanned" : "used",
              cat->index_state == 0 ? "none"
              : cat->index_state == 1 ? "ok"
              : cat->index_state == 2 ? "missing"
                                      : "mismatch",
              cat->generation);
    vc_free(cat);
    sb_free(&hits);
    sb_free(&miss);
    if (!sb.ok) {
        sb_free(&sb);
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    *json = sb.p;
    if (!complete) {
        set_error(error, error_len,
                  "text coverage is incomplete: %lu of %lu text objects could not be scanned",
                  (unsigned long)missing,
                  (unsigned long)(total_text > 0 ? total_text : 1));
        return HOLO_VOLUME_EINCOMPLETE;
    }
    return HOLO_VOLUME_OK;
}

int holo_volume_verify(const char *set_dir, int deep, char **json, char *error,
                       size_t error_len) {
    if (json == NULL) {
        set_error(error, error_len, "invalid verify out-param");
        return HOLO_VOLUME_EINVAL;
    }
    *json = NULL;
    VCatalog *cat = NULL;
    int rc = vc_load(set_dir, &cat, error, error_len);
    if (rc != 0) {
        return rc;
    }
    int fail = HOLO_VOLUME_OK;
    if (cat->state == VS_UNTRUSTED) {
        fail = HOLO_VOLUME_EUNTRUSTED;
        set_error(error, error_len, "volume set metadata is untrusted: %s", cat->detail);
    } else if (cat->state == VS_CORRUPT) {
        fail = HOLO_VOLUME_ECORRUPT;
        set_error(error, error_len, "volume set is corrupt: %s", cat->detail);
    } else if (cat->state == VS_OFFLINE) {
        fail = HOLO_VOLUME_EOFFLINE;
        set_error(error, error_len, "volume set is incomplete: %s", cat->detail);
    } else if (cat->index_state == 3) {
        fail = HOLO_VOLUME_EUNTRUSTED;
        set_error(error, error_len, "text index does not match its catalog pin");
    }
    if (fail == HOLO_VOLUME_OK && deep) {
        for (size_t i = 0; i < cat->vol_count && fail == HOLO_VOLUME_OK; i++) {
            VVolume *v = &cat->vols[i];
            for (size_t p = 0; p < v->part_count; p++) {
                char ppath[1400];
                if (!vjoin(ppath, sizeof(ppath), cat->set_dir, v->parts[p].path)) {
                    fail = HOLO_VOLUME_EIO;
                    set_error(error, error_len, "part path is too long");
                    break;
                }
                char verr[512] = {0};
                if (holo_chunk_verify(ppath, verr, sizeof(verr)) != 0) {
                    fail = HOLO_VOLUME_ECORRUPT;
                    set_error(error, error_len, "volume %s part %s: %s", v->id,
                              v->parts[p].path, verr);
                    break;
                }
            }
        }
        for (size_t i = 0; i < cat->obj_count && fail == HOLO_VOLUME_OK; i++) {
            uint8_t *data = NULL;
            size_t len = 0;
            int rrc = read_object_loaded(cat, &cat->objs[i], &data, &len, error,
                                         error_len);
            if (rrc != HOLO_VOLUME_OK) {
                fail = rrc;
                break;
            }
            free(data);
        }
    }
    SB sb;
    sb_init(&sb);
    sb_printf(&sb,
              "{\"kind\":\"holo.volume-verify\",\"version\":1,\"verified\":%s,"
              "\"status\":\"%s\",\"deep\":%s,\"generation\":%d,\"volumes\":%lu,"
              "\"retired\":%lu,\"objects\":%lu,\"index\":\"%s\",\"detail\":",
              fail == HOLO_VOLUME_OK ? "true" : "false", state_name(cat->state),
              deep ? "true" : "false", cat->generation,
              (unsigned long)cat->vol_count, (unsigned long)cat->retired_count,
              (unsigned long)cat->obj_count,
              cat->index_state == 1 ? "ok"
              : cat->index_state == 2 ? "missing"
              : cat->index_state == 3 ? "mismatch"
                                      : "none");
    sb_jstr(&sb, cat->detail, strlen(cat->detail));
    unsigned long long total = 0;
    for (size_t i = 0; i < cat->obj_count; i++) {
        total += cat->objs[i].bytes;
    }
    sb_printf(&sb, ",\"bytes\":%llu}", total);
    vc_free(cat);
    if (!sb.ok) {
        sb_free(&sb);
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    *json = sb.p;
    return fail;
}

/* ========================================================================= */
/* A. planning (B04)                                                         */
/* ========================================================================= */

typedef struct PlanSeg {
    int vol_index;
    int chunk_index;
    unsigned long long offset;
    unsigned long long length;
    char sha[65];
} PlanSeg;

typedef struct PlanObj {
    char sha[65];
    char **names;
    size_t name_count;
    char kind[64];
    char purpose[64];
    char group[64];
    char **deps;
    size_t dep_count;
    const uint8_t *data;
    size_t bytes;
    PlanSeg *segs;
    size_t seg_count;
} PlanObj;

typedef struct PlanVol {
    char id[32];
    char purpose[64];
    int chunk_count;
    size_t chunk_cap;
    size_t *chunk_plain;
    size_t object_count;
    unsigned long long plain_bytes;
} PlanVol;

typedef struct Plan {
    char set_id[128];
    int strategy;
    int codec;
    size_t capacity;
    size_t block_limit;
    int next_volume;
    PlanObj *objs;
    size_t obj_count;
    PlanVol *vols;
    size_t vol_count;
    unsigned long long total_plain;
    size_t total_chunks;
} Plan;

static void plan_free(Plan *p) {
    if (p == NULL) {
        return;
    }
    for (size_t i = 0; i < p->obj_count; i++) {
        PlanObj *o = &p->objs[i];
        for (size_t j = 0; j < o->name_count; j++) {
            free(o->names[j]);
        }
        free(o->names);
        for (size_t j = 0; j < o->dep_count; j++) {
            free(o->deps[j]);
        }
        free(o->deps);
        free(o->segs);
    }
    free(p->objs);
    for (size_t i = 0; i < p->vol_count; i++) {
        free(p->vols[i].chunk_plain);
    }
    free(p->vols);
    free(p);
}

static PlanObj *plan_find_obj(Plan *p, const char *sha) {
    for (size_t i = 0; i < p->obj_count; i++) {
        if (strcmp(p->objs[i].sha, sha) == 0) {
            return &p->objs[i];
        }
    }
    return NULL;
}

static int plan_add_name(PlanObj *o, const char *name) {
    for (size_t i = 0; i < o->name_count; i++) {
        if (strcmp(o->names[i], name) == 0) {
            return 0;
        }
    }
    char **next = (char **)realloc(o->names, (o->name_count + 1) * sizeof(char *));
    if (next == NULL) {
        return -1;
    }
    o->names = next;
    o->names[o->name_count] = dup_str(name);
    if (o->names[o->name_count] == NULL) {
        return -1;
    }
    o->name_count++;
    return 0;
}

static int plan_add_dep(PlanObj *o, const char *dep) {
    for (size_t i = 0; i < o->dep_count; i++) {
        if (strcmp(o->deps[i], dep) == 0) {
            return 0;
        }
    }
    char **next = (char **)realloc(o->deps, (o->dep_count + 1) * sizeof(char *));
    if (next == NULL) {
        return -1;
    }
    o->deps = next;
    o->deps[o->dep_count] = dup_str(dep);
    if (o->deps[o->dep_count] == NULL) {
        return -1;
    }
    o->dep_count++;
    return 0;
}

/* Returns: -1 if `name` is unused; otherwise the index of the object that owns
 * it in `plan` (or, when `plan` is NULL, in `existing`). */
static long plan_name_owner(Plan *plan, const VCatalog *existing, const char *name) {
    if (plan != NULL) {
        for (size_t i = 0; i < plan->obj_count; i++) {
            for (size_t j = 0; j < plan->objs[i].name_count; j++) {
                if (strcmp(plan->objs[i].names[j], name) == 0) {
                    return (long)i;
                }
            }
        }
    }
    if (existing != NULL) {
        for (size_t i = 0; i < existing->obj_count; i++) {
            for (size_t j = 0; j < existing->objs[i].name_count; j++) {
                if (strcmp(existing->objs[i].names[j], name) == 0) {
                    return (long)i;
                }
            }
        }
    }
    return -1;
}

static int check_dep_available(const VCatalog *existing, const char *dep, char *error,
                               size_t error_len) {
    VObject *o = find_object_by_sha((VCatalog *)existing, dep);
    if (o == NULL) {
        return HOLO_VOLUME_OK;
    }
    for (size_t i = 0; i < o->seg_count; i++) {
        VVolume *v = find_volume((VCatalog *)existing, o->segs[i].volume);
        if (v == NULL) {
            set_error(error, error_len, "dependency %s references unknown volume %s",
                      dep, o->segs[i].volume);
            return HOLO_VOLUME_EUNTRUSTED;
        }
        if (v->state == VVS_OFFLINE) {
            set_error(error, error_len,
                      "dependency %s is in offline volume %s; refusing an operation that needs it",
                      dep, v->id);
            return HOLO_VOLUME_EOFFLINE;
        }
        if (v->state == VVS_CORRUPT) {
            set_error(error, error_len, "dependency %s is in corrupt volume %s", dep,
                      v->id);
            return HOLO_VOLUME_ECORRUPT;
        }
        if (v->state == VVS_UNTRUSTED) {
            set_error(error, error_len,
                      "dependency %s is in untrusted volume %s", dep, v->id);
            return HOLO_VOLUME_EUNTRUSTED;
        }
    }
    return HOLO_VOLUME_OK;
}

/* Builds a plan. `existing` is non-NULL only for append: existing objects are
 * already stored (not planned again); new inputs may merge into them, and a
 * dependency that lives in an offline volume is refused. */
static int plan_build(const HoloVolumeInput *inputs, size_t input_count,
                      const HoloVolumePlanOptions *options, const VCatalog *existing,
                      Plan **out, char *error, size_t error_len) {
    *out = NULL;
    if ((inputs == NULL && input_count != 0)) {
        set_error(error, error_len, "invalid plan inputs");
        return HOLO_VOLUME_EINVAL;
    }
    int strategy = options != NULL ? options->strategy : HOLO_VOLUME_STRATEGY_CAPACITY;
    if (strategy < 0 || strategy > 2) {
        set_error(error, error_len, "unknown volume strategy %d", strategy);
        return HOLO_VOLUME_EINVAL;
    }
    int codec = options != NULL ? options->codec : 0;
    if (codec != 0 && codec != 1) {
        set_error(error, error_len, "unsupported volume codec %d", codec);
        return HOLO_VOLUME_EINVAL;
    }
    size_t capacity = options != NULL ? options->capacity : 0;
    if (capacity == 0) {
        capacity = (size_t)HOLO_VOLUME_DEFAULT_CAPACITY;
    }
    size_t block = options != NULL ? options->block_limit : 0;
    if (block == 0) {
        block = (size_t)HOLO_VOLUME_DEFAULT_BLOCK;
    }
    if (capacity > 0 && block > capacity) {
        block = capacity;
    }
    if (block == 0) {
        block = 1;
    }
    Plan *plan = (Plan *)calloc(1, sizeof(Plan));
    if (plan == NULL) {
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    snprintf(plan->set_id, sizeof(plan->set_id), "%s",
             options != NULL && options->set_id != NULL
                 ? options->set_id
                 : (existing != NULL ? existing->set_id : "set"));
    plan->strategy = strategy;
    plan->codec = codec;
    plan->capacity = capacity;
    plan->block_limit = block;
    plan->next_volume = options != NULL && options->next_volume > 0 ? options->next_volume : 1;

    /* 1. dedup by content hash, validate names and deps */
    for (size_t i = 0; i < input_count; i++) {
        const HoloVolumeInput *in = &inputs[i];
        if (in->len > 0 && in->data == NULL) {
            set_error(error, error_len, "input %lu has no data", (unsigned long)i);
            plan_free(plan);
            return HOLO_VOLUME_EINVAL;
        }
        if ((unsigned long long)in->len > HOLO_VOLUME_MAX_OBJECT_BYTES) {
            set_error(error, error_len, "object %s is larger than %llu bytes",
                      in->name == NULL ? "?" : in->name,
                      (unsigned long long)HOLO_VOLUME_MAX_OBJECT_BYTES);
            plan_free(plan);
            return HOLO_VOLUME_EOVERSIZE;
        }
        char sha[65];
        sha_hex(in->data == NULL ? (const uint8_t *)"" : in->data, in->len, sha);
        const char *eff_names_single[1];
        const char *const *names = in->names;
        size_t name_count = in->name_count;
        if (names == NULL || name_count == 0) {
            eff_names_single[0] = in->name;
            names = eff_names_single;
            name_count = 1;
        }
        for (size_t n = 0; n < name_count; n++) {
            if (!safe_rel_name(names[n])) {
                set_error(error, error_len, "unsafe object name: %s",
                          names[n] == NULL ? "(null)" : names[n]);
                plan_free(plan);
                return HOLO_VOLUME_EINVAL;
            }
            long owner = plan_name_owner(plan, existing, names[n]);
            if (owner >= 0) {
                const char *owner_sha = NULL;
                if (plan != NULL && owner < (long)plan->obj_count &&
                    (size_t)owner < plan->obj_count &&
                    plan_name_owner(plan, NULL, names[n]) == owner) {
                    /* could be plan or existing; resolve below */
                }
                /* find actual owner sha */
                int in_plan = 0;
                for (size_t k = 0; k < plan->obj_count && !in_plan; k++) {
                    for (size_t j = 0; j < plan->objs[k].name_count; j++) {
                        if (strcmp(plan->objs[k].names[j], names[n]) == 0) {
                            owner_sha = plan->objs[k].sha;
                            in_plan = 1;
                            break;
                        }
                    }
                }
                if (!in_plan && existing != NULL) {
                    VObject *eo = NULL;
                    for (size_t k = 0; k < existing->obj_count; k++) {
                        for (size_t j = 0; j < existing->objs[k].name_count; j++) {
                            if (strcmp(existing->objs[k].names[j], names[n]) == 0) {
                                eo = &existing->objs[k];
                                break;
                            }
                        }
                        if (eo != NULL) {
                            break;
                        }
                    }
                    if (eo != NULL) {
                        owner_sha = eo->sha;
                    }
                }
                if (owner_sha == NULL || strcmp(owner_sha, sha) != 0) {
                    set_error(error, error_len,
                              "name %s already belongs to a different object", names[n]);
                    plan_free(plan);
                    return HOLO_VOLUME_ECONFLICT;
                }
            }
        }
        for (size_t d = 0; d < in->dep_count; d++) {
            if (!is_hex64(in->deps[d])) {
                set_error(error, error_len, "dependency of %s is not a content id",
                          names[0] == NULL ? "?" : names[0]);
                plan_free(plan);
                return HOLO_VOLUME_ECONFLICT;
            }
        }
        if (in->kind != NULL && kind_is_searchable(in->kind) &&
            !utf8_valid(in->data == NULL ? (const uint8_t *)"" : in->data,
                        in->data == NULL ? 0 : in->len)) {
            set_error(error, error_len,
                      "text object %s is not valid UTF-8 (kind %s)",
                      names[0] == NULL ? "?" : names[0], in->kind);
            plan_free(plan);
            return HOLO_VOLUME_EINVAL;
        }
        PlanObj *same = plan_find_obj(plan, sha);
        if (same != NULL) {
            for (size_t n = 0; n < name_count; n++) {
                if (plan_add_name(same, names[n]) != 0) {
                    set_error(error, error_len, "out of memory");
                    plan_free(plan);
                    return HOLO_VOLUME_EIO;
                }
            }
            for (size_t d = 0; d < in->dep_count; d++) {
                if (plan_add_dep(same, in->deps[d]) != 0) {
                    set_error(error, error_len, "out of memory");
                    plan_free(plan);
                    return HOLO_VOLUME_EIO;
                }
            }
            continue;
        }
        if (existing != NULL && find_object_by_sha((VCatalog *)existing, sha) != NULL) {
            /* content already stored: commit merges names/deps into it */
            continue;
        }
        if (plan->obj_count == 0) {
            plan->objs = (PlanObj *)calloc(input_count, sizeof(PlanObj));
        }
        if (plan->objs == NULL) {
            set_error(error, error_len, "out of memory");
            plan_free(plan);
            return HOLO_VOLUME_EIO;
        }
        PlanObj *o = &plan->objs[plan->obj_count++];
        memset(o, 0, sizeof(*o));
        memcpy(o->sha, sha, 65);
        o->data = in->data == NULL ? (const uint8_t *)"" : in->data;
        o->bytes = in->len;
        const char *kind = in->kind != NULL ? in->kind : "mixed";
        const char *purpose = in->purpose != NULL ? in->purpose : "mixed";
        const char *group = strategy == HOLO_VOLUME_STRATEGY_CAPACITY
                                ? "mixed"
                                : (in->group != NULL ? in->group : purpose);
        snprintf(o->kind, sizeof(o->kind), "%s", kind);
        snprintf(o->purpose, sizeof(o->purpose), "%s", purpose);
        snprintf(o->group, sizeof(o->group), "%s", group);
        for (size_t n = 0; n < name_count; n++) {
            if (plan_add_name(o, names[n]) != 0) {
                set_error(error, error_len, "out of memory");
                plan_free(plan);
                return HOLO_VOLUME_EIO;
            }
        }
        for (size_t d = 0; d < in->dep_count; d++) {
            if (plan_add_dep(o, in->deps[d]) != 0) {
                set_error(error, error_len, "out of memory");
                plan_free(plan);
                return HOLO_VOLUME_EIO;
            }
        }
    }

    /* 2. dependency validation: every dep must be a known object; in append,
     * a dep stored in an offline volume is refused. */
    for (size_t i = 0; i < plan->obj_count; i++) {
        PlanObj *o = &plan->objs[i];
        for (size_t d = 0; d < o->dep_count; d++) {
            int known = plan_find_obj(plan, o->deps[d]) != NULL ||
                        (existing != NULL &&
                         find_object_by_sha((VCatalog *)existing, o->deps[d]) != NULL);
            if (!known) {
                set_error(error, error_len, "object %s has an unknown dependency %s",
                          o->sha, o->deps[d]);
                plan_free(plan);
                return HOLO_VOLUME_ECONFLICT;
            }
            if (existing != NULL) {
                int rc = check_dep_available(existing, o->deps[d], error, error_len);
                if (rc != HOLO_VOLUME_OK) {
                    plan_free(plan);
                    return rc;
                }
            }
        }
    }
    /* inputs that merged into an existing object: check their deps too */
    for (size_t i = 0; existing != NULL && i < input_count; i++) {
        const HoloVolumeInput *in = &inputs[i];
        for (size_t d = 0; d < in->dep_count; d++) {
            int known = plan_find_obj(plan, in->deps[d]) != NULL ||
                        find_object_by_sha((VCatalog *)existing, in->deps[d]) != NULL;
            if (!known) {
                /* the dep may be the sha of another input which itself is new;
                 * plan_find_obj covers all new unique inputs */
                set_error(error, error_len, "input %s has an unknown dependency %s",
                          in->name == NULL ? "?" : in->name, in->deps[d]);
                plan_free(plan);
                return HOLO_VOLUME_ECONFLICT;
            }
            int rc = check_dep_available(existing, in->deps[d], error, error_len);
            if (rc != HOLO_VOLUME_OK) {
                plan_free(plan);
                return rc;
            }
        }
    }

    /* 3. assign segments to chunks and volumes, group by group */
    char groups[512][64];
    size_t group_count = 0;
    for (size_t i = 0; i < plan->obj_count; i++) {
        int seen = 0;
        for (size_t g = 0; g < group_count; g++) {
            if (strcmp(groups[g], plan->objs[i].group) == 0) {
                seen = 1;
                break;
            }
        }
        if (!seen) {
            if (group_count >= 512) {
                set_error(error, error_len, "too many volume groups");
                plan_free(plan);
                return HOLO_VOLUME_EINVAL;
            }
            snprintf(groups[group_count], 64, "%s", plan->objs[i].group);
            group_count++;
        }
    }
    int cur_vol = -1;
    int cur_chunk = -1;
    size_t chunk_used = 0;
    for (size_t g = 0; g < group_count; g++) {
        for (size_t i = 0; i < plan->obj_count; i++) {
            PlanObj *o = &plan->objs[i];
            if (strcmp(o->group, groups[g]) != 0) {
                continue;
            }
            size_t seg_limit = plan->block_limit;
            size_t nseg = o->bytes == 0 ? 1 : (o->bytes + seg_limit - 1) / seg_limit;
            if (nseg > HOLO_VOLUME_MAX_SEGMENTS) {
                set_error(error, error_len,
                          "object %s needs %lu segments (max %u)", o->sha,
                          (unsigned long)nseg, HOLO_VOLUME_MAX_SEGMENTS);
                plan_free(plan);
                return HOLO_VOLUME_EOVERSIZE;
            }
            o->segs = (PlanSeg *)calloc(nseg, sizeof(PlanSeg));
            if (o->segs == NULL) {
                set_error(error, error_len, "out of memory");
                plan_free(plan);
                return HOLO_VOLUME_EIO;
            }
            o->seg_count = 0;
            for (size_t s = 0; s < nseg; s++) {
                size_t off = s * seg_limit;
                size_t len = o->bytes - off < seg_limit ? o->bytes - off : seg_limit;
                if (o->bytes == 0) {
                    off = 0;
                    len = 0;
                }
                if (cur_vol < 0 || strcmp(plan->vols[cur_vol].purpose, o->group) != 0 ||
                    (plan->capacity > 0 &&
                     plan->vols[cur_vol].plain_bytes + len > plan->capacity)) {
                    if (cur_vol >= 0) {
                        cur_vol++;
                    } else {
                        cur_vol = 0;
                    }
                    if ((size_t)cur_vol >= plan->vol_count) {
                        PlanVol *nv = (PlanVol *)realloc(
                            plan->vols, ((size_t)cur_vol + 1) * sizeof(PlanVol));
                        if (nv == NULL) {
                            set_error(error, error_len, "out of memory");
                            plan_free(plan);
                            return HOLO_VOLUME_EIO;
                        }
                        plan->vols = nv;
                        if (plan->vol_count == (size_t)cur_vol) {
                            memset(&plan->vols[cur_vol], 0, sizeof(PlanVol));
                            snprintf(plan->vols[cur_vol].id, sizeof(plan->vols[cur_vol].id),
                                     "vol-%04d", plan->next_volume++);
                            snprintf(plan->vols[cur_vol].purpose,
                                     sizeof(plan->vols[cur_vol].purpose), "%s", o->group);
                            plan->vol_count++;
                        }
                    }
                    cur_chunk = -1;
                    chunk_used = 0;
                }
                PlanVol *pv = &plan->vols[cur_vol];
                if (cur_chunk < 0 || chunk_used + len > plan->block_limit) {
                    cur_chunk = pv->chunk_count;
                    if ((size_t)pv->chunk_count >= pv->chunk_cap) {
                        size_t ncap = pv->chunk_cap == 0 ? 4 : pv->chunk_cap * 2;
                        size_t *np = (size_t *)realloc(pv->chunk_plain, ncap * sizeof(size_t));
                        if (np == NULL) {
                            set_error(error, error_len, "out of memory");
                            plan_free(plan);
                            return HOLO_VOLUME_EIO;
                        }
                        pv->chunk_plain = np;
                        pv->chunk_cap = ncap;
                    }
                    pv->chunk_plain[pv->chunk_count] = 0;
                    pv->chunk_count++;
                    chunk_used = 0;
                    plan->total_chunks++;
                }
                PlanSeg *seg = &o->segs[o->seg_count++];
                seg->vol_index = cur_vol;
                seg->chunk_index = cur_chunk;
                seg->offset = chunk_used;
                seg->length = len;
                sha_hex(o->data + off, len, seg->sha);
                chunk_used += len;
                pv->chunk_plain[cur_chunk] += len;
                pv->plain_bytes += len;
                plan->total_plain += len;
                int first_in_vol = 1;
                for (size_t k = 0; k + 1 < o->seg_count; k++) {
                    if (o->segs[k].vol_index == cur_vol) {
                        first_in_vol = 0;
                        break;
                    }
                }
                if (first_in_vol) {
                    pv->object_count++;
                }
            }
        }
    }
    *out = plan;
    return HOLO_VOLUME_OK;
}

static int plan_to_json_string(const Plan *plan, char **out, char *error, size_t error_len) {
    SB sb;
    sb_init(&sb);
    sb_puts(&sb, "{\"kind\":\"holo.volume-plan\",\"version\":1,\"set_id\":");
    sb_jstr(&sb, plan->set_id, strlen(plan->set_id));
    sb_printf(&sb, ",\"strategy\":\"%s\",\"codec\":%d,\"capacity\":%lu,\"block_limit\":%lu,",
              plan->strategy == 0 ? "capacity"
              : plan->strategy == 1 ? "purpose"
                                    : "object-set",
              plan->codec, (unsigned long)plan->capacity,
              (unsigned long)plan->block_limit);
    sb_puts(&sb, "\"volumes\":[");
    for (size_t i = 0; i < plan->vol_count; i++) {
        const PlanVol *v = &plan->vols[i];
        if (i > 0) {
            sb_ch(&sb, ',');
        }
        sb_printf(&sb, "{\"id\":\"%s\",\"purpose\":", v->id);
        sb_jstr(&sb, v->purpose, strlen(v->purpose));
        sb_printf(&sb,
                  ",\"chunks\":%d,\"objects\":%lu,\"bytes\":%llu,\"plain_bytes\":%llu,"
                  "\"parts\":[",
                  v->chunk_count, (unsigned long)v->object_count, v->plain_bytes,
                  v->plain_bytes);
        for (int c = 0; c < v->chunk_count; c++) {
            if (c > 0) {
                sb_ch(&sb, ',');
            }
            sb_printf(&sb, "{\"path\":\"volumes/%s.part-%04d.chunk\",\"plain_bytes\":%llu}",
                      v->id, c + 1, (unsigned long long)v->chunk_plain[c]);
        }
        sb_puts(&sb, "]}");
    }
    sb_puts(&sb, "],\"objects\":[");
    for (size_t i = 0; i < plan->obj_count; i++) {
        const PlanObj *o = &plan->objs[i];
        if (i > 0) {
            sb_ch(&sb, ',');
        }
        sb_printf(&sb, "{\"sha256\":\"%s\",\"names\":[", o->sha);
        for (size_t j = 0; j < o->name_count; j++) {
            if (j > 0) {
                sb_ch(&sb, ',');
            }
            sb_jstr(&sb, o->names[j], strlen(o->names[j]));
        }
        sb_printf(&sb, "],\"bytes\":%llu,\"kind\":", (unsigned long long)o->bytes);
        sb_jstr(&sb, o->kind, strlen(o->kind));
        sb_puts(&sb, ",\"purpose\":");
        sb_jstr(&sb, o->purpose, strlen(o->purpose));
        sb_puts(&sb, ",\"deps\":[");
        for (size_t j = 0; j < o->dep_count; j++) {
            if (j > 0) {
                sb_ch(&sb, ',');
            }
            sb_printf(&sb, "\"%s\"", o->deps[j]);
        }
        sb_puts(&sb, "],\"segments\":[");
        for (size_t j = 0; j < o->seg_count; j++) {
            if (j > 0) {
                sb_ch(&sb, ',');
            }
            sb_printf(&sb, "{\"volume\":\"%s\",\"chunk\":%d,\"offset\":%llu,\"length\":%llu,\"sha256\":\"%s\"}",
                      plan->vols[o->segs[j].vol_index].id, o->segs[j].chunk_index,
                      o->segs[j].offset, o->segs[j].length, o->segs[j].sha);
        }
        sb_puts(&sb, "]}");
    }
    sb_printf(&sb, "],\"counts\":{\"volumes\":%lu,\"chunks\":%lu,\"objects\":%lu,\"bytes\":%llu}}",
              (unsigned long)plan->vol_count, (unsigned long)plan->total_chunks,
              (unsigned long)plan->obj_count, plan->total_plain);
    if (!sb.ok) {
        sb_free(&sb);
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    *out = sb.p;
    return HOLO_VOLUME_OK;
}

int holo_volume_plan(const HoloVolumeInput *inputs, size_t input_count,
                     const HoloVolumePlanOptions *options, char **plan_json,
                     char *error, size_t error_len) {
    if (plan_json == NULL) {
        set_error(error, error_len, "invalid plan out-param");
        return HOLO_VOLUME_EINVAL;
    }
    *plan_json = NULL;
    Plan *plan = NULL;
    int rc = plan_build(inputs, input_count, options, NULL, &plan, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        return rc;
    }
    rc = plan_to_json_string(plan, plan_json, error, error_len);
    plan_free(plan);
    return rc;
}

void holo_volume_free(void *pointer) { free(pointer); }

/* ========================================================================= */
/* B. transactions (B05)                                                     */
/* ========================================================================= */

static volatile int g_fault = HOLO_VOLUME_FAULT_NONE;

void holo_volume_set_fault(int fault) { g_fault = fault; }

static unsigned long vol_parse_number(const char *id) {
    if (id == NULL || strncmp(id, "vol-", 4) != 0) {
        return 0;
    }
    unsigned long n = 0;
    for (const char *p = id + 4; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return 0;
        }
        n = n * 10 + (unsigned long)(*p - '0');
        if (n > 100000000UL) {
            return 0;
        }
    }
    return n;
}

static int vol_id_in_use(const char *set_dir, unsigned long n) {
    char id[32];
    snprintf(id, sizeof(id), "vol-%04lu", n);
    char path[1400];
    if (vjoin(path, sizeof(path), set_dir, "volumes") &&
        vjoin(path, sizeof(path), path, "") ) {
        /* build the two candidate paths explicitly */
    }
    char mpath[1400], ppath[1400];
    snprintf(mpath, sizeof(mpath), "%s/volumes/%s.json", set_dir, id);
    snprintf(ppath, sizeof(ppath), "%s/volumes/%s.part-0001.chunk", set_dir, id);
    return file_exists(mpath) || file_exists(ppath);
}

static int next_volume_number(const VCatalog *cat) {
    int next = cat != NULL && cat->next_volume > 1 ? cat->next_volume : 1;
    if (cat != NULL) {
        for (size_t i = 0; i < cat->vol_count; i++) {
            unsigned long n = vol_parse_number(cat->vols[i].id);
            if ((int)n >= next) {
                next = (int)n + 1;
            }
        }
        for (size_t i = 0; i < cat->retired_count; i++) {
            unsigned long n = vol_parse_number(cat->retired[i].id);
            if ((int)n >= next) {
                next = (int)n + 1;
            }
        }
    }
    return next;
}

#ifdef _WIN32
static int to_wide_path(const char *path, wchar_t *out, size_t count) {
    return MultiByteToWideChar(CP_UTF8, 0, path, -1, out, (int)count) > 0 ? 0 : -1;
}
#endif

/* Acquires the exclusive write lock (volume-set.lock). A lock whose pid is not
 * alive is stale and is reclaimed after one retry. */
static int lock_acquire(const char *set_dir, char *error, size_t error_len) {
    char path[1400];
    snprintf(path, sizeof(path), "%s/%s", set_dir, VOL_LOCK_FILE);
    for (int attempt = 0; attempt < 2; attempt++) {
        int created = 0;
#ifdef _WIN32
        wchar_t wide[1400];
        if (to_wide_path(path, wide, 1400) != 0) {
            set_error(error, error_len, "invalid lock path");
            return HOLO_VOLUME_EIO;
        }
        HANDLE handle = CreateFileW(wide, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                                    FILE_ATTRIBUTE_NORMAL, NULL);
        if (handle != INVALID_HANDLE_VALUE) {
            char text[64];
            int n = snprintf(text, sizeof(text), "pid=%ld\n", (long)VOL_GETPID());
            DWORD written = 0;
            WriteFile(handle, text, (DWORD)n, &written, NULL);
            CloseHandle(handle);
            created = 1;
        } else {
            DWORD winerr = GetLastError();
            if (winerr != ERROR_FILE_EXISTS && winerr != ERROR_ALREADY_EXISTS) {
                set_error(error, error_len, "cannot create write lock (win32 error %lu)",
                          (unsigned long)winerr);
                return HOLO_VOLUME_EIO;
            }
        }
#else
        int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (fd >= 0) {
            char text[64];
            int n = snprintf(text, sizeof(text), "pid=%ld\n", (long)VOL_GETPID());
            if (write(fd, text, (size_t)n) != n) {
                close(fd);
                holo_remove(path);
                set_error(error, error_len, "cannot write write lock");
                return HOLO_VOLUME_EIO;
            }
            close(fd);
            created = 1;
        } else if (errno != EEXIST) {
            set_error(error, error_len, "cannot create write lock: %s", strerror(errno));
            return HOLO_VOLUME_EIO;
        }
#endif
        if (created) {
            return HOLO_VOLUME_OK;
        }
        /* Lock exists: inspect the pid. The pid is written immediately after
         * CREATE_NEW, so a reader may briefly see an empty file. An unreadable
         * or empty lock is treated as BUSY, never as stale: removing it would
         * delete a live writer's lock and let two transactions commit
         * concurrently (the B05 concurrent-writer test caught exactly that).
         * Only a lock naming a dead pid is stale and may be reclaimed. */
        long pid = 0;
        for (int read_try = 0; read_try < 20; read_try++) {
            uint8_t *bytes = NULL;
            size_t len = 0;
            char ierror[128] = {0};
            pid = 0;
            if (vread(path, &bytes, &len, ierror, sizeof(ierror)) == 0) {
                if (len > 4 && strncmp((const char *)bytes, "pid=", 4) == 0) {
                    pid = strtol((const char *)bytes + 4, NULL, 10);
                }
                free(bytes);
            }
            if (pid > 0) {
                break;
            }
            if (!file_exists(path)) {
                break; /* the holder released it; retry the create */
            }
#ifdef _WIN32
            Sleep(2);
#else
            usleep(2000);
#endif
        }
        if (pid > 0 && pid_alive(pid)) {
            set_error(error, error_len, "volume set write lock is held by pid %ld", pid);
            return HOLO_VOLUME_ELOCKED;
        }
        if (pid <= 0) {
            set_error(error, error_len,
                      "volume set write lock exists but its owner pid is not readable yet");
            return HOLO_VOLUME_ELOCKED;
        }
        /* stale lock (pid is not alive): remove and retry once */
        holo_remove(path);
    }
    set_error(error, error_len, "volume set write lock is held");
    return HOLO_VOLUME_ELOCKED;
}

static void lock_release(const char *set_dir) {
    char path[1400];
    snprintf(path, sizeof(path), "%s/%s", set_dir, VOL_LOCK_FILE);
    holo_remove(path);
}

static int replace_file(const char *from, const char *to, char *error,
                        size_t error_len) {
    if (g_fault == HOLO_VOLUME_FAULT_CATALOG_REPLACE) {
        set_error(error, error_len, "simulated catalog replace failure");
        return -1;
    }
    return holo_file_replace_atomic(from, to, error, error_len);
}

static int clone_volume(const VVolume *src, VVolume *dst) {
    memset(dst, 0, sizeof(*dst));
    memcpy(dst, src, sizeof(*dst));
    dst->parts = NULL;
    dst->blobs = NULL;
    dst->part_count = 0;
    dst->blob_count = 0;
    if (src->part_count > 0) {
        dst->parts = (VPart *)calloc(src->part_count, sizeof(VPart));
        if (dst->parts == NULL) {
            return -1;
        }
        dst->part_count = src->part_count;
        for (size_t i = 0; i < src->part_count; i++) {
            dst->parts[i] = src->parts[i];
            dst->parts[i].path = dup_str(src->parts[i].path);
            if (dst->parts[i].path == NULL) {
                return -1;
            }
        }
    }
    if (src->blob_count > 0) {
        dst->blobs = (VBlob *)calloc(src->blob_count, sizeof(VBlob));
        if (dst->blobs == NULL) {
            return -1;
        }
        memcpy(dst->blobs, src->blobs, src->blob_count * sizeof(VBlob));
        dst->blob_count = src->blob_count;
    }
    return 0;
}

static int clone_object(const VObject *src, VObject *dst) {
    memset(dst, 0, sizeof(*dst));
    memcpy(dst, src, sizeof(*dst));
    dst->names = NULL;
    dst->deps = NULL;
    dst->segs = NULL;
    dst->name_count = dst->dep_count = dst->seg_count = 0;
    if (src->name_count > 0) {
        dst->names = (char **)calloc(src->name_count, sizeof(char *));
        if (dst->names == NULL) {
            return -1;
        }
        dst->name_count = src->name_count;
        for (size_t i = 0; i < src->name_count; i++) {
            dst->names[i] = dup_str(src->names[i]);
            if (dst->names[i] == NULL) {
                return -1;
            }
        }
    }
    if (src->dep_count > 0) {
        dst->deps = (char **)calloc(src->dep_count, sizeof(char *));
        if (dst->deps == NULL) {
            return -1;
        }
        dst->dep_count = src->dep_count;
        for (size_t i = 0; i < src->dep_count; i++) {
            dst->deps[i] = dup_str(src->deps[i]);
            if (dst->deps[i] == NULL) {
                return -1;
            }
        }
    }
    if (src->seg_count > 0) {
        dst->segs = (VSeg *)calloc(src->seg_count, sizeof(VSeg));
        if (dst->segs == NULL) {
            return -1;
        }
        memcpy(dst->segs, src->segs, src->seg_count * sizeof(VSeg));
        dst->seg_count = src->seg_count;
    }
    return 0;
}

static int object_add_name(VObject *o, const char *name) {
    for (size_t i = 0; i < o->name_count; i++) {
        if (strcmp(o->names[i], name) == 0) {
            return 0;
        }
    }
    char **next = (char **)realloc(o->names, (o->name_count + 1) * sizeof(char *));
    if (next == NULL) {
        return -1;
    }
    o->names = next;
    o->names[o->name_count] = dup_str(name);
    if (o->names[o->name_count] == NULL) {
        return -1;
    }
    o->name_count++;
    return 0;
}

static int object_add_dep(VObject *o, const char *dep) {
    for (size_t i = 0; i < o->dep_count; i++) {
        if (strcmp(o->deps[i], dep) == 0) {
            return 0;
        }
    }
    char **next = (char **)realloc(o->deps, (o->dep_count + 1) * sizeof(char *));
    if (next == NULL) {
        return -1;
    }
    o->deps = next;
    o->deps[o->dep_count] = dup_str(dep);
    if (o->deps[o->dep_count] == NULL) {
        return -1;
    }
    o->dep_count++;
    return 0;
}

static int truncate_by_one(const char *path) {
    uint8_t *bytes = NULL;
    size_t len = 0;
    char err[128] = {0};
    if (vread(path, &bytes, &len, err, sizeof(err)) != 0 || len == 0) {
        free(bytes);
        return -1;
    }
    int rc = vwrite(path, bytes, len - 1, err, sizeof(err));
    free(bytes);
    return rc;
}

static void part_rel(char *out, size_t cap, const char *id, int chunk) {
    /* chunk indexes are zero-based internally; file names are 1-based */
    snprintf(out, cap, "%s.part-%04d.chunk", id, chunk + 1);
}

static int add_blob_unique(VBlob **blobs, size_t *count, size_t *cap, const char *sha,
                           int chunk, unsigned long long offset,
                           unsigned long long length) {
    for (size_t i = 0; i < *count; i++) {
        if (strcmp((*blobs)[i].sha, sha) == 0) {
            return 0;
        }
    }
    if (*count == *cap) {
        size_t ncap = *cap == 0 ? 8 : *cap * 2;
        VBlob *nb = (VBlob *)realloc(*blobs, ncap * sizeof(VBlob));
        if (nb == NULL) {
            return -1;
        }
        *blobs = nb;
        *cap = ncap;
    }
    memcpy((*blobs)[*count].sha, sha, 65);
    (*blobs)[*count].chunk = chunk;
    (*blobs)[*count].offset = offset;
    (*blobs)[*count].length = length;
    (*count)++;
    return 0;
}

static int cell_offset_in_object(const PlanObj *o, size_t seg_index,
                                 unsigned long long *out) {
    unsigned long long off = 0;
    for (size_t i = 0; i < seg_index && i < o->seg_count; i++) {
        off += o->segs[i].length;
    }
    *out = off;
    return 0;
}

/*
 * Writes and verifies all new volumes (chunks + manifests) of a plan.
 * On success returns an array of VVolume (one per plan volume) in *vols_out.
 * On failure the caller is responsible for removing files via txn_files_cleanup;
 * this function never touches any existing volume.
 */
static int write_plan_volumes(const char *set_dir, const Plan *plan,
                              const HoloVolumePlanOptions *options,
                              VVolume **vols_out, char *error, size_t error_len) {
    *vols_out = NULL;
    VVolume *vols = (VVolume *)calloc(plan->vol_count == 0 ? 1 : plan->vol_count,
                                      sizeof(VVolume));
    if (vols == NULL) {
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    for (size_t vi = 0; vi < plan->vol_count; vi++) {
        const PlanVol *pv = &plan->vols[vi];
        VVolume *v = &vols[vi];
        snprintf(v->id, sizeof(v->id), "%s", pv->id);
        snprintf(v->purpose, sizeof(v->purpose), "%s", pv->purpose);
        snprintf(v->manifest, sizeof(v->manifest), "volumes/%s.json", pv->id);
        v->codec = plan->codec;
        v->part_count = (size_t)pv->chunk_count;
        v->parts = (VPart *)calloc(v->part_count == 0 ? 1 : v->part_count, sizeof(VPart));
        v->blobs = NULL;
        v->blob_count = 0;
        if (v->parts == NULL) {
            set_error(error, error_len, "out of memory");
            goto fail;
        }
        /* chunks */
        for (int c = 0; c < pv->chunk_count; c++) {
            char rel[128];
            part_rel(rel, sizeof(rel), pv->id, c);
            char ppath[1400];
            snprintf(ppath, sizeof(ppath), "%s/volumes/%s", set_dir, rel);
            /* collect entries: one per segment assigned to (vi, c) */
            size_t entry_count = 0;
            for (size_t oi = 0; oi < plan->obj_count; oi++) {
                const PlanObj *o = &plan->objs[oi];
                for (size_t sj = 0; sj < o->seg_count; sj++) {
                    if (o->segs[sj].vol_index == (int)vi && o->segs[sj].chunk_index == c) {
                        entry_count++;
                    }
                }
            }
            HoloChunkEntry *entries = (HoloChunkEntry *)calloc(
                entry_count == 0 ? 1 : entry_count, sizeof(HoloChunkEntry));
            char (*names)[32] = (char (*)[32])calloc(entry_count == 0 ? 1 : entry_count,
                                                     sizeof(char[32]));
            if (entries == NULL || names == NULL) {
                free(entries);
                free(names);
                set_error(error, error_len, "out of memory");
                goto fail;
            }
            size_t ei = 0;
            for (size_t oi = 0; oi < plan->obj_count; oi++) {
                const PlanObj *o = &plan->objs[oi];
                for (size_t sj = 0; sj < o->seg_count; sj++) {
                    if (o->segs[sj].vol_index != (int)vi ||
                        o->segs[sj].chunk_index != c) {
                        continue;
                    }
                    unsigned long long obj_off = 0;
                    cell_offset_in_object(o, sj, &obj_off);
                    snprintf(names[ei], 32, "s%06zu-%06zu", oi, sj);
                    entries[ei].path = names[ei];
                    entries[ei].data = o->data + obj_off;
                    entries[ei].len = (size_t)o->segs[sj].length;
                    ei++;
                }
            }
            int wrc = holo_chunk_write_ex(ppath, entries, entry_count, plan->codec,
                                          error, error_len);
            free(entries);
            free(names);
            if (wrc != 0) {
                goto fail;
            }
            if (g_fault == HOLO_VOLUME_FAULT_SHORT_CHUNK && vi == 0 && c == 0) {
                /* leave a truncated block behind: verification must catch it */
                truncate_by_one(ppath);
            }
            char verr[512] = {0};
            if (holo_chunk_verify(ppath, verr, sizeof(verr)) != 0) {
                set_error(error, error_len, "new chunk %s failed verification: %s", rel,
                          verr);
                goto fail;
            }
            char fsha[65];
            unsigned long long fsize = 0;
            if (file_sha(ppath, fsha, &fsize, error, error_len) != 0) {
                goto fail;
            }
            char cpath[256];
            snprintf(cpath, sizeof(cpath), "volumes/%s", rel);
            v->parts[c].path = dup_str(cpath);
            if (v->parts[c].path == NULL) {
                set_error(error, error_len, "out of memory");
                goto fail;
            }
            v->parts[c].bytes = fsize;
            v->parts[c].plain_bytes = (unsigned long long)pv->chunk_plain[c];
            memcpy(v->parts[c].sha, fsha, 65);
            v->bytes += fsize;
            v->plain_bytes += (unsigned long long)pv->chunk_plain[c];
        }
        if (g_fault == HOLO_VOLUME_FAULT_AFTER_CHUNKS && vi == 0) {
            set_error(error, error_len,
                      "simulated I/O failure after writing chunks");
            goto fail;
        }
        v->objects = (unsigned int)pv->object_count;

        /* blobs table and single-segment objects of this volume */
        VBlob *blobs = NULL;
        size_t blob_count = 0, blob_cap = 0;
        SB mobj;
        sb_init(&mobj);
        sb_puts(&mobj, "{");
        int obj_first = 1;
        for (size_t oi = 0; oi < plan->obj_count; oi++) {
            const PlanObj *o = &plan->objs[oi];
            for (size_t sj = 0; sj < o->seg_count; sj++) {
                if (o->segs[sj].vol_index != (int)vi) {
                    continue;
                }
                if (add_blob_unique(&blobs, &blob_count, &blob_cap, o->segs[sj].sha,
                                    o->segs[sj].chunk_index, o->segs[sj].offset,
                                    o->segs[sj].length) != 0) {
                    set_error(error, error_len, "out of memory");
                    free(blobs);
                    sb_free(&mobj);
                    goto fail;
                }
            }
            if (o->seg_count == 1 && o->segs[0].vol_index == (int)vi) {
                for (size_t n = 0; n < o->name_count; n++) {
                    if (!obj_first) {
                        sb_ch(&mobj, ',');
                    }
                    obj_first = 0;
                    sb_jstr(&mobj, o->names[n], strlen(o->names[n]));
                    sb_printf(&mobj, ":{\"blob\":\"%s\"}", o->sha);
                }
            }
        }
        sb_puts(&mobj, "}");

        SB man;
        sb_init(&man);
        sb_puts(&man, "{\"version\":2,\"kind\":\"holoset\",\"id\":");
        sb_jstr(&man, v->id, strlen(v->id));
        sb_puts(&man, ",\"volume_id\":");
        sb_jstr(&man, v->id, strlen(v->id));
        sb_puts(&man, ",\"purpose\":");
        sb_jstr(&man, v->purpose, strlen(v->purpose));
        sb_printf(&man, ",\"codec\":%d,\"chunks\":[", plan->codec);
        for (size_t c = 0; c < v->part_count; c++) {
            if (c > 0) {
                sb_ch(&man, ',');
            }
            const char *rel = strrchr(v->parts[c].path, '/');
            rel = rel == NULL ? v->parts[c].path : rel + 1;
            sb_puts(&man, "{\"path\":");
            sb_jstr(&man, rel, strlen(rel));
            sb_printf(&man,
                      ",\"bytes\":%llu,\"plain_bytes\":%llu,\"sha256\":\"%s\"}",
                      v->parts[c].bytes, v->parts[c].plain_bytes, v->parts[c].sha);
        }
        sb_puts(&man, "],\"blobs\":{");
        for (size_t b = 0; b < blob_count; b++) {
            if (b > 0) {
                sb_ch(&man, ',');
            }
            sb_printf(&man,
                      "\"%s\":{\"chunk\":%d,\"offset\":%llu,\"length\":%llu}",
                      blobs[b].sha, blobs[b].chunk, blobs[b].offset, blobs[b].length);
        }
        sb_puts(&man, "},\"objects\":");
        sb_add(&man, mobj.p == NULL ? "{}" : mobj.p, mobj.len);
        sb_printf(&man,
                  ",\"counts\":{\"chunks\":%lu,\"objects\":%u,\"blobs\":%lu,\"bytes\":%llu}}",
                  (unsigned long)v->part_count, v->objects, (unsigned long)blob_count,
                  v->plain_bytes);
        free(blobs);
        sb_free(&mobj);
        if (!man.ok) {
            sb_free(&man);
            set_error(error, error_len, "out of memory");
            goto fail;
        }
        if (g_fault == HOLO_VOLUME_FAULT_MANIFEST_WRITE && vi == 0) {
            set_error(error, error_len, "simulated manifest write failure");
            sb_free(&man);
            goto fail;
        }
        char mpath[1400];
        snprintf(mpath, sizeof(mpath), "%s/%s", set_dir, v->manifest);
        int wrote = vwrite(mpath, (const uint8_t *)man.p, man.len, error, error_len);
        sb_free(&man);
        if (wrote != 0) {
            goto fail;
        }
        if (file_sha(mpath, v->manifest_sha, NULL, error, error_len) != 0) {
            goto fail;
        }
        if (kill_at(options, "after-volume-1") && vi == 0) {
            /* kill_at already exited */
        }
    }
    if (kill_at(options, "after-volumes")) {
        /* kill_at already exited */
    }
    *vols_out = vols;
    return HOLO_VOLUME_OK;
fail:
    for (size_t i = 0; i < plan->vol_count; i++) {
        free(vols[i].parts);
        free(vols[i].blobs);
    }
    free(vols);
    return HOLO_VOLUME_EIO;
}

/* Removes the files a failed transaction created (new volume ids only). */
static void txn_cleanup(const char *set_dir, const Plan *plan, const char *index_path,
                        int created_dir) {
    if (plan != NULL) {
        for (size_t vi = 0; vi < plan->vol_count; vi++) {
            const PlanVol *pv = &plan->vols[vi];
            char path[1400];
            for (int c = 0; c < pv->chunk_count; c++) {
                char rel[128];
                part_rel(rel, sizeof(rel), pv->id, c);
                snprintf(path, sizeof(path), "%s/volumes/%s", set_dir, rel);
                holo_remove(path);
            }
            snprintf(path, sizeof(path), "%s/volumes/%s.json", set_dir, pv->id);
            holo_remove(path);
        }
    }
    if (index_path != NULL && index_path[0] != '\0') {
        char path[1400];
        snprintf(path, sizeof(path), "%s/%s", set_dir, index_path);
        holo_remove(path);
    }
    char tmp[1400];
    snprintf(tmp, sizeof(tmp), "%s/%s.tmp", set_dir, VOL_SET_FILE);
    holo_remove(tmp);
    if (created_dir) {
        holo_remove_tree_all(set_dir);
    }
}

/* Serialises and writes a new text index snapshot for `newcat`; the data for
 * new objects comes from the plan, old objects from the old index or by
 * reading them (offline -> missing, index incomplete). */
static int write_index_snapshot(const char *set_dir, const VCatalog *old,
                                const Plan *plan, VCatalog *newcat, char *error,
                                size_t error_len) {
    size_t text_total = 0;
    for (size_t i = 0; i < newcat->obj_count; i++) {
        if (kind_is_searchable(newcat->objs[i].kind)) {
            text_total++;
        }
    }
    VIndexEntry *entries = (VIndexEntry *)calloc(text_total == 0 ? 1 : text_total,
                                                 sizeof(VIndexEntry));
    if (entries == NULL) {
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    size_t count = 0, missing = 0;
    for (size_t i = 0; i < newcat->obj_count; i++) {
        VObject *o = &newcat->objs[i];
        if (!kind_is_searchable(o->kind)) {
            continue;
        }
        VIndexEntry *e = &entries[count];
        memset(e, 0, sizeof(*e));
        memcpy(e->sha, o->sha, 65);
        if (o->name_count > 0) {
            e->names = (char **)calloc(o->name_count, sizeof(char *));
            if (e->names == NULL) {
                set_error(error, error_len, "out of memory");
                goto fail;
            }
            e->name_count = o->name_count;
            for (size_t n = 0; n < o->name_count; n++) {
                e->names[n] = dup_str(o->names[n]);
            }
        }
        const PlanObj *po = plan != NULL ? plan_find_obj((Plan *)plan, o->sha) : NULL;
        if (po != NULL) {
            e->text = (char *)malloc(po->bytes + 1);
            if (e->text == NULL) {
                set_error(error, error_len, "out of memory");
                goto fail;
            }
            if (po->bytes > 0) {
                memcpy(e->text, po->data, po->bytes);
            }
            e->text[po->bytes] = '\0';
            e->text_len = po->bytes;
            count++;
            continue;
        }
        const VIndexEntry *old_entry = old != NULL ? find_index_entry(old, o->sha) : NULL;
        if (old_entry != NULL) {
            e->text = (char *)malloc(old_entry->text_len + 1);
            if (e->text == NULL) {
                set_error(error, error_len, "out of memory");
                goto fail;
            }
            memcpy(e->text, old_entry->text, old_entry->text_len);
            e->text[old_entry->text_len] = '\0';
            e->text_len = old_entry->text_len;
            count++;
            continue;
        }
        if (old != NULL) {
            VObject *oo = find_object_by_sha((VCatalog *)old, o->sha);
            if (oo != NULL) {
                uint8_t *data = NULL;
                size_t len = 0;
                char rerr[256] = {0};
                int rrc = read_object_loaded(old, oo, &data, &len, rerr, sizeof(rerr));
                if (rrc == HOLO_VOLUME_EOFFLINE) {
                    /* cannot rescan: leave this text object uncovered */
                    free(e->names);
                    e->names = NULL;
                    e->name_count = 0;
                    memset(e, 0, sizeof(*e));
                    missing++;
                    continue;
                }
                if (rrc != HOLO_VOLUME_OK) {
                    set_error(error, error_len, "index rebuild: %s", rerr);
                    goto fail;
                }
                e->text = (char *)data;
                e->text_len = len;
                count++;
                continue;
            }
        }
        missing++;
    }
    /* serialise index */
    SB sb;
    sb_init(&sb);
    sb_puts(&sb, "{\"version\":1,\"kind\":\"holo.text-index\",\"set_id\":");
    sb_jstr(&sb, newcat->set_id, strlen(newcat->set_id));
    sb_printf(&sb, ",\"generation\":%d,\"entries\":[", newcat->generation);
    for (size_t i = 0; i < count; i++) {
        if (i > 0) {
            sb_ch(&sb, ',');
        }
        sb_printf(&sb, "{\"sha\":\"%s\",\"names\":[", entries[i].sha);
        for (size_t n = 0; n < entries[i].name_count; n++) {
            if (n > 0) {
                sb_ch(&sb, ',');
            }
            sb_jstr(&sb, entries[i].names[n], strlen(entries[i].names[n]));
        }
        sb_puts(&sb, "],\"text\":");
        sb_jstr(&sb, entries[i].text == NULL ? "" : entries[i].text, entries[i].text_len);
        sb_ch(&sb, '}');
    }
    sb_printf(&sb, "],\"covers\":[");
    for (size_t i = 0; i < count; i++) {
        if (i > 0) {
            sb_ch(&sb, ',');
        }
        sb_printf(&sb, "\"%s\"", entries[i].sha);
    }
    sb_printf(&sb, "],\"complete\":%s}", missing == 0 ? "true" : "false");
    if (!sb.ok) {
        sb_free(&sb);
        set_error(error, error_len, "out of memory");
        goto fail;
    }
    char rel[128];
    snprintf(rel, sizeof(rel), "index/text-index.g%04d.json", newcat->generation);
    char path[1400];
    snprintf(path, sizeof(path), "%s/%s", set_dir, rel);
    if (vwrite(path, (const uint8_t *)sb.p, sb.len, error, error_len) != 0) {
        sb_free(&sb);
        goto fail;
    }
    sb_free(&sb);
    char sha[65];
    if (file_sha(path, sha, NULL, error, error_len) != 0) {
        holo_remove(path);
        goto fail;
    }
    /* replace newcat's index with the fresh snapshot */
    for (size_t i = 0; i < newcat->idx_count; i++) {
        free_index_entry(&newcat->idx[i]);
    }
    free(newcat->idx);
    newcat->idx = entries;
    newcat->idx_count = count;
    newcat->has_index = 1;
    newcat->index_complete = missing == 0;
    newcat->index_state = 1;
    snprintf(newcat->index_path, sizeof(newcat->index_path), "%s", rel);
    memcpy(newcat->index_sha, sha, 65);
    return HOLO_VOLUME_OK;
fail:
    for (size_t i = 0; i < count; i++) {
        free_index_entry(&entries[i]);
    }
    free(entries);
    return HOLO_VOLUME_EIO;
}

/* Builds the next catalog model after writing `plan`'s volumes.
 * `old` is NULL for create. `vols` are the freshly written volume models. */
static int build_next_catalog(const VCatalog *old, const Plan *plan, VVolume *vols,
                              const HoloVolumeInput *inputs, size_t input_count,
                              const HoloVolumePlanOptions *options, VCatalog **out,
                              char *error, size_t error_len) {
    VCatalog *nc = (VCatalog *)calloc(1, sizeof(VCatalog));
    if (nc == NULL) {
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    snprintf(nc->set_dir, sizeof(nc->set_dir), "%s",
             old != NULL ? old->set_dir : "");
    if (old != NULL) {
        snprintf(nc->set_id, sizeof(nc->set_id), "%s", old->set_id);
        nc->generation = old->generation + 1;
    } else {
        snprintf(nc->set_id, sizeof(nc->set_id), "%s",
                 options != NULL && options->set_id != NULL ? options->set_id : "set");
        nc->generation = 1;
    }
    nc->codec = plan->codec;
    nc->next_volume = plan->next_volume;
    /* active volumes: old (append) + new */
    size_t old_vols = old != NULL ? old->vol_count : 0;
    nc->vol_count = old_vols + plan->vol_count;
    nc->vols = (VVolume *)calloc(nc->vol_count == 0 ? 1 : nc->vol_count, sizeof(VVolume));
    if (nc->vols == NULL) {
        set_error(error, error_len, "out of memory");
        vc_free(nc);
        return HOLO_VOLUME_EIO;
    }
    for (size_t i = 0; i < old_vols; i++) {
        if (clone_volume(&old->vols[i], &nc->vols[i]) != 0) {
            set_error(error, error_len, "out of memory");
            vc_free(nc);
            return HOLO_VOLUME_EIO;
        }
    }
    for (size_t i = 0; i < plan->vol_count; i++) {
        nc->vols[old_vols + i] = vols[i];
        memset(&vols[i], 0, sizeof(VVolume));
    }
    /* retired volumes: old retired + old active (for repack only, handled by caller) */
    if (old != NULL) {
        nc->retired_count = old->retired_count;
        if (old->retired_count > 0) {
            nc->retired = (VVolume *)calloc(old->retired_count, sizeof(VVolume));
            if (nc->retired == NULL) {
                set_error(error, error_len, "out of memory");
                vc_free(nc);
                return HOLO_VOLUME_EIO;
            }
            for (size_t i = 0; i < old->retired_count; i++) {
                if (clone_volume(&old->retired[i], &nc->retired[i]) != 0) {
                    set_error(error, error_len, "out of memory");
                    vc_free(nc);
                    return HOLO_VOLUME_EIO;
                }
            }
        }
    }
    /* objects */
    size_t old_objs = old != NULL ? old->obj_count : 0;
    nc->obj_count = old_objs + plan->obj_count;
    nc->objs = (VObject *)calloc(nc->obj_count == 0 ? 1 : nc->obj_count, sizeof(VObject));
    if (nc->objs == NULL) {
        set_error(error, error_len, "out of memory");
        vc_free(nc);
        return HOLO_VOLUME_EIO;
    }
    for (size_t i = 0; i < old_objs; i++) {
        if (clone_object(&old->objs[i], &nc->objs[i]) != 0) {
            set_error(error, error_len, "out of memory");
            vc_free(nc);
            return HOLO_VOLUME_EIO;
        }
    }
    for (size_t i = 0; i < plan->obj_count; i++) {
        const PlanObj *po = &plan->objs[i];
        VObject *no = &nc->objs[old_objs + i];
        memset(no, 0, sizeof(*no));
        memcpy(no->sha, po->sha, 65);
        no->bytes = (unsigned long long)po->bytes;
        snprintf(no->kind, sizeof(no->kind), "%s", po->kind);
        snprintf(no->purpose, sizeof(no->purpose), "%s", po->purpose);
        no->names = (char **)calloc(po->name_count == 0 ? 1 : po->name_count, sizeof(char *));
        no->deps = (char **)calloc(po->dep_count == 0 ? 1 : po->dep_count, sizeof(char *));
        no->segs = (VSeg *)calloc(po->seg_count == 0 ? 1 : po->seg_count, sizeof(VSeg));
        if (no->names == NULL || no->deps == NULL || no->segs == NULL) {
            set_error(error, error_len, "out of memory");
            vc_free(nc);
            return HOLO_VOLUME_EIO;
        }
        no->name_count = po->name_count;
        for (size_t n = 0; n < po->name_count; n++) {
            no->names[n] = dup_str(po->names[n]);
        }
        no->dep_count = po->dep_count;
        for (size_t d = 0; d < po->dep_count; d++) {
            no->deps[d] = dup_str(po->deps[d]);
        }
        no->seg_count = po->seg_count;
        for (size_t s = 0; s < po->seg_count; s++) {
            snprintf(no->segs[s].volume, sizeof(no->segs[s].volume), "%s",
                     plan->vols[po->segs[s].vol_index].id);
            no->segs[s].chunk = po->segs[s].chunk_index;
            no->segs[s].offset = po->segs[s].offset;
            no->segs[s].length = po->segs[s].length;
            memcpy(no->segs[s].sha, po->segs[s].sha, 65);
        }
    }
    /* merge names/deps of inputs that already existed in the old catalog */
    for (size_t i = 0; old != NULL && i < input_count; i++) {
        const HoloVolumeInput *in = &inputs[i];
        char sha[65];
        sha_hex(in->data == NULL ? (const uint8_t *)"" : in->data, in->len, sha);
        VObject *o = find_object_by_sha(nc, sha);
        if (o == NULL) {
            continue;
        }
        const char *single[1];
        const char *const *names = in->names;
        size_t name_count = in->name_count;
        if (names == NULL || name_count == 0) {
            single[0] = in->name;
            names = single;
            name_count = 1;
        }
        for (size_t n = 0; n < name_count; n++) {
            if (names[n] != NULL && object_add_name(o, names[n]) != 0) {
                set_error(error, error_len, "out of memory");
                vc_free(nc);
                return HOLO_VOLUME_EIO;
            }
        }
        for (size_t d = 0; d < in->dep_count; d++) {
            if (object_add_dep(o, in->deps[d]) != 0) {
                set_error(error, error_len, "out of memory");
                vc_free(nc);
                return HOLO_VOLUME_EIO;
            }
        }
    }
    *out = nc;
    return HOLO_VOLUME_OK;
}

static unsigned long long plan_estimate_bytes(const Plan *plan) {
    return plan->total_plain + (unsigned long long)plan->vol_count * 1024ULL +
           (unsigned long long)plan->total_chunks * 1024ULL + 4096ULL;
}

static int commit_impl(const char *set_dir, const HoloVolumeInput *inputs,
                       size_t input_count, const HoloVolumePlanOptions *options,
                       int append, HoloVolumeCommitResult *result, char *error,
                       size_t error_len) {
    if (set_dir == NULL || set_dir[0] == '\0' || (inputs == NULL && input_count != 0)) {
        set_error(error, error_len, "invalid volume commit arguments");
        return HOLO_VOLUME_EINVAL;
    }
    HoloVolumePlanOptions opts;
    memset(&opts, 0, sizeof(opts));
    if (options != NULL) {
        opts = *options;
    }
    VCatalog *old = NULL;
    int rc = HOLO_VOLUME_OK;
    char cpath[1400];
    snprintf(cpath, sizeof(cpath), "%s/%s", set_dir, VOL_SET_FILE);
    int dir_existed = holo_path_state(set_dir) == 1;
    if (!append) {
        if (file_exists(cpath)) {
            set_error(error, error_len, "volume set already exists: %s", set_dir);
            return HOLO_VOLUME_EEXISTS;
        }
    } else {
        rc = vc_load(set_dir, &old, error, error_len);
        if (rc != HOLO_VOLUME_OK) {
            return rc;
        }
        if (old->state == VS_UNTRUSTED) {
            set_error(error, error_len, "volume set metadata is untrusted: %s",
                      old->detail);
            vc_free(old);
            return HOLO_VOLUME_EUNTRUSTED;
        }
        if (old->state == VS_CORRUPT) {
            set_error(error, error_len, "volume set is corrupt: %s", old->detail);
            vc_free(old);
            return HOLO_VOLUME_ECORRUPT;
        }
    }
    int created_dir = 0;
    if (!append) {
        if (!dir_existed) {
            if (ensure_dir(set_dir) != 0) {
                set_error(error, error_len, "cannot create %s", set_dir);
                return HOLO_VOLUME_EIO;
            }
            created_dir = 1;
        }
        char sub[1400];
        snprintf(sub, sizeof(sub), "%s/volumes", set_dir);
        if (ensure_dir(sub) != 0) {
            if (created_dir) {
                holo_remove_tree_all(set_dir);
            }
            set_error(error, error_len, "cannot create %s/volumes", set_dir);
            return HOLO_VOLUME_EIO;
        }
        snprintf(sub, sizeof(sub), "%s/index", set_dir);
        if (ensure_dir(sub) != 0) {
            if (created_dir) {
                holo_remove_tree_all(set_dir);
            }
            set_error(error, error_len, "cannot create %s/index", set_dir);
            return HOLO_VOLUME_EIO;
        }
    }
    rc = lock_acquire(set_dir, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        if (created_dir) {
            holo_remove_tree_all(set_dir);
        }
        vc_free(old);
        return rc;
    }
    if (append) {
        /* re-read the trusted catalog under the write lock */
        vc_free(old);
        old = NULL;
        rc = vc_load(set_dir, &old, error, error_len);
        if (rc != HOLO_VOLUME_OK) {
            lock_release(set_dir);
            return rc;
        }
        if (old->state == VS_UNTRUSTED) {
            set_error(error, error_len, "volume set metadata is untrusted: %s",
                      old->detail);
            lock_release(set_dir);
            vc_free(old);
            return HOLO_VOLUME_EUNTRUSTED;
        }
        if (old->state == VS_CORRUPT) {
            set_error(error, error_len, "volume set is corrupt: %s", old->detail);
            lock_release(set_dir);
            vc_free(old);
            return HOLO_VOLUME_ECORRUPT;
        }
    }
    kill_at(&opts, "lock");
    if (opts.next_volume <= 0) {
        opts.next_volume = next_volume_number(old);
    }
    while (vol_id_in_use(set_dir, (unsigned long)opts.next_volume)) {
        opts.next_volume++;
    }
    Plan *plan = NULL;
    rc = plan_build(inputs, input_count, &opts, append ? old : NULL, &plan, error,
                    error_len);
    if (rc != HOLO_VOLUME_OK) {
        lock_release(set_dir);
        vc_free(old);
        return rc;
    }
    if (opts.space_budget > 0 && plan_estimate_bytes(plan) > opts.space_budget) {
        set_error(error, error_len,
                  "space budget %lu bytes is below the estimated %llu bytes needed",
                  (unsigned long)opts.space_budget, plan_estimate_bytes(plan));
        plan_free(plan);
        lock_release(set_dir);
        vc_free(old);
        return HOLO_VOLUME_ENOSPACE;
    }
    VVolume *vols = NULL;
    char index_rel[256] = {0};
    int committed = 0;
    rc = write_plan_volumes(set_dir, plan, &opts, &vols, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        goto done;
    }
    VCatalog *nc = NULL;
    rc = build_next_catalog(old, plan, vols, inputs, input_count, &opts, &nc, error,
                            error_len);
    if (rc != HOLO_VOLUME_OK) {
        goto done;
    }
    snprintf(nc->set_dir, sizeof(nc->set_dir), "%s", set_dir);
    rc = write_index_snapshot(set_dir, append ? old : NULL, plan, nc, error,
                              error_len);
    if (rc != HOLO_VOLUME_OK) {
        vc_free(nc);
        goto done;
    }
    snprintf(index_rel, sizeof(index_rel), "%s", nc->index_path);
    SB catjson;
    sb_init(&catjson);
    vc_serialize(nc, &catjson);
    if (!catjson.ok) {
        sb_free(&catjson);
        vc_free(nc);
        set_error(error, error_len, "out of memory");
        rc = HOLO_VOLUME_EIO;
        goto done;
    }
    char tmp[1400];
    snprintf(tmp, sizeof(tmp), "%s/%s.tmp", set_dir, VOL_SET_FILE);
    if (vwrite(tmp, (const uint8_t *)catjson.p, catjson.len, error, error_len) != 0) {
        sb_free(&catjson);
        vc_free(nc);
        rc = HOLO_VOLUME_EIO;
        goto done;
    }
    char cat_sha[65];
    sha_hex((const uint8_t *)catjson.p, catjson.len, cat_sha);
    kill_at(&opts, "before-swap");
    if (replace_file(tmp, cpath, error, error_len) != 0) {
        sb_free(&catjson);
        vc_free(nc);
        rc = HOLO_VOLUME_EIO;
        goto done;
    }
    committed = 1;
    if (kill_at(&opts, "after-swap")) {
        /* kill_at already exited */
    }
    if (result != NULL) {
        memset(result, 0, sizeof(*result));
        result->generation = nc->generation;
        result->new_volumes = (unsigned int)plan->vol_count;
        result->volumes = (unsigned int)nc->vol_count;
        result->objects = (unsigned int)nc->obj_count;
        result->bytes = plan->total_plain;
        memcpy(result->catalog_sha256, cat_sha, 65);
    }
    sb_free(&catjson);
    vc_free(nc);
    rc = HOLO_VOLUME_OK;
done:
    if (!committed) {
        txn_cleanup(set_dir, plan, index_rel[0] != '\0' ? index_rel : NULL,
                    created_dir);
    }
    lock_release(set_dir);
    plan_free(plan);
    vc_free(old);
    return rc;
}

int holo_volume_create(const char *set_dir, const HoloVolumeInput *inputs,
                       size_t input_count, const HoloVolumePlanOptions *options,
                       HoloVolumeCommitResult *result, char *error,
                       size_t error_len) {
    return commit_impl(set_dir, inputs, input_count, options, 0, result, error,
                       error_len);
}

int holo_volume_append(const char *set_dir, const HoloVolumeInput *inputs,
                       size_t input_count, const HoloVolumePlanOptions *options,
                       HoloVolumeCommitResult *result, char *error,
                       size_t error_len) {
    return commit_impl(set_dir, inputs, input_count, options, 1, result, error,
                       error_len);
}

/* ========================================================================= */
/* C. logical reader (used by the core read_at/file_size adapter)            */
/* ========================================================================= */

typedef struct ReaderCacheEntry {
    char volume[64];
    int chunk;
    uint8_t *data;
    size_t len;
    unsigned long long stamp;
    int valid;
} ReaderCacheEntry;

struct HoloVolumeReader {
    VCatalog *cat;
    ReaderCacheEntry *cache;
    size_t cache_cap;
    size_t cache_count;
    size_t budget;
    size_t max_blocks;
    unsigned long long clock;
    HoloVolumeReaderStats stats;
};

static void reader_evict_one(HoloVolumeReader *rd) {
    size_t victim = (size_t)-1;
    unsigned long long oldest = (unsigned long long)-1;
    for (size_t i = 0; i < rd->cache_cap; i++) {
        if (rd->cache[i].valid && rd->cache[i].stamp < oldest) {
            oldest = rd->cache[i].stamp;
            victim = i;
        }
    }
    if (victim == (size_t)-1) {
        return;
    }
    rd->stats.resident_bytes -= rd->cache[victim].len;
    free(rd->cache[victim].data);
    memset(&rd->cache[victim], 0, sizeof(rd->cache[victim]));
    rd->cache_count--;
}

static void reader_cache_clear(HoloVolumeReader *rd) {
    for (size_t i = 0; i < rd->cache_cap; i++) {
        if (rd->cache[i].valid) {
            free(rd->cache[i].data);
        }
    }
    free(rd->cache);
    rd->cache = NULL;
    rd->cache_cap = rd->cache_count = 0;
    rd->stats.resident_bytes = 0;
    rd->stats.cached_blocks = 0;
}

int holo_volume_reader_open(const char *set_dir, HoloVolumeReader **out,
                            char *error, size_t error_len) {
    if (out == NULL) {
        set_error(error, error_len, "invalid reader out-param");
        return HOLO_VOLUME_EINVAL;
    }
    *out = NULL;
    VCatalog *cat = NULL;
    int rc = vc_load(set_dir, &cat, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        return rc;
    }
    if (cat->state == VS_UNTRUSTED) {
        set_error(error, error_len, "volume set metadata is untrusted: %s", cat->detail);
        vc_free(cat);
        return HOLO_VOLUME_EUNTRUSTED;
    }
    if (cat->state == VS_CORRUPT) {
        set_error(error, error_len, "volume set is corrupt: %s", cat->detail);
        vc_free(cat);
        return HOLO_VOLUME_ECORRUPT;
    }
    HoloVolumeReader *rd = (HoloVolumeReader *)calloc(1, sizeof(HoloVolumeReader));
    if (rd == NULL) {
        vc_free(cat);
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    rd->cat = cat;
    rd->budget = 2ULL * 1024ULL * 1024ULL;
    rd->max_blocks = 4;
    rd->cache_cap = rd->max_blocks;
    rd->cache = (ReaderCacheEntry *)calloc(rd->cache_cap, sizeof(ReaderCacheEntry));
    if (rd->cache == NULL) {
        vc_free(cat);
        free(rd);
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    *out = rd;
    return HOLO_VOLUME_OK;
}

void holo_volume_reader_close(HoloVolumeReader *reader) {
    if (reader == NULL) {
        return;
    }
    reader_cache_clear(reader);
    vc_free(reader->cat);
    free(reader);
}

int holo_volume_reader_set_budget(HoloVolumeReader *reader, size_t budget_bytes,
                                  size_t max_blocks) {
    if (reader == NULL || budget_bytes == 0) {
        return HOLO_VOLUME_EINVAL;
    }
    reader->budget = budget_bytes;
    if (max_blocks == 0) {
        max_blocks = 1;
    }
    if (max_blocks > 64) {
        max_blocks = 64;
    }
    if (max_blocks != reader->cache_cap) {
        reader_cache_clear(reader);
        reader->cache_cap = max_blocks;
        reader->cache = (ReaderCacheEntry *)calloc(max_blocks, sizeof(ReaderCacheEntry));
        if (reader->cache == NULL) {
            reader->cache_cap = 0;
            return HOLO_VOLUME_EIO;
        }
    }
    reader->max_blocks = max_blocks;
    while (reader->stats.resident_bytes > reader->budget && reader->cache_count > 0) {
        reader_evict_one(reader);
    }
    return HOLO_VOLUME_OK;
}

int holo_volume_reader_stats(const HoloVolumeReader *reader,
                             HoloVolumeReaderStats *stats) {
    if (reader == NULL || stats == NULL) {
        return HOLO_VOLUME_EINVAL;
    }
    *stats = reader->stats;
    stats->budget_bytes = reader->budget;
    stats->max_blocks = reader->max_blocks;
    stats->cached_blocks = reader->cache_count;
    return HOLO_VOLUME_OK;
}

static int reader_locate_volume(const HoloVolumeReader *rd, const char *id,
                                const VVolume **vol) {
    for (size_t i = 0; i < rd->cat->vol_count; i++) {
        if (strcmp(rd->cat->vols[i].id, id) == 0) {
            *vol = &rd->cat->vols[i];
            return 0;
        }
    }
    return -1;
}

/* Loads a decoded chunk into the bounded cache, verifying every catalog
 * segment that lives in it. *owned is 1 when the returned buffer is transient
 * (larger than the budget) and must be freed by the caller. */
static int reader_get_chunk(HoloVolumeReader *rd, const VVolume *v, int chunk,
                            const uint8_t **data, size_t *len, int *owned,
                            char *error, size_t error_len) {
    *owned = 0;
    for (size_t i = 0; i < rd->cache_cap; i++) {
        if (rd->cache[i].valid && rd->cache[i].chunk == chunk &&
            strcmp(rd->cache[i].volume, v->id) == 0) {
            rd->cache[i].stamp = ++rd->clock;
            rd->stats.cache_hits++;
            *data = rd->cache[i].data;
            *len = rd->cache[i].len;
            return HOLO_VOLUME_OK;
        }
    }
    if ((size_t)chunk >= v->part_count) {
        set_error(error, error_len, "chunk %d is out of range in volume %s", chunk,
                  v->id);
        return HOLO_VOLUME_ECORRUPT;
    }
    char ppath[1400];
    if (!vjoin(ppath, sizeof(ppath), rd->cat->set_dir, v->parts[chunk].path)) {
        set_error(error, error_len, "part path is too long");
        return HOLO_VOLUME_EIO;
    }
    unsigned long long logical = v->parts[chunk].plain_bytes;
    if (logical > (unsigned long long)SIZE_MAX) {
        set_error(error, error_len, "chunk is too large for this host");
        return HOLO_VOLUME_EOVERSIZE;
    }
    uint8_t *payload = NULL;
    size_t plen = 0;
    char rerr[256] = {0};
    if (holo_chunk_read_at(ppath, 0, (size_t)logical, &payload, &plen, rerr,
                           sizeof(rerr)) != 0) {
        set_error(error, error_len, "volume %s chunk %d: %s", v->id, chunk, rerr);
        return HOLO_VOLUME_ECORRUPT;
    }
    rd->stats.decompressed_blocks++;
    /* verify every segment the catalog places in this chunk */
    for (size_t oi = 0; oi < rd->cat->obj_count; oi++) {
        VObject *o = &rd->cat->objs[oi];
        for (size_t sj = 0; sj < o->seg_count; sj++) {
            const VSeg *seg = &o->segs[sj];
            if (strcmp(seg->volume, v->id) != 0 || seg->chunk != chunk) {
                continue;
            }
            if (seg->offset + seg->length > (unsigned long long)plen) {
                free(payload);
                set_error(error, error_len,
                          "catalog segment of object %s exceeds volume %s chunk %d",
                          o->sha, v->id, chunk);
                return HOLO_VOLUME_ECORRUPT;
            }
            char digest[65];
            sha_hex(payload + seg->offset, (size_t)seg->length, digest);
            if (strcmp(digest, seg->sha) != 0) {
                free(payload);
                set_error(error, error_len,
                          "volume %s chunk %d: plaintext hash of object %s does not match",
                          v->id, chunk, o->sha);
                return HOLO_VOLUME_ECORRUPT;
            }
        }
    }
    if (rd->max_blocks == 0 || plen > rd->budget) {
        size_t working = rd->stats.resident_bytes + plen;
        if (working > rd->stats.peak_working_bytes) {
            rd->stats.peak_working_bytes = working;
        }
        *data = payload;
        *len = plen;
        *owned = 1;
        return HOLO_VOLUME_OK;
    }
    while (rd->cache_count >= rd->max_blocks ||
           rd->stats.resident_bytes + plen > rd->budget) {
        size_t before = rd->cache_count;
        reader_evict_one(rd);
        if (rd->cache_count == before) {
            break;
        }
    }
    if (rd->cache_count >= rd->max_blocks ||
        rd->stats.resident_bytes + plen > rd->budget) {
        /* cannot fit alongside the existing blocks: serve it transiently */
        size_t working = rd->stats.resident_bytes + plen;
        if (working > rd->stats.peak_working_bytes) {
            rd->stats.peak_working_bytes = working;
        }
        *data = payload;
        *len = plen;
        *owned = 1;
        return HOLO_VOLUME_OK;
    }
    size_t slot = (size_t)-1;
    for (size_t i = 0; i < rd->cache_cap; i++) {
        if (!rd->cache[i].valid) {
            slot = i;
            break;
        }
    }
    if (slot == (size_t)-1) {
        *data = payload;
        *len = plen;
        *owned = 1;
        return HOLO_VOLUME_OK;
    }
    ReaderCacheEntry *ce = &rd->cache[slot];
    memset(ce, 0, sizeof(*ce));
    snprintf(ce->volume, sizeof(ce->volume), "%s", v->id);
    ce->chunk = chunk;
    ce->data = payload;
    ce->len = plen;
    ce->stamp = ++rd->clock;
    ce->valid = 1;
    rd->cache_count++;
    rd->stats.resident_bytes += plen;
    if (rd->stats.resident_bytes > rd->stats.peak_resident_bytes) {
        rd->stats.peak_resident_bytes = rd->stats.resident_bytes;
    }
    if (rd->stats.resident_bytes > rd->stats.peak_working_bytes) {
        rd->stats.peak_working_bytes = rd->stats.resident_bytes;
    }
    *data = payload;
    *len = plen;
    return HOLO_VOLUME_OK;
}

static VObject *reader_find_object(HoloVolumeReader *rd, const char *name) {
    if (name == NULL) {
        return NULL;
    }
    if (is_hex64(name)) {
        VObject *o = find_object_by_sha(rd->cat, name);
        if (o != NULL) {
            return o;
        }
    }
    return find_object_by_name(rd->cat, name);
}

int holo_volume_reader_file_size(HoloVolumeReader *reader, const char *name,
                                 uint64_t *size, char *error, size_t error_len) {
    if (reader == NULL || name == NULL || size == NULL) {
        set_error(error, error_len, "invalid file_size arguments");
        return HOLO_VOLUME_EINVAL;
    }
    if (!safe_rel_name(name)) {
        set_error(error, error_len, "invalid logical path");
        return HOLO_VOLUME_EINVAL;
    }
    VObject *o = reader_find_object(reader, name);
    if (o == NULL) {
        set_error(error, error_len, "no logical object %s", name);
        return HOLO_VOLUME_ENOTFOUND;
    }
    *size = (uint64_t)o->bytes;
    return HOLO_VOLUME_OK;
}

int holo_volume_reader_read_at(HoloVolumeReader *reader, const char *name,
                               uint64_t offset, size_t len, uint8_t **data,
                               size_t *out_len, char *error, size_t error_len) {
    if (reader == NULL || name == NULL || data == NULL || out_len == NULL) {
        set_error(error, error_len, "invalid read_at arguments");
        return HOLO_VOLUME_EINVAL;
    }
    if (!safe_rel_name(name)) {
        set_error(error, error_len, "invalid logical path");
        return HOLO_VOLUME_EINVAL;
    }
    VObject *o = reader_find_object(reader, name);
    if (o == NULL) {
        set_error(error, error_len, "no logical object %s", name);
        return HOLO_VOLUME_ENOTFOUND;
    }
    if (offset > (uint64_t)o->bytes || (uint64_t)len > (uint64_t)o->bytes - offset) {
        set_error(error, error_len, "range [%llu,+%lu) is outside %s (%llu bytes)",
                  (unsigned long long)offset, (unsigned long)len, name, o->bytes);
        return HOLO_VOLUME_EINVAL;
    }
    uint8_t *out = (uint8_t *)malloc(len == 0 ? 1 : len);
    if (out == NULL) {
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    unsigned long long want_start = offset;
    unsigned long long want_end = offset + (unsigned long long)len;
    unsigned long long seg_start = 0;
    size_t copied = 0;
    for (size_t i = 0; i < o->seg_count && copied < len; i++) {
        const VSeg *seg = &o->segs[i];
        unsigned long long seg_end = seg_start + seg->length;
        if (seg_end > want_start && seg_start < want_end) {
            const VVolume *v = NULL;
            if (reader_locate_volume(reader, seg->volume, &v) != 0) {
                free(out);
                set_error(error, error_len, "object %s names unknown volume %s", name,
                          seg->volume);
                return HOLO_VOLUME_EUNTRUSTED;
            }
            if (v->state == VVS_OFFLINE) {
                free(out);
                set_error(error, error_len,
                          "object %s needs offline volume %s", name, v->id);
                return HOLO_VOLUME_EOFFLINE;
            }
            if (v->state == VVS_CORRUPT) {
                free(out);
                set_error(error, error_len, "object %s: volume %s is corrupt", name,
                          v->id);
                return HOLO_VOLUME_ECORRUPT;
            }
            if (v->state == VVS_UNTRUSTED) {
                free(out);
                set_error(error, error_len, "object %s: volume %s is untrusted", name,
                          v->id);
                return HOLO_VOLUME_EUNTRUSTED;
            }
            const uint8_t *chunk = NULL;
            size_t chunk_len = 0;
            int owned = 0;
            int crc = reader_get_chunk(reader, v, seg->chunk, &chunk, &chunk_len,
                                       &owned, error, error_len);
            if (crc != HOLO_VOLUME_OK) {
                free(out);
                return crc;
            }
            unsigned long long from = want_start > seg_start ? want_start : seg_start;
            unsigned long long to = want_end < seg_end ? want_end : seg_end;
            size_t n = (size_t)(to - from);
            if (seg->offset + (from - seg_start) + n > (unsigned long long)chunk_len) {
                if (owned) {
                    free((void *)chunk);
                }
                free(out);
                set_error(error, error_len, "segment range exceeds its chunk");
                return HOLO_VOLUME_ECORRUPT;
            }
            memcpy(out + (size_t)(from - want_start),
                   chunk + seg->offset + (from - seg_start), n);
            copied += n;
            reader->stats.segments_touched++;
            if (owned) {
                free((void *)chunk);
            }
        }
        seg_start = seg_end;
    }
    if (copied != len) {
        free(out);
        set_error(error, error_len, "logical read did not cover the requested range");
        return HOLO_VOLUME_ECORRUPT;
    }
    reader->stats.bytes_copied += len;
    *data = out;
    *out_len = len;
    return HOLO_VOLUME_OK;
}

/* ========================================================================= */
/* D. explicit repack and reclaim (B07)                                     */
/* ========================================================================= */

int holo_volume_repack(const char *set_dir, const HoloVolumePlanOptions *options,
                       HoloVolumeCommitResult *result, char *error,
                       size_t error_len) {
    if (set_dir == NULL || set_dir[0] == '\0') {
        set_error(error, error_len, "invalid volume set directory");
        return HOLO_VOLUME_EINVAL;
    }
    HoloVolumePlanOptions opts;
    memset(&opts, 0, sizeof(opts));
    if (options != NULL) {
        opts = *options;
    }
    VCatalog *old = NULL;
    int rc = vc_load(set_dir, &old, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        return rc;
    }
    if (old->state == VS_UNTRUSTED) {
        set_error(error, error_len, "volume set metadata is untrusted: %s", old->detail);
        vc_free(old);
        return HOLO_VOLUME_EUNTRUSTED;
    }
    if (old->state == VS_CORRUPT) {
        set_error(error, error_len, "volume set is corrupt: %s", old->detail);
        vc_free(old);
        return HOLO_VOLUME_ECORRUPT;
    }
    if (old->state == VS_OFFLINE) {
        set_error(error, error_len,
                  "volume set is missing a volume (%s); refusing to repack and keeping the old catalog",
                  old->detail[0] != '\0' ? old->detail : "offline volume");
        vc_free(old);
        return HOLO_VOLUME_EOFFLINE;
    }
    rc = lock_acquire(set_dir, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        vc_free(old);
        return rc;
    }
    vc_free(old);
    old = NULL;
    rc = vc_load(set_dir, &old, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        lock_release(set_dir);
        return rc;
    }
    if (old->state == VS_UNTRUSTED || old->state == VS_CORRUPT ||
        old->state == VS_OFFLINE) {
        rc = old->state == VS_UNTRUSTED ? HOLO_VOLUME_EUNTRUSTED
             : old->state == VS_CORRUPT ? HOLO_VOLUME_ECORRUPT
                                        : HOLO_VOLUME_EOFFLINE;
        set_error(error, error_len, "volume set changed under the lock: %s",
                  old->detail[0] != '\0' ? old->detail : state_name(old->state));
        lock_release(set_dir);
        vc_free(old);
        return rc;
    }
    kill_at(&opts, "lock");

    /* read every active object's logical bytes (this verifies all segments) */
    size_t n = old->obj_count;
    HoloVolumeInput *inputs = (HoloVolumeInput *)calloc(n == 0 ? 1 : n,
                                                        sizeof(HoloVolumeInput));
    uint8_t **datas = (uint8_t **)calloc(n == 0 ? 1 : n, sizeof(uint8_t *));
    if (inputs == NULL || datas == NULL) {
        free(inputs);
        free(datas);
        lock_release(set_dir);
        vc_free(old);
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    rc = HOLO_VOLUME_OK;
    for (size_t i = 0; i < n; i++) {
        VObject *o = &old->objs[i];
        size_t len = 0;
        rc = read_object_loaded(old, o, &datas[i], &len, error, error_len);
        if (rc != HOLO_VOLUME_OK) {
            break;
        }
        inputs[i].name = o->name_count > 0 ? o->names[0] : o->sha;
        inputs[i].names = (const char *const *)o->names;
        inputs[i].name_count = o->name_count;
        inputs[i].purpose = o->purpose;
        inputs[i].kind = o->kind;
        inputs[i].group = o->purpose;
        inputs[i].data = datas[i];
        inputs[i].len = len;
        inputs[i].deps = (const char *const *)o->deps;
        inputs[i].dep_count = o->dep_count;
    }
    if (rc != HOLO_VOLUME_OK) {
        for (size_t i = 0; i < n; i++) {
            free(datas[i]);
        }
        free(datas);
        free(inputs);
        lock_release(set_dir);
        vc_free(old);
        return rc;
    }
    if (opts.next_volume <= 0) {
        opts.next_volume = next_volume_number(old);
    }
    while (vol_id_in_use(set_dir, (unsigned long)opts.next_volume)) {
        opts.next_volume++;
    }
    Plan *plan = NULL;
    rc = plan_build(inputs, n, &opts, NULL, &plan, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        for (size_t i = 0; i < n; i++) {
            free(datas[i]);
        }
        free(datas);
        free(inputs);
        lock_release(set_dir);
        vc_free(old);
        return rc;
    }
    if (opts.space_budget > 0 && plan_estimate_bytes(plan) > opts.space_budget) {
        set_error(error, error_len,
                  "space budget %lu bytes is below the estimated %llu bytes needed; old catalog kept",
                  (unsigned long)opts.space_budget, plan_estimate_bytes(plan));
        plan_free(plan);
        lock_release(set_dir);
        vc_free(old);
        return HOLO_VOLUME_ENOSPACE;
    }
    VVolume *vols = NULL;
    char index_rel[256] = {0};
    int committed = 0;
    VCatalog *nc = NULL;
    SB catjson;
    catjson.p = NULL;
    memset(&catjson, 0, sizeof(catjson));
    rc = write_plan_volumes(set_dir, plan, &opts, &vols, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        goto done;
    }
    /* Build the new catalog: active = new volumes, retired = old active + old retired */
    nc = (VCatalog *)calloc(1, sizeof(VCatalog));
    if (nc == NULL) {
        set_error(error, error_len, "out of memory");
        rc = HOLO_VOLUME_EIO;
        goto done;
    }
    snprintf(nc->set_dir, sizeof(nc->set_dir), "%s", set_dir);
    snprintf(nc->set_id, sizeof(nc->set_id), "%s", old->set_id);
    nc->generation = old->generation + 1;
    nc->codec = plan->codec;
    nc->next_volume = plan->next_volume;
    nc->vol_count = plan->vol_count;
    nc->vols = (VVolume *)calloc(plan->vol_count == 0 ? 1 : plan->vol_count,
                                 sizeof(VVolume));
    if (nc->vols == NULL) {
        set_error(error, error_len, "out of memory");
        rc = HOLO_VOLUME_EIO;
        goto done;
    }
    for (size_t i = 0; i < plan->vol_count; i++) {
        nc->vols[i] = vols[i];
        memset(&vols[i], 0, sizeof(VVolume));
    }
    nc->retired_count = old->retired_count + old->vol_count;
    nc->retired = (VVolume *)calloc(nc->retired_count == 0 ? 1 : nc->retired_count,
                                    sizeof(VVolume));
    if (nc->retired == NULL) {
        set_error(error, error_len, "out of memory");
        rc = HOLO_VOLUME_EIO;
        goto done;
    }
    for (size_t i = 0; i < old->retired_count; i++) {
        if (clone_volume(&old->retired[i], &nc->retired[i]) != 0) {
            set_error(error, error_len, "out of memory");
            rc = HOLO_VOLUME_EIO;
            goto done;
        }
    }
    for (size_t i = 0; i < old->vol_count; i++) {
        if (clone_volume(&old->vols[i], &nc->retired[old->retired_count + i]) != 0) {
            set_error(error, error_len, "out of memory");
            rc = HOLO_VOLUME_EIO;
            goto done;
        }
    }
    nc->obj_count = plan->obj_count;
    nc->objs = (VObject *)calloc(plan->obj_count == 0 ? 1 : plan->obj_count,
                                 sizeof(VObject));
    if (nc->objs == NULL) {
        set_error(error, error_len, "out of memory");
        rc = HOLO_VOLUME_EIO;
        goto done;
    }
    for (size_t i = 0; i < plan->obj_count; i++) {
        const PlanObj *po = &plan->objs[i];
        VObject *no = &nc->objs[i];
        memcpy(no->sha, po->sha, 65);
        no->bytes = (unsigned long long)po->bytes;
        snprintf(no->kind, sizeof(no->kind), "%s", po->kind);
        snprintf(no->purpose, sizeof(no->purpose), "%s", po->purpose);
        no->names = (char **)calloc(po->name_count == 0 ? 1 : po->name_count,
                                    sizeof(char *));
        no->deps = (char **)calloc(po->dep_count == 0 ? 1 : po->dep_count,
                                   sizeof(char *));
        no->segs = (VSeg *)calloc(po->seg_count == 0 ? 1 : po->seg_count,
                                  sizeof(VSeg));
        if (no->names == NULL || no->deps == NULL || no->segs == NULL) {
            set_error(error, error_len, "out of memory");
            rc = HOLO_VOLUME_EIO;
            goto done;
        }
        no->name_count = po->name_count;
        for (size_t k = 0; k < po->name_count; k++) {
            no->names[k] = dup_str(po->names[k]);
        }
        no->dep_count = po->dep_count;
        for (size_t k = 0; k < po->dep_count; k++) {
            no->deps[k] = dup_str(po->deps[k]);
        }
        no->seg_count = po->seg_count;
        for (size_t k = 0; k < po->seg_count; k++) {
            snprintf(no->segs[k].volume, sizeof(no->segs[k].volume), "%s",
                     plan->vols[po->segs[k].vol_index].id);
            no->segs[k].chunk = po->segs[k].chunk_index;
            no->segs[k].offset = po->segs[k].offset;
            no->segs[k].length = po->segs[k].length;
            memcpy(no->segs[k].sha, po->segs[k].sha, 65);
        }
    }
    rc = write_index_snapshot(set_dir, NULL, plan, nc, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        goto done;
    }
    snprintf(index_rel, sizeof(index_rel), "%s", nc->index_path);
    sb_init(&catjson);
    vc_serialize(nc, &catjson);
    if (!catjson.ok) {
        set_error(error, error_len, "out of memory");
        rc = HOLO_VOLUME_EIO;
        goto done;
    }
    {
        char tmp[1400];
        char cpath[1400];
        snprintf(tmp, sizeof(tmp), "%s/%s.tmp", set_dir, VOL_SET_FILE);
        snprintf(cpath, sizeof(cpath), "%s/%s", set_dir, VOL_SET_FILE);
        if (vwrite(tmp, (const uint8_t *)catjson.p, catjson.len, error, error_len) != 0) {
            rc = HOLO_VOLUME_EIO;
            goto done;
        }
        kill_at(&opts, "before-swap");
        if (replace_file(tmp, cpath, error, error_len) != 0) {
            rc = HOLO_VOLUME_EIO;
            goto done;
        }
        committed = 1;
        kill_at(&opts, "after-swap");
    }
    rc = HOLO_VOLUME_OK;
done:
    if (rc == HOLO_VOLUME_OK) {
        committed = 1;
        {
            char mpath[1400];
            snprintf(mpath, sizeof(mpath), "%s/%s", set_dir, VOL_SET_FILE);
            char cat_sha[65];
            if (file_sha(mpath, cat_sha, NULL, error, error_len) == 0 && result != NULL) {
                memset(result, 0, sizeof(*result));
                result->generation = nc->generation;
                result->new_volumes = (unsigned int)plan->vol_count;
                result->volumes = (unsigned int)nc->vol_count;
                result->objects = (unsigned int)nc->obj_count;
                result->bytes = plan->total_plain;
                memcpy(result->catalog_sha256, cat_sha, 65);
            }
        }
    }
    if (!committed) {
        txn_cleanup(set_dir, plan, index_rel[0] != '\0' ? index_rel : NULL, 0);
    }
    if (catjson.p != NULL) {
        sb_free(&catjson);
    }
    vc_free(nc);
    lock_release(set_dir);
    plan_free(plan);
    for (size_t i = 0; i < n; i++) {
        free(datas[i]);
    }
    free(datas);
    free(inputs);
    vc_free(old);
    return rc;
}


/* ---- explicit reclaim ---------------------------------------------------- */

static unsigned long long file_size_of(const char *path) {
    FILE *file = holo_fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return 0;
    }
    long n = ftell(file);
    fclose(file);
    return n < 0 ? 0 : (unsigned long long)n;
}

static int remove_file_counted(const char *path, unsigned int *files,
                               unsigned long long *bytes) {
    if (!file_exists(path)) {
        return 0;
    }
    unsigned long long size = file_size_of(path);
    if (holo_remove(path) != 0) {
        return -1;
    }
    (*files)++;
    *bytes += size;
    return 1;
}

static int vol_id_listed(const VCatalog *cat, const char *id);

static int reclaim_volume_files(const char *set_dir, const VVolume *v,
                                unsigned int *files, unsigned long long *bytes,
                                char *error, size_t error_len) {
    char path[1400];
    for (size_t p = 0; p < v->part_count; p++) {
        int rc = 0;
        snprintf(path, sizeof(path), "%s/%s", set_dir, v->parts[p].path);
        rc = remove_file_counted(path, files, bytes);
        if (rc < 0) {
            set_error(error, error_len, "cannot remove %s", path);
            return -1;
        }
    }
    snprintf(path, sizeof(path), "%s/%s", set_dir, v->manifest);
    if (remove_file_counted(path, files, bytes) < 0) {
        set_error(error, error_len, "cannot remove %s", path);
        return -1;
    }
    return 0;
}

static int vol_id_listed(const VCatalog *cat, const char *id) {
    for (size_t i = 0; i < cat->vol_count; i++) {
        if (strcmp(cat->vols[i].id, id) == 0) {
            return 1;
        }
    }
    for (size_t i = 0; i < cat->retired_count; i++) {
        if (strcmp(cat->retired[i].id, id) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Directory enumeration for reclaim (QB F4): a fixed probe range cannot see
 * orphans left below next_volume. Names are collected as UTF-8. */
typedef struct VDirNames {
    char (*names)[256];
    int count;
    int cap;
} VDirNames;

static int vdir_collect(const char *name, void *ctx) {
    VDirNames *list = (VDirNames *)ctx;
    size_t n = strlen(name);
    if (n == 0 || n >= 256) {
        return 0;
    }
    if (list->names == NULL || list->count >= list->cap) {
        int ncap = list->cap > 0 ? list->cap * 2 : 256;
        if (ncap > 65536) {
            return 0;
        }
        char (*grown)[256] = (char (*)[256])realloc(
            list->names, sizeof(char[256]) * (size_t)ncap);
        if (grown == NULL) {
            return 0;
        }
        list->names = grown;
        list->cap = ncap;
    }
    memcpy(list->names[list->count], name, n + 1);
    list->count++;
    return 0;
}

#ifdef _WIN32
static void vdir_foreach(const char *dir, int (*cb)(const char *, void *),
                         void *ctx) {
    wchar_t wdir[1408];
    wchar_t pattern[1600];
    if (to_wide_path(dir, wdir, 1408) != 0) {
        return;
    }
    if (_snwprintf_s(pattern, 1600, _TRUNCATE, L"%s\\*", wdir) <= 0) {
        return;
    }
    WIN32_FIND_DATAW entry;
    HANDLE handle = FindFirstFileW(pattern, &entry);
    if (handle == INVALID_HANDLE_VALUE) {
        return;
    }
    do {
        if ((entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            continue;
        }
        char name[512];
        int n = WideCharToMultiByte(CP_UTF8, 0, entry.cFileName, -1, name,
                                    (int)sizeof(name), NULL, NULL);
        if (n > 0) {
            cb(name, ctx);
        }
    } while (FindNextFileW(handle, &entry));
    FindClose(handle);
}
#else
static void vdir_foreach(const char *dir, int (*cb)(const char *, void *),
                         void *ctx) {
    DIR *d = opendir(dir);
    if (d == NULL) {
        return;
    }
    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        cb(entry->d_name, ctx);
    }
    closedir(d);
}
#endif

int holo_volume_reclaim(const char *set_dir, HoloVolumeReclaimResult *result,
                        char **json, char *error, size_t error_len) {
    if (set_dir == NULL || set_dir[0] == '\0') {
        set_error(error, error_len, "invalid volume set directory");
        return HOLO_VOLUME_EINVAL;
    }
    if (json != NULL) {
        *json = NULL;
    }
    VCatalog *cat = NULL;
    int rc = vc_load(set_dir, &cat, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        return rc;
    }
    if (cat->state == VS_UNTRUSTED || cat->state == VS_CORRUPT ||
        cat->state == VS_OFFLINE) {
        rc = state_code(cat->state);
        set_error(error, error_len, "refusing to reclaim an incomplete set: %s",
                  cat->detail[0] != '\0' ? cat->detail : state_name(cat->state));
        vc_free(cat);
        return rc;
    }
    rc = lock_acquire(set_dir, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        vc_free(cat);
        return rc;
    }
    vc_free(cat);
    cat = NULL;
    rc = vc_load(set_dir, &cat, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        lock_release(set_dir);
        return rc;
    }
    if (cat->state == VS_UNTRUSTED || cat->state == VS_CORRUPT ||
        cat->state == VS_OFFLINE) {
        rc = state_code(cat->state);
        set_error(error, error_len, "refusing to reclaim an incomplete set: %s",
                  cat->detail[0] != '\0' ? cat->detail : state_name(cat->state));
        lock_release(set_dir);
        vc_free(cat);
        return rc;
    }
    /* a retired volume must not be referenced by any active object */
    for (size_t r = 0; r < cat->retired_count; r++) {
        for (size_t oi = 0; oi < cat->obj_count; oi++) {
            for (size_t sj = 0; sj < cat->objs[oi].seg_count; sj++) {
                if (strcmp(cat->objs[oi].segs[sj].volume, cat->retired[r].id) == 0) {
                    set_error(error, error_len,
                              "retired volume %s is still referenced by object %s; refusing to reclaim",
                              cat->retired[r].id, cat->objs[oi].sha);
                    lock_release(set_dir);
                    vc_free(cat);
                    return HOLO_VOLUME_ECONFLICT;
                }
            }
        }
    }
    unsigned int removed_volumes = 0;
    unsigned int removed_files = 0;
    unsigned long long removed_bytes = 0;
    for (size_t r = 0; r < cat->retired_count; r++) {
        unsigned int before = removed_files;
        if (reclaim_volume_files(set_dir, &cat->retired[r], &removed_files,
                                 &removed_bytes, error, error_len) != 0) {
            lock_release(set_dir);
            vc_free(cat);
            return HOLO_VOLUME_EIO;
        }
        if (removed_files > before) {
            removed_volumes++;
        }
    }
    /* unreferenced staging volumes from interrupted transactions: enumerate
     * volumes/ itself. Scanning a numeric range from next_volume is wrong: a
     * recovery repack skips ids occupied by leftover orphan files and advances
     * next_volume past them, so the orphans would never be found again
     * (QB F4). Any vol-<id>.json or vol-<id>.part-*.chunk whose id is neither
     * active nor retired is an orphan and is removed. */
    {
        VDirNames list;
        list.names = NULL;
        list.count = 0;
        list.cap = 256;
        char vdir[1400];
        snprintf(vdir, sizeof(vdir), "%s/volumes", set_dir);
        vdir_foreach(vdir, vdir_collect, &list);
        char orphan_ids[1024][40];
        int orphan_count = 0;
        for (int i = 0; i < list.count; i++) {
            const char *name = list.names[i];
            if (strncmp(name, "vol-", 4) != 0) {
                continue;
            }
            char id[40];
            size_t k = 0;
            while (name[k] != '\0' && name[k] != '.' && k + 1 < sizeof(id)) {
                id[k] = name[k];
                k++;
            }
            id[k] = '\0';
            int well_formed = (k >= 8 && k + 1 < sizeof(id));
            for (size_t q = 4; well_formed && q < k; q++) {
                if (name[q] < '0' || name[q] > '9') {
                    well_formed = 0;
                }
            }
            if (!well_formed) {
                continue;
            }
            const char *rest = name + k;
            int is_manifest = strcmp(rest, ".json") == 0;
            int is_part = strncmp(rest, ".part-", 6) == 0 &&
                          strstr(rest, ".chunk") != NULL;
            if (!is_manifest && !is_part) {
                continue;
            }
            if (vol_id_listed(cat, id)) {
                continue;
            }
            char path[1400];
            snprintf(path, sizeof(path), "%s/volumes/%s", set_dir, name);
            if (remove_file_counted(path, &removed_files, &removed_bytes) < 0) {
                set_error(error, error_len, "cannot remove orphan %s", path);
                free(list.names);
                lock_release(set_dir);
                vc_free(cat);
                return HOLO_VOLUME_EIO;
            }
            int seen = 0;
            for (int oi = 0; oi < orphan_count; oi++) {
                if (strcmp(orphan_ids[oi], id) == 0) {
                    seen = 1;
                    break;
                }
            }
            if (!seen && orphan_count < 1024) {
                snprintf(orphan_ids[orphan_count], sizeof(orphan_ids[0]), "%s", id);
                orphan_count++;
            }
        }
        removed_volumes += (unsigned int)orphan_count;
        free(list.names);
        list.names = NULL;
    }
    /* index snapshots not referenced by the active catalog: enumerate index/ */
    {
        VDirNames list;
        list.names = NULL;
        list.count = 0;
        list.cap = 256;
        char idir[1400];
        snprintf(idir, sizeof(idir), "%s/index", set_dir);
        vdir_foreach(idir, vdir_collect, &list);
        for (int i = 0; i < list.count; i++) {
            const char *name = list.names[i];
            size_t nlen = strlen(name);
            /* Strict snapshot name: "text-index.g" + at least 4 digits + ".json"
             * (text-index.g0001.json is 21 chars: 12 + 4 + 5). The previous
             * "12 + 5 + 5" (=22) threshold skipped every real snapshot and
             * turned this cleanup into dead code (QB F9). Non-matching names
             * (keepme.txt, text-index.g001.json, text-index.gaaaa.json, ...)
             * are left alone. */
            if (nlen < 21 || strncmp(name, "text-index.g", 12) != 0 ||
                strcmp(name + nlen - 5, ".json") != 0) {
                continue;
            }
            int digits_ok = ((nlen - 5) - 12) >= 4;
            for (size_t q = 12; digits_ok && q < nlen - 5; q++) {
                if (name[q] < '0' || name[q] > '9') {
                    digits_ok = 0;
                }
            }
            if (!digits_ok) {
                continue;
            }
            char rel[560];
            snprintf(rel, sizeof(rel), "index/%s", name);
            if (cat->has_index && strcmp(rel, cat->index_path) == 0) {
                continue;
            }
            char path[1400];
            snprintf(path, sizeof(path), "%s/%s", set_dir, rel);
            if (remove_file_counted(path, &removed_files, &removed_bytes) < 0) {
                set_error(error, error_len, "cannot remove old index %s", path);
                free(list.names);
                lock_release(set_dir);
                vc_free(cat);
                return HOLO_VOLUME_EIO;
            }
        }
        free(list.names);
        list.names = NULL;
    }
    /* a stale catalog staged by an interrupted before-swap transaction */
    {
        char tmp[1400];
        snprintf(tmp, sizeof(tmp), "%s/%s.tmp", set_dir, VOL_SET_FILE);
        if (remove_file_counted(tmp, &removed_files, &removed_bytes) < 0) {
            set_error(error, error_len, "cannot remove stale %s.tmp", VOL_SET_FILE);
            lock_release(set_dir);
            vc_free(cat);
            return HOLO_VOLUME_EIO;
        }
    }
    int changed = removed_files > 0 || cat->retired_count > 0;
    char cat_sha[65] = {0};
    if (changed) {
        for (size_t r = 0; r < cat->retired_count; r++) {
            free_volume(&cat->retired[r]);
        }
        free(cat->retired);
        cat->retired = NULL;
        cat->retired_count = 0;
        /* Reclaim only drops retired[] and orphan files. Logical content did
         * not change, so generation and the pinned index snapshot stay as
         * they are: the pinned index must keep matching the catalog
         * generation (QB F1). */
        SB sb;
        sb_init(&sb);
        vc_serialize(cat, &sb);
        if (!sb.ok) {
            sb_free(&sb);
            set_error(error, error_len, "out of memory");
            lock_release(set_dir);
            vc_free(cat);
            return HOLO_VOLUME_EIO;
        }
        char tmp[1400], cpath[1400];
        snprintf(tmp, sizeof(tmp), "%s/%s.tmp", set_dir, VOL_SET_FILE);
        snprintf(cpath, sizeof(cpath), "%s/%s", set_dir, VOL_SET_FILE);
        if (vwrite(tmp, (const uint8_t *)sb.p, sb.len, error, error_len) != 0) {
            sb_free(&sb);
            lock_release(set_dir);
            vc_free(cat);
            return HOLO_VOLUME_EIO;
        }
        sha_hex((const uint8_t *)sb.p, sb.len, cat_sha);
        sb_free(&sb);
        if (replace_file(tmp, cpath, error, error_len) != 0) {
            holo_remove(tmp);
            lock_release(set_dir);
            vc_free(cat);
            return HOLO_VOLUME_EIO;
        }
    } else {
        snprintf(cat_sha, sizeof(cat_sha), "%s", "");
        char cpath[1400];
        snprintf(cpath, sizeof(cpath), "%s/%s", set_dir, VOL_SET_FILE);
        if (file_sha(cpath, cat_sha, NULL, error, error_len) != 0) {
            cat_sha[0] = '\0';
        }
    }
    int generation = cat->generation;
    lock_release(set_dir);
    vc_free(cat);
    if (result != NULL) {
        memset(result, 0, sizeof(*result));
        result->generation = generation;
        result->removed_volumes = removed_volumes;
        result->removed_files = removed_files;
        result->removed_bytes = removed_bytes;
        memcpy(result->catalog_sha256, cat_sha, 65);
        result->catalog_sha256[64] = '\0';
    }
    if (json != NULL) {
        SB out;
        sb_init(&out);
        sb_printf(&out,
                  "{\"kind\":\"holo.volume-reclaim\",\"version\":1,\"reclaimed\":true,"
                  "\"generation\":%d,\"removed_volumes\":%u,\"removed_files\":%u,"
                  "\"removed_bytes\":%llu,\"catalog_sha256\":\"%s\"}",
                  generation, removed_volumes, removed_files, removed_bytes, cat_sha);
        if (!out.ok) {
            sb_free(&out);
            set_error(error, error_len, "out of memory");
            return HOLO_VOLUME_EIO;
        }
        *json = out.p;
    }
    return HOLO_VOLUME_OK;
}

/* ---- operation-dependency availability (B06) ----------------------------- */

static int missing_volume_add(char ids[][64], size_t *count, size_t cap,
                              const char *id) {
    for (size_t i = 0; i < *count; i++) {
        if (strcmp(ids[i], id) == 0) {
            return 0;
        }
    }
    if (*count >= cap) {
        return -1;
    }
    snprintf(ids[*count], 64, "%s", id);
    (*count)++;
    return 0;
}

/*
 * Checks whether an operation on `object_ref` can proceed: the object itself
 * and its transitive dependency closure must live only in available volumes.
 * This is the "operation dependency" rule: reading the object's bytes needs
 * its own volumes, while an operation that materialises a derived object also
 * needs every dependency.
 */
int holo_volume_check_available(const char *set_dir, const char *object_ref,
                                char **json, char *error, size_t error_len) {
    if (object_ref == NULL || object_ref[0] == '\0') {
        set_error(error, error_len, "invalid object reference");
        return HOLO_VOLUME_EINVAL;
    }
    if (json != NULL) {
        *json = NULL;
    }
    VCatalog *cat = NULL;
    int rc = vc_load(set_dir, &cat, error, error_len);
    if (rc != HOLO_VOLUME_OK) {
        return rc;
    }
    if (cat->state == VS_UNTRUSTED) {
        set_error(error, error_len, "volume set metadata is untrusted: %s", cat->detail);
        vc_free(cat);
        return HOLO_VOLUME_EUNTRUSTED;
    }
    if (cat->state == VS_CORRUPT) {
        set_error(error, error_len, "volume set is corrupt: %s", cat->detail);
        vc_free(cat);
        return HOLO_VOLUME_ECORRUPT;
    }
    VObject *root = NULL;
    if (pick_object(cat, object_ref, &root) != 0) {
        set_error(error, error_len, "no object %s in the volume set", object_ref);
        vc_free(cat);
        return HOLO_VOLUME_ENOTFOUND;
    }
    char **visited = (char **)calloc(4096, sizeof(char *));
    if (visited == NULL) {
        vc_free(cat);
        set_error(error, error_len, "out of memory");
        return HOLO_VOLUME_EIO;
    }
    size_t vcount = 0;
    char missing[64][64];
    size_t missing_count = 0;
    int corrupt = 0, untrusted = 0;
    visited[vcount++] = root->sha;
    for (size_t qi = 0; qi < vcount; qi++) {
        VObject *o = find_object_by_sha(cat, visited[qi]);
        if (o == NULL) {
            continue;
        }
        for (size_t s = 0; s < o->seg_count; s++) {
            VVolume *v = find_volume(cat, o->segs[s].volume);
            if (v == NULL) {
                untrusted = 1;
                continue;
            }
            if (v->state == VVS_OFFLINE) {
                missing_volume_add(missing, &missing_count, 64, v->id);
            } else if (v->state == VVS_CORRUPT) {
                corrupt = 1;
            } else if (v->state == VVS_UNTRUSTED) {
                untrusted = 1;
            }
        }
        for (size_t d = 0; d < o->dep_count; d++) {
            int seen = 0;
            for (size_t k = 0; k < vcount; k++) {
                if (strcmp(visited[k], o->deps[d]) == 0) {
                    seen = 1;
                    break;
                }
            }
            if (!seen && vcount < 4096) {
                visited[vcount++] = o->deps[d];
            }
        }
    }
    SB sb;
    sb_init(&sb);
    sb_puts(&sb, "{\"kind\":\"holo.volume-available\",\"version\":1,\"object\":\"");
    sb_puts(&sb, root->sha);
    sb_printf(&sb, "\",\"available\":%s,\"checked\":%lu,\"missing_volumes\":[",
              (missing_count == 0 && !corrupt && !untrusted) ? "true" : "false",
              (unsigned long)vcount);
    for (size_t i = 0; i < missing_count; i++) {
        if (i > 0) {
            sb_ch(&sb, ',');
        }
        sb_jstr(&sb, missing[i], strlen(missing[i]));
    }
    sb_puts(&sb, "],\"root_names\":[");
    for (size_t i = 0; i < root->name_count; i++) {
        if (i > 0) {
            sb_ch(&sb, ',');
        }
        sb_jstr(&sb, root->names[i], strlen(root->names[i]));
    }
    sb_puts(&sb, "]}");
    free(visited);
    if (json != NULL && sb.ok) {
        *json = sb.p;
    } else {
        sb_free(&sb);
    }
    int result = HOLO_VOLUME_OK;
    if (untrusted) {
        result = HOLO_VOLUME_EUNTRUSTED;
        set_error(error, error_len, "object %s depends on untrusted metadata", root->sha);
    } else if (corrupt) {
        result = HOLO_VOLUME_ECORRUPT;
        set_error(error, error_len, "object %s depends on a corrupt volume", root->sha);
    } else if (missing_count > 0) {
        result = HOLO_VOLUME_EOFFLINE;
        set_error(error, error_len,
                  "object %s depends on offline volume(s) %s; refusing an operation that needs them",
                  root->sha, missing[0]);
    }
    vc_free(cat);
    return result;
}
