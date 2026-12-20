/*
 * holo-release: WP04 D01/D02/D03 current-snapshot release export.
 * Protocol: holotheca-spec/docs/release-v1.md.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _CRT_SECURE_NO_WARNINGS
#include "holo/release.h"
#include "holo/history.h"
#include "holo/volume.h"
#include "holo/io.h"
#include "holo/json.h"
#include "holo/sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <errno.h>
#include <ctype.h>

#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <process.h>
#include <windows.h>
#define RL_SLEEP(ms) Sleep((DWORD)(ms))
#define RL_PID() ((long)_getpid())
#define RL_SEP '\\'
#else
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#define RL_SLEEP(ms) usleep((useconds_t)(ms) * 1000)
#define RL_PID() ((long)getpid())
#define RL_SEP '/'
#endif

#define RL_MAX_PATH 1024
#define RL_MAX_REL 256
#define RL_MAX_ENTRIES 512
#define RL_MAX_SCAN 4096

/* ------------------------------------------------------------------ */
/* small utilities                                                     */
/* ------------------------------------------------------------------ */

static void rl_err(char *error, size_t error_len, const char *fmt, ...)
{
    va_list ap;
    if (!error || error_len == 0) return;
    va_start(ap, fmt);
    vsnprintf(error, error_len, fmt, ap);
    va_end(ap);
    error[error_len - 1] = '\0';
}

static int rl_is_hex64(const char *s)
{
    int i;
    if (!s || strlen(s) != 64) return 0;
    for (i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static int rl_ci_ends(const char *s, const char *suffix)
{
    size_t a = strlen(s), b = strlen(suffix), i;
    if (b > a) return 0;
    for (i = 0; i < b; i++)
        if (tolower((unsigned char)s[a - b + i]) != tolower((unsigned char)suffix[i])) return 0;
    return 1;
}

static int rl_ci_starts(const char *s, const char *prefix)
{
    size_t i, n = strlen(prefix);
    for (i = 0; i < n; i++) {
        if (!s[i]) return 0;
        if (tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i])) return 0;
    }
    return 1;
}

static int rl_safe_token(const char *s)
{
    size_t i, n;
    if (!s) return 0;
    n = strlen(s);
    if (n < 1 || n > 128) return 0;
    if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z') ||
          (s[0] >= '0' && s[0] <= '9'))) return 0;
    for (i = 1; i < n; i++) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) return 0;
    }
    return 1;
}

/* Safe relative path: '/'-separated, no empty/./.. segments, no drive or
 * backslash, bounded length, no control characters. */
static int rl_safe_relpath(const char *p)
{
    size_t n, i, seg = 0;
    if (!p || !p[0]) return 0;
    n = strlen(p);
    if (n >= RL_MAX_REL) return 0;
    if (p[0] == '/' || p[n - 1] == '/') return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c < 0x20 || c == 0x7f || c == '\\' || c == ':') return 0;
        if (c == '/') {
            if (seg == 0) return 0;
            if (seg == 1 && p[i - 1] == '.') return 0;
            if (seg == 2 && p[i - 1] == '.' && p[i - 2] == '.') return 0;
            seg = 0;
        } else {
            seg++;
        }
    }
    if (seg == 0) return 0;
    if (seg == 1 && p[n - 1] == '.') return 0;
    if (seg == 2 && p[n - 1] == '.' && p[n - 2] == '.') return 0;
    return 1;
}

static int rl_is_image_like(const char *path)
{
    return rl_ci_ends(path, ".png") || rl_ci_ends(path, ".jpg") ||
           rl_ci_ends(path, ".jpeg") || rl_ci_ends(path, ".webp") ||
           rl_ci_ends(path, ".bmp") || rl_ci_ends(path, ".gif") ||
           rl_ci_ends(path, ".tif") || rl_ci_ends(path, ".tiff") ||
           rl_ci_starts(path, "images/") || rl_ci_starts(path, "image/");
}

static int rl_ci_eq(const char *a, const char *b)
{
    size_t i, n = strlen(b);
    if (strlen(a) != n) return 0;
    for (i = 0; i < n; i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    return 1;
}

static int rl_is_composition_like(const char *path)
{
    return rl_ci_starts(path, "compositions/") || rl_ci_starts(path, "composition/") ||
           rl_ci_ends(path, ".composition.json") ||
           rl_ci_eq(path, "composition.json") || rl_ci_eq(path, "compositions.json") ||
           rl_ci_ends(path, "/composition.json") || rl_ci_ends(path, "/compositions.json");
}

static void rl_now_iso(char *out, size_t cap)
{
    time_t t = time(NULL);
    struct tm *g = gmtime(&t);
    if (!g) { snprintf(out, cap, "1970-01-01T00:00:00Z"); return; }
    strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", g);
}

/* ------------------------------------------------------------------ */
/* growable string buffer                                              */
/* ------------------------------------------------------------------ */

typedef struct { char *p; size_t len, cap; } RlBuf;

static void rb_init(RlBuf *b) { b->p = NULL; b->len = 0; b->cap = 0; }
static void rb_free(RlBuf *b) { free(b->p); b->p = NULL; b->len = b->cap = 0; }

static int rb_reserve(RlBuf *b, size_t extra)
{
    size_t need = b->len + extra + 1, nc;
    char *np;
    if (need <= b->cap) return 1;
    nc = b->cap ? b->cap : 256;
    while (nc < need) nc *= 2;
    np = (char *)realloc(b->p, nc);
    if (!np) return 0;
    b->p = np;
    b->cap = nc;
    return 1;
}

static int rb_add(RlBuf *b, const char *s, size_t n)
{
    if (!rb_reserve(b, n)) return 0;
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
    return 1;
}

static int rb_adds(RlBuf *b, const char *s) { return rb_add(b, s, strlen(s)); }

static int rb_printf(RlBuf *b, const char *fmt, ...)
{
    char tmp[512];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return 0;
    if ((size_t)n < sizeof(tmp)) return rb_add(b, tmp, (size_t)n);
    {
        char *big = (char *)malloc((size_t)n + 1);
        if (!big) return 0;
        va_start(ap, fmt);
        vsnprintf(big, (size_t)n + 1, fmt, ap);
        va_end(ap);
        n = rb_add(b, big, (size_t)n);
        free(big);
        return n;
    }
}

static int rb_jstr(RlBuf *b, const char *s)
{
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    if (!rb_adds(b, "\"")) return 0;
    for (; *p; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            char tmp[2]; tmp[0] = '\\'; tmp[1] = (char)c;
            if (!rb_add(b, tmp, 2)) return 0;
        } else if (c == '\n') { if (!rb_adds(b, "\\n")) return 0; }
        else if (c == '\r') { if (!rb_adds(b, "\\r")) return 0; }
        else if (c == '\t') { if (!rb_adds(b, "\\t")) return 0; }
        else if (c < 0x20) { if (!rb_printf(b, "\\u%04x", (unsigned)c)) return 0; }
        else { if (!rb_add(b, (const char *)p, 1)) return 0; }
    }
    return rb_adds(b, "\"");
}

static char *rb_detach(RlBuf *b)
{
    char *p = b->p;
    b->p = NULL; b->len = b->cap = 0;
    return p;
}

/* ------------------------------------------------------------------ */
/* filesystem helpers                                                  */
/* ------------------------------------------------------------------ */

static int rl_read_file(const char *path, char **out, size_t *out_len, size_t max_bytes)
{
    FILE *f = holo_fopen(path, "rb");
    long sz;
    char *buf;
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    sz = ftell(f);
    if (sz < 0 || (size_t)sz > max_bytes) { fclose(f); return -1; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return -1; }
    buf[sz] = '\0';
    fclose(f);
    if (out) *out = buf; else free(buf);
    if (out_len) *out_len = (size_t)sz;
    return 0;
}

static int rl_write_file(const char *path, const void *data, size_t len)
{
    FILE *f = holo_fopen(path, "wb");
    if (!f) return -1;
    if (len > 0 && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
    if (fclose(f) != 0) return -1;
    return 0;
}

static int rl_sha256_file(const char *path, char out[65], long long *size_out)
{
    FILE *f = holo_fopen(path, "rb");
    HoloSha256 ctx;
    unsigned char buf[65536];
    size_t n;
    long long total = 0;
    if (!f) return -1;
    holo_sha256_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        holo_sha256_update(&ctx, buf, n);
        total += (long long)n;
    }
    if (ferror(f)) { fclose(f); return -1; }
    fclose(f);
    {
        uint8_t d[32];
        holo_sha256_final(&ctx, d);
        holo_sha256_hex_digest(d, out);
    }
    if (size_out) *size_out = total;
    return 0;
}

static int rl_path_is_file(const char *path)
{
    int s = holo_path_state(path);
    if (s != 1) return 0;
    {
        FILE *f = holo_fopen(path, "rb");
        if (!f) return 0;
        fclose(f);
    }
    return 1;
}

static int rl_rename_dir(const char *src, const char *dst)
{
#ifdef _WIN32
    return MoveFileExA(src, dst, 0) ? 0 : -1;
#else
    return rename(src, dst);
#endif
}

/* ------------------------------------------------------------------ */
/* JSON convenience                                                    */
/* ------------------------------------------------------------------ */

static const HoloJsonValue *rl_jget(const HoloJsonValue *obj, const char *key)
{
    return holo_json_get(obj, key);
}

static const char *rl_jstr(const HoloJsonValue *obj, const char *key)
{
    return holo_json_get_string(rl_jget(obj, key), NULL);
}

static int rl_jint(const HoloJsonValue *obj, const char *key, long long *out)
{
    return holo_json_get_integer(rl_jget(obj, key), out);
}

static int rl_jbool(const HoloJsonValue *obj, const char *key, int *out)
{
    return holo_json_get_bool(rl_jget(obj, key), out);
}

static int rl_jhex(const HoloJsonValue *obj, const char *key, char out[65])
{
    const char *s = rl_jstr(obj, key);
    if (!rl_is_hex64(s)) return 0;
    memcpy(out, s, 65);
    return 1;
}

static int rl_keys_allowed(const HoloJsonValue *obj, const char *const *allowed, int n)
{
    size_t i;
    int k;
    if (!obj || holo_json_type(obj) != HOLO_JSON_OBJECT) return 0;
    for (i = 0; i < holo_json_size(obj); i++) {
        const char *key = holo_json_key(obj, i);
        int ok = 0;
        if (!key) return 0;
        for (k = 0; k < n; k++) if (strcmp(key, allowed[k]) == 0) { ok = 1; break; }
        if (!ok) return 0;
    }
    return 1;
}

static int rl_is_commit_id(const char *s)
{
    size_t i, n;
    if (!s) return 0;
    n = strlen(s);
    if (n < 6 || s[0] != 'c' || s[1] != '-') return 0;
    for (i = 2; i < n; i++) if (s[i] < '0' || s[i] > '9') return 0;
    return 1;
}

static int rl_reason_valid(const char *s)
{
    return s && (strcmp(s, "shared_pool_reference") == 0 || strcmp(s, "offline") == 0 ||
                 strcmp(s, "corrupt") == 0 || strcmp(s, "trimmed_or_unavailable") == 0 ||
                 strcmp(s, "locked") == 0 || strcmp(s, "unavailable") == 0);
}

/* ------------------------------------------------------------------ */
/* snapshot / entries                                                  */
/* ------------------------------------------------------------------ */

enum { RL_INCLUDED = 0, RL_EXTERNAL = 1, RL_MISSING = 2 };

typedef struct RlEntry {
    char path[RL_MAX_REL];
    char blob[65];
    long long size;
    int is_text;
    int store_pool;
    int state;              /* RL_INCLUDED / RL_EXTERNAL / RL_MISSING */
    int reason;             /* read rc for missing; classifier for external */
    unsigned char *data;    /* owned when captured for export/plan */
    size_t len;
} RlEntry;

typedef struct RlSnapshot {
    int edition;
    RlEntry *entries;
    int count;
    char commit[32];
    char mode[16];
    char repo_id[128];
    char digest[65];
    int complete;
    int standalone;
    int included_count, external_count, missing_count;
    long long total_bytes, included_bytes, external_bytes, missing_bytes;
    int unique_blobs;
    long long unique_bytes;
    int unique_included_blobs;
    int cap_search, cap_read, cap_image, cap_composition;
} RlSnapshot;

static void rl_snapshot_free(RlSnapshot *s)
{
    int i;
    if (!s) return;
    if (s->entries) {
        for (i = 0; i < s->count; i++) free(s->entries[i].data);
        free(s->entries);
    }
    memset(s, 0, sizeof(*s));
}

static int rl_entry_cmp(const void *a, const void *b)
{
    const RlEntry *x = (const RlEntry *)a, *y = (const RlEntry *)b;
    return strcmp(x->path, y->path);
}

static void rl_snapshot_stats(RlSnapshot *s)
{
    int i, j;
    RlBuf b;
    HoloSha256 ctx;
    uint8_t d[32];

    qsort(s->entries, (size_t)s->count, sizeof(RlEntry), rl_entry_cmp);
    rb_init(&b);
    holo_sha256_init(&ctx);
    s->included_count = s->external_count = s->missing_count = 0;
    s->total_bytes = s->included_bytes = s->external_bytes = s->missing_bytes = 0;
    s->unique_blobs = 0;
    s->unique_bytes = 0;
    s->unique_included_blobs = 0;
    s->cap_search = s->cap_read = s->cap_image = s->cap_composition = 0;
    for (i = 0; i < s->count; i++) {
        RlEntry *e = &s->entries[i];
        char tmp[64];
        int first = 1;
        s->total_bytes += e->size;
        if (e->state == RL_INCLUDED) {
            s->included_count++;
            s->included_bytes += e->size;
            s->cap_read = 1;
            if (e->is_text) s->cap_search = 1;
            else if (rl_is_image_like(e->path)) s->cap_image = 1;
            if (!e->is_text && rl_is_composition_like(e->path)) s->cap_composition = 1;
            if (e->is_text && rl_is_composition_like(e->path)) s->cap_composition = 1;
        } else if (e->state == RL_EXTERNAL) {
            s->external_count++;
            s->external_bytes += e->size;
        } else {
            s->missing_count++;
            s->missing_bytes += e->size;
        }
        for (j = 0; j < i; j++) if (strcmp(s->entries[j].blob, e->blob) == 0) { first = 0; break; }
        if (first) { s->unique_blobs++; s->unique_bytes += e->size; }
        if (e->state == RL_INCLUDED) {
            int inc_first = 1;
            for (j = 0; j < i; j++)
                if (s->entries[j].state == RL_INCLUDED && strcmp(s->entries[j].blob, e->blob) == 0) { inc_first = 0; break; }
            if (inc_first) s->unique_included_blobs++;
        }

        snprintf(tmp, sizeof(tmp), "%lld", e->size);
        holo_sha256_update(&ctx, e->path, strlen(e->path));
        holo_sha256_update(&ctx, "\t", 1);
        holo_sha256_update(&ctx, e->blob, 64);
        holo_sha256_update(&ctx, "\t", 1);
        holo_sha256_update(&ctx, tmp, strlen(tmp));
        holo_sha256_update(&ctx, "\t", 1);
        holo_sha256_update(&ctx, e->is_text ? "text" : "binary", e->is_text ? 4 : 6);
        holo_sha256_update(&ctx, "\n", 1);
    }
    holo_sha256_final(&ctx, d);
    holo_sha256_hex_digest(d, s->digest);
    rb_free(&b);
    s->complete = (s->missing_count == 0 && s->external_count == 0);
    s->standalone = (s->edition == HOLO_RELEASE_EDITION_STANDALONE && s->complete);
}

/* Parse `.holorepo/commits/<commit>/manifest.json` after a reader pinned the
 * commit. Only the pinned tree is used; parent/message/history are ignored. */
static int rl_load_history_manifest(const char *repo_root, const char *commit,
                                    RlSnapshot *s, char *error, size_t error_len)
{
    char path[RL_MAX_PATH];
    char *text = NULL;
    size_t len = 0;
    HoloJson *doc = NULL;
    const HoloJsonValue *root, *tree;
    size_t i, n;
    int rc = HOLO_RELEASE_EIO;

    if (!commit[0] || strlen(commit) >= 31 || commit[0] != 'c') {
        rl_err(error, error_len, "invalid pinned commit id");
        return HOLO_RELEASE_EFORMAT;
    }
    snprintf(path, sizeof(path), "%s/.holorepo/commits/%s/manifest.json", repo_root, commit);
    if (rl_read_file(path, &text, &len, 8 * 1024 * 1024) != 0) {
        rl_err(error, error_len, "cannot read pinned commit manifest %s", path);
        return HOLO_RELEASE_EFORMAT;
    }
    doc = holo_json_parse(text, len, error, error_len);
    free(text);
    if (!doc) return HOLO_RELEASE_EFORMAT;
    root = holo_json_root(doc);
    if (holo_json_type(root) != HOLO_JSON_OBJECT ||
        (rl_jstr(root, "format") == NULL || strcmp(rl_jstr(root, "format"), "holo.history.commit.v1") != 0) ||
        (rl_jstr(root, "commit") == NULL || strcmp(rl_jstr(root, "commit"), commit) != 0)) {
        rl_err(error, error_len, "pinned commit manifest has an unexpected format/commit");
        rc = HOLO_RELEASE_EFORMAT;
        goto done;
    }
    tree = rl_jget(root, "tree");
    if (!tree || holo_json_type(tree) != HOLO_JSON_ARRAY) {
        rl_err(error, error_len, "pinned commit manifest has no tree array");
        rc = HOLO_RELEASE_EFORMAT;
        goto done;
    }
    n = holo_json_size(tree);
    if (n == 0 || n > RL_MAX_ENTRIES) {
        rl_err(error, error_len, "pinned commit tree size %lu is outside 1..%d",
               (unsigned long)n, RL_MAX_ENTRIES);
        rc = n == 0 ? HOLO_RELEASE_EINCOMPLETE : HOLO_RELEASE_EOVERSIZE;
        goto done;
    }
    s->entries = (RlEntry *)calloc(n, sizeof(RlEntry));
    if (!s->entries) { rc = HOLO_RELEASE_EIO; rl_err(error, error_len, "out of memory"); goto done; }
    s->count = (int)n;
    for (i = 0; i < n; i++) {
        const HoloJsonValue *it = holo_json_at(tree, i);
        RlEntry *e = &s->entries[i];
        const char *p, *blob, *kind, *store, *vol;
        long long sz;
        if (!it || holo_json_type(it) != HOLO_JSON_OBJECT) {
            rl_err(error, error_len, "manifest tree entry %lu is not an object", (unsigned long)i);
            rc = HOLO_RELEASE_EFORMAT; goto done;
        }
        p = rl_jstr(it, "path");
        blob = rl_jstr(it, "blob");
        kind = rl_jstr(it, "kind");
        if (!p || !rl_safe_relpath(p) || !rl_is_hex64(blob) ||
            (strcmp(kind ? kind : "", "text") != 0 && strcmp(kind ? kind : "", "binary") != 0) ||
            !rl_jint(it, "size", &sz) || sz < 0) {
            rl_err(error, error_len, "manifest tree entry %lu is malformed", (unsigned long)i);
            rc = HOLO_RELEASE_EFORMAT; goto done;
        }
        snprintf(e->path, sizeof(e->path), "%s", p);
        snprintf(e->blob, sizeof(e->blob), "%s", blob);
        e->size = sz;
        e->is_text = strcmp(kind, "text") == 0;
        store = rl_jstr(it, "store");
        vol = rl_jstr(it, "volume");
        if (store && strcmp(store, "pool") == 0) {
            e->store_pool = 1;
        } else if (!store || (store[0] == '\0') || strcmp(store, "repo") == 0) {
            e->store_pool = 0;
            if (!vol || !vol[0]) {
                rl_err(error, error_len, "repo entry %s has no volume pin", p);
                rc = HOLO_RELEASE_EFORMAT; goto done;
            }
        } else {
            rl_err(error, error_len, "manifest tree entry %s has unknown store", p);
            rc = HOLO_RELEASE_EFORMAT; goto done;
        }
        e->state = RL_INCLUDED;
        e->reason = 0;
    }
    rc = HOLO_RELEASE_OK;
done:
    holo_json_free(doc);
    return rc;
}

static int rl_load_state(const char *repo_root, RlSnapshot *s, char *error, size_t error_len)
{
    char path[RL_MAX_PATH];
    char *text = NULL;
    size_t len = 0;
    HoloJson *doc;
    const HoloJsonValue *root;
    const char *fmt, *mode, *rid;
    snprintf(path, sizeof(path), "%s/.holorepo/STATE", repo_root);
    if (rl_read_file(path, &text, &len, 1024 * 1024) != 0) {
        rl_err(error, error_len, "cannot read repository STATE");
        return HOLO_RELEASE_EFORMAT;
    }
    doc = holo_json_parse(text, len, error, error_len);
    free(text);
    if (!doc) return HOLO_RELEASE_EFORMAT;
    root = holo_json_root(doc);
    fmt = rl_jstr(root, "format");
    mode = rl_jstr(root, "mode");
    rid = rl_jstr(root, "repo_id");
    if (!fmt || strcmp(fmt, "holo.history.state.v1") != 0 || !mode || !rid ||
        (strcmp(mode, "full") != 0 && strcmp(mode, "light") != 0 && strcmp(mode, "none") != 0)) {
        rl_err(error, error_len, "repository STATE is malformed");
        holo_json_free(doc);
        return HOLO_RELEASE_EFORMAT;
    }
    snprintf(s->mode, sizeof(s->mode), "%s", mode);
    snprintf(s->repo_id, sizeof(s->repo_id), "%s", rid);
    holo_json_free(doc);
    return HOLO_RELEASE_OK;
}

static int rl_map_history_rc(int rc)
{
    switch (rc) {
        case HOLO_HIST_OK: return HOLO_RELEASE_OK;
        case HOLO_HIST_NOT_FOUND: return HOLO_RELEASE_ENOTFOUND;
        case HOLO_HIST_INVALID: return HOLO_RELEASE_EINVAL;
        case HOLO_HIST_OFFLINE: return HOLO_RELEASE_EOFFLINE;
        case HOLO_HIST_CORRUPT: return HOLO_RELEASE_ECORRUPT;
        case HOLO_HIST_UNCERTAIN: return HOLO_RELEASE_EUNTRUSTED;
        case HOLO_HIST_INCOMPLETE: return HOLO_RELEASE_EINCOMPLETE;
        case HOLO_HIST_LOCKED: return HOLO_RELEASE_ELOCKED;
        case HOLO_HIST_NOSPACE: return HOLO_RELEASE_ENOSPACE;
        case HOLO_HIST_CONFLICT: return HOLO_RELEASE_ECONFLICT;
        case HOLO_HIST_TRIMMED: return HOLO_RELEASE_EINCOMPLETE;
        case HOLO_HIST_UNAVAILABLE: return HOLO_RELEASE_EINCOMPLETE;
        default: return rc > 0 && rc <= 14 ? rc : HOLO_RELEASE_EIO;
    }
}

/*
 * Pin CURRENT through a history reader lease, load the pinned manifest, then
 * (after the optional test pause) read every entry needed by the edition.
 */
static int rl_capture(const char *repo_root, int edition, const HoloReleaseOptions *opts,
                      RlSnapshot *s, char *error, size_t error_len)
{
    HoloHistoryReader *reader = NULL;
    int rc, i;
    char herr[256] = {0};

    memset(s, 0, sizeof(*s));
    s->edition = edition;
    rc = holo_history_reader_open(repo_root, NULL, &reader, herr, sizeof(herr));
    if (rc != 0) {
        rl_err(error, error_len, "cannot pin repository snapshot: %s", herr[0] ? herr : "reader open failed");
        return rl_map_history_rc(rc);
    }
    snprintf(s->commit, sizeof(s->commit), "%s", holo_history_reader_commit(reader));
    if (strlen(s->commit) >= sizeof(s->commit) - 1) {
        rl_err(error, error_len, "pinned commit id is too long");
        holo_history_reader_close(reader);
        return HOLO_RELEASE_EFORMAT;
    }
    rc = rl_load_history_manifest(repo_root, s->commit, s, error, error_len);
    if (rc == HOLO_RELEASE_OK) rc = rl_load_state(repo_root, s, error, error_len);
    if (rc != HOLO_RELEASE_OK) {
        holo_history_reader_close(reader);
        rl_snapshot_free(s);
        return rc;
    }
    qsort(s->entries, (size_t)s->count, sizeof(RlEntry), rl_entry_cmp);
    for (i = 1; i < s->count; i++) {
        if (strcmp(s->entries[i - 1].path, s->entries[i].path) == 0) {
            rl_err(error, error_len, "pinned manifest has duplicate path %s", s->entries[i].path);
            holo_history_reader_close(reader);
            rl_snapshot_free(s);
            return HOLO_RELEASE_EFORMAT;
        }
    }
    /* Test hook: the snapshot is pinned now; a concurrent commit after the
     * ready marker (or during the pause) must not change this export. */
    if (opts && opts->ready_file && opts->ready_file[0]) {
        char marker[64];
        snprintf(marker, sizeof(marker), "%s\n", s->commit);
        if (rl_write_file(opts->ready_file, marker, strlen(marker)) != 0) {
            rl_err(error, error_len, "cannot write ready marker %s", opts->ready_file);
            holo_history_reader_close(reader);
            rl_snapshot_free(s);
            return HOLO_RELEASE_EIO;
        }
    }
    if (opts && opts->pause_ms > 0) {
        RL_SLEEP(opts->pause_ms);
    }
    for (i = 0; i < s->count; i++) {
        RlEntry *e = &s->entries[i];
        unsigned char *data = NULL;
        size_t len = 0;
        char rerr[256] = {0};
        int rrc;
        if (edition == HOLO_RELEASE_EDITION_REFERENCE && e->store_pool) {
            e->state = RL_EXTERNAL;
            e->reason = 0;
            continue;
        }
        rrc = holo_history_reader_read(reader, e->path, &data, &len, rerr, sizeof(rerr));
        if (rrc != 0) {
            free(data);
            e->state = RL_MISSING;
            e->reason = rl_map_history_rc(rrc);
            continue;
        }
        {
            char sha[65];
            holo_sha256_hex(data ? data : (const unsigned char *)"", len, sha);
            if ((long long)len != e->size || strcmp(sha, e->blob) != 0) {
                free(data);
                e->state = RL_MISSING;
                e->reason = HOLO_RELEASE_ECORRUPT;
                continue;
            }
        }
        e->data = data;
        e->len = len;
        e->state = RL_INCLUDED;
        e->reason = 0;
    }
    holo_history_reader_close(reader);
    rl_snapshot_stats(s);
    if (s->included_count == 0 && s->count > 0 && edition == HOLO_RELEASE_EDITION_STANDALONE) {
        rl_err(error, error_len, "no pinned entry is readable (0 of %d included)", s->count);
        rl_snapshot_free(s);
        return HOLO_RELEASE_EINCOMPLETE;
    }
    return HOLO_RELEASE_OK;
}

static const char *rl_state_name(int st)
{
    return st == RL_INCLUDED ? "included" : st == RL_EXTERNAL ? "external" : "missing";
}

static const char *rl_reason_name(const RlEntry *e)
{
    if (e->state == RL_EXTERNAL) return "shared_pool_reference";
    if (e->state == RL_MISSING) {
        switch (e->reason) {
            case HOLO_RELEASE_EOFFLINE: return "offline";
            case HOLO_RELEASE_ECORRUPT: return "corrupt";
            case HOLO_RELEASE_EINCOMPLETE: return "trimmed_or_unavailable";
            case HOLO_RELEASE_ELOCKED: return "locked";
            default: return "unavailable";
        }
    }
    return "";
}

/* Append snapshot object fields shared by plan/export/verify documents. */
static int rl_add_snapshot_fields(RlBuf *b, const RlSnapshot *s)
{
    if (!rb_adds(b, "{\"digest\":")) return 0;
    if (!rb_jstr(b, s->digest)) return 0;
    if (!rb_printf(b, ",\"objects\":%d,\"bytes\":%lld,\"unique_blobs\":%d,\"unique_bytes\":%lld,\"included_objects\":%d,\"included_bytes\":%lld,\"external_objects\":%d,\"missing_objects\":%d}",
                   s->count, s->total_bytes, s->unique_blobs, s->unique_bytes,
                   s->included_count, s->included_bytes, s->external_count, s->missing_count)) return 0;
    return 1;
}

static int rl_add_entries(RlBuf *b, const RlSnapshot *s)
{
    int i;
    if (!rb_adds(b, "[")) return 0;
    for (i = 0; i < s->count; i++) {
        const RlEntry *e = &s->entries[i];
        if (i && !rb_adds(b, ",")) return 0;
        if (!rb_adds(b, "{\"path\":")) return 0;
        if (!rb_jstr(b, e->path)) return 0;
        if (!rb_adds(b, ",\"blob\":\"")) return 0;
        if (!rb_adds(b, e->blob)) return 0;
        if (!rb_printf(b, "\",\"size\":%lld,\"kind\":\"%s\",\"store\":\"%s\",\"state\":\"%s\"",
                       e->size, e->is_text ? "text" : "binary",
                       e->store_pool ? "pool" : "repo", rl_state_name(e->state))) return 0;
        if (e->state != RL_INCLUDED) {
            if (!rb_adds(b, ",\"reason\":")) return 0;
            if (!rb_jstr(b, rl_reason_name(e))) return 0;
        }
        if (!rb_adds(b, "}")) return 0;
    }
    return rb_adds(b, "]");
}

static int rl_add_capabilities(RlBuf *b, const RlSnapshot *s)
{
    return rb_printf(b, "{\"search\":%s,\"read\":%s,\"image\":%s,\"composition\":%s,\"independent\":%s}",
                     s->cap_search ? "true" : "false", s->cap_read ? "true" : "false",
                     s->cap_image ? "true" : "false", s->cap_composition ? "true" : "false",
                     s->standalone ? "true" : "false");
}

/* ------------------------------------------------------------------ */
/* plan                                                                */
/* ------------------------------------------------------------------ */

int holo_release_plan(const char *repo_root, int edition, char **json,
                      char *error, size_t error_len)
{
    RlSnapshot s;
    RlBuf b;
    int rc;
    if (!repo_root || !json) { rl_err(error, error_len, "plan requires repo root"); return HOLO_RELEASE_EINVAL; }
    if (edition != HOLO_RELEASE_EDITION_STANDALONE && edition != HOLO_RELEASE_EDITION_REFERENCE) {
        rl_err(error, error_len, "unknown release edition");
        return HOLO_RELEASE_EINVAL;
    }
    *json = NULL;
    rc = rl_capture(repo_root, edition, NULL, &s, error, error_len);
    if (rc != HOLO_RELEASE_OK) return rc;
    rb_init(&b);
    if (!rb_adds(&b, "{\"format\":\"holo.release.plan.v1\",\"ok\":true,\"edition\":") ||
        !rb_jstr(&b, edition == HOLO_RELEASE_EDITION_REFERENCE ? "reference" : "standalone") ||
        !rb_adds(&b, ",\"source\":{\"history_mode\":") || !rb_jstr(&b, s.mode) ||
        !rb_adds(&b, ",\"commit\":") || !rb_jstr(&b, s.commit) ||
        !rb_adds(&b, ",\"repo_id\":") || !rb_jstr(&b, s.repo_id) ||
        !rb_adds(&b, "},\"snapshot\":") || !rl_add_snapshot_fields(&b, &s) ||
        !rb_adds(&b, ",\"entries\":") || !rl_add_entries(&b, &s) ||
        !rb_printf(&b, ",\"complete\":%s,\"standalone\":%s,\"capabilities\":",
                   s.complete ? "true" : "false", s.standalone ? "true" : "false") ||
        !rl_add_capabilities(&b, &s) ||
        !rb_adds(&b, ",\"warnings\":[") || !rb_jstr(&b, HOLO_RELEASE_WARNING_EMBEDDED) ||
        !rb_adds(&b, "]}\n")) {
        rb_free(&b);
        rl_snapshot_free(&s);
        rl_err(error, error_len, "out of memory");
        return HOLO_RELEASE_EIO;
    }
    *json = rb_detach(&b);
    rl_snapshot_free(&s);
    return HOLO_RELEASE_OK;
}

/* ------------------------------------------------------------------ */
/* catalog (volume-set.json) helpers                                   */
/* ------------------------------------------------------------------ */

static int rl_catalog_check_objects(const HoloJsonValue *cat, const RlSnapshot *s,
                                    char *error, size_t error_len)
{
    const HoloJsonValue *objects = rl_jget(cat, "objects");
    int i, total_names = 0;
    size_t k, n;
    if (!objects || holo_json_type(objects) != HOLO_JSON_OBJECT) {
        rl_err(error, error_len, "volume catalog has no objects map");
        return HOLO_RELEASE_EUNTRUSTED;
    }
    n = holo_json_size(objects);
    for (k = 0; k < n; k++) {
        const char *sha = holo_json_key(objects, k);
        const HoloJsonValue *o = holo_json_at(objects, k);
        const HoloJsonValue *names;
        long long bytes;
        size_t j, nn;
        if (!rl_is_hex64(sha) || !o || holo_json_type(o) != HOLO_JSON_OBJECT ||
            !rl_jint(o, "bytes", &bytes) || bytes < 0) {
            rl_err(error, error_len, "volume catalog object entry is malformed");
            return HOLO_RELEASE_EUNTRUSTED;
        }
        names = rl_jget(o, "names");
        if (!names || holo_json_type(names) != HOLO_JSON_ARRAY || holo_json_size(names) == 0) {
            rl_err(error, error_len, "volume catalog object %s has no names", sha);
            return HOLO_RELEASE_EUNTRUSTED;
        }
        nn = holo_json_size(names);
        for (j = 0; j < nn; j++) {
            const char *nm = holo_json_get_string(holo_json_at(names, j), NULL);
            int found = 0;
            if (!nm) { rl_err(error, error_len, "catalog name is not a string"); return HOLO_RELEASE_EUNTRUSTED; }
            total_names++;
            for (i = 0; i < s->count; i++) {
                const RlEntry *e = &s->entries[i];
                if (e->state == RL_INCLUDED && strcmp(e->path, nm) == 0) {
                    if (strcmp(e->blob, sha) != 0 || e->size != bytes) {
                        rl_err(error, error_len, "catalog object %s maps name %s with different blob/size", sha, nm);
                        return HOLO_RELEASE_EUNTRUSTED;
                    }
                    found = 1;
                    break;
                }
            }
            if (!found) {
                rl_err(error, error_len, "catalog contains name not in the pinned included set: %s", nm);
                return HOLO_RELEASE_EUNTRUSTED;
            }
        }
    }
    if (total_names != s->included_count) {
        rl_err(error, error_len, "catalog names (%d) do not cover included entries (%d)",
               total_names, s->included_count);
        return HOLO_RELEASE_EUNTRUSTED;
    }
    if ((int)n != s->unique_included_blobs) {
        rl_err(error, error_len, "catalog has %lu objects but %d unique included blobs are required",
               (unsigned long)n, s->unique_included_blobs);
        return HOLO_RELEASE_EUNTRUSTED;
    }
    return HOLO_RELEASE_OK;
}

/* Build release.json text from the pinned snapshot and the fresh catalog. */
static int rl_build_manifest_json(RlBuf *b, const RlSnapshot *s, const char *name,
                                  const char *version, const char *created_at,
                                  const char *cat_sha, const HoloJsonValue *cat,
                                  char *error, size_t error_len)
{
    const HoloJsonValue *vols = rl_jget(cat, "volumes");
    const HoloJsonValue *idx = rl_jget(cat, "index");
    long long gen = 0;
    size_t i, n;
    if (!cat || holo_json_type(cat) != HOLO_JSON_OBJECT ||
        (rl_jstr(cat, "kind") == NULL || strcmp(rl_jstr(cat, "kind"), "holovolume") != 0) ||
        !rl_jint(cat, "generation", &gen) || gen < 0 ||
        !vols || holo_json_type(vols) != HOLO_JSON_ARRAY ||
        !idx || holo_json_type(idx) != HOLO_JSON_OBJECT) {
        rl_err(error, error_len, "fresh volume catalog is malformed");
        return HOLO_RELEASE_EUNTRUSTED;
    }
    n = holo_json_size(vols);
    if (!rb_adds(b, "{\"format\":\"holo.release.v1\",\"release_format\":1,\"name\":") ||
        !rb_jstr(b, name) || !rb_adds(b, ",\"version\":") || !rb_jstr(b, version) ||
        !rb_adds(b, ",\"edition\":") ||
        !rb_jstr(b, s->edition == HOLO_RELEASE_EDITION_REFERENCE ? "reference" : "standalone") ||
        !rb_adds(b, ",\"created_at\":") || !rb_jstr(b, created_at) ||
        !rb_adds(b, ",\"source\":{\"history_mode\":") || !rb_jstr(b, s->mode) ||
        !rb_adds(b, ",\"commit\":") || !rb_jstr(b, s->commit) ||
        !rb_adds(b, ",\"repo_id\":") || !rb_jstr(b, s->repo_id) ||
        !rb_adds(b, "},\"snapshot\":") || !rl_add_snapshot_fields(b, s) ||
        !rb_adds(b, ",\"entries\":") || !rl_add_entries(b, s) ||
        !rb_adds(b, ",\"set\":{\"path\":\"volume-set.json\",\"sha256\":") || !rb_jstr(b, cat_sha) ||
        !rb_printf(b, ",\"generation\":%lld,\"volumes\":%lu,\"objects\":%d,\"bytes\":%lld}",
                   gen, (unsigned long)n, s->unique_included_blobs, s->included_bytes) ||
        !rb_adds(b, ",\"volumes\":[")) {
        rl_err(error, error_len, "out of memory");
        return HOLO_RELEASE_EIO;
    }
    for (i = 0; i < n; i++) {
        const HoloJsonValue *v = holo_json_at(vols, i);
        const char *id = rl_jstr(v, "id"), *man = rl_jstr(v, "manifest");
        const HoloJsonValue *parts = rl_jget(v, "parts");
        char msha[65];
        size_t j, pn;
        if (!v || holo_json_type(v) != HOLO_JSON_OBJECT || !id || !man || !rl_jhex(v, "manifest_sha256", msha) ||
            !parts || holo_json_type(parts) != HOLO_JSON_ARRAY) {
            rl_err(error, error_len, "fresh catalog volume entry is malformed");
            return HOLO_RELEASE_EUNTRUSTED;
        }
        if (i && !rb_adds(b, ",")) return HOLO_RELEASE_EIO;
        if (!rb_adds(b, "{\"id\":") || !rb_jstr(b, id) || !rb_adds(b, ",\"manifest\":") ||
            !rb_jstr(b, man) || !rb_adds(b, ",\"manifest_sha256\":\"") || !rb_adds(b, msha) ||
            !rb_adds(b, "\",\"parts\":[")) return HOLO_RELEASE_EIO;
        pn = holo_json_size(parts);
        for (j = 0; j < pn; j++) {
            const HoloJsonValue *pt = holo_json_at(parts, j);
            const char *pp = rl_jstr(pt, "path");
            long long pb, ppb;
            char psha[65];
            if (!pp || !rl_jint(pt, "bytes", &pb) || !rl_jint(pt, "plain_bytes", &ppb) ||
                !rl_jhex(pt, "sha256", psha)) {
                rl_err(error, error_len, "fresh catalog part entry is malformed");
                return HOLO_RELEASE_EUNTRUSTED;
            }
            if (j && !rb_adds(b, ",")) return HOLO_RELEASE_EIO;
            if (!rb_adds(b, "{\"path\":") || !rb_jstr(b, pp) ||
                !rb_printf(b, ",\"bytes\":%lld,\"plain_bytes\":%lld,\"sha256\":\"%s\"}", pb, ppb, psha))
                return HOLO_RELEASE_EIO;
        }
        if (!rb_adds(b, "]}")) return HOLO_RELEASE_EIO;
    }
    {
        const char *ip = rl_jstr(idx, "path");
        char isha[65];
        if (!ip || !rl_jhex(idx, "sha256", isha)) {
            rl_err(error, error_len, "fresh catalog index pin is malformed");
            return HOLO_RELEASE_EUNTRUSTED;
        }
        if (!rb_adds(b, "],\"index\":{\"path\":") || !rb_jstr(b, ip) ||
            !rb_adds(b, ",\"sha256\":\"") || !rb_adds(b, isha) ||
            !rb_printf(b, "\"},\"complete\":%s,\"standalone\":%s,\"capabilities\":",
                       s->complete ? "true" : "false", s->standalone ? "true" : "false") ||
            !rl_add_capabilities(b, s) || !rb_adds(b, ",\"warnings\":[") ||
            !rb_jstr(b, HOLO_RELEASE_WARNING_EMBEDDED) || !rb_adds(b, "]}\n")) {
            return HOLO_RELEASE_EIO;
        }
    }
    return HOLO_RELEASE_OK;
}

/* ------------------------------------------------------------------ */
/* verify: manifest parsing + checks                                   */
/* ------------------------------------------------------------------ */

static int rl_parse_bool_field(const HoloJsonValue *obj, const char *key, int *out,
                               const char *what, char *error, size_t error_len)
{
    if (!rl_jbool(obj, key, out)) {
        rl_err(error, error_len, "%s.%s must be a boolean", what, key);
        return HOLO_RELEASE_EUNTRUSTED;
    }
    return HOLO_RELEASE_OK;
}

static int rl_parse_manifest(const char *dir, HoloJson **doc_out, const HoloJsonValue **root_out,
                             RlSnapshot *s, char *error, size_t error_len)
{
    char path[RL_MAX_PATH];
    char *text = NULL;
    size_t len = 0;
    HoloJson *doc;
    const HoloJsonValue *root, *src, *snap, *entries, *warn;
    const char *fmt, *name, *version, *edition, *created;
    long long rf = 0;
    size_t i, n;
    int rc = HOLO_RELEASE_EUNTRUSTED;
    *doc_out = NULL;
    *root_out = NULL;
    memset(s, 0, sizeof(*s));
    snprintf(path, sizeof(path), "%s/release.json", dir);
    if (rl_read_file(path, &text, &len, 8 * 1024 * 1024) != 0) {
        rl_err(error, error_len, "release.json is missing or unreadable in %s", dir);
        return HOLO_RELEASE_EFORMAT;
    }
    doc = holo_json_parse(text, len, error, error_len);
    free(text);
    if (!doc) return HOLO_RELEASE_EFORMAT;
    root = holo_json_root(doc);
    if (holo_json_type(root) != HOLO_JSON_OBJECT) {
        rl_err(error, error_len, "release.json root is not an object");
        goto done;
    }
    {
        static const char *const top_keys[] = {"format", "release_format", "name", "version", "edition",
            "created_at", "source", "snapshot", "entries", "set", "volumes", "index",
            "complete", "standalone", "capabilities", "warnings"};
        if (!rl_keys_allowed(root, top_keys, (int)(sizeof(top_keys) / sizeof(top_keys[0])))) {
            rl_err(error, error_len, "release.json contains an unknown top-level key");
            goto done;
        }
    }
    fmt = rl_jstr(root, "format");
    name = rl_jstr(root, "name");
    version = rl_jstr(root, "version");
    edition = rl_jstr(root, "edition");
    created = rl_jstr(root, "created_at");
    if (!fmt || strcmp(fmt, "holo.release.v1") != 0 ||
        !rl_jint(root, "release_format", &rf) || rf != 1 ||
        !rl_safe_token(name) || !rl_safe_token(version) ||
        !edition || !created || strlen(created) < 20 || strlen(created) > 32) {
        rl_err(error, error_len, "release.json header fields are malformed");
        goto done;
    }
    if (strcmp(edition, "standalone") == 0) s->edition = HOLO_RELEASE_EDITION_STANDALONE;
    else if (strcmp(edition, "reference") == 0) s->edition = HOLO_RELEASE_EDITION_REFERENCE;
    else { rl_err(error, error_len, "release.json has unknown edition"); goto done; }
    src = rl_jget(root, "source");
    if (!src || holo_json_type(src) != HOLO_JSON_OBJECT) { rl_err(error, error_len, "release.json source is missing"); goto done; }
    {
        static const char *const src_keys[] = {"history_mode", "commit", "repo_id"};
        if (!rl_keys_allowed(src, src_keys, 3) || !rl_jstr(src, "commit") || !rl_jstr(src, "repo_id") || !rl_jstr(src, "history_mode")) {
            rl_err(error, error_len, "release.json source pin is incomplete or has unknown keys"); goto done;
        }
    }
    {
        const char *hm = rl_jstr(src, "history_mode");
        const char *sc = rl_jstr(src, "commit");
        const char *rid = rl_jstr(src, "repo_id");
        if (strcmp(hm, "full") != 0 && strcmp(hm, "light") != 0 && strcmp(hm, "none") != 0) {
            rl_err(error, error_len, "release.json source.history_mode is invalid"); goto done;
        }
        if (!rl_is_commit_id(sc) || strlen(rid) < 1 || strlen(rid) > 200) {
            rl_err(error, error_len, "release.json source commit/repo_id is invalid"); goto done;
        }
    }
    warn = rl_jget(root, "warnings");
    if (!warn || holo_json_type(warn) != HOLO_JSON_ARRAY || holo_json_size(warn) == 0) {
        rl_err(error, error_len, "release.json warnings array is missing"); goto done;
    }
    {
        int has_warn = 0;
        for (i = 0; i < holo_json_size(warn); i++) {
            const char *w = holo_json_get_string(holo_json_at(warn, i), NULL);
            /* T50: every element of warnings[] must be a string; a non-string
             * element is a schema violation even if the mandatory warning is
             * present elsewhere in the array. */
            if (!w) { rl_err(error, error_len, "release.json warnings entries must be strings"); goto done; }
            if (strcmp(w, HOLO_RELEASE_WARNING_EMBEDDED) == 0) has_warn = 1;
        }
        if (!has_warn) { rl_err(error, error_len, "release.json lacks the embedded-history warning"); goto done; }
    }
    entries = rl_jget(root, "entries");
    if (!entries || holo_json_type(entries) != HOLO_JSON_ARRAY) {
        rl_err(error, error_len, "release.json entries array is missing"); goto done;
    }
    n = holo_json_size(entries);
    /* Same 1..512 range as release-v1 §4 and check_release.py: a release is
     * always an export of a non-empty fixed tree, so zero entries is not a
     * valid release (empty reference editions still list their externals). */
    if (n == 0) { rl_err(error, error_len, "release.json entries array is empty"); goto done; }
    if (n > RL_MAX_ENTRIES) { rl_err(error, error_len, "release.json has too many entries"); goto done; }
    s->entries = (RlEntry *)calloc(n ? n : 1, sizeof(RlEntry));
    if (!s->entries) { rc = HOLO_RELEASE_EIO; rl_err(error, error_len, "out of memory"); goto done; }
    s->count = (int)n;
    for (i = 0; i < n; i++) {
        const HoloJsonValue *it = holo_json_at(entries, i);
        RlEntry *e = &s->entries[i];
        const char *p, *kind, *st, *store;
        long long sz;
        if (!it || holo_json_type(it) != HOLO_JSON_OBJECT) { rl_err(error, error_len, "release entry %lu is not an object", (unsigned long)i); goto done; }
        {
            static const char *const entry_keys[] = {"path", "blob", "size", "kind", "store", "state", "reason"};
            if (!rl_keys_allowed(it, entry_keys, 7)) {
                rl_err(error, error_len, "release entry %lu has an unknown key", (unsigned long)i); goto done;
            }
        }
        p = rl_jstr(it, "path");
        kind = rl_jstr(it, "kind");
        st = rl_jstr(it, "state");
        store = rl_jstr(it, "store");
        if (!p || !rl_safe_relpath(p) || !rl_jhex(it, "blob", e->blob) ||
            !rl_jint(it, "size", &sz) || sz < 0 || sz > 64LL * 1024 * 1024 ||
            !kind || (strcmp(kind, "text") != 0 && strcmp(kind, "binary") != 0) ||
            !st || !store || (strcmp(store, "pool") != 0 && strcmp(store, "repo") != 0)) {
            rl_err(error, error_len, "release entry %lu is malformed", (unsigned long)i);
            goto done;
        }
        if (i > 0 && strcmp(s->entries[i - 1].path, p) >= 0) {
            rl_err(error, error_len, "release entries are not strictly sorted by path"); goto done;
        }
        snprintf(e->path, sizeof(e->path), "%s", p);
        e->size = sz;
        e->is_text = strcmp(kind, "text") == 0;
        e->store_pool = strcmp(store, "pool") == 0;
        if (strcmp(st, "included") == 0) e->state = RL_INCLUDED;
        else if (strcmp(st, "external") == 0) {
            if (s->edition != HOLO_RELEASE_EDITION_REFERENCE || !e->store_pool) {
                rl_err(error, error_len, "external entry %s is only legal for pool references in reference edition", p);
                goto done;
            }
            e->state = RL_EXTERNAL;
        } else if (strcmp(st, "missing") == 0) {
            if (s->edition != HOLO_RELEASE_EDITION_REFERENCE) {
                rl_err(error, error_len, "standalone release %s lists a missing entry", p);
                goto done;
            }
            e->state = RL_MISSING;
        } else { rl_err(error, error_len, "release entry %s has unknown state", p); goto done; }
        if (e->state == RL_INCLUDED) {
            if (rl_jget(it, "reason") != NULL) { rl_err(error, error_len, "included entry %s must not carry reason", p); goto done; }
        } else if (!rl_reason_valid(rl_jstr(it, "reason"))) {
            rl_err(error, error_len, "non-included entry %s needs a valid reason", p); goto done;
        }
    }
    rl_snapshot_stats(s);
    snap = rl_jget(root, "snapshot");
    if (!snap || holo_json_type(snap) != HOLO_JSON_OBJECT) {
        rl_err(error, error_len, "release.json snapshot object is missing"); goto done;
    }
    {
        static const char *const snap_keys[] = {"digest", "objects", "bytes", "unique_blobs", "unique_bytes",
            "included_objects", "included_bytes", "external_objects", "missing_objects"};
        if (!rl_keys_allowed(snap, snap_keys, 9)) {
            rl_err(error, error_len, "release.json snapshot object has unknown keys"); goto done;
        }
    }
    {
        char d[65];
        long long v;
        if (!rl_jhex(snap, "digest", d) || strcmp(d, s->digest) != 0 ||
            !rl_jint(snap, "objects", &v) || v != s->count ||
            !rl_jint(snap, "bytes", &v) || v != s->total_bytes ||
            !rl_jint(snap, "unique_blobs", &v) || v != s->unique_blobs ||
            !rl_jint(snap, "unique_bytes", &v) || v != s->unique_bytes ||
            !rl_jint(snap, "included_objects", &v) || v != s->included_count ||
            !rl_jint(snap, "included_bytes", &v) || v != s->included_bytes ||
            !rl_jint(snap, "external_objects", &v) || v != s->external_count ||
            !rl_jint(snap, "missing_objects", &v) || v != s->missing_count) {
            rl_err(error, error_len, "release.json snapshot digest/counters do not match its entries");
            goto done;
        }
    }
    {
        int complete, standalone, indep;
        if (rl_parse_bool_field(root, "complete", &complete, "release", error, error_len) != 0) goto done;
        if (rl_parse_bool_field(root, "standalone", &standalone, "release", error, error_len) != 0) goto done;
        if (complete != s->complete || standalone != s->standalone) {
            rl_err(error, error_len, "release.json complete/standalone flags contradict its entries");
            goto done;
        }
        if (s->edition == HOLO_RELEASE_EDITION_STANDALONE && !s->complete) {
            rl_err(error, error_len, "standalone release is not complete"); goto done;
        }
        {
            const HoloJsonValue *caps = rl_jget(root, "capabilities");
            int v_search, v_read, v_image, v_comp;
            {
                static const char *const cap_keys[] = {"search", "read", "image", "composition", "independent"};
                if (!rl_keys_allowed(caps, cap_keys, 5)) {
                    rl_err(error, error_len, "release capabilities have unknown keys"); goto done;
                }
            }
            if (!caps || holo_json_type(caps) != HOLO_JSON_OBJECT ||
                rl_parse_bool_field(caps, "search", &v_search, "capabilities", error, error_len) ||
                rl_parse_bool_field(caps, "read", &v_read, "capabilities", error, error_len) ||
                rl_parse_bool_field(caps, "image", &v_image, "capabilities", error, error_len) ||
                rl_parse_bool_field(caps, "composition", &v_comp, "capabilities", error, error_len) ||
                rl_parse_bool_field(caps, "independent", &indep, "capabilities", error, error_len)) {
                if (!*error) rl_err(error, error_len, "release capabilities are malformed");
                goto done;
            }
            if (v_search != s->cap_search || v_read != s->cap_read || v_image != s->cap_image ||
                v_comp != s->cap_composition || indep != s->standalone) {
                rl_err(error, error_len, "release capabilities contradict its entries/edition");
                goto done;
            }
        }
    }
    *doc_out = doc;
    *root_out = root;
    return HOLO_RELEASE_OK;
done:
    holo_json_free(doc);
    return rc;
}

/* Strict physical allowlist scan of a release directory. */
typedef struct { char **v; int n, cap; } RlNames;

static void rl_names_free(RlNames *l)
{
    int i;
    for (i = 0; i < l->n; i++) free(l->v[i]);
    free(l->v);
    l->v = NULL; l->n = l->cap = 0;
}

static int rl_names_add(RlNames *l, const char *s)
{
    int i;
    char *dup;
    for (i = 0; i < l->n; i++) if (strcmp(l->v[i], s) == 0) return 1;
    if (l->n >= RL_MAX_SCAN) return 0;
    if (l->n == l->cap) {
        int nc = l->cap ? l->cap * 2 : 32;
        char **nv = (char **)realloc(l->v, (size_t)nc * sizeof(char *));
        if (!nv) return 0;
        l->v = nv; l->cap = nc;
    }
    dup = (char *)malloc(strlen(s) + 1);
    if (!dup) return 0;
    strcpy(dup, s);
    l->v[l->n++] = dup;
    return 1;
}

static int rl_names_has(const RlNames *l, const char *s)
{
    int i;
    for (i = 0; i < l->n; i++) if (strcmp(l->v[i], s) == 0) return 1;
    return 0;
}

static int rl_add_path_and_dirs(RlNames *files, RlNames *dirs, const char *rel)
{
    char tmp[RL_MAX_REL];
    size_t i, n;
    if (!rl_names_add(files, rel)) return 0;
    n = strlen(rel);
    if (n >= sizeof(tmp)) return 0;
    memcpy(tmp, rel, n + 1);
    for (i = 0; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (!rl_names_add(dirs, tmp)) return 0;
            tmp[i] = '/';
        }
    }
    return 1;
}

#ifdef _WIN32
static int rl_walk(const char *abs, const char *rel, RlNames *out, RlNames *dirs)
{
    char pattern[RL_MAX_PATH + 8];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    if (strlen(abs) + 4 >= sizeof(pattern)) return -1;
    snprintf(pattern, sizeof(pattern), "%s/*", abs);
    h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char child_abs[RL_MAX_PATH], child_rel[RL_MAX_REL];
        int is_dir;
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (snprintf(child_rel, sizeof(child_rel), "%s%s%s", rel, rel[0] ? "/" : "", fd.cFileName) >= (int)sizeof(child_rel)) {
            FindClose(h); return -1;
        }
        if (snprintf(child_abs, sizeof(child_abs), "%s/%s", abs, fd.cFileName) >= (int)sizeof(child_abs)) {
            FindClose(h); return -1;
        }
        if (out->n >= RL_MAX_SCAN || dirs->n >= RL_MAX_SCAN) { FindClose(h); return -1; }
        is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (is_dir) {
            if (!rl_names_add(dirs, child_rel)) { FindClose(h); return -1; }
            if (rl_walk(child_abs, child_rel, out, dirs) != 0) { FindClose(h); return -1; }
        }
        else if (!rl_names_add(out, child_rel)) { FindClose(h); return -1; }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return 0;
}
#else
static int rl_walk(const char *abs, const char *rel, RlNames *out, RlNames *dirs)
{
    DIR *d = opendir(abs);
    struct dirent *de;
    if (!d) return 0;
    while ((de = readdir(d)) != NULL) {
        char child_abs[RL_MAX_PATH], child_rel[RL_MAX_REL];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (snprintf(child_rel, sizeof(child_rel), "%s%s%s", rel, rel[0] ? "/" : "", de->d_name) >= (int)sizeof(child_rel)) { closedir(d); return -1; }
        if (snprintf(child_abs, sizeof(child_abs), "%s/%s", abs, de->d_name) >= (int)sizeof(child_abs)) { closedir(d); return -1; }
        if (out->n >= RL_MAX_SCAN || dirs->n >= RL_MAX_SCAN) { closedir(d); return -1; }
        if (stat(child_abs, &st) == 0 && S_ISDIR(st.st_mode)) {
            if (!rl_names_add(dirs, child_rel)) { closedir(d); return -1; }
            if (rl_walk(child_abs, child_rel, out, dirs) != 0) { closedir(d); return -1; }
        }
        else if (!rl_names_add(out, child_rel)) { closedir(d); return -1; }
    }
    closedir(d);
    return 0;
}
#endif

/* Check structural entry types before reading pins.
 *
 * volumes/ and index/ are required structural directories for every release
 * edition (the writer emits both even for a 0-included reference release).
 * A regular file in their place must be classified UNTRUSTED (16) BEFORE any
 * catalog/index pin read: otherwise a missing index snapshot / volume
 * manifest pin masks the type error as OFFLINE (14), and the typed check in
 * rl_check_physical becomes unreachable for index-as-file.  Missing required
 * directories stay OFFLINE (14).  The full strict physical allowlist check in
 * rl_check_physical still runs later. */
static int rl_check_structural_types(const char *dir, char *error, size_t error_len)
{
    static const char *const names[] = {"volumes", "index"};
    RlNames files, dirs;
    int rc = HOLO_RELEASE_OK;
    size_t i;
    memset(&files, 0, sizeof(files));
    memset(&dirs, 0, sizeof(dirs));
    if (rl_walk(dir, "", &files, &dirs) != 0) {
        rc = HOLO_RELEASE_EUNTRUSTED;
        rl_err(error, error_len, "release directory cannot be enumerated");
        goto done;
    }
    for (i = 0; i < 2; i++) {
        if (rl_names_has(&dirs, names[i])) continue;
        if (rl_names_has(&files, names[i])) {
            rl_err(error, error_len, "release structural path must be a directory: %s", names[i]);
            rc = HOLO_RELEASE_EUNTRUSTED;
            goto done;
        }
        rl_err(error, error_len, "release directory is missing required directory: %s", names[i]);
        rc = HOLO_RELEASE_EOFFLINE;
        goto done;
    }
done:
    rl_names_free(&files);
    rl_names_free(&dirs);
    return rc;
}

static int rl_check_physical(const char *dir, const HoloJsonValue *root, char *error, size_t error_len)
{
    RlNames exp_files, exp_dirs, act_files, act_dirs;
    const HoloJsonValue *vols, *idx;
    const char *ip;
    int rc = HOLO_RELEASE_OK;
    size_t i, j, n;
    memset(&exp_files, 0, sizeof(exp_files));
    memset(&exp_dirs, 0, sizeof(exp_dirs));
    memset(&act_files, 0, sizeof(act_files));
    memset(&act_dirs, 0, sizeof(act_dirs));
    /* T36/T41: expected names are tracked with their physical kind.  The
     * structural directories volumes/ and index/ are always required (the
     * writer emits them even for a 0-included reference release) and must be
     * directories, never regular files. */
    if (!rl_add_path_and_dirs(&exp_files, &exp_dirs, "release.json") ||
        !rl_add_path_and_dirs(&exp_files, &exp_dirs, "volume-set.json") ||
        !rl_names_add(&exp_dirs, "volumes") || !rl_names_add(&exp_dirs, "index")) { rc = HOLO_RELEASE_EIO; goto done; }
    vols = rl_jget(root, "volumes");
    n = (vols && holo_json_type(vols) == HOLO_JSON_ARRAY) ? holo_json_size(vols) : 0;
    for (i = 0; i < n; i++) {
        const HoloJsonValue *v = holo_json_at(vols, i);
        const char *man = rl_jstr(v, "manifest");
        const HoloJsonValue *parts = rl_jget(v, "parts");
        size_t pn = (parts && holo_json_type(parts) == HOLO_JSON_ARRAY) ? holo_json_size(parts) : 0;
        if (!man || !rl_add_path_and_dirs(&exp_files, &exp_dirs, man)) { rc = HOLO_RELEASE_EUNTRUSTED; rl_err(error, error_len, "bad volume manifest path"); goto done; }
        for (j = 0; j < pn; j++) {
            const char *pp = rl_jstr(holo_json_at(parts, j), "path");
            if (!pp || !rl_add_path_and_dirs(&exp_files, &exp_dirs, pp)) { rc = HOLO_RELEASE_EUNTRUSTED; rl_err(error, error_len, "bad volume part path"); goto done; }
        }
    }
    idx = rl_jget(root, "index");
    ip = idx ? rl_jstr(idx, "path") : NULL;
    if (!ip || !rl_add_path_and_dirs(&exp_files, &exp_dirs, ip)) { rc = HOLO_RELEASE_EUNTRUSTED; rl_err(error, error_len, "bad index path"); goto done; }
    if (rl_walk(dir, "", &act_files, &act_dirs) != 0) {
        rc = HOLO_RELEASE_EUNTRUSTED; rl_err(error, error_len, "release directory cannot be enumerated"); goto done;
    }
    for (i = 0; i < (size_t)act_files.n; i++) {
        if (!rl_names_has(&exp_files, act_files.v[i])) {
            if (rl_names_has(&exp_dirs, act_files.v[i]))
                rl_err(error, error_len, "release path must be a directory, found a file: %s", act_files.v[i]);
            else
                rl_err(error, error_len, "release directory contains an unexpected entry: %s", act_files.v[i]);
            rc = HOLO_RELEASE_EUNTRUSTED; goto done;
        }
    }
    for (i = 0; i < (size_t)act_dirs.n; i++) {
        if (!rl_names_has(&exp_dirs, act_dirs.v[i])) {
            rl_err(error, error_len, "release directory contains an unexpected directory: %s", act_dirs.v[i]);
            rc = HOLO_RELEASE_EUNTRUSTED; goto done;
        }
    }
    /* Every expected file must exist as a regular file and every expected
     * directory (including the two structural ones) as a directory. */
    for (i = 0; i < (size_t)exp_files.n; i++) {
        if (rl_names_has(&act_files, exp_files.v[i])) continue;
        if (rl_names_has(&act_dirs, exp_files.v[i])) {
            rl_err(error, error_len, "release path is a directory, expected a file: %s", exp_files.v[i]);
            rc = HOLO_RELEASE_EUNTRUSTED; goto done;
        }
        rl_err(error, error_len, "release file is missing: %s", exp_files.v[i]);
        rc = HOLO_RELEASE_EOFFLINE; goto done;
    }
    for (i = 0; i < (size_t)exp_dirs.n; i++) {
        if (rl_names_has(&act_dirs, exp_dirs.v[i])) continue;
        if (rl_names_has(&act_files, exp_dirs.v[i])) {
            rl_err(error, error_len, "release structural path must be a directory: %s", exp_dirs.v[i]);
            rc = HOLO_RELEASE_EUNTRUSTED; goto done;
        }
        rl_err(error, error_len, "release directory is missing required directory: %s", exp_dirs.v[i]);
        rc = HOLO_RELEASE_EOFFLINE; goto done;
    }
done:
    rl_names_free(&exp_files);
    rl_names_free(&exp_dirs);
    rl_names_free(&act_files);
    rl_names_free(&act_dirs);
    return rc;
}

static int rl_check_catalog_pins(const char *dir, const HoloJsonValue *root,
                                 const HoloJsonValue *cat, RlSnapshot *s,
                                 char *error, size_t error_len)
{
    const HoloJsonValue *rvols = rl_jget(root, "volumes");
    const HoloJsonValue *cvols = rl_jget(cat, "volumes");
    const HoloJsonValue *ridx = rl_jget(root, "index");
    const HoloJsonValue *cidx = rl_jget(cat, "index");
    const HoloJsonValue *set = rl_jget(root, "set");
    long long v;
    size_t i, n, j;
    if (!set || holo_json_type(set) != HOLO_JSON_OBJECT) { rl_err(error, error_len, "release set pin is missing"); return HOLO_RELEASE_EUNTRUSTED; }
    {
        static const char *const set_keys[] = {"path", "sha256", "generation", "volumes", "objects", "bytes"};
        if (!rl_keys_allowed(set, set_keys, 6)) { rl_err(error, error_len, "release set pin has unknown keys"); return HOLO_RELEASE_EUNTRUSTED; }
    }
    if (!rl_jstr(set, "path") || strcmp(rl_jstr(set, "path"), "volume-set.json") != 0) {
        rl_err(error, error_len, "release set.path must be volume-set.json"); return HOLO_RELEASE_EUNTRUSTED;
    }
    if (!rvols || holo_json_type(rvols) != HOLO_JSON_ARRAY ||
        !cvols || holo_json_type(cvols) != HOLO_JSON_ARRAY ||
        holo_json_size(rvols) != holo_json_size(cvols)) {
        rl_err(error, error_len, "release volumes do not match the catalog"); return HOLO_RELEASE_EUNTRUSTED;
    }
    if (!rl_jint(cat, "generation", &v) || !rl_jint(set, "generation", &v)) { rl_err(error, error_len, "generation pin missing"); return HOLO_RELEASE_EUNTRUSTED; }
    {
        long long rg, cg, so, sb, sv;
        if (!rl_jint(set, "generation", &rg) || !rl_jint(cat, "generation", &cg) || rg != cg ||
            !rl_jint(set, "objects", &so) || so != s->unique_included_blobs ||
            !rl_jint(set, "bytes", &sb) || sb != s->included_bytes ||
            !rl_jint(set, "volumes", &sv) || sv != (long long)holo_json_size(cvols)) {
            rl_err(error, error_len, "release set pins contradict the catalog/snapshot"); return HOLO_RELEASE_EUNTRUSTED;
        }
    }
    n = holo_json_size(rvols);
    for (i = 0; i < n; i++) {
        const HoloJsonValue *rv = holo_json_at(rvols, i), *cv = holo_json_at(cvols, i);
        const char *a, *b;
        char ha[65], hb[65];
        const HoloJsonValue *rp, *cp;
        if (!rv || !cv || holo_json_type(rv) != HOLO_JSON_OBJECT || holo_json_type(cv) != HOLO_JSON_OBJECT) {
            rl_err(error, error_len, "volume entry is not an object"); return HOLO_RELEASE_EUNTRUSTED;
        }
        {
            static const char *const vol_keys[] = {"id", "manifest", "manifest_sha256", "parts"};
            if (!rl_keys_allowed(rv, vol_keys, 4)) { rl_err(error, error_len, "release volume entry has unknown keys"); return HOLO_RELEASE_EUNTRUSTED; }
        }
        a = rl_jstr(rv, "id"); b = rl_jstr(cv, "id");
        if (!a || !b || strcmp(a, b) != 0) { rl_err(error, error_len, "volume id pin mismatch"); return HOLO_RELEASE_EUNTRUSTED; }
        a = rl_jstr(rv, "manifest"); b = rl_jstr(cv, "manifest");
        if (!a || !b || !rl_safe_relpath(a) || strcmp(a, b) != 0) { rl_err(error, error_len, "volume manifest path pin mismatch/unsafe"); return HOLO_RELEASE_EUNTRUSTED; }
        if (!rl_jhex(rv, "manifest_sha256", ha) || !rl_jhex(cv, "manifest_sha256", hb) || strcmp(ha, hb) != 0) {
            rl_err(error, error_len, "volume manifest sha pin mismatch"); return HOLO_RELEASE_EUNTRUSTED;
        }
        {
            char mfull[RL_MAX_PATH];
            char got[65];
            snprintf(mfull, sizeof(mfull), "%s/%s", dir, a);
            if (rl_sha256_file(mfull, got, NULL) != 0 || strcmp(got, ha) != 0) {
                rl_err(error, error_len, "volume manifest %s is missing or does not match its pin", a);
                return HOLO_RELEASE_EOFFLINE;
            }
        }
        rp = rl_jget(rv, "parts"); cp = rl_jget(cv, "parts");
        if (!rp || !cp || holo_json_type(rp) != HOLO_JSON_ARRAY || holo_json_type(cp) != HOLO_JSON_ARRAY ||
            holo_json_size(rp) != holo_json_size(cp)) {
            rl_err(error, error_len, "volume parts pin mismatch"); return HOLO_RELEASE_EUNTRUSTED;
        }
        for (j = 0; j < holo_json_size(rp); j++) {
            const HoloJsonValue *rpart = holo_json_at(rp, j), *cpart = holo_json_at(cp, j);
            const char *rpp, *cpp;
            long long rb, rpb, cb, cpb;
            char rsha[65], csha[65];
            static const char *const part_keys[] = {"path", "bytes", "plain_bytes", "sha256"};
            if (!rl_keys_allowed(rpart, part_keys, 4) || !rl_keys_allowed(cpart, part_keys, 4)) {
                rl_err(error, error_len, "volume part pin has unknown keys"); return HOLO_RELEASE_EUNTRUSTED;
            }
            rpp = rl_jstr(rpart, "path"); cpp = rl_jstr(cpart, "path");
            if (!rpp || !cpp || !rl_safe_relpath(rpp) || strcmp(rpp, cpp) != 0 ||
                !rl_jint(rpart, "bytes", &rb) || !rl_jint(cpart, "bytes", &cb) || rb != cb ||
                !rl_jint(rpart, "plain_bytes", &rpb) || !rl_jint(cpart, "plain_bytes", &cpb) || rpb != cpb ||
                !rl_jhex(rpart, "sha256", rsha) || !rl_jhex(cpart, "sha256", csha) || strcmp(rsha, csha) != 0) {
                rl_err(error, error_len, "volume part pin mismatch"); return HOLO_RELEASE_EUNTRUSTED;
            }
            {
                char pfull[RL_MAX_PATH], got[65];
                long long sz = 0;
                snprintf(pfull, sizeof(pfull), "%s/%s", dir, rpp);
                if (rl_sha256_file(pfull, got, &sz) != 0) {
                    rl_err(error, error_len, "volume part %s is missing", rpp); return HOLO_RELEASE_EOFFLINE;
                }
                if (strcmp(got, rsha) != 0 || sz != rb) {
                    rl_err(error, error_len, "volume part %s does not match its pin", rpp); return HOLO_RELEASE_ECORRUPT;
                }
            }
        }
    }
    if (!ridx || !cidx || holo_json_type(ridx) != HOLO_JSON_OBJECT || holo_json_type(cidx) != HOLO_JSON_OBJECT) {
        rl_err(error, error_len, "index pin is missing"); return HOLO_RELEASE_EUNTRUSTED;
    }
    {
        static const char *const idx_keys[] = {"path", "sha256"};
        if (!rl_keys_allowed(ridx, idx_keys, 2)) { rl_err(error, error_len, "release index pin has unknown keys"); return HOLO_RELEASE_EUNTRUSTED; }
    }
    {
        const char *a = rl_jstr(ridx, "path"), *b = rl_jstr(cidx, "path");
        char ha[65], hb[65], got[65], full[RL_MAX_PATH];
        if (!a || !b || !rl_safe_relpath(a) || strcmp(a, b) != 0 || !rl_jhex(ridx, "sha256", ha) ||
            !rl_jhex(cidx, "sha256", hb) || strcmp(ha, hb) != 0) {
            rl_err(error, error_len, "index pin does not match the catalog"); return HOLO_RELEASE_EUNTRUSTED;
        }
        snprintf(full, sizeof(full), "%s/%s", dir, a);
        if (rl_sha256_file(full, got, NULL) != 0) { rl_err(error, error_len, "index snapshot is missing"); return HOLO_RELEASE_EOFFLINE; }
        if (strcmp(got, ha) != 0) { rl_err(error, error_len, "index snapshot does not match its pin"); return HOLO_RELEASE_ECORRUPT; }
    }
    return HOLO_RELEASE_OK;
}

int holo_release_verify(const char *release_dir, int deep, char **json,
                        char *error, size_t error_len)
{
    HoloJson *doc = NULL;
    const HoloJsonValue *root = NULL;
    RlSnapshot s;
    RlBuf b;
    char *cat_text = NULL;
    size_t cat_len = 0;
    char cat_sha[65], cpath[RL_MAX_PATH];
    HoloJson *cat_doc = NULL;
    char *vjson = NULL;
    int rc, rc2;
    if (!release_dir || !release_dir[0]) { rl_err(error, error_len, "release directory required"); return HOLO_RELEASE_EINVAL; }
    if (json) *json = NULL;
    rc = rl_parse_manifest(release_dir, &doc, &root, &s, error, error_len);
    if (rc != HOLO_RELEASE_OK) goto done;
    /* Type errors (volumes/index replaced by regular files) must win over
     * catalog/index pin-missing errors for every release edition. */
    rc = rl_check_structural_types(release_dir, error, error_len);
    if (rc != HOLO_RELEASE_OK) goto done;
    {
        const HoloJsonValue *set = rl_jget(root, "set");
        char pin[65];
        if (!set || !rl_jhex(set, "sha256", pin)) { rl_err(error, error_len, "release set.sha256 pin is missing"); rc = HOLO_RELEASE_EUNTRUSTED; goto done; }
        snprintf(cpath, sizeof(cpath), "%s/volume-set.json", release_dir);
        if (rl_read_file(cpath, &cat_text, &cat_len, 16 * 1024 * 1024) != 0) {
            rl_err(error, error_len, "volume-set.json is missing"); rc = HOLO_RELEASE_EFORMAT; goto done;
        }
        holo_sha256_hex(cat_text, cat_len, cat_sha);
        if (strcmp(cat_sha, pin) != 0) {
            rl_err(error, error_len, "volume-set.json does not match release set.sha256"); rc = HOLO_RELEASE_ECORRUPT; goto done;
        }
        cat_doc = holo_json_parse(cat_text, cat_len, error, error_len);
        if (!cat_doc) { rc = HOLO_RELEASE_EFORMAT; goto done; }
    }
    rc = rl_check_catalog_pins(release_dir, root, holo_json_root(cat_doc), &s, error, error_len);
    if (rc != HOLO_RELEASE_OK) goto done;
    rc = rl_catalog_check_objects(holo_json_root(cat_doc), &s, error, error_len);
    if (rc != HOLO_RELEASE_OK) goto done;
    rc = rl_check_physical(release_dir, root, error, error_len);
    if (rc != HOLO_RELEASE_OK) goto done;
    rc2 = holo_volume_verify(release_dir, deep ? 1 : 0, &vjson, error, error_len);
    if (vjson) { holo_volume_free(vjson); vjson = NULL; }
    if (rc2 != HOLO_RELEASE_OK) { rc = rc2; goto done; }
    rc = HOLO_RELEASE_OK;
    if (json) {
        int i;
        rb_init(&b);
        if (!rb_adds(&b, "{\"format\":\"holo.release.verify.v1\",\"ok\":true,\"release\":") ||
            !rb_jstr(&b, release_dir) || !rb_adds(&b, ",\"name\":") || !rb_jstr(&b, rl_jstr(root, "name")) ||
            !rb_adds(&b, ",\"version\":") || !rb_jstr(&b, rl_jstr(root, "version")) ||
            !rb_adds(&b, ",\"edition\":") || !rb_jstr(&b, rl_jstr(root, "edition")) ||
            !rb_printf(&b, ",\"complete\":%s,\"standalone\":%s,\"deep\":%s,\"snapshot\":",
                       s.complete ? "true" : "false", s.standalone ? "true" : "false", deep ? "true" : "false") ||
            !rl_add_snapshot_fields(&b, &s) ||
            !rb_adds(&b, ",\"capabilities\":") || !rl_add_capabilities(&b, &s) ||
            !rb_adds(&b, ",\"external\":[") ) { rc = HOLO_RELEASE_EIO; rb_free(&b); rl_err(error, error_len, "out of memory"); goto done; }
        {
            int first = 1;
            for (i = 0; i < s.count; i++) {
                const RlEntry *e = &s.entries[i];
                if (e->state == RL_INCLUDED) continue;
                if (!first && !rb_adds(&b, ",")) { rc = HOLO_RELEASE_EIO; break; }
                first = 0;
                if (!rb_adds(&b, "{\"path\":") || !rb_jstr(&b, e->path) || !rb_adds(&b, ",\"blob\":\"") ||
                    !rb_adds(&b, e->blob) || !rb_printf(&b, "\",\"size\":%lld,\"kind\":\"%s\",\"store\":\"%s\",\"state\":\"%s\"}",
                                                          e->size, e->is_text ? "text" : "binary",
                                                          e->store_pool ? "pool" : "repo", rl_state_name(e->state))) {
                    rc = HOLO_RELEASE_EIO; break;
                }
            }
        }
        if (rc == HOLO_RELEASE_OK) {
            if (!rb_adds(&b, "],\"warnings\":[") || !rb_jstr(&b, HOLO_RELEASE_WARNING_EMBEDDED) || !rb_adds(&b, "]}\n")) rc = HOLO_RELEASE_EIO;
        }
        if (rc == HOLO_RELEASE_OK) *json = rb_detach(&b);
        else rb_free(&b);
    }
done:
    holo_json_free(doc);
    holo_json_free(cat_doc);
    free(cat_text);
    rl_snapshot_free(&s);
    return rc;
}

/* ------------------------------------------------------------------ */
/* read / search wrappers                                              */
/* ------------------------------------------------------------------ */

static int rl_load_manifest_light(const char *dir, RlSnapshot *s, char *error, size_t error_len)
{
    HoloJson *doc = NULL;
    const HoloJsonValue *root = NULL;
    int rc = rl_parse_manifest(dir, &doc, &root, s, error, error_len);
    holo_json_free(doc);
    return rc;
}

int holo_release_read(const char *release_dir, const char *object_ref,
                      uint8_t **data, size_t *out_len, char *error, size_t error_len)
{
    RlSnapshot s;
    uint8_t *d = NULL;
    size_t len = 0;
    char verr[512] = {0};
    int rc, i;
    if (!release_dir || !object_ref || !data || !out_len) {
        rl_err(error, error_len, "read requires release directory and object reference");
        return HOLO_RELEASE_EINVAL;
    }
    *data = NULL; *out_len = 0;
    memset(&s, 0, sizeof(s));
    rc = rl_load_manifest_light(release_dir, &s, error, error_len);
    if (rc != HOLO_RELEASE_OK) return rc;
    rc = holo_volume_read(release_dir, object_ref, &d, &len, verr, sizeof(verr));
    if (rc == 0) {
        *data = d; *out_len = len;
        rl_snapshot_free(&s);
        return HOLO_RELEASE_OK;
    }
    /* If the requested reference exists in the pinned tree but was not
     * copied into this release, say so explicitly. */
    for (i = 0; i < s.count; i++) {
        const RlEntry *e = &s.entries[i];
        if (strcmp(e->path, object_ref) == 0 || strcmp(e->blob, object_ref) == 0) {
            if (e->state != RL_INCLUDED) {
                rl_err(error, error_len,
                       "reference %s (%s, blob %s, %lld bytes) is %s and is not included in this %s release",
                       e->path, e->store_pool ? "shared pool" : "repository", e->blob, e->size,
                       e->state == RL_EXTERNAL ? "an external shared-pool reference" : "missing at export time",
                       s.edition == HOLO_RELEASE_EDITION_REFERENCE ? "reference" : "standalone");
                rl_snapshot_free(&s);
                return HOLO_RELEASE_EOFFLINE;
            }
        }
    }
    rl_err(error, error_len, "read failed: %s", verr[0] ? verr : "object not available");
    rl_snapshot_free(&s);
    return rc;
}

int holo_release_search(const char *release_dir, const char *needle,
                        char **json, char *error, size_t error_len)
{
    RlSnapshot s;
    char *vjson = NULL;
    char verr[512] = {0};
    HoloJson *vdoc = NULL;
    const HoloJsonValue *vroot, *vhits;
    RlBuf b;
    int rc, src_rc, i;
    int vcomplete = 0, complete;
    if (json) *json = NULL;
    if (!release_dir || !needle || !needle[0] || !json) {
        rl_err(error, error_len, "search requires release directory and non-empty needle");
        return HOLO_RELEASE_EINVAL;
    }
    memset(&s, 0, sizeof(s));
    rc = rl_load_manifest_light(release_dir, &s, error, error_len);
    if (rc != HOLO_RELEASE_OK) return rc;
    src_rc = holo_volume_search(release_dir, needle, &vjson, verr, sizeof(verr));
    if (src_rc != HOLO_RELEASE_OK && src_rc != HOLO_RELEASE_EINCOMPLETE) {
        rl_err(error, error_len, "search failed: %s", verr[0] ? verr : "volume search rejected");
        free(vjson);
        rl_snapshot_free(&s);
        return src_rc;
    }
    if (!vjson) { rl_snapshot_free(&s); rl_err(error, error_len, "search returned no result"); return HOLO_RELEASE_EIO; }
    vdoc = holo_json_parse(vjson, strlen(vjson), error, error_len);
    if (!vdoc) { free(vjson); rl_snapshot_free(&s); return HOLO_RELEASE_EFORMAT; }
    vroot = holo_json_root(vdoc);
    if (!rl_jbool(vroot, "complete", &vcomplete)) vcomplete = 0;
    complete = vcomplete;
    for (i = 0; i < s.count; i++) {
        const RlEntry *e = &s.entries[i];
        if (e->state != RL_INCLUDED && e->is_text) complete = 0;
    }
    rb_init(&b);
    vhits = rl_jget(vroot, "hits");
    {
        long long scanned = 0, text_objects = 0;
        const char *idx = rl_jstr(vroot, "index");
        const char *idx_state = rl_jstr(vroot, "index_state");
        long long gen = 0;
        rl_jint(vroot, "scanned", &scanned);
        rl_jint(vroot, "text_objects", &text_objects);
        rl_jint(vroot, "generation", &gen);
        if (!rb_adds(&b, "{\"format\":\"holo.release.search.v1\",\"release\":") || !rb_jstr(&b, release_dir) ||
            !rb_adds(&b, ",\"needle\":") || !rb_jstr(&b, needle) ||
            !rb_adds(&b, ",\"edition\":") || !rb_jstr(&b, s.edition == HOLO_RELEASE_EDITION_REFERENCE ? "reference" : "standalone") ||
            !rb_printf(&b, ",\"status\":\"%s\",\"complete\":%s,\"hits\":[", complete ? "ok" : "incomplete", complete ? "true" : "false")) { rc = HOLO_RELEASE_EIO; goto build_done; }
        if (vhits && holo_json_type(vhits) == HOLO_JSON_ARRAY) {
            size_t k, hn = holo_json_size(vhits);
            for (k = 0; k < hn; k++) {
                const HoloJsonValue *h = holo_json_at(vhits, k);
                const char *sha = rl_jstr(h, "sha");
                long long off = 0, cnt = 0;
                const HoloJsonValue *names = rl_jget(h, "names");
                size_t j, nn;
                if (!sha || !rl_jint(h, "offset", &off) || !rl_jint(h, "count", &cnt) ||
                    !names || holo_json_type(names) != HOLO_JSON_ARRAY) continue;
                if (!rb_adds(&b, "{\"sha\":\"") || !rb_adds(&b, sha) || !rb_printf(&b, "\",\"offset\":%lld,\"count\":%lld,\"names\":[", off, cnt)) { rc = HOLO_RELEASE_EIO; goto build_done; }
                nn = holo_json_size(names);
                for (j = 0; j < nn; j++) {
                    const char *nm = holo_json_get_string(holo_json_at(names, j), NULL);
                    if (!nm) continue;
                    if (j && !rb_adds(&b, ",")) { rc = HOLO_RELEASE_EIO; goto build_done; }
                    if (!rb_jstr(&b, nm)) { rc = HOLO_RELEASE_EIO; goto build_done; }
                }
                if (!rb_adds(&b, "]}")) { rc = HOLO_RELEASE_EIO; goto build_done; }
            }
        }
        if (!rb_printf(&b, "],\"scanned\":%lld,\"included_text_objects\":%lld,\"missing\":[", scanned, text_objects)) { rc = HOLO_RELEASE_EIO; goto build_done; }
        {
            const HoloJsonValue *vm = rl_jget(vroot, "missing");
            int first = 1;
            if (vm && holo_json_type(vm) == HOLO_JSON_ARRAY) {
                size_t k, mn = holo_json_size(vm);
                for (k = 0; k < mn; k++) {
                    const char *ms = holo_json_get_string(holo_json_at(vm, k), NULL);
                    if (!ms) continue;
                    if (!first && !rb_adds(&b, ",")) { rc = HOLO_RELEASE_EIO; goto build_done; }
                    first = 0;
                    if (!rb_jstr(&b, ms)) { rc = HOLO_RELEASE_EIO; goto build_done; }
                }
            }
        }
        if (!rb_adds(&b, "],\"uncovered_external\":[")) { rc = HOLO_RELEASE_EIO; goto build_done; }
        {
            int first = 1;
            for (i = 0; i < s.count; i++) {
                const RlEntry *e = &s.entries[i];
                if (e->state == RL_INCLUDED || !e->is_text) continue;
                if (!first && !rb_adds(&b, ",")) { rc = HOLO_RELEASE_EIO; goto build_done; }
                first = 0;
                if (!rb_adds(&b, "{\"path\":") || !rb_jstr(&b, e->path) || !rb_adds(&b, ",\"blob\":\"") ||
                    !rb_adds(&b, e->blob) || !rb_printf(&b, "\",\"size\":%lld,\"state\":\"%s\",\"reason\":\"%s\"}",
                                                          e->size, rl_state_name(e->state), rl_reason_name(e))) { rc = HOLO_RELEASE_EIO; goto build_done; }
            }
        }
        if (!rb_adds(&b, "],\"index\":") || !rb_jstr(&b, idx ? idx : "") ||
            !rb_adds(&b, ",\"index_state\":") || !rb_jstr(&b, idx_state ? idx_state : "") ||
            !rb_printf(&b, ",\"generation\":%lld}\n", gen)) { rc = HOLO_RELEASE_EIO; goto build_done; }
    }
    *json = rb_detach(&b);
    rc = complete ? HOLO_RELEASE_OK : HOLO_RELEASE_EINCOMPLETE;
    if (!complete) rl_err(error, error_len, "search coverage is incomplete: external or missing text entries are not included");
build_done:
    if (rc != HOLO_RELEASE_OK && *json == NULL) rb_free(&b);
    free(vjson);
    holo_json_free(vdoc);
    rl_snapshot_free(&s);
    return rc;
}

/* ------------------------------------------------------------------ */
/* export                                                              */
/* ------------------------------------------------------------------ */

static int rl_normalize_dest(const char *dest, char *out, size_t cap)
{
    size_t n, i;
    if (!dest || !dest[0]) return 0;
    n = strlen(dest);
    if (n >= cap) return 0;
    memcpy(out, dest, n + 1);
    while (n > 1 && (out[n - 1] == '/' || out[n - 1] == '\\')) out[--n] = '\0';
    if (!strcmp(out, ".") || !strcmp(out, "/")) return 0;
    for (i = 0; i < n; i++) if (out[i] == '\\') out[i] = '/';
    return 1;
}

int holo_release_export(const char *repo_root, const char *dest_dir,
                        const HoloReleaseOptions *options, char **json,
                        char *error, size_t error_len)
{
    RlSnapshot s;
    char dest[RL_MAX_PATH], stage[RL_MAX_PATH];
    HoloReleaseOptions opts;
    HoloVolumeInput *inputs = NULL;
    int input_count = 0, i, rc = HOLO_RELEASE_OK;
    HoloVolumePlanOptions vopts;
    HoloVolumeCommitResult commit;
    char *vjson = NULL, *cat_text = NULL, *rel_text = NULL;
    size_t cat_len = 0, rel_len = 0;
    HoloJson *cat_doc = NULL;
    char cat_sha[65], rel_sha[65], created[64];
    RlBuf b;
    int made_stage = 0;

    if (json) *json = NULL;
    if (!repo_root || !options) { rl_err(error, error_len, "export requires repo root and options"); return HOLO_RELEASE_EINVAL; }
    opts = *options;
    if (!rl_safe_token(opts.name) || !rl_safe_token(opts.version)) {
        rl_err(error, error_len, "release --name and --version are required safe tokens ([A-Za-z0-9][A-Za-z0-9._-]{0,127})");
        return HOLO_RELEASE_EINVAL;
    }
    if (opts.edition != HOLO_RELEASE_EDITION_STANDALONE && opts.edition != HOLO_RELEASE_EDITION_REFERENCE) {
        rl_err(error, error_len, "release edition must be explicitly standalone or reference");
        return HOLO_RELEASE_EINVAL;
    }
    if (!rl_normalize_dest(dest_dir, dest, sizeof(dest))) {
        rl_err(error, error_len, "invalid destination directory: %s", dest_dir ? dest_dir : "(null)");
        return HOLO_RELEASE_EINVAL;
    }
    {
        int ds = holo_path_state(dest);
        if (ds != 0) {
            rl_err(error, error_len, ds == 1 ? "destination already exists (releases are immutable; choose a new path): %s"
                                             : "cannot determine destination state: %s", dest);
            return HOLO_RELEASE_EEXISTS;
        }
    }
    memset(&s, 0, sizeof(s));
    rc = rl_capture(repo_root, opts.edition, &opts, &s, error, error_len);
    if (rc != HOLO_RELEASE_OK) return rc;
    if (opts.edition == HOLO_RELEASE_EDITION_STANDALONE && !s.complete) {
        int j;
        for (j = 0; j < s.count; j++) {
            if (s.entries[j].state == RL_MISSING) {
                rl_err(error, error_len, "required content is missing: %d of %d pinned entries unavailable (first: %s, blob %s); nothing exported",
                       s.missing_count, s.count, s.entries[j].path, s.entries[j].blob);
                break;
            }
        }
        rl_snapshot_free(&s);
        return HOLO_RELEASE_EINCOMPLETE;
    }
    inputs = (HoloVolumeInput *)calloc((size_t)(s.count > 0 ? s.count : 1), sizeof(HoloVolumeInput));
    if (!inputs) { rl_snapshot_free(&s); rl_err(error, error_len, "out of memory"); return HOLO_RELEASE_EIO; }
    for (i = 0; i < s.count; i++) {
        RlEntry *e = &s.entries[i];
        if (e->state != RL_INCLUDED) continue;
        inputs[input_count].name = e->path;
        inputs[input_count].purpose = e->is_text ? "text" : "binary";
        inputs[input_count].kind = e->is_text ? "text" : "binary";
        inputs[input_count].group = NULL;
        inputs[input_count].names = NULL;
        inputs[input_count].name_count = 0;
        inputs[input_count].data = e->data ? e->data : (const uint8_t *)"";
        inputs[input_count].len = e->len;
        inputs[input_count].deps = NULL;
        inputs[input_count].dep_count = 0;
        input_count++;
    }
    /* choose an unused sibling staging path */
    {
        int k, ok = 0;
        for (k = 0; k < 32; k++) {
            if (k == 0) snprintf(stage, sizeof(stage), "%s.staging-%ld", dest, RL_PID());
            else snprintf(stage, sizeof(stage), "%s.staging-%ld-%d", dest, RL_PID(), k);
            if ((int)strlen(stage) >= (int)sizeof(stage) - 8) break;
            if (holo_path_state(stage) == 0) { ok = 1; break; }
        }
        if (!ok) {
            rl_err(error, error_len, "cannot allocate a staging path next to %s", dest);
            rc = HOLO_RELEASE_EEXISTS;
            goto done;
        }
    }
    memset(&vopts, 0, sizeof(vopts));
    vopts.set_id = opts.name;
    vopts.strategy = (opts.strategy == 0) ? HOLO_VOLUME_STRATEGY_PURPOSE : opts.strategy;
    if (vopts.strategy < HOLO_VOLUME_STRATEGY_CAPACITY || vopts.strategy > HOLO_VOLUME_STRATEGY_OBJECT_SET) {
        rl_err(error, error_len, "unknown volume strategy");
        rc = HOLO_RELEASE_EINVAL; goto done;
    }
    vopts.capacity = opts.capacity;
    vopts.block_limit = opts.block_limit;
    vopts.codec = (opts.codec == 1) ? 1 : 0;
    vopts.next_volume = 1;
    vopts.space_budget = opts.space_budget;
    rc = holo_volume_create(stage, inputs, (size_t)input_count, &vopts, &commit, error, error_len);
    if (rc != HOLO_RELEASE_OK) {
        if (holo_path_state(stage) != 0) holo_remove_tree_all(stage);
        goto done;
    }
    made_stage = 1;
    rc = holo_volume_verify(stage, 1, &vjson, error, error_len);
    if (vjson) { holo_volume_free(vjson); vjson = NULL; }
    if (rc != HOLO_RELEASE_OK) goto done;
    {
        char cpath[RL_MAX_PATH];
        snprintf(cpath, sizeof(cpath), "%s/volume-set.json", stage);
        if (rl_read_file(cpath, &cat_text, &cat_len, 16 * 1024 * 1024) != 0) {
            rl_err(error, error_len, "cannot read the fresh catalog");
            rc = HOLO_RELEASE_EIO; goto done;
        }
        holo_sha256_hex(cat_text, cat_len, cat_sha);
        cat_doc = holo_json_parse(cat_text, cat_len, error, error_len);
        if (!cat_doc) { rc = HOLO_RELEASE_EFORMAT; goto done; }
        rc = rl_catalog_check_objects(holo_json_root(cat_doc), &s, error, error_len);
        if (rc != HOLO_RELEASE_OK) goto done;
    }
    rl_now_iso(created, sizeof(created));
    {
        RlBuf mb;
        int brc;
        rb_init(&mb);
        brc = rl_build_manifest_json(&mb, &s, opts.name, opts.version, created, cat_sha,
                                     holo_json_root(cat_doc), error, error_len);
        if (brc != HOLO_RELEASE_OK) { rb_free(&mb); rc = brc; goto done; }
        rel_text = rb_detach(&mb);
        rel_len = strlen(rel_text);
        {
            char rpath[RL_MAX_PATH];
            snprintf(rpath, sizeof(rpath), "%s/release.json", stage);
            if (rl_write_file(rpath, rel_text, rel_len) != 0) {
                rl_err(error, error_len, "cannot write release.json in staging");
                rc = HOLO_RELEASE_EIO; goto done;
            }
        }
        holo_sha256_hex(rel_text, rel_len, rel_sha);
    }
    rc = holo_release_verify(stage, 1, NULL, error, error_len);
    if (rc != HOLO_RELEASE_OK) goto done;
    /* publish: single directory rename, never over an existing destination */
    if (holo_path_state(dest) != 0) {
        rl_err(error, error_len, "destination appeared during export; existing release preserved: %s", dest);
        rc = HOLO_RELEASE_EEXISTS; goto done;
    }
    if (rl_rename_dir(stage, dest) != 0) {
        rl_err(error, error_len, "cannot publish staged release to %s", dest);
        rc = HOLO_RELEASE_ECONFLICT; goto done;
    }
    made_stage = 0;
    if (json) {
        rb_init(&b);
        if (!rb_adds(&b, "{\"format\":\"holo.release.export.v1\",\"ok\":true,\"published\":true,\"release\":") ||
            !rb_jstr(&b, dest) || !rb_adds(&b, ",\"name\":") || !rb_jstr(&b, opts.name) ||
            !rb_adds(&b, ",\"version\":") || !rb_jstr(&b, opts.version) ||
            !rb_adds(&b, ",\"edition\":") || !rb_jstr(&b, opts.edition == HOLO_RELEASE_EDITION_REFERENCE ? "reference" : "standalone") ||
            !rb_adds(&b, ",\"source\":{\"history_mode\":") || !rb_jstr(&b, s.mode) ||
            !rb_adds(&b, ",\"commit\":") || !rb_jstr(&b, s.commit) ||
            !rb_adds(&b, ",\"repo_id\":") || !rb_jstr(&b, s.repo_id) ||
            !rb_adds(&b, "},\"snapshot\":") || !rl_add_snapshot_fields(&b, &s) ||
            !rb_printf(&b, ",\"complete\":%s,\"standalone\":%s,\"capabilities\":",
                       s.complete ? "true" : "false", s.standalone ? "true" : "false") ||
            !rl_add_capabilities(&b, &s) ||
            !rb_adds(&b, ",\"volumes\":") || !rb_printf(&b, "%u", commit.volumes) ||
            !rb_adds(&b, ",\"catalog_sha256\":\"") || !rb_adds(&b, cat_sha) ||
            !rb_adds(&b, "\",\"release_sha256\":\"") || !rb_adds(&b, rel_sha) ||
            !rb_adds(&b, "\"}\n")) {
            rb_free(&b);
            rc = HOLO_RELEASE_EIO; goto done;
        }
        *json = rb_detach(&b);
    }
    rc = HOLO_RELEASE_OK;
done:
    if (rc != HOLO_RELEASE_OK && made_stage) {
        if (holo_path_state(stage) != 0) holo_remove_tree_all(stage);
    } else if (rc != HOLO_RELEASE_OK && stage[0]) {
        if (holo_path_state(stage) != 0) holo_remove_tree_all(stage);
    }
    holo_json_free(cat_doc);
    free(cat_text);
    free(rel_text);
    free(inputs);
    rl_snapshot_free(&s);
    return rc;
}

/* ------------------------------------------------------------------ */
/* CLI dispatcher: holotheca release ...                               */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *pos[8];
    int npos;
    const char *edition, *name, *version, *strategy, *ready_file, *out_path;
    int capacity, block_limit, codec, space_budget, pause_ms;
    int deep, help;
} RlArgs;

static int rl_take(int argc, char **argv, int *i, const char *name, const char **out)
{
    size_t nl = strlen(name);
    if (strncmp(argv[*i], name, nl) != 0) return 0;
    if (argv[*i][nl] == '=') { *out = argv[*i] + nl + 1; return 1; }
    if (argv[*i][nl] == '\0') {
        if (*i + 1 >= argc) return -1;
        *out = argv[++(*i)];
        return 1;
    }
    return 0;
}

static int rl_parse_args(int argc, char **argv, int start, RlArgs *a)
{
    int i;
    memset(a, 0, sizeof(*a));
    a->edition = NULL; a->codec = 0; a->strategy = "purpose";
    for (i = start; i < argc; i++) {
        const char *arg = argv[i], *val = NULL;
        int r;
        if (strcmp(arg, "--") == 0) {
            for (i++; i < argc; i++) if (a->npos < 8) a->pos[a->npos++] = argv[i];
            break;
        }
        if (strncmp(arg, "--", 2) != 0) {
            if (!strcmp(arg, "-h")) { a->help = 1; continue; }
            if (arg[0] == '-' && arg[1]) return 0;
            if (a->npos < 8) a->pos[a->npos++] = arg;
            continue;
        }
        if (!strcmp(arg, "--deep")) { a->deep = 1; continue; }
        if (!strcmp(arg, "--help")) { a->help = 1; continue; }
        r = rl_take(argc, argv, &i, "--edition", &val); if (r < 0) return 0; if (r > 0) { a->edition = val; continue; }
        r = rl_take(argc, argv, &i, "--name", &val); if (r < 0) return 0; if (r > 0) { a->name = val; continue; }
        r = rl_take(argc, argv, &i, "--version", &val); if (r < 0) return 0; if (r > 0) { a->version = val; continue; }
        r = rl_take(argc, argv, &i, "--strategy", &val); if (r < 0) return 0; if (r > 0) { a->strategy = val; continue; }
        r = rl_take(argc, argv, &i, "--ready-file", &val); if (r < 0) return 0; if (r > 0) { a->ready_file = val; continue; }
        r = rl_take(argc, argv, &i, "--out", &val); if (r < 0) return 0; if (r > 0) { a->out_path = val; continue; }
        r = rl_take(argc, argv, &i, "--capacity", &val); if (r < 0) return 0; if (r > 0) { a->capacity = atoi(val); continue; }
        r = rl_take(argc, argv, &i, "--block-limit", &val); if (r < 0) return 0; if (r > 0) { a->block_limit = atoi(val); continue; }
        r = rl_take(argc, argv, &i, "--codec", &val); if (r < 0) return 0; if (r > 0) { a->codec = atoi(val); continue; }
        r = rl_take(argc, argv, &i, "--space-budget", &val); if (r < 0) return 0; if (r > 0) { a->space_budget = atoi(val); continue; }
        r = rl_take(argc, argv, &i, "--pause-ms", &val); if (r < 0) return 0; if (r > 0) { a->pause_ms = atoi(val); continue; }
        return 0;
    }
    return 1;
}

static int rl_parse_edition(const char *s, int *out)
{
    if (!s) return 0;
    if (strcmp(s, "standalone") == 0) { *out = HOLO_RELEASE_EDITION_STANDALONE; return 1; }
    if (strcmp(s, "reference") == 0) { *out = HOLO_RELEASE_EDITION_REFERENCE; return 1; }
    return 0;
}

static const char *RL_USAGE =
    "holotheca release <subcommand> ...\n"
    "  plan <repo> [--edition standalone|reference]\n"
    "  export <repo> <new-dest> --edition standalone|reference --name NAME --version VER\n"
    "         [--strategy capacity|purpose|object-set] [--capacity N] [--block-limit N]\n"
    "         [--codec 0|1] [--space-budget N] [--pause-ms N --ready-file FILE (test hooks)]\n"
    "  verify <release-dir> [--deep]\n"
    "  read <release-dir> <path-or-blob> [--out FILE]\n"
    "  search <release-dir> <needle>\n"
    "Exit codes: 0 ok; 2 usage; otherwise 10 + release code (11 invalid, 12 not found,\n"
    "  13 format, 14 offline, 15 corrupt, 16 untrusted, 17 incomplete, 18 locked,\n"
    "  19 no space, 20 oversize, 21 conflict, 22 readonly, 23 exists, 24 io).\n";

static int rl_emit(char *json, int rc, const char *error)
{
    if (json) {
        fputs(json, stdout);
        fflush(stdout);
        holo_release_free(json);
    } else if (rc != HOLO_RELEASE_OK) {
        const char *p = error ? error : "";
        printf("{\"ok\":false,\"code\":%d,\"error\":\"", rc);
        for (; *p; p++) {
            unsigned char c = (unsigned char)*p;
            if (c == '"' || c == '\\') putchar('\\');
            if (c == '\n') { fputs("\\n", stdout); continue; }
            if (c == '\r') { fputs("\\r", stdout); continue; }
            if (c < 0x20) continue;
            putchar(c);
        }
        printf("\"}\n");
        fflush(stdout);
    }
    return rc == HOLO_RELEASE_OK ? 0 : 10 + rc;
}

int holo_release_main(int argc, char **argv)
{
    const char *sub;
    RlArgs a;
    char error[1024];
    char *json = NULL;
    int rc = HOLO_RELEASE_OK, edition = HOLO_RELEASE_EDITION_STANDALONE;
    error[0] = '\0';
    if (argc < 3) { fputs(RL_USAGE, stderr); return 2; }
    sub = argv[2];
    if (!strcmp(sub, "help") || !strcmp(sub, "--help") || !strcmp(sub, "-h")) { fputs(RL_USAGE, stdout); return 0; }
    if (!rl_parse_args(argc, argv, 3, &a) || a.help) {
        if (a.help) { fputs(RL_USAGE, stdout); return 0; }
        fputs(RL_USAGE, stderr);
        return 2;
    }
    if (!strcmp(sub, "plan")) {
        if (a.npos != 1) { fputs(RL_USAGE, stderr); return 2; }
        if (a.edition && !rl_parse_edition(a.edition, &edition)) { fputs("release: unknown --edition (use standalone|reference)\n", stderr); return 2; }
        rc = holo_release_plan(a.pos[0], edition, &json, error, sizeof(error));
        return rl_emit(json, rc, error);
    }
    if (!strcmp(sub, "export")) {
        HoloReleaseOptions opts;
        if (a.npos != 2) { fputs(RL_USAGE, stderr); return 2; }
        memset(&opts, 0, sizeof(opts));
        opts.name = a.name; opts.version = a.version;
        if (!a.edition || !rl_parse_edition(a.edition, &opts.edition)) {
            fputs("release export: --edition standalone|reference is required\n", stderr);
            return 2;
        }
        if (!a.name || !a.version) { fputs("release export: --name and --version are required\n", stderr); return 2; }
        if (!strcmp(a.strategy, "capacity")) opts.strategy = HOLO_VOLUME_STRATEGY_CAPACITY;
        else if (!strcmp(a.strategy, "purpose")) opts.strategy = HOLO_VOLUME_STRATEGY_PURPOSE;
        else if (!strcmp(a.strategy, "object-set") || !strcmp(a.strategy, "object_set")) opts.strategy = HOLO_VOLUME_STRATEGY_OBJECT_SET;
        else { fputs("release export: unknown --strategy\n", stderr); return 2; }
        if (a.codec != 0 && a.codec != 1) { fputs("release export: --codec must be 0 or 1\n", stderr); return 2; }
        opts.capacity = (size_t)(a.capacity > 0 ? a.capacity : 0);
        opts.block_limit = (size_t)(a.block_limit > 0 ? a.block_limit : 0);
        opts.codec = a.codec;
        opts.space_budget = (size_t)(a.space_budget > 0 ? a.space_budget : 0);
        opts.pause_ms = a.pause_ms;
        opts.ready_file = a.ready_file;
        rc = holo_release_export(a.pos[0], a.pos[1], &opts, &json, error, sizeof(error));
        return rl_emit(json, rc, error);
    }
    if (!strcmp(sub, "verify")) {
        if (a.npos != 1) { fputs(RL_USAGE, stderr); return 2; }
        rc = holo_release_verify(a.pos[0], a.deep, &json, error, sizeof(error));
        return rl_emit(json, rc, error);
    }
    if (!strcmp(sub, "read")) {
        uint8_t *data = NULL;
        size_t len = 0;
        if (a.npos != 2) { fputs(RL_USAGE, stderr); return 2; }
        rc = holo_release_read(a.pos[0], a.pos[1], &data, &len, error, sizeof(error));
        if (rc != HOLO_RELEASE_OK) { free(data); return rl_emit(NULL, rc, error); }
        if (a.out_path) {
            if (rl_write_file(a.out_path, data, len) != 0) {
                free(data);
                rl_err(error, sizeof(error), "cannot write --out file %s", a.out_path);
                return rl_emit(NULL, HOLO_RELEASE_EIO, error);
            }
        } else {
            if (len) fwrite(data, 1, len, stdout);
            fflush(stdout);
        }
        free(data);
        return 0;
    }
    if (!strcmp(sub, "search")) {
        if (a.npos != 2 || !a.pos[1][0]) { fputs(RL_USAGE, stderr); return 2; }
        rc = holo_release_search(a.pos[0], a.pos[1], &json, error, sizeof(error));
        return rl_emit(json, rc, error);
    }
    fputs(RL_USAGE, stderr);
    return 2;
}

void holo_release_free(void *pointer) { free(pointer); }
