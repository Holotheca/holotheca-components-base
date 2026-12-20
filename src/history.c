/*
 * holo-history: WP03 C02/C03/C04. Single-repository immutable commits with
 * full / light / none retention, fixed reader views, restore, rollback and
 * safe trim.  Protocol: holotheca-spec/docs/history-v1.md (ADR-0019).
 *
 * Safety rules (also implemented by the evaluator in the second half):
 *   - every write happens under <root>/.holorepo/LOCK (O_EXCL);
 *   - a commit is visible only after CURRENT was atomically replaced;
 *   - trim markers are written before bytes are deleted and are permanent;
 *   - any corrupt / missing volume / unknown entry / bad marker => the whole
 *     confirm operation performs zero deletion and zero state change;
 *   - shared-pool bytes are never deleted by this module.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _CRT_SECURE_NO_WARNINGS
#include "holo/history.h"
#include "holo/pool.h"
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
#include <fcntl.h>
#include <sys/stat.h>
#include <windows.h>
#define HSLEEP(ms) Sleep((DWORD)(ms))
#define HPID() ((long)_getpid())
#define HSEP '\\'
#else
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <dirent.h>
#define HSLEEP(ms) usleep((useconds_t)(ms) * 1000)
#define HPID() ((long)getpid())
#define HSEP '/'
#endif

#define HP_MAX_PATH 1200
#define HP_MAX_ENTRIES 128
#define HP_MAX_PATHLEN 256
#define HP_MAX_MESSAGE 1024
#define HP_MAX_COMMITS 256

/* ------------------------------------------------------------------ */
/* small utilities                                                     */
/* ------------------------------------------------------------------ */

static void hs_err(char *error, size_t error_len, const char *fmt, ...)
{
    va_list ap;
    if (!error || error_len == 0) return;
    va_start(ap, fmt);
    vsnprintf(error, error_len, fmt, ap);
    va_end(ap);
    error[error_len - 1] = '\0';
}

static int hs_streq(const char *a, const char *b) { return strcmp(a, b) == 0; }

/* F-QC/O5: compare repository/pool paths independent of slash spelling,
 * duplicate separators and a trailing separator (case-insensitive on Windows). */
static int hs_path_eq(const char *a, const char *b)
{
    char na[HP_MAX_PATH], nb[HP_MAX_PATH];
    size_t i = 0;
    const char *p;
    int k;
    for (k = 0; k < 2; k++) {
        char *dst = k == 0 ? na : nb;
        const char *src = k == 0 ? a : b;
        i = 0;
        if (!src) src = "";
        for (p = src; *p && i + 1 < HP_MAX_PATH; p++) {
            if (*p == '\\' || *p == '/') {
                if (i > 0 && dst[i - 1] == '/') continue;
                dst[i++] = '/';
            } else dst[i++] = *p;
        }
        dst[i] = '\0';
        while (i > 1 && dst[i - 1] == '/') dst[--i] = '\0';
    }
#ifdef _WIN32
    return _stricmp(na, nb) == 0;
#else
    return strcmp(na, nb) == 0;
#endif
}

static int hs_is_published(const char *root, const char *commit, const char *current, const char *fallback);

static int hs_ends_ci(const char *s, const char *suffix)
{
    size_t a = strlen(s), b = strlen(suffix);
    size_t i;
    if (b > a) return 0;
    for (i = 0; i < b; i++) {
        unsigned char x = (unsigned char)s[a - b + i];
        unsigned char y = (unsigned char)suffix[i];
        if (tolower(x) != tolower(y)) return 0;
    }
    return 1;
}

static int hs_starts(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static void hs_lower(char *s, size_t cap)
{
    size_t i;
    for (i = 0; s[i] && i + 1 < cap; i++)
        s[i] = (char)tolower((unsigned char)s[i]);
}

static int hs_is_sep(char c) { return c == '/' || c == '\\'; }

static void hs_join(char *out, size_t cap, const char *a, const char *b)
{
    size_t n = strlen(a);
    size_t i;
    if (n >= cap) n = cap - 1;
    for (i = 0; i < n; i++) out[i] = a[i];
    if (n > 0 && !hs_is_sep(out[n - 1]) && n + 1 < cap) out[n++] = '/';
    snprintf(out + n, cap - n, "%s", b);
}

static int hs_path_exists(const char *p)
{
    return holo_path_state(p) == 1;
}

static int hs_is_dir(const char *p)
{
    struct stat st;
    if (stat(p, &st) != 0) return 0;
    return (st.st_mode & S_IFMT) == S_IFDIR;
}

static int hs_ensure_dir(const char *path)
{
#ifdef _WIN32
    if (_mkdir(path) == 0) return 0;
#else
    if (mkdir(path, 0777) == 0) return 0;
#endif
    if (errno == EEXIST && hs_is_dir(path)) return 0;
    return -1;
}

static int hs_mkdir_p(const char *path)
{
    char tmp[HP_MAX_PATH];
    size_t n, i;
    if (!path || !*path) return -1;
    snprintf(tmp, sizeof(tmp), "%s", path);
    n = strlen(tmp);
    for (i = 1; i < n; i++) {
        if (hs_is_sep(tmp[i])) {
            char save = tmp[i];
            /* skip drive letter colon and UNC prefix */
            if (i == 2 && tmp[1] == ':') continue;
            tmp[i] = '\0';
            if (tmp[0] && hs_ensure_dir(tmp) != 0) { tmp[i] = save; return -1; }
            tmp[i] = save;
        }
    }
    if (hs_ensure_dir(tmp) != 0) return -1;
    return 0;
}

static int hs_rmdir_if_empty(const char *path)
{
#ifdef _WIN32
    return _rmdir(path);
#else
    return rmdir(path);
#endif
}

typedef struct { char name[HP_MAX_PATHLEN]; int is_dir; long long size; } HsDirEnt;

#ifdef _WIN32
static int hs_list_dir(const char *path, HsDirEnt *out, int cap, int *total)
{
    char pattern[HP_MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int n = 0;
    *total = 0;
    hs_join(pattern, sizeof(pattern), path, "*");
    h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return 0;
        return -1;
    }
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        (*total)++;
        if (n < cap) {
            snprintf(out[n].name, sizeof(out[n].name), "%s", fd.cFileName);
            out[n].is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
            out[n].size = ((long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            n++;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}
#else
static int hs_list_dir(const char *path, HsDirEnt *out, int cap, int *total)
{
    DIR *d = opendir(path);
    struct dirent *e;
    int n = 0;
    *total = 0;
    if (!d) { if (errno == ENOENT) return 0; return -1; }
    while ((e = readdir(d)) != NULL) {
        char full[HP_MAX_PATH];
        struct stat st;
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        (*total)++;
        if (n >= cap) continue;
        snprintf(out[n].name, sizeof(out[n].name), "%s", e->d_name);
        hs_join(full, sizeof(full), path, e->d_name);
        if (stat(full, &st) == 0) { out[n].is_dir = S_ISDIR(st.st_mode) ? 1 : 0; out[n].size = (long long)st.st_size; }
        else { out[n].is_dir = 0; out[n].size = 0; }
        n++;
    }
    closedir(d);
    return n;
}
#endif

static int hs_cmp_ent(const void *a, const void *b)
{
    return strcmp(((const HsDirEnt *)a)->name, ((const HsDirEnt *)b)->name);
}

static int hs_sort_ents(HsDirEnt *e, int n)
{
    int i;
    qsort(e, (size_t)n, sizeof(HsDirEnt), hs_cmp_ent);
    return n;
}

/* Reads a whole file (NUL-terminated for convenience). malloc'ed. */
static int hs_read_file(const char *path, char **out, size_t *out_len)
{
    FILE *f = holo_fopen(path, "rb");
    long sz;
    char *buf;
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    sz = ftell(f);
    if (sz < 0 || sz > 256L * 1024L * 1024L) { fclose(f); return -1; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return -1; }
    buf[sz] = '\0';
    fclose(f);
    *out = buf;
    if (out_len) *out_len = (size_t)sz;
    return 0;
}

/* Atomic write: temp under <root>/.holorepo/staging/.tmp-*, then replace. */
static int hs_write_atomic(const char *root, const char *target, const void *data, size_t len)
{
    static unsigned long counter = 0;
    char tmp[HP_MAX_PATH], staging[HP_MAX_PATH];
    FILE *f;
    counter++;
    hs_join(staging, sizeof(staging), root, ".holorepo/staging");
    if (hs_mkdir_p(staging) != 0) return -1;
    snprintf(tmp, sizeof(tmp), "%s/.tmp-%ld-%lu", staging, HPID(), counter);
    f = holo_fopen(tmp, "wb");
    if (!f) return -1;
    if (len > 0 && fwrite(data, 1, len, f) != len) { fclose(f); holo_remove(tmp); return -1; }
    if (fclose(f) != 0) { holo_remove(tmp); return -1; }
    if (holo_file_replace_atomic(tmp, target, NULL, 0) != 0) { holo_remove(tmp); return -1; }
    return 0;
}

/* ------------------------------------------------------------------ */
/* string buffer + JSON escaping                                       */
/* ------------------------------------------------------------------ */

typedef struct { char *p; size_t len, cap; } HsBuf;

static void hb_init(HsBuf *b) { b->p = NULL; b->len = 0; b->cap = 0; }
static void hb_free(HsBuf *b) { free(b->p); b->p = NULL; b->len = b->cap = 0; }

static int hb_reserve(HsBuf *b, size_t extra)
{
    size_t need = b->len + extra + 1, cap;
    char *np;
    if (need <= b->cap) return 0;
    cap = b->cap ? b->cap : 256;
    while (cap < need) cap *= 2;
    np = (char *)realloc(b->p, cap);
    if (!np) return -1;
    b->p = np;
    b->cap = cap;
    return 0;
}

static int hb_add(HsBuf *b, const char *s, size_t n)
{
    if (hb_reserve(b, n) != 0) return -1;
    if (n) memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
    return 0;
}

static int hb_adds(HsBuf *b, const char *s) { return hb_add(b, s, strlen(s)); }

static int hb_printf(HsBuf *b, const char *fmt, ...)
{
    char tmp[2048];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return -1;
    if ((size_t)n < sizeof(tmp)) return hb_add(b, tmp, (size_t)n);
    {
        char *big = (char *)malloc((size_t)n + 1);
        if (!big) return -1;
        va_start(ap, fmt);
        vsnprintf(big, (size_t)n + 1, fmt, ap);
        va_end(ap);
        n = hb_add(b, big, (size_t)n);
        free(big);
        return n;
    }
}

static int hb_json_str(HsBuf *b, const char *s)
{
    const unsigned char *u = (const unsigned char *)(s ? s : "");
    if (hb_adds(b, "\"") != 0) return -1;
    for (; *u; u++) {
        if (*u == '"') { if (hb_adds(b, "\\\"") != 0) return -1; }
        else if (*u == '\\') { if (hb_adds(b, "\\\\") != 0) return -1; }
        else if (*u == '\n') { if (hb_adds(b, "\\n") != 0) return -1; }
        else if (*u == '\r') { if (hb_adds(b, "\\r") != 0) return -1; }
        else if (*u == '\t') { if (hb_adds(b, "\\t") != 0) return -1; }
        else if (*u < 0x20) { if (hb_printf(b, "\\u%04x", (unsigned)*u) != 0) return -1; }
        else { if (hb_add(b, (const char *)u, 1) != 0) return -1; }
    }
    return hb_adds(b, "\"");
}

static char *hb_detach(HsBuf *b)
{
    char *p = b->p;
    if (!p) { p = (char *)malloc(1); if (p) p[0] = '\0'; }
    b->p = NULL; b->len = b->cap = 0;
    return p;
}

void holo_history_free(void *pointer) { free(pointer); }
void holo_pool_free(void *pointer) { free(pointer); }

/* ------------------------------------------------------------------ */
/* naming helpers                                                      */
/* ------------------------------------------------------------------ */

/* "c-0003" -> 3; 0 when malformed. */
static int hs_commit_seq(const char *name)
{
    size_t i, n;
    long v = 0;
    if (!name || strncmp(name, "c-", 2) != 0) return 0;
    n = strlen(name);
    if (n < 6 || n > 12) return 0;
    for (i = 2; i < n; i++) {
        if (!isdigit((unsigned char)name[i])) return 0;
        v = v * 10 + (name[i] - '0');
        if (v > 999999) return 0;
    }
    return (int)v;
}

static int hs_volume_seq(const char *name)
{
    size_t i, n;
    long v = 0;
    if (!name || strncmp(name, "vol-", 4) != 0) return 0;
    n = strlen(name);
    if (n < 8 || n > 14) return 0;
    for (i = 4; i < n; i++) {
        if (!isdigit((unsigned char)name[i])) return 0;
        v = v * 10 + (name[i] - '0');
        if (v > 999999) return 0;
    }
    return (int)v;
}

static int hs_is_hex64(const char *s)
{
    size_t i;
    if (!s || strlen(s) != 64) return 0;
    for (i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static int hs_safe_relpath(const char *p)
{
    size_t i, n;
    if (!p || !*p || p[0] == '/' || p[0] == '\\') return 0;
    n = strlen(p);
    if (n >= HP_MAX_PATHLEN) return 0;
    if (p[1] == ':') return 0;
    for (i = 0; i < n; i++) {
        if (p[i] == '\\') return 0;
        if (p[i] == '/' && (i + 1 >= n || p[i + 1] == '/')) return 0;
        if (p[i] == '.' && (i == 0 || p[i - 1] == '/') && (i + 1 == n || p[i + 1] == '/')) return 0;
        if (p[i] == '.' && (i == 0 || p[i - 1] == '/') && p[i + 1] == '.' && (i + 2 == n || p[i + 2] == '/')) return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* time                                                                */
/* ------------------------------------------------------------------ */

static void hs_now_iso(char *out, size_t cap)
{
    time_t t = time(NULL);
    struct tm *g = gmtime(&t);
    if (g) strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", g);
    else snprintf(out, cap, "1970-01-01T00:00:00Z");
}

/* ------------------------------------------------------------------ */
/* writer lock                                                         */
/* ------------------------------------------------------------------ */

typedef struct { char path[HP_MAX_PATH]; int held; } HsLock;

static int hs_lock_try(const char *path)
{
#ifdef _WIN32
    int fd = _open(path, _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644);
#endif
    char buf[64];
    int n;
    if (fd < 0) return -1;
    n = snprintf(buf, sizeof(buf), "pid=%ld\n", HPID());
    (void)!write(fd, buf, (size_t)n);
#ifdef _WIN32
    _close(fd);
#else
    close(fd);
#endif
    return 0;
}

static int hs_lock_acquire(const char *root, int timeout_ms, HsLock *lock, char *error, size_t error_len)
{
    char dir[HP_MAX_PATH];
    int waited = 0;
    hs_join(dir, sizeof(dir), root, ".holorepo");
    hs_join(lock->path, sizeof(lock->path), dir, "LOCK");
    lock->held = 0;
    for (;;) {
        if (hs_lock_try(lock->path) == 0) { lock->held = 1; return 0; }
        if (hs_path_exists(dir) != 1) {
            hs_err(error, error_len, "not a history repository: %s", dir);
            return HOLO_HIST_NOT_FOUND;
        }
        if (waited >= timeout_ms) {
            hs_err(error, error_len, "repository is locked by another writer (LOCK exists)");
            return HOLO_HIST_LOCKED;
        }
        HSLEEP(20);
        waited += 20;
    }
}

static void hs_lock_release(HsLock *lock)
{
    if (lock->held) {
        holo_remove(lock->path);
        lock->held = 0;
    }
}

/* ------------------------------------------------------------------ */
/* manifest                                                            */
/* ------------------------------------------------------------------ */

typedef struct {
    char path[HP_MAX_PATHLEN];
    char blob[65];
    char volume[64];
    long long size;
    int kind_text;
    int store_pool;
} HsEntry;

typedef struct {
    char commit[32];
    int seq;
    char parent[32];
    int has_parent;
    char created_at[64];
    char message[HP_MAX_MESSAGE];
    char mode_at_commit[8];
    HsEntry entries[HP_MAX_ENTRIES];
    int count;
} HsManifest;

static int hs_json_str_field(const HoloJsonValue *obj, const char *key, char *out, size_t cap)
{
    const HoloJsonValue *v = holo_json_get(obj, key);
    const char *s;
    if (!v) return 0;
    s = holo_json_get_string(v, NULL);
    if (!s) return 0;
    if (strlen(s) >= cap) return 0;
    snprintf(out, cap, "%s", s);
    return 1;
}

static void hs_manifest_free(HsManifest *m) { (void)m; }

static int hs_manifest_parse(const char *text, size_t len, HsManifest *m, char *error, size_t error_len)
{
    HoloJson *doc;
    const HoloJsonValue *root, *tree, *v;
    const char *s;
    long long ll;
    size_t i, n;
    char ferr[256];
    ferr[0] = '\0';
    memset(m, 0, sizeof(*m));
    doc = holo_json_parse(text, len, ferr, sizeof(ferr));
    if (!doc) { hs_err(error, error_len, "manifest json: %s", ferr); return HOLO_HIST_CORRUPT; }
    root = holo_json_root(doc);
    if (!root || holo_json_type(root) != HOLO_JSON_OBJECT) { holo_json_free(doc); hs_err(error, error_len, "manifest is not an object"); return HOLO_HIST_CORRUPT; }
    {
        char fmt[64];
        if (!hs_json_str_field(root, "format", fmt, sizeof(fmt)) || !hs_streq(fmt, "holo.history.commit.v1")) {
            holo_json_free(doc); hs_err(error, error_len, "manifest format is not holo.history.commit.v1"); return HOLO_HIST_CORRUPT;
        }
    }
    if (!hs_json_str_field(root, "commit", m->commit, sizeof(m->commit)) || hs_commit_seq(m->commit) == 0) {
        holo_json_free(doc); hs_err(error, error_len, "manifest commit id is invalid"); return HOLO_HIST_CORRUPT;
    }
    v = holo_json_get(root, "seq");
    if (!v || holo_json_get_integer(v, &ll) != 1 || ll != hs_commit_seq(m->commit)) {
        holo_json_free(doc); hs_err(error, error_len, "manifest seq does not match commit id"); return HOLO_HIST_CORRUPT;
    }
    m->seq = (int)ll;
    v = holo_json_get(root, "parent");
    if (v && holo_json_type(v) != HOLO_JSON_NULL) {
        s = holo_json_get_string(v, NULL);
        if (!s || hs_commit_seq(s) == 0 || strlen(s) >= sizeof(m->parent)) {
            holo_json_free(doc); hs_err(error, error_len, "manifest parent is invalid"); return HOLO_HIST_CORRUPT;
        }
        snprintf(m->parent, sizeof(m->parent), "%s", s);
        m->has_parent = 1;
    }
    if (!hs_json_str_field(root, "created_at", m->created_at, sizeof(m->created_at)) ||
        !hs_json_str_field(root, "message", m->message, sizeof(m->message)) ||
        !hs_json_str_field(root, "mode_at_commit", m->mode_at_commit, sizeof(m->mode_at_commit))) {
        holo_json_free(doc); hs_err(error, error_len, "manifest missing created_at/message/mode_at_commit"); return HOLO_HIST_CORRUPT;
    }
    if (!hs_streq(m->mode_at_commit, "full") && !hs_streq(m->mode_at_commit, "light") && !hs_streq(m->mode_at_commit, "none")) {
        holo_json_free(doc); hs_err(error, error_len, "manifest mode_at_commit invalid"); return HOLO_HIST_CORRUPT;
    }
    tree = holo_json_get(root, "tree");
    if (!tree || holo_json_type(tree) != HOLO_JSON_ARRAY) { holo_json_free(doc); hs_err(error, error_len, "manifest tree is not an array"); return HOLO_HIST_CORRUPT; }
    n = holo_json_size(tree);
    if (n > HP_MAX_ENTRIES) { holo_json_free(doc); hs_err(error, error_len, "manifest tree is too large"); return HOLO_HIST_CORRUPT; }
    for (i = 0; i < n; i++) {
        const HoloJsonValue *e = holo_json_at(tree, i);
        HsEntry *en = &m->entries[i];
        size_t k;
        if (!e || holo_json_type(e) != HOLO_JSON_OBJECT) { holo_json_free(doc); hs_err(error, error_len, "manifest tree entry %u is not an object", (unsigned)i); return HOLO_HIST_CORRUPT; }
        if (!hs_json_str_field(e, "path", en->path, sizeof(en->path)) || !hs_safe_relpath(en->path)) {
            holo_json_free(doc); hs_err(error, error_len, "manifest tree entry %u has an unsafe path", (unsigned)i); return HOLO_HIST_CORRUPT;
        }
        for (k = 0; k < i; k++) {
            if (hs_streq(m->entries[k].path, en->path)) {
                holo_json_free(doc); hs_err(error, error_len, "duplicate path in manifest: %s", en->path); return HOLO_HIST_CORRUPT;
            }
        }
        if (!hs_json_str_field(e, "blob", en->blob, sizeof(en->blob)) || !hs_is_hex64(en->blob)) {
            holo_json_free(doc); hs_err(error, error_len, "manifest entry %s has a bad blob digest", en->path); return HOLO_HIST_CORRUPT;
        }
        v = holo_json_get(e, "size");
        if (!v || holo_json_get_integer(v, &ll) != 1 || ll < 0) {
            holo_json_free(doc); hs_err(error, error_len, "manifest entry %s has a bad size", en->path); return HOLO_HIST_CORRUPT;
        }
        en->size = ll;
        /* kind is a tiny enum; use a local buffer */
        {
            char kind[16];
            if (!hs_json_str_field(e, "kind", kind, sizeof(kind)) || (!hs_streq(kind, "text") && !hs_streq(kind, "binary"))) {
                holo_json_free(doc); hs_err(error, error_len, "manifest entry %s has a bad kind", en->path); return HOLO_HIST_CORRUPT;
            }
            en->kind_text = hs_streq(kind, "text");
        }
        v = holo_json_get(e, "store");
        if (v && holo_json_type(v) != HOLO_JSON_NULL) {
            if (!hs_json_str_field(e, "store", en->volume, sizeof(en->volume)) || !hs_streq(en->volume, "pool")) {
                holo_json_free(doc); hs_err(error, error_len, "manifest entry %s has a bad store", en->path); return HOLO_HIST_CORRUPT;
            }
            en->store_pool = 1;
            en->volume[0] = '\0';
        } else {
            if (!hs_json_str_field(e, "volume", en->volume, sizeof(en->volume)) || hs_volume_seq(en->volume) == 0) {
                holo_json_free(doc); hs_err(error, error_len, "manifest entry %s has a bad volume", en->path); return HOLO_HIST_CORRUPT;
            }
        }
    }
    m->count = (int)n;
    holo_json_free(doc);
    return 0;
}

/* Resolves <root>/.holorepo; fills a buffer with the .holorepo directory. */
static void hs_repo_dir(char *out, size_t cap, const char *root)
{
    hs_join(out, cap, root, ".holorepo");
}

static int hs_path_in_repo(char *out, size_t cap, const char *root, const char *rel)
{
    char dir[HP_MAX_PATH];
    hs_repo_dir(dir, sizeof(dir), root);
    hs_join(out, cap, dir, rel);
    return 0;
}

/* Loads commits/<commit>/manifest.json. 0 when loaded. */
static int hs_manifest_load(const char *root, const char *commit, HsManifest *m, char *error, size_t error_len)
{
    char p[HP_MAX_PATH], rel[128], *text = NULL;
    size_t len = 0;
    int rc;
    if (!commit || hs_commit_seq(commit) == 0) { hs_err(error, error_len, "malformed commit id"); return HOLO_HIST_INVALID; }
    snprintf(rel, sizeof(rel), "commits/%s/manifest.json", commit);
    hs_path_in_repo(p, sizeof(p), root, rel);
    if (hs_read_file(p, &text, &len) != 0) {
        if (hs_path_exists(p) == 0) { hs_err(error, error_len, "commit %s does not exist", commit); return HOLO_HIST_NOT_FOUND; }
        hs_err(error, error_len, "cannot read manifest of commit %s", commit);
        return HOLO_HIST_CORRUPT;
    }
    rc = hs_manifest_parse(text, len, m, error, error_len);
    free(text);
    if (rc != 0) return rc;
    if (!hs_streq(m->commit, commit)) { hs_err(error, error_len, "manifest commit id %s does not match directory %s", m->commit, commit); return HOLO_HIST_CORRUPT; }
    return 0;
}

/* ------------------------------------------------------------------ */
/* state / CURRENT / FALLBACK                                          */
/* ------------------------------------------------------------------ */

typedef struct {
    char repo_id[128];
    char mode[8];
    int light_keep;
    int light_partial;
    int floor;
} HsState;

static int hs_mode_valid(const char *mode)
{
    return hs_streq(mode, "full") || hs_streq(mode, "light") || hs_streq(mode, "none");
}

static int hs_state_parse(const char *text, size_t len, HsState *st, char *error, size_t error_len)
{
    HoloJson *doc;
    const HoloJsonValue *root, *v;
    long long ll;
    char ferr[256];
    ferr[0] = '\0';
    memset(st, 0, sizeof(*st));
    doc = holo_json_parse(text, len, ferr, sizeof(ferr));
    if (!doc) { hs_err(error, error_len, "state json: %s", ferr); return HOLO_HIST_CORRUPT; }
    root = holo_json_root(doc);
    if (!root || holo_json_type(root) != HOLO_JSON_OBJECT) { holo_json_free(doc); hs_err(error, error_len, "state is not an object"); return HOLO_HIST_CORRUPT; }
    if (!hs_json_str_field(root, "format", st->repo_id, sizeof(st->repo_id)) || !hs_streq(st->repo_id, "holo.history.state.v1")) {
        holo_json_free(doc); hs_err(error, error_len, "state format is not holo.history.state.v1"); return HOLO_HIST_CORRUPT;
    }
    if (!hs_json_str_field(root, "repo_id", st->repo_id, sizeof(st->repo_id)) || !st->repo_id[0]) {
        holo_json_free(doc); hs_err(error, error_len, "state repo_id invalid"); return HOLO_HIST_CORRUPT;
    }
    if (!hs_json_str_field(root, "mode", st->mode, sizeof(st->mode)) || !hs_mode_valid(st->mode)) {
        holo_json_free(doc); hs_err(error, error_len, "state mode invalid"); return HOLO_HIST_CORRUPT;
    }
    v = holo_json_get(root, "light_keep");
    if (!v || holo_json_get_integer(v, &ll) != 1 || ll < 1 || ll > 1000) { holo_json_free(doc); hs_err(error, error_len, "state light_keep invalid"); return HOLO_HIST_CORRUPT; }
    st->light_keep = (int)ll;
    v = holo_json_get(root, "light_partial");
    if (!v || holo_json_get_integer(v, &ll) != 1 || ll < 0 || ll > 1000) { holo_json_free(doc); hs_err(error, error_len, "state light_partial invalid"); return HOLO_HIST_CORRUPT; }
    st->light_partial = (int)ll;
    v = holo_json_get(root, "floor");
    if (!v || holo_json_get_integer(v, &ll) != 1 || ll < 1 || ll > 999999) { holo_json_free(doc); hs_err(error, error_len, "state floor invalid"); return HOLO_HIST_CORRUPT; }
    st->floor = (int)ll;
    holo_json_free(doc);
    return 0;
}

static int hs_state_load(const char *root, HsState *st, char *error, size_t error_len)
{
    char p[HP_MAX_PATH], *text = NULL;
    size_t len = 0;
    int rc;
    hs_path_in_repo(p, sizeof(p), root, "STATE");
    if (hs_read_file(p, &text, &len) != 0) { hs_err(error, error_len, "cannot read STATE (repository not initialised or corrupt)"); return hs_path_exists(p) == 0 ? HOLO_HIST_NOT_FOUND : HOLO_HIST_CORRUPT; }
    rc = hs_state_parse(text, len, st, error, error_len);
    free(text);
    return rc;
}

static int hs_state_save(const char *root, const HsState *st, char *error, size_t error_len)
{
    char p[HP_MAX_PATH];
    HsBuf b;
    int rc;
    hb_init(&b);
    hb_printf(&b, "{\"format\":\"holo.history.state.v1\",\"repo_id\":");
    hb_json_str(&b, st->repo_id);
    hb_printf(&b, ",\"mode\":\"%s\",\"light_keep\":%d,\"light_partial\":%d,\"floor\":%d}\n",
              st->mode, st->light_keep, st->light_partial, st->floor);
    hs_path_in_repo(p, sizeof(p), root, "STATE");
    rc = hs_write_atomic(root, p, b.p, b.len);
    hb_free(&b);
    if (rc != 0) { hs_err(error, error_len, "cannot write STATE"); return HOLO_HIST_INVALID; }
    return 0;
}

/* Reads a one-line pointer file (CURRENT/FALLBACK). returns 1 when present+valid, 0 when absent, -1 when malformed/unreadable. */
static int hs_read_pointer(const char *root, const char *name, char *out, size_t cap)
{
    char p[HP_MAX_PATH], *text = NULL;
    size_t len = 0, n;
    int ps;
    hs_path_in_repo(p, sizeof(p), root, name);
    ps = holo_path_state(p);
    if (ps == 0) return 0;
    if (ps != 1) return -1;
    if (hs_read_file(p, &text, &len) != 0) return -1;
    n = len;
    while (n > 0 && (text[n - 1] == '\n' || text[n - 1] == '\r' || text[n - 1] == ' ' || text[n - 1] == '\t')) n--;
    if (n == 0 || n >= cap) { free(text); return -1; }
    memcpy(out, text, n);
    out[n] = '\0';
    free(text);
    if (hs_commit_seq(out) == 0) return -1;
    return 1;
}

static int hs_write_pointer(const char *root, const char *name, const char *commit, char *error, size_t error_len)
{
    char p[HP_MAX_PATH], text[64];
    int n = snprintf(text, sizeof(text), "%s\n", commit);
    hs_path_in_repo(p, sizeof(p), root, name);
    if (hs_write_atomic(root, p, text, (size_t)n) != 0) { hs_err(error, error_len, "cannot write %s", name); return HOLO_HIST_INVALID; }
    return 0;
}

/* Reads CURRENT and its manifest; checks consistency. */
static int hs_read_current(const char *root, const HsState *st, char *current, size_t cap, HsManifest *m, char *error, size_t error_len)
{
    int r = hs_read_pointer(root, "CURRENT", current, cap);
    int rc;
    if (r == 0) { hs_err(error, error_len, "CURRENT is missing (repository has no commits yet)"); return HOLO_HIST_NOT_FOUND; }
    if (r < 0) { hs_err(error, error_len, "CURRENT is unreadable or malformed"); return HOLO_HIST_CORRUPT; }
    rc = hs_manifest_load(root, current, m, error, error_len);
    if (rc != 0) {
        if (rc == HOLO_HIST_NOT_FOUND) { hs_err(error, error_len, "CURRENT points at missing commit %s", current); return HOLO_HIST_CORRUPT; }
        return rc;
    }
    if (m->seq < st->floor) {
        /* floor bigger than CURRENT is only valid in none mode where CURRENT >= floor; otherwise inconsistent */
        if (!(hs_streq(st->mode, "none") && m->seq == st->floor)) {
            hs_err(error, error_len, "CURRENT commit %s is below floor %d", current, st->floor);
            return HOLO_HIST_CORRUPT;
        }
    }
    return 0;
}

/* Visibility according to state/current. */
static int hs_visible(const HsState *st, int seq, int current_seq)
{
    if (hs_streq(st->mode, "none")) return seq == current_seq && seq >= st->floor;
    return seq >= st->floor;
}

/* ------------------------------------------------------------------ */
/* trim markers                                                        */
/* ------------------------------------------------------------------ */

typedef struct { char paths[HP_MAX_ENTRIES][HP_MAX_PATHLEN]; int count; } HsTrim;

static int hs_trim_load(const char *root, const char *commit, HsTrim *t, int *exists, char *error, size_t error_len)
{
    char p[HP_MAX_PATH], rel[128], *text = NULL;
    size_t len = 0;
    HoloJson *doc;
    const HoloJsonValue *rootv, *arr, *v;
    char ferr[256];
    size_t i, n;
    t->count = 0;
    *exists = 0;
    snprintf(rel, sizeof(rel), "trim/%s.json", commit);
    hs_path_in_repo(p, sizeof(p), root, rel);
    if (hs_path_exists(p) == 0) return 0;
    if (hs_read_file(p, &text, &len) != 0) { hs_err(error, error_len, "trim marker for %s is unreadable", commit); return HOLO_HIST_UNCERTAIN; }
    *exists = 1;
    ferr[0] = '\0';
    doc = holo_json_parse(text, len, ferr, sizeof(ferr));
    free(text);
    if (!doc) { hs_err(error, error_len, "trim marker for %s is malformed: %s", commit, ferr); return HOLO_HIST_CORRUPT; }
    rootv = holo_json_root(doc);
    if (!rootv || holo_json_type(rootv) != HOLO_JSON_OBJECT ||
        !hs_json_str_field(rootv, "format", rel, sizeof(rel)) || !hs_streq(rel, "holo.history.trim.v1")) {
        holo_json_free(doc); hs_err(error, error_len, "trim marker for %s has a bad format", commit); return HOLO_HIST_CORRUPT;
    }
    if (!hs_json_str_field(rootv, "commit", rel, sizeof(rel)) || !hs_streq(rel, commit)) {
        holo_json_free(doc); hs_err(error, error_len, "trim marker for %s names another commit", commit); return HOLO_HIST_CORRUPT;
    }
    arr = holo_json_get(rootv, "trimmed");
    if (!arr || holo_json_type(arr) != HOLO_JSON_ARRAY) {
        holo_json_free(doc); hs_err(error, error_len, "trim marker for %s has no trimmed array", commit); return HOLO_HIST_CORRUPT;
    }
    n = holo_json_size(arr);
    if (n > HP_MAX_ENTRIES) { holo_json_free(doc); hs_err(error, error_len, "trim marker for %s is too large", commit); return HOLO_HIST_CORRUPT; }
    for (i = 0; i < n; i++) {
        v = holo_json_at(arr, i);
        const char *s = v ? holo_json_get_string(v, NULL) : NULL;
        size_t k;
        if (!s || !hs_safe_relpath(s) || strlen(s) >= HP_MAX_PATHLEN) {
            holo_json_free(doc); hs_err(error, error_len, "trim marker for %s has an invalid path", commit); return HOLO_HIST_CORRUPT;
        }
        for (k = 0; k < (size_t)t->count; k++) if (hs_streq(t->paths[k], s)) break;
        if (k == (size_t)t->count) snprintf(t->paths[t->count++], HP_MAX_PATHLEN, "%s", s);
    }
    holo_json_free(doc);
    return 0;
}

static int hs_trim_has(const HsTrim *t, const char *path)
{
    int i;
    for (i = 0; i < t->count; i++) if (hs_streq(t->paths[i], path)) return 1;
    return 0;
}

static int hs_trim_save(const char *root, const char *commit, const HsTrim *t, char *error, size_t error_len)
{
    char p[HP_MAX_PATH], rel[128];
    HsBuf b;
    int i, rc;
    hb_init(&b);
    hb_adds(&b, "{\"format\":\"holo.history.trim.v1\",\"commit\":");
    hb_json_str(&b, commit);
    hb_adds(&b, ",\"trimmed\":[");
    for (i = 0; i < t->count; i++) {
        if (i) hb_adds(&b, ",");
        hb_json_str(&b, t->paths[i]);
    }
    hb_adds(&b, "]}\n");
    snprintf(rel, sizeof(rel), "trim/%s.json", commit);
    hs_path_in_repo(p, sizeof(p), root, rel);
    rc = hs_write_atomic(root, p, b.p, b.len);
    hb_free(&b);
    if (rc != 0) { hs_err(error, error_len, "cannot write trim marker for %s", commit); return HOLO_HIST_INVALID; }
    return 0;
}

/* ------------------------------------------------------------------ */
/* SHA-256 of a file                                                   */
/* ------------------------------------------------------------------ */

static int hs_file_sha256(const char *path, char out[65], long long *size_out)
{
    FILE *f = holo_fopen(path, "rb");
    HoloSha256 ctx;
    unsigned char buf[65536];
    size_t n;
    long long total = 0;
    unsigned char dig[32];
    if (!f) return -1;
    holo_sha256_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        holo_sha256_update(&ctx, buf, n);
        total += (long long)n;
    }
    if (ferror(f)) { fclose(f); return -1; }
    fclose(f);
    holo_sha256_final(&ctx, dig);
    holo_sha256_hex_digest(dig, out);
    if (size_out) *size_out = total;
    return 0;
}

/* ------------------------------------------------------------------ */
/* object reading (shared by readers and verification)                 */
/* ------------------------------------------------------------------ */

/* Returns 0 + malloc'ed bytes; 14 offline; 15 corrupt; 23 trimmed. */
static int hs_read_blob_at(const char *root, const HsEntry *en, const HsTrim *trim, unsigned char **data, size_t *len, char *error, size_t error_len)
{
    if (trim && hs_trim_has(trim, en->path)) {
        hs_err(error, error_len, "object %s was permanently trimmed by retention policy", en->path);
        return HOLO_HIST_TRIMMED;
    }
    if (en->store_pool) {
        char pp[HP_MAX_PATH], *pool = NULL;
        size_t plen = 0;
        int rc;
        hs_path_in_repo(pp, sizeof(pp), root, "POOL");
        if (hs_read_file(pp, &pool, &plen) != 0) {
            hs_err(error, error_len, "shared pool is not linked for object %s (offline)", en->path);
            return HOLO_HIST_OFFLINE;
        }
        while (plen > 0 && (pool[plen - 1] == '\n' || pool[plen - 1] == '\r' || pool[plen - 1] == ' ')) pool[--plen] = '\0';
        if (!pool[0]) { free(pool); hs_err(error, error_len, "POOL pointer is empty"); return HOLO_HIST_OFFLINE; }
        rc = holo_pool_read_blob(pool, en->blob, data, len, error, error_len);
        free(pool);
        if (rc == HOLO_POOL_NOT_FOUND || rc == HOLO_POOL_OFFLINE) return HOLO_HIST_OFFLINE;
        if (rc == HOLO_POOL_CORRUPT) return HOLO_HIST_CORRUPT;
        if (rc != 0) return HOLO_HIST_OFFLINE;
        if ((long long)*len != en->size) {
            free(*data); *data = NULL;
            hs_err(error, error_len, "object %s size mismatch against manifest", en->path);
            return HOLO_HIST_CORRUPT;
        }
        return 0;
    }
    {
        char vdir[HP_MAX_PATH], vp[HP_MAX_PATH], rel[256];
        char sha[65];
        long long size = 0;
        int ps;
        snprintf(rel, sizeof(rel), "volumes/%s", en->volume);
        hs_path_in_repo(vdir, sizeof(vdir), root, rel);
        ps = holo_path_state(vdir);
        if (ps == 0) { hs_err(error, error_len, "volume %s is missing (offline): object %s", en->volume, en->path); return HOLO_HIST_OFFLINE; }
        if (ps < 0) { hs_err(error, error_len, "volume %s cannot be inspected for object %s", en->volume, en->path); return HOLO_HIST_CORRUPT; }
        hs_join(vp, sizeof(vp), vdir, en->blob);
        if (hs_path_exists(vp) == 0) {
            hs_err(error, error_len, "object %s is missing from volume %s (corrupt)", en->path, en->volume);
            return HOLO_HIST_CORRUPT;
        }
        if (hs_file_sha256(vp, sha, &size) != 0) {
            hs_err(error, error_len, "cannot read object %s from volume %s", en->path, en->volume);
            return HOLO_HIST_CORRUPT;
        }
        if (!hs_streq(sha, en->blob) || size != en->size) {
            hs_err(error, error_len, "object %s digest/size mismatch in volume %s (corrupt)", en->path, en->volume);
            return HOLO_HIST_CORRUPT;
        }
        if (hs_read_file(vp, (char **)data, len) != 0) {
            hs_err(error, error_len, "cannot load object %s", en->path);
            return HOLO_HIST_CORRUPT;
        }
        return 0;
    }
}

/* ------------------------------------------------------------------ */
/* reader                                                              */
/* ------------------------------------------------------------------ */

struct HoloHistoryReader {
    char root[HP_MAX_PATH];
    char commit[32];
    char lease_path[HP_MAX_PATH];
    HsManifest manifest;
    HsTrim trim;
};

static unsigned long hs_reader_serial = 0;

static int hs_lease_create(const char *root, const char *commit, char *lease_path, size_t cap, char *error, size_t error_len)
{
    char rel[256], target[HP_MAX_PATH], content[256];
    unsigned long serial;
    int n, tries;
    for (tries = 0; tries < 1000; tries++) {
        serial = (unsigned long)time(NULL) + (++hs_reader_serial);
        snprintf(rel, sizeof(rel), "readers/%s-%ld-%lu", commit, HPID(), serial);
        hs_path_in_repo(target, sizeof(target), root, rel);
        if (hs_path_exists(target) == 0) break;
    }
    if (tries >= 1000) { hs_err(error, error_len, "cannot allocate a reader lease name"); return HOLO_HIST_UNCERTAIN; }
    n = snprintf(content, sizeof(content), "commit=%s\npid=%ld\n", commit, HPID());
    if (hs_write_atomic(root, target, content, (size_t)n) != 0) {
        hs_err(error, error_len, "cannot register reader lease for %s", commit);
        return HOLO_HIST_UNCERTAIN;
    }
    snprintf(lease_path, cap, "%s", target);
    return 0;
}

int holo_history_reader_open(const char *root, const char *commit, HoloHistoryReader **out, char *error, size_t error_len)
{
    HsLock lock;
    HsState st;
    char current[32], target[32];
    HoloHistoryReader *r;
    HsManifest *m;
    int rc, has_trim = 0;
    if (!root || !out) { hs_err(error, error_len, "invalid arguments"); return HOLO_HIST_INVALID; }
    *out = NULL;
    rc = hs_lock_acquire(root, 2000, &lock, error, error_len);
    if (rc != 0) return rc;
    rc = hs_state_load(root, &st, error, error_len);
    if (rc != 0) { hs_lock_release(&lock); return rc; }
    m = (HsManifest *)calloc(1, sizeof(HsManifest));
    if (!m) { hs_lock_release(&lock); hs_err(error, error_len, "out of memory"); return HOLO_HIST_INVALID; }
    rc = hs_read_current(root, &st, current, sizeof(current), m, error, error_len);
    if (rc != 0) { free(m); hs_lock_release(&lock); return rc; }
    if (commit && *commit) {
        if (hs_commit_seq(commit) == 0) { free(m); hs_lock_release(&lock); hs_err(error, error_len, "malformed commit id"); return HOLO_HIST_INVALID; }
        snprintf(target, sizeof(target), "%s", commit);
        if (!hs_visible(&st, hs_commit_seq(target), hs_commit_seq(current))) {
            free(m); hs_lock_release(&lock);
            hs_err(error, error_len, "commit %s is not visible (hidden by mode/floor)", target);
            return HOLO_HIST_NOT_FOUND;
        }
        /* O1: an unpublished leftover commit directory (crash before CURRENT
         * switch) is not readable through a reader either. */
        {
            char fb[32] = "", pubcur[32];
            int fr = hs_read_pointer(root, "FALLBACK", fb, sizeof(fb));
            if (fr < 0) {
                free(m); hs_lock_release(&lock);
                hs_err(error, error_len, "FALLBACK is unreadable or malformed");
                return HOLO_HIST_CORRUPT;
            }
            snprintf(pubcur, sizeof(pubcur), "%s", current);
            if (!hs_is_published(root, target, pubcur, fr == 1 ? fb : "")) {
                free(m); hs_lock_release(&lock);
                hs_err(error, error_len, "commit %s is not published", target);
                return HOLO_HIST_NOT_FOUND;
            }
        }
        if (!hs_streq(target, current)) {
            rc = hs_manifest_load(root, target, m, error, error_len);
            if (rc != 0) { free(m); hs_lock_release(&lock); return rc == HOLO_HIST_NOT_FOUND ? HOLO_HIST_NOT_FOUND : rc; }
        }
    } else {
        snprintf(target, sizeof(target), "%s", current);
    }
    r = (HoloHistoryReader *)calloc(1, sizeof(HoloHistoryReader));
    if (!r) { free(m); hs_lock_release(&lock); hs_err(error, error_len, "out of memory"); return HOLO_HIST_INVALID; }
    snprintf(r->root, sizeof(r->root), "%s", root);
    snprintf(r->commit, sizeof(r->commit), "%s", target);
    r->manifest = *m;
    free(m);
    rc = hs_trim_load(root, target, &r->trim, &has_trim, error, error_len);
    if (rc == 0) rc = hs_lease_create(root, target, r->lease_path, sizeof(r->lease_path), error, error_len);
    hs_lock_release(&lock);
    if (rc != 0) { free(r); return rc; }
    *out = r;
    return 0;
}

void holo_history_reader_close(HoloHistoryReader *reader)
{
    if (!reader) return;
    if (reader->lease_path[0]) holo_remove(reader->lease_path);
    free(reader);
}

const char *holo_history_reader_commit(const HoloHistoryReader *reader)
{
    return reader ? reader->commit : NULL;
}

int holo_history_reader_read(HoloHistoryReader *reader, const char *path, unsigned char **data, size_t *len, char *error, size_t error_len)
{
    int i;
    if (!reader || !path || !data || !len) { hs_err(error, error_len, "invalid arguments"); return HOLO_HIST_INVALID; }
    *data = NULL; *len = 0;
    for (i = 0; i < reader->manifest.count; i++) {
        if (hs_streq(reader->manifest.entries[i].path, path)) {
            return hs_read_blob_at(reader->root, &reader->manifest.entries[i], &reader->trim, data, len, error, error_len);
        }
    }
    hs_err(error, error_len, "object %s is not in commit %s", path, reader->commit);
    return HOLO_HIST_NOT_FOUND;
}

/* ------------------------------------------------------------------ */
/* classification (log/show/verify)                                    */
/* ------------------------------------------------------------------ */

typedef struct { char state[16]; int trimmed; int kept; int objects; char detail[256]; } HsClass;

static int hs_classify(const char *root, const HsManifest *m, const HsTrim *trim, int deep, HsClass *out, char *error, size_t error_len)
{
    int i, corrupt = 0, offline = 0;
    out->trimmed = 0; out->kept = 0; out->objects = m->count;
    out->detail[0] = '\0';
    for (i = 0; i < m->count; i++) {
        const HsEntry *en = &m->entries[i];
        if (trim && hs_trim_has(trim, en->path)) { out->trimmed++; continue; }
        out->kept++;
        if (en->store_pool) {
            char pp[HP_MAX_PATH], *pool = NULL;
            size_t plen = 0;
            /* F-QC4: pp is the POOL pointer path and MUST be resolved first. */
            hs_path_in_repo(pp, sizeof(pp), root, "POOL");
            if (hs_read_file(pp, &pool, &plen) != 0) { offline = 1; if (!out->detail[0]) hs_err(out->detail, sizeof(out->detail), "pool offline: %s", en->path); continue; }
            while (plen > 0 && (pool[plen - 1] == '\n' || pool[plen - 1] == '\r' || pool[plen - 1] == ' ')) pool[--plen] = '\0';
            snprintf(pp, sizeof(pp), "%s/blobs/%s", pool, en->blob);
            if (hs_path_exists(pp) == 0) { offline = 1; if (!out->detail[0]) hs_err(out->detail, sizeof(out->detail), "pool blob offline: %s", en->path); }
            else if (deep) {
                char sha[65]; long long sz = 0;
                if (hs_file_sha256(pp, sha, &sz) != 0 || !hs_streq(sha, en->blob) || sz != en->size) {
                    corrupt = 1; if (!out->detail[0]) hs_err(out->detail, sizeof(out->detail), "pool blob corrupt: %s", en->path);
                }
            }
            free(pool);
            continue;
        }
        {
            char vdir[HP_MAX_PATH], vp[HP_MAX_PATH], rel[256];
            int ps;
            snprintf(rel, sizeof(rel), "volumes/%s", en->volume);
            hs_path_in_repo(vdir, sizeof(vdir), root, rel);
            ps = holo_path_state(vdir);
            if (ps == 0) { offline = 1; if (!out->detail[0]) hs_err(out->detail, sizeof(out->detail), "missing volume %s for %s", en->volume, en->path); continue; }
            if (ps < 0) { corrupt = 1; if (!out->detail[0]) hs_err(out->detail, sizeof(out->detail), "volume unreadable %s", en->volume); continue; }
            hs_join(vp, sizeof(vp), vdir, en->blob);
            if (hs_path_exists(vp) == 0) { corrupt = 1; if (!out->detail[0]) hs_err(out->detail, sizeof(out->detail), "missing object %s in volume %s", en->path, en->volume); continue; }
            if (deep) {
                char sha[65]; long long sz = 0;
                if (hs_file_sha256(vp, sha, &sz) != 0 || !hs_streq(sha, en->blob) || sz != en->size) {
                    corrupt = 1; if (!out->detail[0]) hs_err(out->detail, sizeof(out->detail), "object %s corrupt in volume %s", en->path, en->volume);
                }
            }
        }
    }
    (void)error; (void)error_len;
    if (corrupt) snprintf(out->state, sizeof(out->state), "corrupt");
    else if (offline) snprintf(out->state, sizeof(out->state), "offline");
    else if (m->count > 0 && out->kept == 0) snprintf(out->state, sizeof(out->state), "record_only");
    else if (out->trimmed > 0) snprintf(out->state, sizeof(out->state), "partial");
    else snprintf(out->state, sizeof(out->state), "recoverable");
    return 0;
}

/* ------------------------------------------------------------------ */
/* init                                                                */
/* ------------------------------------------------------------------ */

static void hs_default_repo_id(const char *root, char *out, size_t cap)
{
    const char *p = root + strlen(root);
    const char *s;
    while (p > root && hs_is_sep(*(p - 1))) p--;
    s = p;
    while (s > root && !hs_is_sep(*(s - 1))) s--;
    if ((size_t)(p - s) >= cap) { snprintf(out, cap, "repo"); return; }
    memcpy(out, s, (size_t)(p - s));
    out[p - s] = '\0';
    if (!out[0]) snprintf(out, cap, "repo");
}

int holo_history_init(const char *root, const char *mode, int light_keep, int light_partial, const char *repo_id, char **out_json, char *error, size_t error_len)
{
    char dir[HP_MAX_PATH], p[HP_MAX_PATH];
    HsState st;
    HsBuf b;
    const char *m = mode ? mode : "full";
    if (!root || !root[0]) { hs_err(error, error_len, "root is required"); return HOLO_HIST_INVALID; }
    if (!hs_mode_valid(m)) { hs_err(error, error_len, "mode must be full|light|none"); return HOLO_HIST_INVALID; }
    if (light_keep < 0) light_keep = 1;
    if (light_partial < 0) light_partial = 1;
    if (light_keep < 1) light_keep = 1;
    hs_repo_dir(dir, sizeof(dir), root);
    if (hs_path_exists(dir) == 1) { hs_err(error, error_len, "history repository already exists: %s", dir); return HOLO_HIST_CONFLICT; }
    if (hs_mkdir_p(dir) != 0) { hs_err(error, error_len, "cannot create %s", dir); return HOLO_HIST_INVALID; }
    hs_path_in_repo(p, sizeof(p), root, "FORMAT");
    if (hs_write_atomic(root, p, "HOLOHIST1\n", 10) != 0) { hs_err(error, error_len, "cannot write FORMAT"); return HOLO_HIST_INVALID; }
    {
        char sub[HP_MAX_PATH];
        int i;
        const char *subs[] = {"commits", "volumes", "retain", "readers", "trim", "staging"};
        for (i = 0; i < 6; i++) { hs_path_in_repo(sub, sizeof(sub), root, subs[i]); if (hs_mkdir_p(sub) != 0) { hs_err(error, error_len, "cannot create %s", sub); return HOLO_HIST_INVALID; } }
    }
    memset(&st, 0, sizeof(st));
    snprintf(st.mode, sizeof(st.mode), "%s", m);
    st.light_keep = light_keep;
    st.light_partial = light_partial;
    st.floor = 1;
    if (repo_id && repo_id[0]) snprintf(st.repo_id, sizeof(st.repo_id), "%s", repo_id);
    else hs_default_repo_id(root, st.repo_id, sizeof(st.repo_id));
    {
        int rc = hs_state_save(root, &st, error, error_len);
        if (rc != 0) return rc;
    }
    hb_init(&b);
    hb_adds(&b, "{\"ok\":true,\"root\":");
    hb_json_str(&b, root);
    hb_adds(&b, ",\"repo_id\":");
    hb_json_str(&b, st.repo_id);
    hb_printf(&b, ",\"mode\":\"%s\",\"light_keep\":%d,\"light_partial\":%d,\"current\":null}\n", st.mode, st.light_keep, st.light_partial);
    if (out_json) *out_json = hb_detach(&b); else hb_free(&b);
    return 0;
}

/* ------------------------------------------------------------------ */
/* commit                                                              */
/* ------------------------------------------------------------------ */

typedef struct { char path[HP_MAX_PATHLEN]; char kind[8]; int is_text; long long size; char sha[65]; } HsSrcFile;

static int hs_collect_dir(const char *root, const char *rel, HsSrcFile *out, int cap, int *count)
{
    char full[HP_MAX_PATH];
    HsDirEnt ents[512];
    int n, total, i;
    hs_join(full, sizeof(full), root, rel[0] ? rel : ".");
    n = hs_list_dir(full, ents, 512, &total);
    /* F-QC3: never silently ignore entries beyond the enumeration buffer. */
    if (n < 0 || total > 512) return -1;
    hs_sort_ents(ents, n);
    for (i = 0; i < n; i++) {
        char child[HP_MAX_PATHLEN];
        if (ents[i].is_dir) {
            if (strcmp(ents[i].name, ".git") == 0) continue;
            if (rel[0]) snprintf(child, sizeof(child), "%s/%s", rel, ents[i].name);
            else snprintf(child, sizeof(child), "%s", ents[i].name);
            if (hs_collect_dir(root, child, out, cap, count) != 0) return -1;
        } else {
            if (*count >= cap) return -1;
            if (rel[0]) snprintf(out[*count].path, HP_MAX_PATHLEN, "%s/%s", rel, ents[i].name);
            else snprintf(out[*count].path, HP_MAX_PATHLEN, "%s", ents[i].name);
            if (!hs_safe_relpath(out[*count].path)) return -1;
            out[*count].is_text = hs_ends_ci(out[*count].path, ".txt") || hs_ends_ci(out[*count].path, ".md") || hs_starts(out[*count].path, "ocr/");
            snprintf(out[*count].kind, sizeof(out[*count].kind), "%s", out[*count].is_text ? "text" : "binary");
            (*count)++;
        }
    }
    return 0;
}

/* Sorted list of commit directory names (c-* only). */
static int hs_list_commits(const char *root, char names[][32], int cap, int *total_out, char *error, size_t error_len)
{
    char cdir[HP_MAX_PATH];
    HsDirEnt ents[HP_MAX_COMMITS];
    int n, total, i, count = 0;
    hs_path_in_repo(cdir, sizeof(cdir), root, "commits");
    if (hs_path_exists(cdir) == 0) { *total_out = 0; return 0; }
    n = hs_list_dir(cdir, ents, HP_MAX_COMMITS, &total);
    if (n < 0) { hs_err(error, error_len, "cannot list commits"); return HOLO_HIST_UNCERTAIN; }
    *total_out = total;
    hs_sort_ents(ents, n);
    for (i = 0; i < n; i++) {
        if (!ents[i].is_dir || hs_commit_seq(ents[i].name) == 0) continue;
        if (count < cap) snprintf(names[count], 32, "%s", ents[i].name);
        count++;
    }
    return count;
}

static int hs_append_refs_for_commit(const char *root, const char *commit_id, const char *pool, const char *repo_id, const HsSrcFile *shared, const int *is_shared, int count, const char *now, char *error, size_t error_len);

/* Builds and atomically publishes a commit. kill_at: "after_pool_ref" test hook. */
static int hs_commit_internal(const char *root, const char *source_dir, const char *message, const char *pool, const char *share_csv, const char *kill_at, const int *is_shared_override, char **out_json, char *error, size_t error_len)
{
    HsLock lock;
    HsState st;
    char current[32], target[32], next_id[32], parent[32];
    int rc, seq = 0, i, count = 0;
    char names[HP_MAX_COMMITS][32];
    HsSrcFile *src = NULL;
    int *is_shared = NULL;
    HsManifest *m = NULL;
    char now[64];
    int share_count = 0;
    int pool_locked = 0;

    if (!root || !source_dir || !message) { hs_err(error, error_len, "root/source/message required"); return HOLO_HIST_INVALID; }
    if (pool && pool[0]) {
        rc = holo_pool_lock_acquire(pool, 2000, error, error_len);
        if (rc != 0) return rc;
        pool_locked = 1;
    }
    rc = hs_lock_acquire(root, 2000, &lock, error, error_len);
    if (rc != 0) { if (pool_locked) holo_pool_lock_release(pool); return rc; }
    rc = hs_state_load(root, &st, error, error_len);
    if (rc != 0) goto done;
    m = (HsManifest *)calloc(1, sizeof(HsManifest));
    if (!m) { rc = HOLO_HIST_INVALID; hs_err(error, error_len, "out of memory"); goto done; }
    {
        int cr = hs_read_pointer(root, "CURRENT", current, sizeof(current));
        if (cr == 0) { current[0] = '\0'; memset(m, 0, sizeof(*m)); }
        else if (cr < 0) { hs_err(error, error_len, "CURRENT is unreadable or malformed"); rc = HOLO_HIST_CORRUPT; goto done; }
        else {
            rc = hs_read_current(root, &st, current, sizeof(current), m, error, error_len);
            if (rc != 0) goto done;
        }
    }
    snprintf(parent, sizeof(parent), "%s", current);
    /* the CURRENT manifest was loaded only for validation; the new commit
     * starts with an empty tree (entries are appended from the source dir). */
    m->count = 0;
    {
        int total = 0;
        int n = hs_list_commits(root, names, HP_MAX_COMMITS, &total, error, error_len);
        if (n < 0) { rc = HOLO_HIST_UNCERTAIN; goto done; }
        if (total > HP_MAX_COMMITS) { hs_err(error, error_len, "too many commits"); rc = HOLO_HIST_INVALID; goto done; }
        for (i = 0; i < n; i++) {
            int s = hs_commit_seq(names[i]);
            if (s > seq) seq = s;
        }
        if (hs_commit_seq(current) > seq) seq = hs_commit_seq(current);
    }
    seq++;
    snprintf(next_id, sizeof(next_id), "c-%04d", seq);

    src = (HsSrcFile *)calloc(HP_MAX_ENTRIES, sizeof(HsSrcFile));
    is_shared = (int *)calloc(HP_MAX_ENTRIES, sizeof(int));
    if (!src || !is_shared) { rc = HOLO_HIST_INVALID; hs_err(error, error_len, "out of memory"); goto done; }
    if (hs_collect_dir(source_dir, "", src, HP_MAX_ENTRIES, &count) != 0) {
        hs_err(error, error_len, "cannot enumerate source directory %s", source_dir);
        rc = HOLO_HIST_INVALID;
        goto done;
    }
    /* normalise the share list: either explicit override or CSV from the CLI */
    {
        char csv[2048];
        const char *p;
        csv[0] = '\0';
        if (share_csv && share_csv[0]) snprintf(csv, sizeof(csv), "%s", share_csv);
        else if (is_shared_override == NULL) csv[0] = '\0';
        p = csv;
        while (*p) {
            char item[HP_MAX_PATHLEN];
            const char *comma = strchr(p, ',');
            size_t len = comma ? (size_t)(comma - p) : strlen(p);
            if (len >= sizeof(item)) len = sizeof(item) - 1;
            memcpy(item, p, len); item[len] = '\0';
            while (len > 0 && (item[len - 1] == ' ' || item[len - 1] == '\t')) item[--len] = '\0';
            while (*item == ' ') memmove(item, item + 1, strlen(item));
            if (len > 0) {
                int found = 0;
                for (i = 0; i < count; i++) if (hs_streq(src[i].path, item)) { is_shared[i] = 1; found = 1; share_count++; break; }
                if (!found) { hs_err(error, error_len, "shared path is not in source: %s", item); rc = HOLO_HIST_INVALID; goto done; }
                if (!pool || !pool[0]) { hs_err(error, error_len, "--share requires --pool"); rc = HOLO_HIST_INVALID; goto done; }
            }
            if (!comma) break;
            p = comma + 1;
        }
    }
    if (is_shared_override) {
        for (i = 0; i < count; i++) { is_shared[i] = is_shared_override[i]; if (is_shared[i]) share_count++; }
        if (share_count > 0 && (!pool || !pool[0])) { hs_err(error, error_len, "shared objects require a pool"); rc = HOLO_HIST_INVALID; goto done; }
    }

    /* compute digests of all source files */
    for (i = 0; i < count; i++) {
        char full[HP_MAX_PATH];
        hs_join(full, sizeof(full), source_dir, src[i].path);
        if (hs_file_sha256(full, src[i].sha, &src[i].size) != 0) { hs_err(error, error_len, "cannot hash source file %s", src[i].path); rc = HOLO_HIST_INVALID; goto done; }
    }
    hs_now_iso(now, sizeof(now));

    /* staging tree: <staging>/<next_id>/{volumes/vol-<seq>/, manifest.json} */
    {
        char stage[HP_MAX_PATH], stage_vol[HP_MAX_PATH], final_vol[HP_MAX_PATH], final_vol_rel[64], rel[64];
        int wrote_vol = 0;
        hs_path_in_repo(stage, sizeof(stage), root, "staging");
        {
            char sdir[HP_MAX_PATH];
            hs_join(sdir, sizeof(sdir), stage, next_id);
            holo_remove_tree_all(sdir);
            if (hs_mkdir_p(sdir) != 0) { hs_err(error, error_len, "cannot create staging directory"); rc = HOLO_HIST_INVALID; goto done; }
            snprintf(rel, sizeof(rel), "volumes/vol-%04d", seq);
            hs_join(stage_vol, sizeof(stage_vol), sdir, rel);
            hs_path_in_repo(final_vol, sizeof(final_vol), root, rel);
            snprintf(final_vol_rel, sizeof(final_vol_rel), "vol-%04d", seq);
        }
        /* pool objects: register blob + durable ref BEFORE publishing the commit */
        for (i = 0; i < count; i++) {
            if (!is_shared[i]) continue;
            {
                char full[HP_MAX_PATH], *bytes = NULL;
                size_t blen = 0;
                hs_join(full, sizeof(full), source_dir, src[i].path);
                if (hs_read_file(full, &bytes, &blen) != 0) { hs_err(error, error_len, "cannot read shared source %s", src[i].path); rc = HOLO_HIST_INVALID; goto done; }
                rc = holo_pool_register_blob(pool, st.repo_id, root, src[i].sha, (const unsigned char *)bytes, blen, error, error_len);
                free(bytes);
                if (rc != 0) goto done;
            }
        }
        /* write repo-local blobs to the stage volume, reusing existing content when possible */
        for (i = 0; i < count; i++) {
            if (is_shared[i]) continue;
            {
                char existing[HP_MAX_PATH] = "";
                char vdir[HP_MAX_PATH], vrel[64], vp[HP_MAX_PATH];
                int found = 0, vi;
                /* search existing volumes for this digest */
                {
                    HsDirEnt vents[512]; int vn, vtotal, j;
                    char volumes_dir[HP_MAX_PATH];
                    hs_path_in_repo(volumes_dir, sizeof(volumes_dir), root, "volumes");
                    vn = hs_list_dir(volumes_dir, vents, 512, &vtotal);
                    hs_sort_ents(vents, vn);
                    for (j = 0; j < vn && !found; j++) {
                        if (!vents[j].is_dir || hs_volume_seq(vents[j].name) == 0) continue;
                        hs_join(vdir, sizeof(vdir), volumes_dir, vents[j].name);
                        hs_join(vp, sizeof(vp), vdir, src[i].sha);
                        if (hs_path_exists(vp) == 1) { snprintf(existing, sizeof(existing), "%s", vents[j].name); found = 1; }
                    }
                }
                if (found) {
                    snprintf(vrel, sizeof(vrel), "%s", existing);
                    (void)vi;
                } else {
                    char dst[HP_MAX_PATH], *bytes = NULL; size_t blen = 0; FILE *f; char full[HP_MAX_PATH];
                    if (hs_mkdir_p(stage_vol) != 0) { hs_err(error, error_len, "cannot create volume staging dir"); rc = HOLO_HIST_INVALID; goto done; }
                    hs_join(dst, sizeof(dst), stage_vol, src[i].sha);
                    hs_join(full, sizeof(full), source_dir, src[i].path);
                    if (hs_read_file(full, &bytes, &blen) != 0) { hs_err(error, error_len, "cannot read source %s", src[i].path); rc = HOLO_HIST_INVALID; goto done; }
                    f = holo_fopen(dst, "wb");
                    if (!f || (blen && fwrite(bytes, 1, blen, f) != blen) || fclose(f) != 0) { free(bytes); hs_err(error, error_len, "cannot stage object %s", src[i].path); rc = HOLO_HIST_INVALID; goto done; }
                    free(bytes);
                    snprintf(vrel, sizeof(vrel), "%s", final_vol_rel);
                    wrote_vol = 1;
                }
                /* append tree entry */
                {
                    HsEntry *en = &m->entries[m->count];
                    snprintf(en->path, sizeof(en->path), "%s", src[i].path);
                    snprintf(en->blob, sizeof(en->blob), "%s", src[i].sha);
                    snprintf(en->volume, sizeof(en->volume), "%s", vrel);
                    en->size = src[i].size;
                    en->kind_text = src[i].is_text;
                    en->store_pool = 0;
                    m->count++;
                }
            }
        }
        /* pool-shared entries */
        for (i = 0; i < count; i++) {
            if (!is_shared[i]) continue;
            {
                HsEntry *en = &m->entries[m->count];
                snprintf(en->path, sizeof(en->path), "%s", src[i].path);
                snprintf(en->blob, sizeof(en->blob), "%s", src[i].sha);
                en->volume[0] = '\0';
                en->size = src[i].size;
                en->kind_text = src[i].is_text;
                en->store_pool = 1;
                m->count++;
            }
        }
        /* sort tree entries by path (pool files were appended after local ones) */
        for (i = 1; i < m->count; i++) {
            HsEntry tmp = m->entries[i];
            int j = i - 1;
            while (j >= 0 && strcmp(m->entries[j].path, tmp.path) > 0) { m->entries[j + 1] = m->entries[j]; j--; }
            m->entries[j + 1] = tmp;
        }
        /* durable repo reference registration BEFORE publish (interrupted registration keeps protection) */
        if (share_count > 0) {
            rc = hs_append_refs_for_commit(root, next_id, pool, st.repo_id, src, is_shared, count, now, error, error_len);
            if (rc != 0) goto done;
        }
        if (kill_at && hs_streq(kill_at, "after_pool_ref")) {
            /* test hook: durable pool blob + durable repo ref exist, commit not published */
            hs_lock_release(&lock);
            if (pool_locked) holo_pool_lock_release(pool);
            _exit(86);
        }
        /* manifest */
        hs_now_iso(now, sizeof(now));
        {
            HsBuf mb;
            char mpath[HP_MAX_PATH], mrel[128];
            hb_init(&mb);
            hb_adds(&mb, "{\"format\":\"holo.history.commit.v1\",\"commit\":\"");
            hb_adds(&mb, next_id);
            hb_printf(&mb, "\",\"seq\":%d,\"parent\":", seq);
            if (parent[0]) { hb_adds(&mb, "\""); hb_adds(&mb, parent); hb_adds(&mb, "\""); }
            else hb_adds(&mb, "null");
            hb_printf(&mb, ",\"created_at\":\"%s\",\"message\":", now);
            hb_json_str(&mb, message);
            hb_printf(&mb, ",\"mode_at_commit\":\"%s\",\"tree\":[", st.mode);
            for (i = 0; i < m->count; i++) {
                HsEntry *en = &m->entries[i];
                if (i) hb_adds(&mb, ",");
                hb_adds(&mb, "{\"path\":");
                hb_json_str(&mb, en->path);
                hb_printf(&mb, ",\"blob\":\"%s\",\"size\":%lld,\"kind\":\"%s\"", en->blob, en->size, en->kind_text ? "text" : "binary");
                if (en->store_pool) hb_adds(&mb, ",\"store\":\"pool\"");
                else { hb_adds(&mb, ",\"volume\":"); hb_json_str(&mb, en->volume); }
                hb_adds(&mb, "}");
            }
            hb_adds(&mb, "]}\n");
            snprintf(mrel, sizeof(mrel), "commits/%s/manifest.json", next_id);
            hs_path_in_repo(mpath, sizeof(mpath), root, mrel);
            /* write manifest inside the staging commit dir, then rename the dir into place */
            {
                char smanifest[HP_MAX_PATH], sdir[HP_MAX_PATH];
                hs_path_in_repo(sdir, sizeof(sdir), root, "staging");
                hs_join(sdir, sizeof(sdir), sdir, next_id);
                hs_join(smanifest, sizeof(smanifest), sdir, "manifest.json");
                {
                    FILE *f = holo_fopen(smanifest, "wb");
                    if (!f || fwrite(mb.p, 1, mb.len, f) != mb.len || fclose(f) != 0) { hb_free(&mb); hs_err(error, error_len, "cannot write staged manifest"); rc = HOLO_HIST_INVALID; goto done; }
                }
                hb_free(&mb);
                /* move new volume dir into volumes/ if any new blobs were staged */
                if (wrote_vol) {
                    char srel[64];
                    snprintf(srel, sizeof(srel), "vol-%04d", seq);
                    hs_join(stage_vol, sizeof(stage_vol), sdir, "volumes");
                    hs_join(stage_vol, sizeof(stage_vol), sdir, "x"); /* recompute cleanly below */
                    {
                        char sv[HP_MAX_PATH], fv[HP_MAX_PATH], r[64];
                        snprintf(r, sizeof(r), "staging/%s/volumes/vol-%04d", next_id, seq);
                        hs_path_in_repo(sv, sizeof(sv), root, r);
                        snprintf(r, sizeof(r), "volumes/vol-%04d", seq);
                        hs_path_in_repo(fv, sizeof(fv), root, r);
                        if (hs_path_exists(fv) == 1) { hs_err(error, error_len, "volume %s already exists", r); rc = HOLO_HIST_CONFLICT; goto done; }
                        if (rename(sv, fv) != 0) {
#ifdef _WIN32
                            if (MoveFileExA(sv, fv, MOVEFILE_REPLACE_EXISTING) == 0) { hs_err(error, error_len, "cannot move staged volume"); rc = HOLO_HIST_INVALID; goto done; }
#else
                            hs_err(error, error_len, "cannot move staged volume"); rc = HOLO_HIST_INVALID; goto done;
#endif
                        }
                    }
                }
                /* rename staging/<id> -> commits/<id> */
                {
                    char fcommit[HP_MAX_PATH], rel[64];
                    snprintf(rel, sizeof(rel), "commits/%s", next_id);
                    hs_path_in_repo(fcommit, sizeof(fcommit), root, rel);
                    if (hs_path_exists(fcommit) == 1) { hs_err(error, error_len, "commit %s already exists", next_id); rc = HOLO_HIST_CONFLICT; goto done; }
                    if (rename(sdir, fcommit) != 0) {
#ifdef _WIN32
                        if (MoveFileExA(sdir, fcommit, 0) == 0) { hs_err(error, error_len, "cannot move staged commit"); rc = HOLO_HIST_INVALID; goto done; }
#else
                        hs_err(error, error_len, "cannot move staged commit"); rc = HOLO_HIST_INVALID; goto done;
#endif
                    }
                }
                /* single publish point */
                rc = hs_write_pointer(root, "CURRENT", next_id, error, error_len);
                if (rc != 0) goto done;
                /* PUBLISHED marker (atomic, in staging then replace) */
                {
                    char pub[HP_MAX_PATH], prel[64];
                    snprintf(prel, sizeof(prel), "commits/%s/PUBLISHED", next_id);
                    hs_path_in_repo(pub, sizeof(pub), root, prel);
                    hs_write_atomic(root, pub, "published\n", 10);
                }
                /* no-history publish: move floor to the new current (effective below) */
                if (hs_streq(st.mode, "none") && st.floor < seq) {
                    st.floor = seq;
                    rc = hs_state_save(root, &st, error, error_len);
                    if (rc != 0) goto done;
                }
            }
        }
    }
    /* success JSON */
    {
        HsBuf b;
        hb_init(&b);
        hb_adds(&b, "{\"ok\":true,\"commit\":");
        hb_json_str(&b, next_id);
        hb_printf(&b, ",\"seq\":%d,\"parent\":", seq);
        hb_json_str(&b, parent);
        hb_adds(&b, ",\"message\":");
        hb_json_str(&b, message);
        hb_printf(&b, ",\"mode\":\"%s\",\"tree\":%d,\"shared\":%d", st.mode, m->count, share_count);
        {
            char volname[32];
            snprintf(volname, sizeof(volname), "vol-%04d", seq);
            hb_printf(&b, ",\"volume\":\"%s\"}\n", volname);
        }
        if (out_json) *out_json = hb_detach(&b); else hb_free(&b);
    }
    rc = 0;

done:
    free(src);
    free(is_shared);
    free(m);
    hs_lock_release(&lock);
    if (pool_locked) holo_pool_lock_release(pool);
    return rc;
}

/* ------------------------------------------------------------------ */
/* shared-pool reference registry (repo side)                          */
/* ------------------------------------------------------------------ */

typedef struct {
    char commit[32];
    char path[HP_MAX_PATHLEN];
    char blob[65];
    long long size;
    char object_id[HP_MAX_PATHLEN + 160];
    char owner[128];
} HsRef;

typedef struct {
    char repo_id[128];
    char pool[HP_MAX_PATH];
    HsRef refs[128];
    int count;
    int exists;
} HsRefs;

static int hs_refs_parse(const char *text, size_t len, HsRefs *r, char *error, size_t error_len)
{
    HoloJson *doc;
    const HoloJsonValue *root, *arr, *v;
    char ferr[256], fmt[64];
    size_t i, n;
    ferr[0] = '\0';
    memset(r, 0, sizeof(*r));
    doc = holo_json_parse(text, len, ferr, sizeof(ferr));
    if (!doc) { hs_err(error, error_len, "pool-refs json: %s", ferr); return HOLO_HIST_CORRUPT; }
    root = holo_json_root(doc);
    if (!root || holo_json_type(root) != HOLO_JSON_OBJECT ||
        !hs_json_str_field(root, "format", fmt, sizeof(fmt)) || !hs_streq(fmt, "holo.pool.refs.v1")) {
        holo_json_free(doc); hs_err(error, error_len, "pool-refs format invalid"); return HOLO_HIST_CORRUPT;
    }
    if (!hs_json_str_field(root, "repo_id", r->repo_id, sizeof(r->repo_id)) || !r->repo_id[0] ||
        !hs_json_str_field(root, "pool", r->pool, sizeof(r->pool)) || !r->pool[0]) {
        holo_json_free(doc); hs_err(error, error_len, "pool-refs repo_id/pool invalid"); return HOLO_HIST_CORRUPT;
    }
    arr = holo_json_get(root, "refs");
    if (!arr || holo_json_type(arr) != HOLO_JSON_ARRAY) { holo_json_free(doc); hs_err(error, error_len, "pool-refs refs is not an array"); return HOLO_HIST_CORRUPT; }
    n = holo_json_size(arr);
    if (n > 128) { holo_json_free(doc); hs_err(error, error_len, "pool-refs too large"); return HOLO_HIST_CORRUPT; }
    for (i = 0; i < n; i++) {
        const HoloJsonValue *e = holo_json_at(arr, i);
        HsRef *ref = &r->refs[i];
        long long ll;
        if (!e || holo_json_type(e) != HOLO_JSON_OBJECT) { holo_json_free(doc); hs_err(error, error_len, "pool-refs entry invalid"); return HOLO_HIST_CORRUPT; }
        if (!hs_json_str_field(e, "commit", ref->commit, sizeof(ref->commit)) || hs_commit_seq(ref->commit) == 0 ||
            !hs_json_str_field(e, "path", ref->path, sizeof(ref->path)) || !hs_safe_relpath(ref->path) ||
            !hs_json_str_field(e, "blob", ref->blob, sizeof(ref->blob)) || !hs_is_hex64(ref->blob)) {
            holo_json_free(doc); hs_err(error, error_len, "pool-refs entry has bad commit/path/blob"); return HOLO_HIST_CORRUPT;
        }
        v = holo_json_get(e, "size");
        if (!v || holo_json_get_integer(v, &ll) != 1 || ll < 0) { holo_json_free(doc); hs_err(error, error_len, "pool-refs entry has bad size"); return HOLO_HIST_CORRUPT; }
        ref->size = ll;
        if (!hs_json_str_field(e, "object_id", ref->object_id, sizeof(ref->object_id))) snprintf(ref->object_id, sizeof(ref->object_id), "%s:%s", r->repo_id, ref->path);
        if (!hs_json_str_field(e, "owner", ref->owner, sizeof(ref->owner))) snprintf(ref->owner, sizeof(ref->owner), "%s", r->repo_id);
        r->count++;
    }
    holo_json_free(doc);
    return 0;
}

static int hs_refs_load(const char *root, HsRefs *r, char *error, size_t error_len)
{
    char p[HP_MAX_PATH], *text = NULL;
    size_t len = 0;
    int ps;
    memset(r, 0, sizeof(*r));
    hs_path_in_repo(p, sizeof(p), root, "pool-refs.json");
    ps = holo_path_state(p);
    if (ps == 0) return 0;
    if (ps != 1) { hs_err(error, error_len, "pool-refs.json cannot be inspected"); return HOLO_HIST_UNCERTAIN; }
    if (hs_read_file(p, &text, &len) != 0) { hs_err(error, error_len, "pool-refs.json is unreadable"); return HOLO_HIST_UNCERTAIN; }
    {
        int rc = hs_refs_parse(text, len, r, error, error_len);
        free(text);
        if (rc != 0) return rc;
    }
    r->exists = 1;
    return 0;
}

static int hs_refs_save(const char *root, const HsRefs *r, char *error, size_t error_len)
{
    char p[HP_MAX_PATH];
    HsBuf b;
    int i, rc;
    hb_init(&b);
    hb_adds(&b, "{\"format\":\"holo.pool.refs.v1\",\"repo_id\":");
    hb_json_str(&b, r->repo_id);
    hb_adds(&b, ",\"pool\":");
    hb_json_str(&b, r->pool);
    hb_adds(&b, ",\"refs\":[");
    for (i = 0; i < r->count; i++) {
        const HsRef *ref = &r->refs[i];
        if (i) hb_adds(&b, ",");
        hb_adds(&b, "{\"commit\":");
        hb_json_str(&b, ref->commit);
        hb_adds(&b, ",\"path\":");
        hb_json_str(&b, ref->path);
        hb_printf(&b, ",\"blob\":\"%s\",\"size\":%lld,\"object_id\":", ref->blob, ref->size);
        hb_json_str(&b, ref->object_id);
        hb_adds(&b, ",\"owner\":");
        hb_json_str(&b, ref->owner);
        hb_adds(&b, "}");
    }
    hb_adds(&b, "]}\n");
    hs_path_in_repo(p, sizeof(p), root, "pool-refs.json");
    rc = hs_write_atomic(root, p, b.p, b.len);
    hb_free(&b);
    if (rc != 0) { hs_err(error, error_len, "cannot write pool-refs.json"); return HOLO_HIST_INVALID; }
    return 0;
}

/* Reads the repo's POOL pointer (trimmed). 1 when present, 0 absent, -1 unreadable. */
static int hs_pool_pointer(const char *root, char *out, size_t cap)
{
    char p[HP_MAX_PATH], *text = NULL;
    size_t len = 0;
    int ps;
    hs_path_in_repo(p, sizeof(p), root, "POOL");
    ps = holo_path_state(p);
    if (ps == 0) return 0;
    if (ps != 1) return -1;
    if (hs_read_file(p, &text, &len) != 0) return -1;
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' || text[len - 1] == ' ' || text[len - 1] == '\t')) len--;
    if (len == 0 || len >= cap) { free(text); return -1; }
    memcpy(out, text, len); out[len] = '\0';
    free(text);
    return 1;
}

static int hs_append_refs_for_commit(const char *root, const char *commit_id, const char *pool, const char *repo_id,
                                     const HsSrcFile *src, const int *is_shared, int count, const char *now,
                                     char *error, size_t error_len)
{
    HsRefs refs;
    int i, rc;
    char pp[HP_MAX_PATH], text[HP_MAX_PATH];
    (void)now;
    rc = hs_refs_load(root, &refs, error, error_len);
    if (rc != 0) return rc;
    if (refs.exists && !hs_streq(refs.repo_id, repo_id)) {
        hs_err(error, error_len, "pool-refs.json belongs to repo %s, not %s", refs.repo_id, repo_id);
        return HOLO_HIST_CONFLICT;
    }
    snprintf(refs.repo_id, sizeof(refs.repo_id), "%s", repo_id);
    snprintf(refs.pool, sizeof(refs.pool), "%s", pool);
    for (i = 0; i < count; i++) {
        if (!is_shared[i]) continue;
        if (refs.count >= 128) { hs_err(error, error_len, "too many pool references"); return HOLO_HIST_INVALID; }
        {
            HsRef *ref = &refs.refs[refs.count];
            memset(ref, 0, sizeof(*ref));
            snprintf(ref->commit, sizeof(ref->commit), "%s", commit_id);
            snprintf(ref->path, sizeof(ref->path), "%s", src[i].path);
            snprintf(ref->blob, sizeof(ref->blob), "%s", src[i].sha);
            ref->size = src[i].size;
            snprintf(ref->object_id, sizeof(ref->object_id), "%s:%s", repo_id, src[i].path);
            snprintf(ref->owner, sizeof(ref->owner), "%s", repo_id);
            refs.count++;
        }
    }
    /* write the POOL pointer first (registration never leaves refs without a pool link) */
    hs_path_in_repo(pp, sizeof(pp), root, "POOL");
    {
        int n = snprintf(text, sizeof(text), "%s\n", pool);
        if (hs_write_atomic(root, pp, text, (size_t)n) != 0) { hs_err(error, error_len, "cannot write POOL pointer"); return HOLO_HIST_INVALID; }
    }
    refs.exists = 1;
    return hs_refs_save(root, &refs, error, error_len);
}

/* ------------------------------------------------------------------ */
/* published / visible helpers for log/show/verify                     */
/* ------------------------------------------------------------------ */

static int hs_ancestor_of(const char *root, const char *candidate, const char *current, int depth)
{
    HsManifest m;
    char err[256];
    int rc;
    if (depth > 4096) return 0;
    if (hs_streq(candidate, current)) return 1;
    rc = hs_manifest_load(root, current, &m, err, sizeof(err));
    if (rc != 0 || !m.has_parent) return 0;
    return hs_ancestor_of(root, candidate, m.parent, depth + 1);
}

static int hs_is_published(const char *root, const char *commit, const char *current, const char *fallback)
{
    char p[HP_MAX_PATH], rel[128];
    if (hs_streq(commit, current)) return 1;
    if (fallback && fallback[0] && hs_streq(commit, fallback)) return 1;
    snprintf(rel, sizeof(rel), "commits/%s/PUBLISHED", commit);
    hs_path_in_repo(p, sizeof(p), root, rel);
    if (hs_path_exists(p) == 1) return 1;
    if (hs_ancestor_of(root, commit, current, 0)) return 1;
    return 0;
}

static int hs_retain_marker_exists(const char *root, const char *commit)
{
    char p[HP_MAX_PATH], rel[64];
    snprintf(rel, sizeof(rel), "retain/%s", commit);
    hs_path_in_repo(p, sizeof(p), root, rel);
    return hs_path_exists(p) == 1;
}

/* ------------------------------------------------------------------ */
/* log / show / status / verify                                        */
/* ------------------------------------------------------------------ */

int holo_history_log_json(const char *root, char **out_json, char *error, size_t error_len)
{
    HsLock lock;
    HsState st;
    char current[32], fallback[32] = "";
    HsManifest *cm = NULL;
    char names[HP_MAX_COMMITS][32];
    int n, total = 0, i, rc, first = 1;
    HsBuf b;
    if (!root || !out_json) { hs_err(error, error_len, "invalid arguments"); return HOLO_HIST_INVALID; }
    rc = hs_lock_acquire(root, 2000, &lock, error, error_len);
    if (rc != 0) return rc;
    rc = hs_state_load(root, &st, error, error_len);
    if (rc != 0) { hs_lock_release(&lock); return rc; }
    cm = (HsManifest *)calloc(1, sizeof(HsManifest));
    if (!cm) { hs_lock_release(&lock); hs_err(error, error_len, "out of memory"); return HOLO_HIST_INVALID; }
    rc = hs_read_current(root, &st, current, sizeof(current), cm, error, error_len);
    if (rc == HOLO_HIST_NOT_FOUND) {
        int tt = 0;
        if (hs_list_commits(root, names, HP_MAX_COMMITS, &tt, error, error_len) > 0) { free(cm); hs_lock_release(&lock); hs_err(error, error_len, "CURRENT is missing while commits exist"); return HOLO_HIST_CORRUPT; }
        current[0] = '\0';
        rc = 0;
    }
    if (rc != 0) { free(cm); hs_lock_release(&lock); return rc; }
    {
        int fr = hs_read_pointer(root, "FALLBACK", fallback, sizeof(fallback));
        if (fr < 0) { free(cm); hs_lock_release(&lock); hs_err(error, error_len, "FALLBACK is unreadable or malformed"); return HOLO_HIST_CORRUPT; }
    }
    n = hs_list_commits(root, names, HP_MAX_COMMITS, &total, error, error_len);
    if (n < 0) { free(cm); hs_lock_release(&lock); return HOLO_HIST_UNCERTAIN; }
    hb_init(&b);
    hb_adds(&b, "{\"format\":\"holo.history.log.v1\",\"repo_id\":");
    hb_json_str(&b, st.repo_id);
    hb_printf(&b, ",\"mode\":\"%s\",\"light_keep\":%d,\"light_partial\":%d,\"floor\":%d,\"current\":", st.mode, st.light_keep, st.light_partial, st.floor);
    hb_json_str(&b, current);
    hb_adds(&b, ",\"commits\":[");
    for (i = 0; i < n; i++) {
        HsManifest m;
        HsTrim trim;
        int has_trim = 0, seq = hs_commit_seq(names[i]);
        HsClass cls;
        if (!hs_is_published(root, names[i], current, fallback)) continue;
        if (!hs_visible(&st, seq, hs_commit_seq(current))) continue;
        rc = hs_manifest_load(root, names[i], &m, error, error_len);
        if (rc != 0) { free(cm); hb_free(&b); hs_lock_release(&lock); return rc; }
        rc = hs_trim_load(root, names[i], &trim, &has_trim, error, error_len);
        if (rc != 0) { free(cm); hb_free(&b); hs_lock_release(&lock); return rc; }
        hs_classify(root, &m, &trim, 1, &cls, error, error_len);
        if (!first) hb_adds(&b, ",");
        first = 0;
        hb_adds(&b, "{\"commit\":\"");
        hb_adds(&b, names[i]);
        hb_adds(&b, "\",\"seq\":");
        hb_printf(&b, "%d,\"parent\":", seq);
        if (m.has_parent) hb_json_str(&b, m.parent); else hb_adds(&b, "null");
        hb_adds(&b, ",\"message\":");
        hb_json_str(&b, m.message);
        hb_printf(&b, ",\"state\":\"%s\",\"trimmed\":%d,\"kept\":%d,\"objects\":%d,\"current\":%s}", cls.state, cls.trimmed, cls.kept, cls.objects, hs_streq(names[i], current) ? "true" : "false");
    }
    hb_adds(&b, "]}\n");
    free(cm);
    hs_lock_release(&lock);
    if (out_json) *out_json = hb_detach(&b); else hb_free(&b);
    return 0;
}

int holo_history_show_json(const char *root, const char *commit, char **out_json, char *error, size_t error_len)
{
    HsLock lock;
    HsState st;
    char current[32], fallback[32] = "", target[32];
    HsManifest *cm = NULL, *m = NULL;
    HsTrim trim;
    int has_trim = 0, rc, i;
    HsClass cls;
    HsBuf b;
    if (!root || !out_json) { hs_err(error, error_len, "invalid arguments"); return HOLO_HIST_INVALID; }
    rc = hs_lock_acquire(root, 2000, &lock, error, error_len);
    if (rc != 0) return rc;
    rc = hs_state_load(root, &st, error, error_len);
    if (rc != 0) { hs_lock_release(&lock); return rc; }
    cm = (HsManifest *)calloc(1, sizeof(HsManifest));
    m = (HsManifest *)calloc(1, sizeof(HsManifest));
    if (!cm || !m) { free(cm); free(m); hs_lock_release(&lock); hs_err(error, error_len, "out of memory"); return HOLO_HIST_INVALID; }
    rc = hs_read_current(root, &st, current, sizeof(current), cm, error, error_len);
    if (rc != 0) goto done;
    {
        int fr = hs_read_pointer(root, "FALLBACK", fallback, sizeof(fallback));
        if (fr < 0) { hs_err(error, error_len, "FALLBACK is unreadable or malformed"); rc = HOLO_HIST_CORRUPT; goto done; }
    }
    snprintf(target, sizeof(target), "%s", (commit && commit[0]) ? commit : current);
    if (hs_commit_seq(target) == 0) { hs_err(error, error_len, "malformed commit id"); rc = HOLO_HIST_INVALID; goto done; }
    if (!hs_visible(&st, hs_commit_seq(target), hs_commit_seq(current)) || !hs_is_published(root, target, current, fallback)) {
        hs_err(error, error_len, "commit %s is not visible in mode %s", target, st.mode);
        rc = HOLO_HIST_NOT_FOUND;
        goto done;
    }
    rc = hs_manifest_load(root, target, m, error, error_len);
    if (rc != 0) goto done;
    rc = hs_trim_load(root, target, &trim, &has_trim, error, error_len);
    if (rc != 0) goto done;
    hs_classify(root, m, &trim, 1, &cls, error, error_len);
    hb_init(&b);
    hb_adds(&b, "{\"format\":\"holo.history.show.v1\",\"commit\":\"");
    hb_adds(&b, target);
    hb_printf(&b, "\",\"seq\":%d,\"parent\":", m->seq);
    if (m->has_parent) hb_json_str(&b, m->parent); else hb_adds(&b, "null");
    hb_adds(&b, ",\"message\":");
    hb_json_str(&b, m->message);
    hb_adds(&b, ",\"created_at\":\"");
    hb_adds(&b, m->created_at);
    hb_adds(&b, "\",\"mode_at_commit\":\"");
    hb_adds(&b, m->mode_at_commit);
    hb_printf(&b, "\",\"state\":\"%s\",\"current\":%s,\"retained\":%s,\"objects\":[", cls.state, hs_streq(target, current) ? "true" : "false", hs_retain_marker_exists(root, target) ? "true" : "false");
    for (i = 0; i < m->count; i++) {
        HsEntry *en = &m->entries[i];
        unsigned char *data = NULL;
        size_t len = 0;
        char eerr[128];
        int erc;
        const char *ostate;
        if (i) hb_adds(&b, ",");
        erc = hs_read_blob_at(root, en, &trim, &data, &len, eerr, sizeof(eerr));
        if (erc == 0) ostate = "present";
        else if (erc == HOLO_HIST_TRIMMED) ostate = "trimmed";
        else if (erc == HOLO_HIST_OFFLINE) ostate = "offline";
        else ostate = "corrupt";
        free(data);
        hb_adds(&b, "{\"path\":");
        hb_json_str(&b, en->path);
        hb_printf(&b, ",\"blob\":\"%s\",\"size\":%lld,\"kind\":\"%s\",\"store\":\"%s\"", en->blob, en->size, en->kind_text ? "text" : "binary", en->store_pool ? "pool" : "repo");
        if (!en->store_pool) { hb_adds(&b, ",\"volume\":"); hb_json_str(&b, en->volume); }
        hb_adds(&b, ",\"object_id\":");
        {
            char oid[HP_MAX_PATHLEN + 160];
            snprintf(oid, sizeof(oid), "%s:%s", st.repo_id, en->path);
            hb_json_str(&b, oid);
        }
        hb_adds(&b, ",\"owner\":");
        hb_json_str(&b, st.repo_id);
        hb_printf(&b, ",\"state\":\"%s\"}", ostate);
    }
    hb_adds(&b, "]}\n");
    if (out_json) *out_json = hb_detach(&b); else hb_free(&b);
    rc = 0;
done:
    free(cm);
    free(m);
    hs_lock_release(&lock);
    return rc;
}

/* ------------------------------------------------------------------ */
/* retain / rollback / restore                                         */
/* ------------------------------------------------------------------ */

int holo_history_retain(const char *root, const char *commit, int retain, char **out_json, char *error, size_t error_len)
{
    HsLock lock;
    HsState st;
    char current[32], fallback[32] = "";
    HsManifest *cm = NULL;
    int rc;
    HsBuf b;
    if (!root || !commit) { hs_err(error, error_len, "root and commit required"); return HOLO_HIST_INVALID; }
    rc = hs_lock_acquire(root, 2000, &lock, error, error_len);
    if (rc != 0) return rc;
    rc = hs_state_load(root, &st, error, error_len);
    if (rc != 0) { hs_lock_release(&lock); return rc; }
    cm = (HsManifest *)calloc(1, sizeof(HsManifest));
    if (!cm) { hs_lock_release(&lock); hs_err(error, error_len, "out of memory"); return HOLO_HIST_INVALID; }
    rc = hs_read_current(root, &st, current, sizeof(current), cm, error, error_len);
    if (rc != 0) goto done;
    {
        int fr = hs_read_pointer(root, "FALLBACK", fallback, sizeof(fallback));
        if (fr < 0) { hs_err(error, error_len, "FALLBACK is unreadable or malformed"); rc = HOLO_HIST_CORRUPT; goto done; }
    }
    if (hs_commit_seq(commit) == 0) { hs_err(error, error_len, "malformed commit id"); rc = HOLO_HIST_INVALID; goto done; }
    if (!hs_visible(&st, hs_commit_seq(commit), hs_commit_seq(current)) || !hs_is_published(root, commit, current, fallback)) {
        hs_err(error, error_len, "commit %s is not visible in mode %s", commit, st.mode);
        rc = HOLO_HIST_NOT_FOUND;
        goto done;
    }
    {
        char p[HP_MAX_PATH], rel[64], text[96];
        int n = snprintf(text, sizeof(text), "retained %s\n", commit);
        snprintf(rel, sizeof(rel), "retain/%s", commit);
        hs_path_in_repo(p, sizeof(p), root, rel);
        if (retain) {
            if (hs_write_atomic(root, p, text, (size_t)n) != 0) { hs_err(error, error_len, "cannot write retain marker"); rc = HOLO_HIST_INVALID; goto done; }
        } else {
            int ps = holo_path_state(p);
            if (ps == 1) { if (holo_remove(p) != 0) { hs_err(error, error_len, "cannot remove retain marker"); rc = HOLO_HIST_INVALID; goto done; } }
            else if (ps < 0) { hs_err(error, error_len, "retain marker existence cannot be determined"); rc = HOLO_HIST_UNCERTAIN; goto done; }
        }
    }
    hb_init(&b);
    hb_adds(&b, "{\"ok\":true,\"commit\":");
    hb_json_str(&b, commit);
    hb_printf(&b, ",\"retained\":%s}\n", retain ? "true" : "false");
    if (out_json) *out_json = hb_detach(&b); else hb_free(&b);
    rc = 0;
done:
    free(cm);
    hs_lock_release(&lock);
    return rc;
}

/* Deep-verifies that `commit` is fully recoverable (no trim, all bytes valid).
 * Returns 0 only when state == "recoverable". */
static int hs_require_recoverable(const char *root, const HsManifest *m, HsClass *cls, char *error, size_t error_len)
{
    HsTrim trim;
    int has_trim = 0, rc;
    rc = hs_trim_load(root, m->commit, &trim, &has_trim, error, error_len);
    if (rc != 0) return rc;
    hs_classify(root, m, &trim, 1, cls, error, error_len);
    if (hs_streq(cls->state, "corrupt")) { hs_err(error, error_len, "commit %s is corrupt (%s)", m->commit, cls->detail); return HOLO_HIST_CORRUPT; }
    if (hs_streq(cls->state, "offline")) { hs_err(error, error_len, "commit %s is offline/missing volume (%s)", m->commit, cls->detail); return HOLO_HIST_OFFLINE; }
    if (!hs_streq(cls->state, "recoverable")) {
        hs_err(error, error_len, "commit %s is only %s; it cannot be restored or rolled back to", m->commit, cls->state);
        return HOLO_HIST_UNAVAILABLE;
    }
    return 0;
}

int holo_history_rollback(const char *root, const char *commit, char **out_json, char *error, size_t error_len)
{
    HsLock lock;
    HsState st;
    char current[32], fallback[32] = "";
    HsManifest *cm = NULL, *tm = NULL;
    HsClass cls;
    int rc;
    HsBuf b;
    if (!root || !commit) { hs_err(error, error_len, "root and commit required"); return HOLO_HIST_INVALID; }
    rc = hs_lock_acquire(root, 2000, &lock, error, error_len);
    if (rc != 0) return rc;
    rc = hs_state_load(root, &st, error, error_len);
    if (rc != 0) { hs_lock_release(&lock); return rc; }
    cm = (HsManifest *)calloc(1, sizeof(HsManifest));
    tm = (HsManifest *)calloc(1, sizeof(HsManifest));
    if (!cm || !tm) { free(cm); free(tm); hs_lock_release(&lock); hs_err(error, error_len, "out of memory"); return HOLO_HIST_INVALID; }
    rc = hs_read_current(root, &st, current, sizeof(current), cm, error, error_len);
    if (rc != 0) goto done;
    {
        int fr = hs_read_pointer(root, "FALLBACK", fallback, sizeof(fallback));
        if (fr < 0) { hs_err(error, error_len, "FALLBACK is unreadable or malformed"); rc = HOLO_HIST_CORRUPT; goto done; }
    }
    if (hs_streq(st.mode, "none")) { hs_err(error, error_len, "rollback is not available in no-history mode"); rc = HOLO_HIST_CONFLICT; goto done; }
    if (hs_commit_seq(commit) == 0) { hs_err(error, error_len, "malformed commit id"); rc = HOLO_HIST_INVALID; goto done; }
    if (!hs_visible(&st, hs_commit_seq(commit), hs_commit_seq(current)) || !hs_is_published(root, commit, current, fallback)) {
        hs_err(error, error_len, "commit %s is not visible in mode %s", commit, st.mode);
        rc = HOLO_HIST_NOT_FOUND;
        goto done;
    }
    if (hs_streq(commit, current)) { hs_err(error, error_len, "commit %s is already CURRENT", commit); rc = HOLO_HIST_CONFLICT; goto done; }
    rc = hs_manifest_load(root, commit, tm, error, error_len);
    if (rc != 0) goto done;
    rc = hs_require_recoverable(root, tm, &cls, error, error_len);
    if (rc != 0) goto done;
    /* FALLBACK first (crash between writes leaves a consistent old state), then CURRENT. */
    rc = hs_write_pointer(root, "FALLBACK", current, error, error_len);
    if (rc != 0) goto done;
    rc = hs_write_pointer(root, "CURRENT", commit, error, error_len);
    if (rc != 0) goto done;
    hb_init(&b);
    hb_adds(&b, "{\"ok\":true,\"previous\":");
    hb_json_str(&b, current);
    hb_adds(&b, ",\"current\":");
    hb_json_str(&b, commit);
    hb_adds(&b, ",\"fallback\":");
    hb_json_str(&b, current);
    hb_adds(&b, "}\n");
    if (out_json) *out_json = hb_detach(&b); else hb_free(&b);
    rc = 0;
done:
    free(cm);
    free(tm);
    hs_lock_release(&lock);
    return rc;
}

int holo_history_restore(const char *root, const char *commit, char **out_json, char *error, size_t error_len)
{
    HsLock lock;
    HsState st;
    char current[32], fallback[32] = "", next_id[32];
    HsManifest *cm = NULL, *tm = NULL;
    HsClass cls;
    char names[HP_MAX_COMMITS][32];
    int n, total = 0, i, rc, seq = 0;
    HsBuf b;
    if (!root || !commit) { hs_err(error, error_len, "root and commit required"); return HOLO_HIST_INVALID; }
    rc = hs_lock_acquire(root, 2000, &lock, error, error_len);
    if (rc != 0) return rc;
    rc = hs_state_load(root, &st, error, error_len);
    if (rc != 0) { hs_lock_release(&lock); return rc; }
    cm = (HsManifest *)calloc(1, sizeof(HsManifest));
    tm = (HsManifest *)calloc(1, sizeof(HsManifest));
    if (!cm || !tm) { free(cm); free(tm); hs_lock_release(&lock); hs_err(error, error_len, "out of memory"); return HOLO_HIST_INVALID; }
    rc = hs_read_current(root, &st, current, sizeof(current), cm, error, error_len);
    if (rc != 0) goto done;
    {
        int fr = hs_read_pointer(root, "FALLBACK", fallback, sizeof(fallback));
        if (fr < 0) { hs_err(error, error_len, "FALLBACK is unreadable or malformed"); rc = HOLO_HIST_CORRUPT; goto done; }
    }
    if (hs_commit_seq(commit) == 0) { hs_err(error, error_len, "malformed commit id"); rc = HOLO_HIST_INVALID; goto done; }
    if (!hs_visible(&st, hs_commit_seq(commit), hs_commit_seq(current)) || !hs_is_published(root, commit, current, fallback)) {
        hs_err(error, error_len, "commit %s is not visible in mode %s", commit, st.mode);
        rc = HOLO_HIST_NOT_FOUND;
        goto done;
    }
    rc = hs_manifest_load(root, commit, tm, error, error_len);
    if (rc != 0) goto done;
    rc = hs_require_recoverable(root, tm, &cls, error, error_len);
    if (rc != 0) goto done;
    n = hs_list_commits(root, names, HP_MAX_COMMITS, &total, error, error_len);
    if (n < 0) { rc = HOLO_HIST_UNCERTAIN; goto done; }
    for (i = 0; i < n; i++) { int s = hs_commit_seq(names[i]); if (s > seq) seq = s; }
    if (hs_commit_seq(current) > seq) seq = hs_commit_seq(current);
    seq++;
    snprintf(next_id, sizeof(next_id), "c-%04d", seq);
    /* Build a new commit that reuses the target's tree entries (blob/volume/store refs). */
    {
        char sdir[HP_MAX_PATH], smani[HP_MAX_PATH], fcommit[HP_MAX_PATH], rel[128], created[64];
        FILE *f;
        HsBuf mb;
        hs_now_iso(created, sizeof(created));
        hb_init(&mb);
        hb_adds(&mb, "{\"format\":\"holo.history.commit.v1\",\"commit\":\"");
        hb_adds(&mb, next_id);
        hb_printf(&mb, "\",\"seq\":%d,\"parent\":", seq);
        hb_json_str(&mb, current);
        hb_printf(&mb, ",\"created_at\":\"%s\",\"message\":", created);
        {
            char msg[256];
            snprintf(msg, sizeof(msg), "restore %s", commit);
            hb_json_str(&mb, msg);
        }
        hb_printf(&mb, ",\"mode_at_commit\":\"%s\",\"tree\":[", st.mode);
        for (i = 0; i < tm->count; i++) {
            HsEntry *en = &tm->entries[i];
            if (i) hb_adds(&mb, ",");
            hb_adds(&mb, "{\"path\":");
            hb_json_str(&mb, en->path);
            hb_printf(&mb, ",\"blob\":\"%s\",\"size\":%lld,\"kind\":\"%s\"", en->blob, en->size, en->kind_text ? "text" : "binary");
            if (en->store_pool) hb_adds(&mb, ",\"store\":\"pool\"");
            else { hb_adds(&mb, ",\"volume\":"); hb_json_str(&mb, en->volume); }
            hb_adds(&mb, "}");
        }
        hb_adds(&mb, "]}\n");
        snprintf(rel, sizeof(rel), "staging/%s", next_id);
        hs_path_in_repo(sdir, sizeof(sdir), root, rel);
        holo_remove_tree_all(sdir);
        if (hs_mkdir_p(sdir) != 0) { hb_free(&mb); hs_err(error, error_len, "cannot create restore staging"); rc = HOLO_HIST_INVALID; goto done; }
        hs_join(smani, sizeof(smani), sdir, "manifest.json");
        f = holo_fopen(smani, "wb");
        if (!f || fwrite(mb.p, 1, mb.len, f) != mb.len || fclose(f) != 0) { hb_free(&mb); hs_err(error, error_len, "cannot write staged restore manifest"); rc = HOLO_HIST_INVALID; goto done; }
        hb_free(&mb);
        snprintf(rel, sizeof(rel), "commits/%s", next_id);
        hs_path_in_repo(fcommit, sizeof(fcommit), root, rel);
        if (hs_path_exists(fcommit) == 1) { hs_err(error, error_len, "commit %s already exists", next_id); rc = HOLO_HIST_CONFLICT; goto done; }
        if (rename(sdir, fcommit) != 0) {
#ifdef _WIN32
            if (MoveFileExA(sdir, fcommit, 0) == 0) { hs_err(error, error_len, "cannot move staged restore commit"); rc = HOLO_HIST_INVALID; goto done; }
#else
            hs_err(error, error_len, "cannot move staged restore commit"); rc = HOLO_HIST_INVALID; goto done;
#endif
        }
        rc = hs_write_pointer(root, "CURRENT", next_id, error, error_len);
        if (rc != 0) goto done;
        {
            char pub[HP_MAX_PATH], prel[64];
            snprintf(prel, sizeof(prel), "commits/%s/PUBLISHED", next_id);
            hs_path_in_repo(pub, sizeof(pub), root, prel);
            hs_write_atomic(root, pub, "published\n", 10);
        }
        if (hs_streq(st.mode, "none") && st.floor < seq) {
            st.floor = seq;
            rc = hs_state_save(root, &st, error, error_len);
            if (rc != 0) goto done;
        }
    }
    hb_init(&b);
    hb_adds(&b, "{\"ok\":true,\"restored_from\":");
    hb_json_str(&b, commit);
    hb_adds(&b, ",\"commit\":\"");
    hb_adds(&b, next_id);
    hb_adds(&b, "\",\"parent\":");
    hb_json_str(&b, current);
    hb_printf(&b, ",\"mode\":\"%s\"}\n", st.mode);
    if (out_json) *out_json = hb_detach(&b); else hb_free(&b);
    rc = 0;
done:
    free(cm);
    free(tm);
    hs_lock_release(&lock);
    return rc;
}

int holo_history_status_json(const char *root, char **out_json, char *error, size_t error_len)
{
    HsLock lock;
    HsState st;
    char current[32], fallback[32] = "";
    HsManifest *cm = NULL;
    char names[HP_MAX_COMMITS][32];
    int n, total = 0, i, rc, retained_n = 0, reader_n = 0, published_n = 0, visible_n = 0, first = 1;
    HsBuf b;
    if (!root || !out_json) { hs_err(error, error_len, "invalid arguments"); return HOLO_HIST_INVALID; }
    rc = hs_lock_acquire(root, 2000, &lock, error, error_len);
    if (rc != 0) return rc;
    rc = hs_state_load(root, &st, error, error_len);
    if (rc != 0) { hs_lock_release(&lock); return rc; }
    cm = (HsManifest *)calloc(1, sizeof(HsManifest));
    if (!cm) { hs_lock_release(&lock); hs_err(error, error_len, "out of memory"); return HOLO_HIST_INVALID; }
    rc = hs_read_current(root, &st, current, sizeof(current), cm, error, error_len);
    if (rc == HOLO_HIST_NOT_FOUND) {
        int tt = 0;
        if (hs_list_commits(root, names, HP_MAX_COMMITS, &tt, error, error_len) > 0) { free(cm); hs_lock_release(&lock); hs_err(error, error_len, "CURRENT is missing while commits exist"); return HOLO_HIST_CORRUPT; }
        current[0] = '\0';
        rc = 0;
    }
    if (rc != 0) { free(cm); hs_lock_release(&lock); return rc; }
    {
        int fr = hs_read_pointer(root, "FALLBACK", fallback, sizeof(fallback));
        if (fr < 0) { free(cm); hs_lock_release(&lock); hs_err(error, error_len, "FALLBACK is unreadable or malformed"); return HOLO_HIST_CORRUPT; }
    }
    n = hs_list_commits(root, names, HP_MAX_COMMITS, &total, error, error_len);
    if (n < 0) { free(cm); hs_lock_release(&lock); return HOLO_HIST_UNCERTAIN; }
    hb_init(&b);
    hb_adds(&b, "{\"format\":\"holo.history.status.v1\",\"repo_id\":");
    hb_json_str(&b, st.repo_id);
    hb_printf(&b, ",\"mode\":\"%s\",\"light_keep\":%d,\"light_partial\":%d,\"floor\":%d,\"current\":", st.mode, st.light_keep, st.light_partial, st.floor);
    hb_json_str(&b, current);
    hb_adds(&b, ",\"fallback\":");
    if (fallback[0]) hb_json_str(&b, fallback); else hb_adds(&b, "null");
    hb_adds(&b, ",\"retained\":[");
    for (i = 0; i < n; i++) {
        char rp[HP_MAX_PATH], rel[64];
        snprintf(rel, sizeof(rel), "retain/%s", names[i]);
        hs_path_in_repo(rp, sizeof(rp), root, rel);
        if (hs_path_exists(rp) == 1) {
            if (retained_n) hb_adds(&b, ",");
            hb_json_str(&b, names[i]);
            retained_n++;
        }
    }
    hb_adds(&b, "],\"readers\":[");
    {
        char rdir[HP_MAX_PATH];
        HsDirEnt ents[512];
        int rn, rtotal, j;
        hs_path_in_repo(rdir, sizeof(rdir), root, "readers");
        rn = hs_list_dir(rdir, ents, 512, &rtotal);
        if (rn < 0) { free(cm); hb_free(&b); hs_lock_release(&lock); hs_err(error, error_len, "cannot list readers"); return HOLO_HIST_UNCERTAIN; }
        hs_sort_ents(ents, rn);
        for (j = 0; j < rn; j++) {
            if (j) hb_adds(&b, ",");
            hb_json_str(&b, ents[j].name);
            reader_n++;
        }
    }
    hb_adds(&b, "],\"commits\":[");
    for (i = 0; i < n; i++) {
        int seq = hs_commit_seq(names[i]);
        HsManifest m;
        if (!hs_is_published(root, names[i], current, fallback)) continue;
        published_n++;
        if (!hs_visible(&st, seq, hs_commit_seq(current))) continue;
        visible_n++;
        if (i) { /* formatting below is controlled by first */ }
        rc = hs_manifest_load(root, names[i], &m, error, error_len);
        if (rc != 0) { free(cm); hb_free(&b); hs_lock_release(&lock); return rc; }
        if (!first) hb_adds(&b, ",");
        first = 0;
        hb_adds(&b, "{\"commit\":\"");
        hb_adds(&b, names[i]);
        hb_printf(&b, "\",\"seq\":%d,\"message\":", seq);
        hb_json_str(&b, m.message);
        hb_printf(&b, ",\"current\":%s,\"fallback\":%s}", hs_streq(names[i], current) ? "true" : "false", fallback[0] && hs_streq(names[i], fallback) ? "true" : "false");
    }
    hb_printf(&b, "],\"counts\":{\"published\":%d,\"visible\":%d,\"retained\":%d,\"readers\":%d}}\n", published_n, visible_n, retained_n, reader_n);
    free(cm);
    hs_lock_release(&lock);
    if (out_json) *out_json = hb_detach(&b); else hb_free(&b);
    return 0;
}

int holo_history_verify(const char *root, const char *commit, int deep, char **out_json, char *error, size_t error_len)
{
    HsLock lock;
    HsState st;
    char current[32], target[32];
    HsManifest *cm = NULL, *m = NULL;
    HsTrim trim;
    int has_trim = 0, rc;
    HsClass cls;
    HsBuf b;
    (void)deep;
    if (!root || !out_json) { hs_err(error, error_len, "invalid arguments"); return HOLO_HIST_INVALID; }
    rc = hs_lock_acquire(root, 2000, &lock, error, error_len);
    if (rc != 0) return rc;
    rc = hs_state_load(root, &st, error, error_len);
    if (rc != 0) { hs_lock_release(&lock); return rc; }
    cm = (HsManifest *)calloc(1, sizeof(HsManifest));
    m = (HsManifest *)calloc(1, sizeof(HsManifest));
    if (!cm || !m) { free(cm); free(m); hs_lock_release(&lock); hs_err(error, error_len, "out of memory"); return HOLO_HIST_INVALID; }
    rc = hs_read_current(root, &st, current, sizeof(current), cm, error, error_len);
    if (rc != 0) goto done;
    {
        char fallback[32] = "";
        int fr = hs_read_pointer(root, "FALLBACK", fallback, sizeof(fallback));
        if (fr < 0) { hs_err(error, error_len, "FALLBACK is unreadable or malformed"); rc = HOLO_HIST_CORRUPT; goto done; }
        snprintf(target, sizeof(target), "%s", (commit && commit[0]) ? commit : current);
        if (!hs_visible(&st, hs_commit_seq(target), hs_commit_seq(current)) || !hs_is_published(root, target, current, fallback)) {
            hs_err(error, error_len, "commit %s is not visible in mode %s", target, st.mode);
            rc = HOLO_HIST_NOT_FOUND;
            goto done;
        }
    }
    rc = hs_manifest_load(root, target, m, error, error_len);
    if (rc != 0) goto done;
    rc = hs_trim_load(root, target, &trim, &has_trim, error, error_len);
    if (rc != 0) goto done;
    hs_classify(root, m, &trim, 1, &cls, error, error_len);
    hb_init(&b);
    hb_adds(&b, "{\"format\":\"holo.history.verify.v1\",\"commit\":");
    hb_json_str(&b, target);
    hb_printf(&b, ",\"state\":\"%s\",\"deep\":true,\"objects\":%d,\"trimmed\":%d,\"kept\":%d,\"verified\":%s}\n", cls.state, cls.objects, cls.trimmed, cls.kept, hs_streq(cls.state, "corrupt") ? "false" : (hs_streq(cls.state, "offline") ? "false" : "true"));
    if (out_json) *out_json = hb_detach(&b); else hb_free(&b);
    if (hs_streq(cls.state, "corrupt")) rc = HOLO_HIST_CORRUPT;
    else if (hs_streq(cls.state, "offline")) rc = HOLO_HIST_OFFLINE;
    else rc = 0;
done:
    free(cm);
    free(m);
    hs_lock_release(&lock);
    return rc;
}

/* ------------------------------------------------------------------ */
/* policy / gc evaluator                                               */
/* ------------------------------------------------------------------ */

#define HP_MAX_VIEWS 128
#define HP_MAX_BLOBS 4096
#define HP_MAX_REASONS 48

typedef struct {
    char commit[32];
    int seq;
    HsManifest m;
    int manifest_ok;
    int published, current, fallback, retained, reader;
    int visible_now, visible_target;
    int keep_content;      /* content survives after the target policy */
    int delete_commit;     /* commit directory is a deletion candidate */
    const char *delete_reason;
    int trim_exists, trim_ok;
    HsTrim trim_existing;
    HsTrim trim_after;
} HsView;

typedef struct {
    char volume[64];
    char sha[65];
    long long size;
    int referenced;
} HsBlob;

typedef struct {
    HsState st;
    int empty;
    char current[32];
    int current_seq;
    char fallback[32];
    int has_fallback;
    char poolptr[HP_MAX_PATH];
    int has_poolptr;
    HsRefs refs;
    int refs_ok;
    HsView *views;
    int nviews;
    HsBlob *blobs;
    int nblobs;
    char stale_trims[64][32];
    int stale_trim_count;
    int staging_entries;
    long long staging_bytes;
    int delete_staging;
    char target_mode[8];
    int target_keep, target_partial;
    int target_floor;
    int target_none;
    int head_seq;
    int has_recoverable_kept;
    char reasons[HP_MAX_REASONS][256];
    int nreasons;
    char blocked[8][256];
    int nblocked;
    int offline_reason;
} HsEval;

static void ev_reason(HsEval *ev, const char *fmt, ...)
{
    va_list ap;
    int idx;
    if (ev->nreasons >= HP_MAX_REASONS) return;
    idx = ev->nreasons++;
    va_start(ap, fmt);
    vsnprintf(ev->reasons[idx], sizeof(ev->reasons[idx]), fmt, ap);
    va_end(ap);
    if (hs_starts(ev->reasons[idx], "missing_volume")) ev->offline_reason = 1;
}

static void ev_block(HsEval *ev, const char *fmt, ...)
{
    va_list ap;
    int idx;
    if (ev->nblocked >= 8) return;
    idx = ev->nblocked++;
    va_start(ap, fmt);
    vsnprintf(ev->blocked[idx], sizeof(ev->blocked[idx]), fmt, ap);
    va_end(ap);
}

static HsView *ev_find(HsEval *ev, const char *commit)
{
    int i;
    for (i = 0; i < ev->nviews; i++) if (hs_streq(ev->views[i].commit, commit)) return &ev->views[i];
    return NULL;
}

static int ev_cmp(const void *a, const void *b)
{
    const HsView *x = (const HsView *)a, *y = (const HsView *)b;
    return x->seq - y->seq;
}

static int ev_reason_code(const HsEval *ev)
{
    int i;
    if (ev->offline_reason) return HOLO_HIST_OFFLINE;
    for (i = 0; i < ev->nreasons; i++) {
        /* "unknown*" reasons are unknown entries / unreadable enumerations /
         * overflow of retain or reader markers: history-v1 §8 maps these to
         * UNCERTAIN (26) with zero deletion, never CORRUPT.  Keep them out of
         * the corrupt prefix list explicitly (N1). */
        if (hs_starts(ev->reasons[i], "corrupt") || hs_starts(ev->reasons[i], "missing_blob") ||
            hs_starts(ev->reasons[i], "size_mismatch") ||
            hs_starts(ev->reasons[i], "trim_") || hs_starts(ev->reasons[i], "invalid") ||
            hs_starts(ev->reasons[i], "bad_") || hs_starts(ev->reasons[i], "pool_ref") ||
            hs_starts(ev->reasons[i], "duplicate") || hs_starts(ev->reasons[i], "current") ||
            hs_starts(ev->reasons[i], "state") || hs_starts(ev->reasons[i], "fallback") ||
            hs_starts(ev->reasons[i], "format") || hs_starts(ev->reasons[i], "manifest"))
            return HOLO_HIST_CORRUPT;
    }
    return HOLO_HIST_UNCERTAIN;
}

static int ev_blob_index(HsEval *ev, const char *volume, const char *sha)
{
    int i;
    for (i = 0; i < ev->nblobs; i++)
        if (hs_streq(ev->blobs[i].volume, volume) && hs_streq(ev->blobs[i].sha, sha)) return i;
    return -1;
}

static int ev_blob_index_sha(HsEval *ev, const char *sha)
{
    int i;
    for (i = 0; i < ev->nblobs; i++) if (hs_streq(ev->blobs[i].sha, sha)) return i;
    return -1;
}

static int hs_manifest_has_path(const HsManifest *m, const char *path, const char **blob)
{
    int i;
    for (i = 0; i < m->count; i++) {
        if (hs_streq(m->entries[i].path, path)) {
            if (blob) *blob = m->entries[i].blob;
            return 1;
        }
    }
    return 0;
}

/* Evaluates the repository under a target policy. Caller holds LOCK for
 * confirm; preview runs lock-free. Never writes anything. */
static int hs_eval(const char *root, const char *mode_req, int keep_req, int partial_req, int confirm, HsEval *ev, char *error, size_t error_len)
{
    char repodir[HP_MAX_PATH], p[HP_MAX_PATH], *text = NULL;
    size_t tlen = 0;
    HsDirEnt ents[HP_MAX_VIEWS];
    int n, total, i, rc;
    char cnames[HP_MAX_COMMITS][32];
    int ctotal = 0;
    memset(ev, 0, sizeof(*ev));
    hs_repo_dir(repodir, sizeof(repodir), root);
    hs_path_in_repo(p, sizeof(p), root, "FORMAT");
    if (hs_read_file(p, &text, &tlen) != 0 || tlen < 9 || memcmp(text, "HOLOHIST1", 9) != 0) {
        if (text) free(text);
        ev_reason(ev, "format: missing or invalid FORMAT");
        return HOLO_HIST_NOT_FOUND;
    }
    free(text); text = NULL;
    rc = hs_state_load(root, &ev->st, error, error_len);
    if (rc != 0) return rc;
    if (!mode_req || !mode_req[0]) snprintf(ev->target_mode, sizeof(ev->target_mode), "%s", ev->st.mode);
    else snprintf(ev->target_mode, sizeof(ev->target_mode), "%s", mode_req);
    if (!hs_mode_valid(ev->target_mode)) { hs_err(error, error_len, "invalid target mode %s", ev->target_mode); return HOLO_HIST_INVALID; }
    ev->target_keep = keep_req >= 0 ? keep_req : ev->st.light_keep;
    ev->target_partial = partial_req >= 0 ? partial_req : ev->st.light_partial;
    if (ev->target_keep < 1) ev->target_keep = 1;
    if (ev->target_partial < 0) ev->target_partial = 0;
    ev->target_none = hs_streq(ev->target_mode, "none");

    ev->views = (HsView *)calloc(HP_MAX_VIEWS, sizeof(HsView));
    ev->blobs = (HsBlob *)calloc(HP_MAX_BLOBS, sizeof(HsBlob));
    if (!ev->views || !ev->blobs) { hs_err(error, error_len, "out of memory"); return HOLO_HIST_INVALID; }

    /* root entries */
    n = hs_list_dir(repodir, ents, HP_MAX_VIEWS, &total);
    if (n < 0) { ev_reason(ev, "unknown: cannot list %s", repodir); return HOLO_HIST_UNCERTAIN; }
    for (i = 0; i < n; i++) {
        const char *name = ents[i].name;
        static const char *known[] = {"FORMAT", "STATE", "CURRENT", "FALLBACK", "LOCK", "commits", "volumes",
                                      "retain", "readers", "trim", "staging", "pool-refs.json", "POOL", NULL};
        int k, ok = 0;
        for (k = 0; known[k]; k++) if (hs_streq(name, known[k])) { ok = 1; break; }
        if (!ok) ev_reason(ev, "unknown_root_entry:%s", name);
    }
    if (total > HP_MAX_VIEWS) ev_reason(ev, "unknown: too many root entries");

    /* CURRENT */
    {
        int r = hs_read_pointer(root, "CURRENT", ev->current, sizeof(ev->current));
        if (r == 0) { ev->empty = 1; ev->current[0] = '\0'; ev->current_seq = 0; }
        else if (r < 0) { ev_reason(ev, "current: malformed CURRENT"); return HOLO_HIST_CORRUPT; }
        else ev->current_seq = hs_commit_seq(ev->current);
    }
    /* FALLBACK */
    {
        int r = hs_read_pointer(root, "FALLBACK", ev->fallback, sizeof(ev->fallback));
        if (r < 0) ev_reason(ev, "fallback: unreadable or malformed FALLBACK");
        else if (r == 1) ev->has_fallback = 1;
    }
    /* commits */
    n = hs_list_commits(root, cnames, HP_MAX_COMMITS, &ctotal, error, error_len);
    if (n < 0) { ev_reason(ev, "unknown: cannot list commits"); return HOLO_HIST_UNCERTAIN; }
    if (ctotal > HP_MAX_COMMITS || n > HP_MAX_VIEWS) { ev_reason(ev, "unknown: too many commits"); return HOLO_HIST_UNCERTAIN; }
    {
        char cdir[HP_MAX_PATH];
        HsDirEnt cents[HP_MAX_VIEWS];
        int cn, ctot, j;
        hs_path_in_repo(cdir, sizeof(cdir), root, "commits");
        cn = hs_list_dir(cdir, cents, HP_MAX_VIEWS, &ctot);
        if (cn < 0) { ev_reason(ev, "unknown: cannot list commits"); return HOLO_HIST_UNCERTAIN; }
        for (j = 0; j < cn; j++) {
            if (!cents[j].is_dir || hs_commit_seq(cents[j].name) == 0) ev_reason(ev, "unknown_commit_entry:%s", cents[j].name);
        }
    }
    for (i = 0; i < n; i++) {
        HsView *v = &ev->views[ev->nviews];
        memset(v, 0, sizeof(*v));
        snprintf(v->commit, sizeof(v->commit), "%s", cnames[i]);
        v->seq = hs_commit_seq(v->commit);
        rc = hs_manifest_load(root, v->commit, &v->m, error, error_len);
        if (rc != 0) { ev_reason(ev, "corrupt_manifest:%s", v->commit); v->manifest_ok = 0; }
        else v->manifest_ok = 1;
        {
            int has_trim = 0;
            char terr[128];
            rc = hs_trim_load(root, v->commit, &v->trim_existing, &has_trim, terr, sizeof(terr));
            if (rc != 0) ev_reason(ev, "trim_%s", terr[0] ? terr : "marker invalid");
            else v->trim_ok = 1;
            v->trim_exists = has_trim;
            if (has_trim && v->manifest_ok) {
                int k;
                for (k = 0; k < v->trim_existing.count; k++) {
                    if (!hs_manifest_has_path(&v->m, v->trim_existing.paths[k], NULL)) {
                        ev_reason(ev, "trim_unknown_path:%s:%s", v->commit, v->trim_existing.paths[k]);
                    }
                }
            }
        }
        ev->nviews++;
    }
    qsort(ev->views, (size_t)ev->nviews, sizeof(HsView), ev_cmp);
    if (!ev->empty && (ev->nviews == 0 || !ev_find(ev, ev->current))) {
        ev_reason(ev, "current: CURRENT commit %s is missing", ev->current);
        return HOLO_HIST_CORRUPT;
    }
    if (ev->has_fallback && !ev_find(ev, ev->fallback)) ev_reason(ev, "fallback: FALLBACK commit %s is missing", ev->fallback);
    if (ev->has_fallback && ev_find(ev, ev->fallback) && !ev_find(ev, ev->fallback)->manifest_ok) ev_reason(ev, "fallback: FALLBACK commit %s is unreadable", ev->fallback);
    if (!ev->empty && !ev_find(ev, ev->current)->manifest_ok) { ev_reason(ev, "current: CURRENT manifest is corrupt"); return HOLO_HIST_CORRUPT; }
    if (ev->has_fallback && hs_streq(ev->fallback, ev->current)) ev->has_fallback = 0;

    /* published set: CURRENT, FALLBACK, PUBLISHED marker, ancestors of CURRENT.
     * Must be known before retain/reader marker validation. */
    {
        HsView *cv;
        char walk[32];
        int guard = 0;
        cv = ev->empty ? NULL : ev_find(ev, ev->current);
        if (cv) cv->published = 1;
        if (ev->has_fallback && ev_find(ev, ev->fallback)) ev_find(ev, ev->fallback)->published = 1;
        for (i = 0; i < ev->nviews; i++) {
            char rel[64];
            snprintf(rel, sizeof(rel), "commits/%s/PUBLISHED", ev->views[i].commit);
            hs_path_in_repo(p, sizeof(p), root, rel);
            if (hs_path_exists(p) == 1) ev->views[i].published = 1;
        }
        snprintf(walk, sizeof(walk), "%s", ev->current);
        while (walk[0] && guard++ < 4096) {
            HsView *v = ev_find(ev, walk);
            if (!v) break;
            v->published = 1;
            if (!v->manifest_ok || !v->m.has_parent) break;
            snprintf(walk, sizeof(walk), "%s", v->m.parent);
        }
        cv = ev_find(ev, ev->current);
        if (cv) cv->current = 1;
        if (ev->has_fallback) { cv = ev_find(ev, ev->fallback); if (cv) cv->fallback = 1; }
    }
    if (ev->has_fallback && hs_streq(ev->fallback, ev->current)) { HsView *fv = ev_find(ev, ev->fallback); if (fv) fv->fallback = 0; ev->has_fallback = 0; }

    /* explicit retention markers */
    {
        char rdir[HP_MAX_PATH];
        HsDirEnt rents[HP_MAX_COMMITS];
        int rn, rtot, j;
        hs_path_in_repo(rdir, sizeof(rdir), root, "retain");
        rn = hs_list_dir(rdir, rents, HP_MAX_COMMITS, &rtot);
        if (rn < 0) ev_reason(ev, "unknown: cannot list retain");
        else if (rtot > HP_MAX_COMMITS) ev_reason(ev, "unknown_retain_overflow:%d markers (zero deletion)", rtot);
        else {
            for (j = 0; j < rn; j++) {
                HsView *v;
                if (rents[j].is_dir || hs_commit_seq(rents[j].name) == 0) { ev_reason(ev, "invalid_retain_marker:%s", rents[j].name); continue; }
                v = ev_find(ev, rents[j].name);
                if (!v) { ev_reason(ev, "invalid_retain_marker:%s", rents[j].name); continue; }
                if (!v->published) { ev_reason(ev, "invalid_retain_marker:%s(unpublished)", rents[j].name); continue; }
                v->retained = 1;
            }
        }
    }
    /* reader leases */
    {
        char rdir[HP_MAX_PATH];
        HsDirEnt rents[256];
        int rn, rtot, j;
        hs_path_in_repo(rdir, sizeof(rdir), root, "readers");
        rn = hs_list_dir(rdir, rents, 256, &rtot);
        if (rn < 0) ev_reason(ev, "unknown: cannot list readers");
        else if (rtot > 256) ev_reason(ev, "unknown_reader_overflow:%d leases (zero deletion)", rtot);
        else {
            for (j = 0; j < rn; j++) {
                const char *name = rents[j].name;
                char cidbuf[32];
                const char *dash = strrchr(name, '-');
                const char *dash2;
                HsView *v;
                size_t clen;
                if (rents[j].is_dir || !dash) { ev_reason(ev, "invalid_reader_lease:%s", name); continue; }
                dash2 = dash;
                while (dash2 > name && *(dash2 - 1) != '-') dash2--;
                if (dash2 == name) { ev_reason(ev, "invalid_reader_lease:%s", name); continue; }
                clen = (size_t)(dash2 - name - 1);
                if (clen == 0 || clen >= sizeof(cidbuf)) { ev_reason(ev, "invalid_reader_lease:%s", name); continue; }
                memcpy(cidbuf, name, clen); cidbuf[clen] = '\0';
                if (hs_commit_seq(cidbuf) == 0) { ev_reason(ev, "invalid_reader_lease:%s", name); continue; }
                v = ev_find(ev, cidbuf);
                if (!v || !v->published) { ev_reason(ev, "invalid_reader_lease:%s", name); continue; }
                v->reader = 1;
            }
        }
    }
    /* volumes and blobs */
    {
        char vroot[HP_MAX_PATH];
        HsDirEnt vents[256];
        int vn, vtot, j;
        hs_path_in_repo(vroot, sizeof(vroot), root, "volumes");
        vn = hs_list_dir(vroot, vents, 256, &vtot);
        if (vn < 0) ev_reason(ev, "unknown: cannot list volumes");
        else {
            hs_sort_ents(vents, vn);
            for (j = 0; j < vn; j++) {
                char vdir[HP_MAX_PATH];
                HsDirEnt bents[256];
                int bn, btot, k;
                if (!vents[j].is_dir || hs_volume_seq(vents[j].name) == 0) { ev_reason(ev, "unknown_volume_entry:%s", vents[j].name); continue; }
                hs_join(vdir, sizeof(vdir), vroot, vents[j].name);
                bn = hs_list_dir(vdir, bents, 256, &btot);
                if (bn < 0) { ev_reason(ev, "unknown: cannot list volume %s", vents[j].name); continue; }
                for (k = 0; k < bn; k++) {
                    if (bents[k].is_dir || !hs_is_hex64(bents[k].name)) { ev_reason(ev, "unknown_blob_entry:%s/%s", vents[j].name, bents[k].name); continue; }
                    if (ev->nblobs >= HP_MAX_BLOBS) { ev_reason(ev, "unknown: too many blobs"); break; }
                    snprintf(ev->blobs[ev->nblobs].volume, sizeof(ev->blobs[ev->nblobs].volume), "%s", vents[j].name);
                    snprintf(ev->blobs[ev->nblobs].sha, sizeof(ev->blobs[ev->nblobs].sha), "%s", bents[k].name);
                    ev->blobs[ev->nblobs].size = bents[k].size;
                    ev->nblobs++;
                }
            }
        }
    }
    /* trim directory entries (stale markers for absent commits are garbage) */
    {
        char tdir[HP_MAX_PATH];
        HsDirEnt tents[128];
        int tn, ttot, j;
        hs_path_in_repo(tdir, sizeof(tdir), root, "trim");
        tn = hs_list_dir(tdir, tents, 128, &ttot);
        if (tn < 0) ev_reason(ev, "unknown: cannot list trim");
        else {
            for (j = 0; j < tn; j++) {
                const char *name = tents[j].name;
                size_t len = strlen(name);
                char base[40];
                if (tents[j].is_dir || len < 7 || !hs_ends_ci(name, ".json")) { ev_reason(ev, "unknown_trim_entry:%s", name); continue; }
                if (len - 5 >= sizeof(base)) { ev_reason(ev, "unknown_trim_entry:%s", name); continue; }
                memcpy(base, name, len - 5); base[len - 5] = '\0';
                if (hs_commit_seq(base) == 0) { ev_reason(ev, "unknown_trim_entry:%s", name); continue; }
                if (!ev_find(ev, base) && ev->stale_trim_count < 64) snprintf(ev->stale_trims[ev->stale_trim_count++], 32, "%s", base);
            }
        }
    }
    /* staging garbage */
    {
        char sdir[HP_MAX_PATH];
        HsDirEnt sents[128];
        int sn, stot, j;
        hs_path_in_repo(sdir, sizeof(sdir), root, "staging");
        sn = hs_list_dir(sdir, sents, 128, &stot);
        if (sn < 0) ev_reason(ev, "unknown: cannot list staging");
        else {
            ev->staging_entries = stot;
            ev->delete_staging = 1;
            for (j = 0; j < sn; j++) ev->staging_bytes += sents[j].size;
        }
    }
    /* shared pool pointer and repository reference registry */
    {
        int has_pool = hs_pool_pointer(root, ev->poolptr, sizeof(ev->poolptr));
        ev->has_poolptr = has_pool == 1;
        rc = hs_refs_load(root, &ev->refs, error, error_len);
        if (rc != 0) ev_reason(ev, "pool_refs: %s", error && error[0] ? error : "invalid");
        else ev->refs_ok = 1;
        if (ev->refs_ok && ev->refs.exists) {
            if (has_pool != 1) ev_reason(ev, "pool_refs: POOL pointer missing or unreadable");
            else if (!hs_path_eq(ev->refs.pool, ev->poolptr)) ev_reason(ev, "pool_refs: POOL pointer does not match pool-refs.json");
        }
        if (has_pool < 0) ev_reason(ev, "pool_refs: POOL pointer unreadable");
        if (ev->refs_ok && ev->refs.exists) {
            int k;
            for (k = 0; k < ev->refs.count; k++) {
                HsRef *ref = &ev->refs.refs[k];
                HsView *v = ev_find(ev, ref->commit);
                if (v && v->manifest_ok) {
                    const char *blob = NULL;
                    if (!hs_manifest_has_path(&v->m, ref->path, &blob) || !blob || !hs_streq(blob, ref->blob))
                        ev_reason(ev, "pool_ref_mismatch:%s:%s", ref->commit, ref->path);
                }
            }
        }
    }

    /* visibility, head, target floor */
    {
        int eff_floor = ev->st.floor;
        if (hs_streq(ev->st.mode, "none") && eff_floor < ev->current_seq) eff_floor = ev->current_seq;
        ev->target_floor = ev->target_none ? ev->current_seq : eff_floor;
        if (ev->target_none) { /* effective floor for leaving none is kept below via eff_floor when target is not none */ }
        for (i = 0; i < ev->nviews; i++) {
            HsView *v = &ev->views[i];
            v->visible_now = v->published && hs_visible(&ev->st, v->seq, ev->current_seq);
            v->visible_target = v->published && (ev->target_none ? (v->seq == ev->current_seq) : (v->seq >= ev->target_floor));
            if (v->visible_target && v->seq > ev->head_seq) ev->head_seq = v->seq;
        }
        /* if leaving none, floor stays at least the old current seq */
        if (!ev->target_none && hs_streq(ev->st.mode, "none") && ev->target_floor < ev->current_seq) ev->target_floor = ev->current_seq;
    }
    if (ev->has_fallback && !ev_find(ev, ev->fallback)->published) { /* already a reason if missing; safety */ }

    /* trim_after for each view */
    for (i = 0; i < ev->nviews; i++) {
        HsView *v = &ev->views[i];
        int k;
        memset(&v->trim_after, 0, sizeof(v->trim_after));
        for (k = 0; k < v->trim_existing.count; k++) snprintf(v->trim_after.paths[v->trim_after.count++], HP_MAX_PATHLEN, "%s", v->trim_existing.paths[k]);
        if (hs_streq(ev->target_mode, "light") && v->visible_target && v->manifest_ok &&
            !(v->current || v->fallback || v->retained || v->reader)) {
            int age = ev->head_seq - v->seq;
            int keep_all = age < ev->target_keep;
            int keep_text = !keep_all && age < ev->target_keep + ev->target_partial;
            if (!keep_all) {
                for (k = 0; k < v->m.count; k++) {
                    HsEntry *en = &v->m.entries[k];
                    if (keep_text && en->kind_text) continue;
                    if (!hs_trim_has(&v->trim_after, en->path)) snprintf(v->trim_after.paths[v->trim_after.count++], HP_MAX_PATHLEN, "%s", en->path);
                }
            }
        }
        v->keep_content = (v->visible_target || (v->published && (v->current || v->fallback || v->retained || v->reader)));
        if (!v->published) v->keep_content = 0;
        v->delete_commit = 0;
        v->delete_reason = NULL;
        if (!v->published && !v->current) { v->delete_commit = 1; v->delete_reason = "garbage_commit"; }
        else if (v->published && !v->visible_target && !(v->current || v->fallback || v->retained || v->reader)) { v->delete_commit = 1; v->delete_reason = "hidden_commit"; }
    }

    /* mark referenced repository blobs and detect missing ones */
    for (i = 0; i < ev->nviews; i++) {
        HsView *v = &ev->views[i];
        int k;
        if (!v->keep_content || !v->manifest_ok) continue;
        for (k = 0; k < v->m.count; k++) {
            HsEntry *en = &v->m.entries[k];
            if (en->store_pool || hs_trim_has(&v->trim_after, en->path)) continue;
            {
                int bi = ev_blob_index(ev, en->volume, en->blob);
                if (bi < 0) {
                    char vdir[HP_MAX_PATH], rel[64];
                    int ps;
                    snprintf(rel, sizeof(rel), "volumes/%s", en->volume);
                    hs_path_in_repo(vdir, sizeof(vdir), root, rel);
                    ps = holo_path_state(vdir);
                    if (ps == 0) ev_reason(ev, "missing_volume:%s for %s (%s)", en->volume, en->path, v->commit);
                    else ev_reason(ev, "missing_blob:%s/%s for %s (%s)", en->volume, en->blob, en->path, v->commit);
                } else {
                    ev->blobs[bi].referenced = 1;
                    if (ev->blobs[bi].size != en->size) ev_reason(ev, "size_mismatch:%s/%s expected %lld got %lld", en->volume, en->blob, en->size, ev->blobs[bi].size);
                }
            }
        }
    }
    /* target none conflicts */
    if (ev->target_none) {
        for (i = 0; i < ev->nviews; i++) {
            HsView *v = &ev->views[i];
            if (v->retained && v->seq != ev->current_seq) ev_block(ev, "explicit_retain:%s", v->commit);
        }
        if (ev->has_fallback && !hs_streq(ev->fallback, ev->current)) ev_block(ev, "fallback:%s", ev->fallback);
    }

    /* deep verification for confirm: every blob file must hash to its name */
    if (confirm && ev->nreasons == 0 && ev->nblocked == 0) {
        for (i = 0; i < ev->nblobs; i++) {
            char vdir[HP_MAX_PATH], full[HP_MAX_PATH], rel[128], sha[65];
            long long sz = 0;
            snprintf(rel, sizeof(rel), "volumes/%s", ev->blobs[i].volume);
            hs_path_in_repo(vdir, sizeof(vdir), root, rel);
            hs_join(full, sizeof(full), vdir, ev->blobs[i].sha);
            if (hs_file_sha256(full, sha, &sz) != 0 || !hs_streq(sha, ev->blobs[i].sha) || sz != ev->blobs[i].size) {
                ev_reason(ev, "corrupt_blob:%s/%s", ev->blobs[i].volume, ev->blobs[i].sha);
            }
        }
    }
    return 0;
}

static void hs_eval_free(HsEval *ev)
{
    free(ev->views);
    free(ev->blobs);
    ev->views = NULL;
    ev->blobs = NULL;
}

/* Builds the preview/execute report. */
static char *hs_policy_report(const HsEval *ev, int confirm, int deep_verified, int deleted_commits, int deleted_blobs, long long bytes_freed, char **out_json)
{
    HsBuf b;
    int i, first;
    hb_init(&b);
    hb_adds(&b, "{\"format\":\"holo.history.policy.v1\",\"preview\":");
    hb_adds(&b, confirm ? "false" : "true");
    hb_adds(&b, ",\"authoritative\":");
    hb_adds(&b, confirm ? "true" : "false");
    hb_printf(&b, ",\"deep_verified\":%d,\"current_mode\":\"%s\",\"target_mode\":\"%s\",\"light_keep\":%d,\"light_partial\":%d,\"floor\":%d,\"current\":", deep_verified, ev->st.mode, ev->target_mode, ev->target_keep, ev->target_partial, ev->target_none ? ev->target_floor : (ev->target_floor ? ev->target_floor : ev->st.floor));
    hb_json_str(&b, ev->current);
    hb_adds(&b, ",\"retained_commits\":[");
    first = 1;
    for (i = 0; i < ev->nviews; i++) {
        if (!ev->views[i].visible_target) continue;
        if (!first) hb_adds(&b, ",");
        first = 0;
        hb_json_str(&b, ev->views[i].commit);
    }
    hb_adds(&b, "],\"protected\":[");
    first = 1;
    for (i = 0; i < ev->nviews; i++) {
        const HsView *v = &ev->views[i];
        if (!(v->current || v->fallback || v->retained || v->reader)) continue;
        if (!first) hb_adds(&b, ",");
        first = 0;
        hb_adds(&b, "{\"commit\":");
        hb_json_str(&b, v->commit);
        hb_adds(&b, ",\"reasons\":[");
        {
            int r = 0;
            if (v->current) { if (r++) hb_adds(&b, ","); hb_adds(&b, "\"current\""); }
            if (v->fallback) { if (r++) hb_adds(&b, ","); hb_adds(&b, "\"fallback\""); }
            if (v->retained) { if (r++) hb_adds(&b, ","); hb_adds(&b, "\"retained\""); }
            if (v->reader) { if (r++) hb_adds(&b, ","); hb_adds(&b, "\"active_reader\""); }
        }
        hb_printf(&b, "],\"hidden\":%s}", v->visible_target ? "false" : "true");
    }
    hb_adds(&b, "],\"candidates\":{\"commits\":[");
    first = 1;
    if (ev->nreasons == 0 && ev->nblocked == 0) {
        for (i = 0; i < ev->nviews; i++) {
            const HsView *v = &ev->views[i];
            if (!v->delete_commit) continue;
            if (!first) hb_adds(&b, ",");
            first = 0;
            hb_adds(&b, "{\"commit\":");
            hb_json_str(&b, v->commit);
            hb_adds(&b, ",\"reason\":");
            hb_json_str(&b, v->delete_reason ? v->delete_reason : "candidate");
            hb_printf(&b, ",\"bytes\":%lld}", v->manifest_ok ? (long long)v->m.count : 0);
        }
    }
    hb_adds(&b, "],\"blobs\":[");
    first = 1;
    if (ev->nreasons == 0 && ev->nblocked == 0) {
        for (i = 0; i < ev->nblobs; i++) {
            const HsBlob *bl = &ev->blobs[i];
            const char *reason = "orphan_blob";
            int k;
            if (bl->referenced) continue;
            for (k = 0; k < ev->nviews; k++) {
                const HsView *v = &ev->views[k];
                int e;
                if (!v->manifest_ok) continue;
                for (e = 0; e < v->m.count; e++) {
                    const HsEntry *en = &v->m.entries[e];
                    if (en->store_pool || !hs_streq(en->blob, bl->sha) || !hs_streq(en->volume, bl->volume)) continue;
                    if (v->visible_target && hs_trim_has(&v->trim_after, en->path)) reason = "trimmed_by_light_policy";
                    else if (v->delete_commit) reason = v->delete_reason ? v->delete_reason : "hidden_commit";
                    else if (!v->keep_content) reason = "hidden_commit";
                }
            }
            if (!first) hb_adds(&b, ",");
            first = 0;
            hb_adds(&b, "{\"sha256\":\"");
            hb_adds(&b, bl->sha);
            hb_adds(&b, "\",\"volume\":");
            hb_json_str(&b, bl->volume);
            hb_printf(&b, ",\"bytes\":%lld,\"reason\":\"%s\"}", bl->size, reason);
        }
    }
    hb_adds(&b, "],\"bytes\":");
    {
        long long total = 0;
        for (i = 0; i < ev->nblobs; i++) if (!ev->blobs[i].referenced) total += ev->blobs[i].size;
        hb_printf(&b, "%lld}", total);
    }
    hb_printf(&b, ",\"staging_entries\":%d,\"blocked\":[", ev->staging_entries);
    for (i = 0; i < ev->nblocked; i++) { if (i) hb_adds(&b, ","); hb_json_str(&b, ev->blocked[i]); }
    hb_adds(&b, "],\"uncertain\":[");
    for (i = 0; i < ev->nreasons; i++) { if (i) hb_adds(&b, ","); hb_json_str(&b, ev->reasons[i]); }
    hb_printf(&b, "],\"deleted\":{\"commits\":%d,\"blobs\":%d,\"bytes\":%lld}}\n", deleted_commits, deleted_blobs, bytes_freed);
    if (out_json) { *out_json = hb_detach(&b); return *out_json; }
    hb_free(&b);
    return NULL;
}

static int hs_apply_state_change(const char *root, HsEval *ev, char *error, size_t error_len)
{
    HsState ns = ev->st;
    int changed = 0;
    if (!hs_streq(ns.mode, ev->target_mode)) { snprintf(ns.mode, sizeof(ns.mode), "%s", ev->target_mode); changed = 1; }
    if (ns.light_keep != ev->target_keep) { ns.light_keep = ev->target_keep; changed = 1; }
    if (ns.light_partial != ev->target_partial) { ns.light_partial = ev->target_partial; changed = 1; }
    if (ev->target_none && ns.floor != ev->current_seq) { ns.floor = ev->current_seq; changed = 1; }
    if (!changed) return 0;
    return hs_state_save(root, &ns, error, error_len);
}

/* Executes the evaluated policy. Caller holds LOCK and already checked
 * reasons/blocked are empty. Returns 0 or an error code. */
static int hs_execute_policy(const char *root, HsEval *ev, int *deleted_commits, int *deleted_blobs, long long *bytes_freed, char *error, size_t error_len)
{
    int i, rc;
    *deleted_commits = 0; *deleted_blobs = 0; *bytes_freed = 0;
    /* 1. STATE first: new mode/floor hides old records immediately; light trims
     *    are completed below (a crash leaves extra bytes, never lost data). */
    rc = hs_apply_state_change(root, ev, error, error_len);
    if (rc != 0) return rc;
    /* 2. write new trim markers before deleting their bytes */
    for (i = 0; i < ev->nviews; i++) {
        HsView *v = &ev->views[i];
        int changed = 0, k;
        if (!v->manifest_ok || !v->trim_ok) continue;
        for (k = 0; k < v->trim_after.count; k++) {
            int j, found = 0;
            for (j = 0; j < v->trim_existing.count; j++) if (hs_streq(v->trim_existing.paths[j], v->trim_after.paths[k])) { found = 1; break; }
            if (!found) { changed = 1; break; }
        }
        if (changed) {
            rc = hs_trim_save(root, v->commit, &v->trim_after, error, error_len);
            if (rc != 0) return rc;
        }
    }
    /* 3. delete candidate repo blobs (never pool blobs) */
    for (i = 0; i < ev->nblobs; i++) {
        char vdir[HP_MAX_PATH], full[HP_MAX_PATH], rel[128];
        if (ev->blobs[i].referenced) continue;
        snprintf(rel, sizeof(rel), "volumes/%s", ev->blobs[i].volume);
        hs_path_in_repo(vdir, sizeof(vdir), root, rel);
        hs_join(full, sizeof(full), vdir, ev->blobs[i].sha);
        if (hs_path_exists(full) == 1) {
            if (holo_remove(full) != 0) { hs_err(error, error_len, "cannot remove blob %s/%s", ev->blobs[i].volume, ev->blobs[i].sha); return HOLO_HIST_INVALID; }
            (*deleted_blobs)++;
            *bytes_freed += ev->blobs[i].size;
        }
    }
    /* remove empty volume directories */
    {
        char vroot[HP_MAX_PATH];
        HsDirEnt vents[256];
        int vn, vtot, j;
        hs_path_in_repo(vroot, sizeof(vroot), root, "volumes");
        vn = hs_list_dir(vroot, vents, 256, &vtot);
        for (j = 0; j < vn; j++) {
            char vdir[HP_MAX_PATH];
            if (!vents[j].is_dir) continue;
            hs_join(vdir, sizeof(vdir), vroot, vents[j].name);
            (void)hs_rmdir_if_empty(vdir);
        }
    }
    /* 4. delete hidden/garbage commit directories (rename to staging/trash-*, then remove) */
    for (i = 0; i < ev->nviews; i++) {
        HsView *v = &ev->views[i];
        if (!v->delete_commit) continue;
        {
            char cdir[HP_MAX_PATH], trash[HP_MAX_PATH], trel[128], mrel[128], tmark[HP_MAX_PATH];
            char rel[128];
            snprintf(rel, sizeof(rel), "commits/%s", v->commit);
            hs_path_in_repo(cdir, sizeof(cdir), root, rel);
            snprintf(trel, sizeof(trel), "staging/trash-%s", v->commit);
            hs_path_in_repo(trash, sizeof(trash), root, trel);
            if (hs_path_exists(trash) == 1) holo_remove_tree_all(trash);
            if (hs_path_exists(cdir) == 1) {
                if (rename(cdir, trash) != 0) {
#ifdef _WIN32
                    if (MoveFileExA(cdir, trash, 0) == 0) { hs_err(error, error_len, "cannot move commit %s to trash", v->commit); return HOLO_HIST_INVALID; }
#else
                    hs_err(error, error_len, "cannot move commit %s to trash", v->commit); return HOLO_HIST_INVALID;
#endif
                }
                holo_remove_tree_all(trash);
                (*deleted_commits)++;
            }
            snprintf(mrel, sizeof(mrel), "trim/%s.json", v->commit);
            hs_path_in_repo(tmark, sizeof(tmark), root, mrel);
            if (hs_path_exists(tmark) == 1) holo_remove(tmark);
        }
    }
    /* stale trim markers for absent commits */
    for (i = 0; i < ev->stale_trim_count; i++) {
        char tmark[HP_MAX_PATH], rel[64];
        snprintf(rel, sizeof(rel), "trim/%s.json", ev->stale_trims[i]);
        hs_path_in_repo(tmark, sizeof(tmark), root, rel);
        if (hs_path_exists(tmark) == 1) holo_remove(tmark);
    }
    /* 5. revoke this repo's pool references for deleted commits / trimmed paths.
     *    Only THIS repo's registry is edited; pool bytes are never touched. */
    if (ev->refs_ok && ev->refs.exists) {
        HsRefs keep;
        int k, changed = 0;
        memset(&keep, 0, sizeof(keep));
        snprintf(keep.repo_id, sizeof(keep.repo_id), "%s", ev->refs.repo_id);
        snprintf(keep.pool, sizeof(keep.pool), "%s", ev->refs.pool);
        keep.exists = 1;
        for (k = 0; k < ev->refs.count; k++) {
            HsRef *ref = &ev->refs.refs[k];
            HsView *v = ev_find(ev, ref->commit);
            int retain_ref = 1;
            if (v && v->manifest_ok) {
                if (!v->keep_content) retain_ref = 0;
                else if (hs_trim_has(&v->trim_after, ref->path)) retain_ref = 0;
            }
            if (retain_ref) keep.refs[keep.count++] = *ref;
            else changed = 1;
        }
        if (changed) {
            rc = hs_refs_save(root, &keep, error, error_len);
            if (rc != 0) return rc;
        }
    }
    /* 6. clean all staging leftovers (trash dirs, interrupted staging, temp files) */
    {
        char sdir[HP_MAX_PATH];
        HsDirEnt sents[128];
        int sn, stot, j;
        hs_path_in_repo(sdir, sizeof(sdir), root, "staging");
        sn = hs_list_dir(sdir, sents, 128, &stot);
        for (j = 0; j < sn; j++) {
            char spath[HP_MAX_PATH];
            hs_join(spath, sizeof(spath), sdir, sents[j].name);
            holo_remove_tree_all(spath);
        }
    }
    return 0;
}

int holo_history_policy(const char *root, const char *mode, int light_keep, int light_partial, int confirm, char **out_json, char *error, size_t error_len)
{
    HsLock lock;
    HsEval ev;
    int rc;
    if (!root) { hs_err(error, error_len, "root is required"); return HOLO_HIST_INVALID; }
    if (mode && mode[0] && !hs_mode_valid(mode)) { hs_err(error, error_len, "mode must be full|light|none"); return HOLO_HIST_INVALID; }
    if (!confirm) {
        rc = hs_eval(root, mode, light_keep, light_partial, 0, &ev, error, error_len);
        if (rc != 0) { hs_eval_free(&ev); return rc; }
        hs_policy_report(&ev, 0, 0, 0, 0, 0, out_json);
        hs_eval_free(&ev);
        return 0;
    }
    rc = hs_lock_acquire(root, 2000, &lock, error, error_len);
    if (rc != 0) return rc;
    rc = hs_eval(root, mode, light_keep, light_partial, 1, &ev, error, error_len);
    if (rc != 0) { hs_eval_free(&ev); hs_lock_release(&lock); return rc; }
    if (ev.nreasons > 0) {
        rc = ev_reason_code(&ev);
        hs_err(error, error_len, "refused: %s (zero deletion, zero state change)", ev.reasons[0]);
        hs_eval_free(&ev);
        hs_lock_release(&lock);
        return rc;
    }
    if (ev.nblocked > 0) {
        hs_err(error, error_len, "refused: %s (zero deletion, zero state change)", ev.blocked[0]);
        hs_eval_free(&ev);
        hs_lock_release(&lock);
        return HOLO_HIST_CONFLICT;
    }
    {
        int dc = 0, db = 0;
        long long bytes = 0;
        rc = hs_execute_policy(root, &ev, &dc, &db, &bytes, error, error_len);
        if (rc != 0) { hs_eval_free(&ev); hs_lock_release(&lock); return rc; }
        hs_policy_report(&ev, 1, 1, dc, db, bytes, out_json);
    }
    hs_eval_free(&ev);
    hs_lock_release(&lock);
    return 0;
}

int holo_history_gc(const char *root, int confirm, char **out_json, char *error, size_t error_len)
{
    return holo_history_policy(root, NULL, -1, -1, confirm, out_json, error, error_len);
}

int holo_history_commit(const char *root, const char *source_dir, const char *message, const char *pool, const char *share_csv, const char *kill_at, char **out_json, char *error, size_t error_len)
{
    return hs_commit_internal(root, source_dir, message, pool, share_csv, kill_at, NULL, out_json, error, error_len);
}

/* ------------------------------------------------------------------ */
/* reader demo: hold a lease, sleep, then read through the fixed view  */
/* ------------------------------------------------------------------ */

int holo_history_hold(const char *root, const char *commit, int seconds, const char *read_path, char **out_json, char *error, size_t error_len)
{
    HoloHistoryReader *r = NULL;
    int rc, i;
    char first[512];
    if (seconds < 0) seconds = 0;
    if (seconds > 600) seconds = 600;
    rc = holo_history_reader_open(root, (commit && commit[0]) ? commit : NULL, &r, error, error_len);
    if (rc != 0) return rc;
    {
        int n = snprintf(first, sizeof(first), "{\"format\":\"holo.history.hold.v1\",\"commit\":\"%s\",\"pid\":%ld,\"seconds\":%d,\"leased\":true}\n", holo_history_reader_commit(r), HPID(), seconds);
        fwrite(first, 1, (size_t)n, stdout);
        fflush(stdout);
    }
    for (i = 0; i < seconds * 10; i++) HSLEEP(100);
    {
        HsBuf b;
        hb_init(&b);
        hb_adds(&b, "{\"format\":\"holo.history.hold.v1\",\"commit\":");
        hb_json_str(&b, holo_history_reader_commit(r));
        hb_adds(&b, ",\"released\":true");
        if (read_path && read_path[0]) {
            unsigned char *data = NULL;
            size_t len = 0;
            char e2[256];
            int rrc = holo_history_reader_read(r, read_path, &data, &len, e2, sizeof(e2));
            hb_adds(&b, ",\"read_path\":");
            hb_json_str(&b, read_path);
            hb_adds(&b, ",\"read_ok\":");
            hb_adds(&b, rrc == 0 ? "true" : "false");
            if (rrc == 0) {
                char sha[65];
                holo_sha256_hex(data, len, sha);
                hb_printf(&b, ",\"bytes\":%u,\"sha256\":\"%s\"", (unsigned)len, sha);
                free(data);
            } else {
                hb_printf(&b, ",\"read_error_code\":%d,\"read_error\":", 10 + rrc);
                hb_json_str(&b, e2);
            }
        }
        hb_adds(&b, "}\n");
        if (out_json) *out_json = hb_detach(&b); else hb_free(&b);
    }
    holo_history_reader_close(r);
    return 0;
}

/* ------------------------------------------------------------------ */
/* CLI dispatcher: holotheca history ...                               */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *pos[16];
    int npos;
    const char *mode, *message, *pool, *share, *kill_at, *repo_id, *commit, *read_path, *out_path;
    int confirm, deep, light_keep, light_partial, seconds, pause_ms, help;
} HsArgs;

static int hs_flag_value(int argc, char **argv, int *i, const char *name, const char **out)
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

static int hs_parse_args(int argc, char **argv, int start, HsArgs *a)
{
    int i;
    memset(a, 0, sizeof(*a));
    a->light_keep = -1;
    a->light_partial = -1;
    a->seconds = 5;
    for (i = start; i < argc; i++) {
        const char *arg = argv[i];
        const char *val = NULL;
        int r;
        if (hs_streq(arg, "--")) {
            for (i++; i < argc; i++) { if (a->npos < 16) a->pos[a->npos++] = argv[i]; }
            break;
        }
        if (!hs_starts(arg, "--")) {
            if (hs_streq(arg, "-h")) { a->help = 1; continue; }
            if (arg[0] == '-' && arg[1]) { return 0; }
            if (a->npos < 16) a->pos[a->npos++] = arg;
            continue;
        }
        if (hs_streq(arg, "--confirm")) { a->confirm = 1; continue; }
        if (hs_streq(arg, "--deep")) { a->deep = 1; continue; }
        if (hs_streq(arg, "--json")) continue;
        if (hs_streq(arg, "--help")) { a->help = 1; continue; }
        r = hs_flag_value(argc, argv, &i, "--mode", &val);
        if (r < 0) return 0;
        if (r > 0) { a->mode = val; continue; }
        r = hs_flag_value(argc, argv, &i, "--message", &val);
        if (r < 0) return 0;
        if (r > 0) { a->message = val; continue; }
        r = hs_flag_value(argc, argv, &i, "--pool", &val);
        if (r < 0) return 0;
        if (r > 0) { a->pool = val; continue; }
        r = hs_flag_value(argc, argv, &i, "--share", &val);
        if (r < 0) return 0;
        if (r > 0) { a->share = val; continue; }
        r = hs_flag_value(argc, argv, &i, "--kill-at", &val);
        if (r < 0) return 0;
        if (r > 0) { a->kill_at = val; continue; }
        r = hs_flag_value(argc, argv, &i, "--repo-id", &val);
        if (r < 0) return 0;
        if (r > 0) { a->repo_id = val; continue; }
        r = hs_flag_value(argc, argv, &i, "--commit", &val);
        if (r < 0) return 0;
        if (r > 0) { a->commit = val; continue; }
        r = hs_flag_value(argc, argv, &i, "--read", &val);
        if (r < 0) return 0;
        if (r > 0) { a->read_path = val; continue; }
        r = hs_flag_value(argc, argv, &i, "--out", &val);
        if (r < 0) return 0;
        if (r > 0) { a->out_path = val; continue; }
        r = hs_flag_value(argc, argv, &i, "--light-keep", &val);
        if (r < 0) return 0;
        if (r > 0) { a->light_keep = atoi(val); continue; }
        r = hs_flag_value(argc, argv, &i, "--light-partial", &val);
        if (r < 0) return 0;
        if (r > 0) { a->light_partial = atoi(val); continue; }
        r = hs_flag_value(argc, argv, &i, "--seconds", &val);
        if (r < 0) return 0;
        if (r > 0) { a->seconds = atoi(val); continue; }
        r = hs_flag_value(argc, argv, &i, "--pause-ms", &val);
        if (r < 0) return 0;
        if (r > 0) { a->pause_ms = atoi(val); continue; }
        return 0;
    }
    return 1;
}

static const char *HS_USAGE =
    "holotheca history <subcommand> ...\n"
    "  init <repo> [--mode full|light|none] [--light-keep N] [--light-partial N] [--repo-id ID]\n"
    "  commit <repo> <source-dir> --message MSG [--pool POOL] [--share a,b] [--kill-at after_pool_ref]\n"
    "  log <repo> | status <repo> | show <repo> [<commit>] | verify <repo> [<commit>] [--deep]\n"
    "  read <repo> <path> [--commit <id>] [--out FILE]\n"
    "  restore <repo> <commit> | rollback <repo> <commit>\n"
    "  retain <repo> <commit> | unretain <repo> <commit>\n"
    "  policy <repo> [--mode full|light|none] [--light-keep N] [--light-partial N] [--confirm]\n"
    "  gc <repo> [--confirm]\n"
    "  hold <repo> [<commit>] [--seconds N] [--read <path>]\n"
    "Exit codes: 0 ok; 2 usage; otherwise 10 + code (22 not found, 23 invalid, 24 offline,\n"
    "  25 corrupt, 26 uncertain, 28 locked, 32 conflict, 33 trimmed, 34 unavailable).\n";

static int hs_emit(char *json, int rc, char *error)
{
    if (json) {
        fputs(json, stdout);
        fflush(stdout);
        if (rc != 0) {
            /* error JSON is still printed on stdout for machine consumption */
        }
        holo_history_free(json);
    } else if (rc != 0) {
        printf("{\"ok\":false,\"code\":%d,\"error\":", rc);
        {
            /* minimal escaping */
            const char *p = error ? error : "";
            putchar('"');
            for (; *p; p++) {
                if (*p == '"' || *p == '\\') putchar('\\');
                if ((unsigned char)*p >= 0x20) putchar(*p);
            }
            putchar('"');
        }
        printf("}\n");
        fflush(stdout);
    }
    return rc == 0 ? 0 : 10 + rc;
}

int holo_history_main(int argc, char **argv)
{
    const char *sub;
    HsArgs a;
    char error[1024];
    char *json = NULL;
    int rc = 0;
    error[0] = '\0';
    if (argc < 3) { fputs(HS_USAGE, stderr); return 2; }
    sub = argv[2];
    if (hs_streq(sub, "help") || hs_streq(sub, "--help") || hs_streq(sub, "-h")) { fputs(HS_USAGE, stdout); return 0; }
    if (!hs_parse_args(argc, argv, 3, &a) || a.help) {
        if (a.help) { fputs(HS_USAGE, stdout); return 0; }
        fputs(HS_USAGE, stderr);
        return 2;
    }
    if (hs_streq(sub, "init")) {
        if (a.npos != 1) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_init(a.pos[0], a.mode, a.light_keep, a.light_partial, a.repo_id, &json, error, sizeof(error));
    } else if (hs_streq(sub, "commit")) {
        if (a.npos != 2 || !a.message) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_commit(a.pos[0], a.pos[1], a.message, a.pool, a.share, a.kill_at, &json, error, sizeof(error));
    } else if (hs_streq(sub, "log")) {
        if (a.npos != 1) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_log_json(a.pos[0], &json, error, sizeof(error));
    } else if (hs_streq(sub, "status")) {
        if (a.npos != 1) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_status_json(a.pos[0], &json, error, sizeof(error));
    } else if (hs_streq(sub, "show")) {
        const char *c = a.npos >= 2 ? a.pos[1] : a.commit;
        if (a.npos < 1 || a.npos > 2) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_show_json(a.pos[0], c, &json, error, sizeof(error));
    } else if (hs_streq(sub, "verify")) {
        const char *c = a.npos >= 2 ? a.pos[1] : a.commit;
        if (a.npos < 1 || a.npos > 2) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_verify(a.pos[0], c, a.deep, &json, error, sizeof(error));
    } else if (hs_streq(sub, "restore")) {
        if (a.npos != 2) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_restore(a.pos[0], a.pos[1], &json, error, sizeof(error));
    } else if (hs_streq(sub, "rollback")) {
        if (a.npos != 2) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_rollback(a.pos[0], a.pos[1], &json, error, sizeof(error));
    } else if (hs_streq(sub, "retain") || hs_streq(sub, "unretain")) {
        if (a.npos != 2) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_retain(a.pos[0], a.pos[1], hs_streq(sub, "retain"), &json, error, sizeof(error));
    } else if (hs_streq(sub, "policy")) {
        if (a.npos != 1) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_policy(a.pos[0], a.mode, a.light_keep, a.light_partial, a.confirm, &json, error, sizeof(error));
    } else if (hs_streq(sub, "gc")) {
        if (a.npos != 1) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_gc(a.pos[0], a.confirm, &json, error, sizeof(error));
    } else if (hs_streq(sub, "hold")) {
        const char *c = a.npos >= 2 ? a.pos[1] : a.commit;
        if (a.npos < 1 || a.npos > 2) { fputs(HS_USAGE, stderr); return 2; }
        rc = holo_history_hold(a.pos[0], c, a.seconds, a.read_path, &json, error, sizeof(error));
    } else if (hs_streq(sub, "read")) {
        HoloHistoryReader *r = NULL;
        unsigned char *data = NULL;
        size_t len = 0;
        if (a.npos < 2 || a.npos > 4) { fputs(HS_USAGE, stderr); return 2; }
        /* positional form: read <repo> <path> [commit] */
        {
            const char *c = a.commit ? a.commit : (a.npos >= 3 ? a.pos[2] : NULL);
            rc = holo_history_reader_open(a.pos[0], c, &r, error, sizeof(error));
            if (rc == 0) {
                rc = holo_history_reader_read(r, a.pos[1], &data, &len, error, sizeof(error));
                if (rc == 0) {
                    if (a.out_path) {
                        FILE *of = holo_fopen(a.out_path, "wb");
                        if (!of || (len && fwrite(data, 1, len, of) != len) || fclose(of) != 0) {
                            hs_err(error, sizeof(error), "cannot write --out file %s", a.out_path);
                            rc = HOLO_HIST_INVALID;
                        }
                    } else {
                        fwrite(data, 1, len, stdout);
                        fflush(stdout);
                    }
                    free(data);
                }
                holo_history_reader_close(r);
            }
            return hs_emit(NULL, rc, error);
        }
    } else {
        fputs(HS_USAGE, stderr);
        return 2;
    }
    return hs_emit(json, rc, error);
}

/* ------------------------------------------------------------------ */
/* pool support: scan one member repo for the pool reclaim closure     */
/* ------------------------------------------------------------------ */

/* Returns 0 on success, -1 when the closure buffer would overflow (F-QC2:
 * overflow is an uncertainty and must refuse physical deletion, never truncate). */
static int hs_closure_add(HsBuf *b, char seen[][65], int *nseen, const char *sha)
{
    int i;
    if (!hs_is_hex64(sha)) return 0;
    for (i = 0; i < *nseen; i++) if (hs_streq(seen[i], sha)) return 0;
    if (*nseen >= 4096) return -1;
    snprintf(seen[*nseen], 65, "%s", sha);
    (*nseen)++;
    if (b->len) hb_adds(b, ",");
    hb_adds(b, sha);
    return 0;
}

int holo_history_pool_scan(const char *root, const char *pool, int deep, char **closure_csv, int *reader_count, char *error, size_t error_len)
{
    HsEval ev;
    int rc, i, k, nseen = 0;
    char seen[4096][65];
    HsBuf b;
    int has_pool_refs = 0, has_pool_entries = 0;
    if (closure_csv) *closure_csv = NULL;
    if (reader_count) *reader_count = 0;
    if (!root || !pool) { hs_err(error, error_len, "root and pool required"); return HOLO_HIST_INVALID; }
    rc = hs_eval(root, NULL, -1, -1, deep ? 1 : 0, &ev, error, error_len);
    if (rc != 0) { hs_eval_free(&ev); return rc; }
    if (ev.nreasons > 0) {
        rc = ev_reason_code(&ev);
        hs_err(error, error_len, "%s", ev.reasons[0]);
        hs_eval_free(&ev);
        return rc;
    }
    if (ev.nblocked > 0) {
        hs_err(error, error_len, "%s", ev.blocked[0]);
        hs_eval_free(&ev);
        return HOLO_HIST_UNCERTAIN;
    }
    for (i = 0; i < ev.nviews; i++) {
        HsView *v = &ev.views[i];
        if (v->reader) { if (reader_count) (*reader_count)++; }
        if (!v->manifest_ok) continue;
        for (k = 0; k < v->m.count; k++) {
            if (v->m.entries[k].store_pool) has_pool_entries = 1;
        }
    }
    if (ev.refs_ok && ev.refs.exists && ev.refs.count > 0) has_pool_refs = 1;
    if (ev.has_poolptr) {
        if (!hs_path_eq(ev.poolptr, pool)) {
            hs_err(error, error_len, "repo %s is linked to a different pool: %s", root, ev.poolptr);
            hs_eval_free(&ev);
            return HOLO_HIST_UNCERTAIN;
        }
    } else if (has_pool_refs || has_pool_entries) {
        hs_err(error, error_len, "repo %s uses pool objects but has no POOL pointer", root);
        hs_eval_free(&ev);
        return HOLO_HIST_UNCERTAIN;
    }
    hb_init(&b);
    for (i = 0; i < ev.nviews; i++) {
        HsView *v = &ev.views[i];
        if (!v->manifest_ok) continue;
        for (k = 0; k < v->m.count; k++) {
            if (v->m.entries[k].store_pool && hs_closure_add(&b, seen, &nseen, v->m.entries[k].blob) != 0) {
                hs_err(error, error_len, "closure overflow (>4096 pool entries); zero deletion");
                hb_free(&b);
                hs_eval_free(&ev);
                return HOLO_HIST_UNCERTAIN;
            }
        }
    }
    if (ev.refs_ok && ev.refs.exists) {
        for (k = 0; k < ev.refs.count; k++) {
            if (hs_closure_add(&b, seen, &nseen, ev.refs.refs[k].blob) != 0) {
                hs_err(error, error_len, "closure overflow (>4096 pool references); zero deletion");
                hb_free(&b);
                hs_eval_free(&ev);
                return HOLO_HIST_UNCERTAIN;
            }
        }
    }
    if (closure_csv) *closure_csv = hb_detach(&b); else hb_free(&b);
    hs_eval_free(&ev);
    return 0;
}
