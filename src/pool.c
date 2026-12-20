/*
 * holo-pool: WP03 C04/C05. Cross-repository content pool, durable reference
 * registry on the repository side (see history.c), explicit two-phase reclaim.
 * Protocol: holotheca-spec/docs/shared-pool-v1.md (ADR-0020).
 *
 * Hard rules:
 *   - preview is read-only, lock-free and NOT a deletion authorization;
 *   - --confirm takes the pool lock, then every member repository lock (sorted
 *     by path), recomputes the closure over every member's durable references
 *     and every existing commit manifest, deep-verifies, and only then deletes
 *     confirmed orphan blobs;
 *   - any offline member, corrupt/missing data, active reader lease, busy lock,
 *     unknown entry or unreadable journal => ZERO physical deletions;
 *   - single-repository GC never calls into this module's delete path.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _CRT_SECURE_NO_WARNINGS
#include "holo/pool.h"
#include "holo/history.h"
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
#define PSLEEP(ms) Sleep((DWORD)(ms))
#define PPID_() ((long)_getpid())
#else
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <dirent.h>
#define PSLEEP(ms) usleep((useconds_t)(ms) * 1000)
#define PPID_() ((long)getpid())
#endif

#define PM_MAX_PATH 1200
#define PM_MAX_MEMBERS 32
#define PM_MAX_BLOBS 512
#define PM_MAX_REASONS 48
#define PM_MAX_CLOSURE 4096

static void pm_err(char *error, size_t error_len, const char *fmt, ...)
{
    va_list ap;
    if (!error || error_len == 0) return;
    va_start(ap, fmt);
    vsnprintf(error, error_len, fmt, ap);
    va_end(ap);
    error[error_len - 1] = '\0';
}

static int pm_streq(const char *a, const char *b) { return strcmp(a, b) == 0; }

/* Path equality independent of slash spelling / trailing separator (O5). */
static int pm_path_eq(const char *a, const char *b)
{
    char na[PM_MAX_PATH], nb[PM_MAX_PATH];
    int k;
    size_t i;
    const char *p;
    for (k = 0; k < 2; k++) {
        const char *src = k == 0 ? a : b;
        char *dst = k == 0 ? na : nb;
        i = 0;
        if (!src) src = "";
        for (p = src; *p && i + 1 < PM_MAX_PATH; p++) {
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

static int pm_isdir(const char *p)
{
    struct stat st;
    if (stat(p, &st) != 0) return 0;
    return (st.st_mode & S_IFMT) == S_IFDIR;
}

static int pm_exists(const char *p) { return holo_path_state(p) == 1; }

static void pm_join(char *out, size_t cap, const char *a, const char *b)
{
    size_t n = strlen(a), i;
    if (n >= cap) n = cap - 1;
    for (i = 0; i < n; i++) out[i] = a[i];
    if (n > 0 && out[n - 1] != '/' && out[n - 1] != '\\' && n + 1 < cap) out[n++] = '/';
    snprintf(out + n, cap - n, "%s", b);
}

static int pm_ensure_dir(const char *path)
{
#ifdef _WIN32
    if (_mkdir(path) == 0) return 0;
#else
    if (mkdir(path, 0777) == 0) return 0;
#endif
    if (errno == EEXIST && pm_isdir(path)) return 0;
    return -1;
}

static int pm_mkdir_p(const char *path)
{
    char tmp[PM_MAX_PATH];
    size_t n, i;
    if (!path || !*path) return -1;
    snprintf(tmp, sizeof(tmp), "%s", path);
    n = strlen(tmp);
    for (i = 1; i < n; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char save = tmp[i];
            if (i == 2 && tmp[1] == ':') continue;
            tmp[i] = '\0';
            if (tmp[0] && pm_ensure_dir(tmp) != 0) { tmp[i] = save; return -1; }
            tmp[i] = save;
        }
    }
    return pm_ensure_dir(tmp);
}

typedef struct { char name[512]; int is_dir; long long size; } PmEnt;

#ifdef _WIN32
static int pm_list_dir(const char *path, PmEnt *out, int cap, int *total)
{
    char pattern[PM_MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int n = 0;
    *total = 0;
    pm_join(pattern, sizeof(pattern), path, "*");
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
static int pm_list_dir(const char *path, PmEnt *out, int cap, int *total)
{
    DIR *d = opendir(path);
    struct dirent *e;
    int n = 0;
    *total = 0;
    if (!d) { if (errno == ENOENT) return 0; return -1; }
    while ((e = readdir(d)) != NULL) {
        char full[PM_MAX_PATH];
        struct stat st;
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        (*total)++;
        if (n >= cap) continue;
        snprintf(out[n].name, sizeof(out[n].name), "%s", e->d_name);
        pm_join(full, sizeof(full), path, e->d_name);
        if (stat(full, &st) == 0) { out[n].is_dir = S_ISDIR(st.st_mode) ? 1 : 0; out[n].size = (long long)st.st_size; }
        { out[n].is_dir = out[n].is_dir; }
        n++;
    }
    closedir(d);
    return n;
}
#endif

static int pm_cmp_ent(const void *a, const void *b)
{
    return strcmp(((const PmEnt *)a)->name, ((const PmEnt *)b)->name);
}

static int pm_hex64(const char *s)
{
    size_t i;
    if (!s || strlen(s) != 64) return 0;
    for (i = 0; i < 64; i++) if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return 1;
}

static int pm_read_file(const char *path, char **out, size_t *out_len)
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

static int pm_file_sha(const char *path, char out[65], long long *size_out)
{
    FILE *f = holo_fopen(path, "rb");
    HoloSha256 ctx;
    unsigned char buf[65536], dig[32];
    size_t n;
    long long total = 0;
    if (!f) return -1;
    holo_sha256_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) { holo_sha256_update(&ctx, buf, n); total += (long long)n; }
    if (ferror(f)) { fclose(f); return -1; }
    fclose(f);
    holo_sha256_final(&ctx, dig);
    holo_sha256_hex_digest(dig, out);
    if (size_out) *size_out = total;
    return 0;
}

typedef struct { char *p; size_t len, cap; } PmBuf;
static void pb_init(PmBuf *b) { b->p = NULL; b->len = b->cap = 0; }
static void pb_free(PmBuf *b) { free(b->p); b->p = NULL; b->len = b->cap = 0; }
static int pb_reserve(PmBuf *b, size_t extra)
{
    size_t need = b->len + extra + 1, cap;
    char *np;
    if (need <= b->cap) return 0;
    cap = b->cap ? b->cap : 256;
    while (cap < need) cap *= 2;
    np = (char *)realloc(b->p, cap);
    if (!np) return -1;
    b->p = np; b->cap = cap;
    return 0;
}
static int pb_add(PmBuf *b, const char *s, size_t n)
{
    if (pb_reserve(b, n) != 0) return -1;
    if (n) memcpy(b->p + b->len, s, n);
    b->len += n; b->p[b->len] = '\0';
    return 0;
}
static int pb_adds(PmBuf *b, const char *s) { return pb_add(b, s, strlen(s)); }
static int pb_printf(PmBuf *b, const char *fmt, ...)
{
    char tmp[2048];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return -1;
    if ((size_t)n < sizeof(tmp)) return pb_add(b, tmp, (size_t)n);
    {
        char *big = (char *)malloc((size_t)n + 1);
        if (!big) return -1;
        va_start(ap, fmt);
        vsnprintf(big, (size_t)n + 1, fmt, ap);
        va_end(ap);
        n = pb_add(b, big, (size_t)n);
        free(big);
        return n;
    }
}
static int pb_jstr(PmBuf *b, const char *s)
{
    const unsigned char *u = (const unsigned char *)(s ? s : "");
    if (pb_adds(b, "\"") != 0) return -1;
    for (; *u; u++) {
        if (*u == '"') { if (pb_adds(b, "\\\"") != 0) return -1; }
        else if (*u == '\\') { if (pb_adds(b, "\\\\") != 0) return -1; }
        else if (*u == '\n') { if (pb_adds(b, "\\n") != 0) return -1; }
        else if (*u == '\r') { if (pb_adds(b, "\\r") != 0) return -1; }
        else if (*u == '\t') { if (pb_adds(b, "\\t") != 0) return -1; }
        else if (*u < 0x20) { if (pb_printf(b, "\\u%04x", (unsigned)*u) != 0) return -1; }
        else { if (pb_add(b, (const char *)u, 1) != 0) return -1; }
    }
    return pb_adds(b, "\"");
}
static char *pb_detach(PmBuf *b)
{
    char *p = b->p;
    if (!p) { p = (char *)malloc(1); if (p) p[0] = '\0'; }
    b->p = NULL; b->len = b->cap = 0;
    return p;
}

static void pm_now(char *out, size_t cap)
{
    time_t t = time(NULL);
    struct tm *g = gmtime(&t);
    if (g) strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", g);
    else snprintf(out, cap, "1970-01-01T00:00:00Z");
}

static int pm_write_atomic(const char *pool, const char *target, const void *data, size_t len)
{
    static unsigned long counter = 0;
    char tmpdir[PM_MAX_PATH], tmp[PM_MAX_PATH];
    FILE *f;
    counter++;
    pm_join(tmpdir, sizeof(tmpdir), pool, "tmp");
    if (pm_mkdir_p(tmpdir) != 0) return -1;
    snprintf(tmp, sizeof(tmp), "%s/.tmp-%ld-%lu", tmpdir, PPID_(), counter);
    f = holo_fopen(tmp, "wb");
    if (!f) return -1;
    if (len > 0 && fwrite(data, 1, len, f) != len) { fclose(f); holo_remove(tmp); return -1; }
    if (fclose(f) != 0) { holo_remove(tmp); return -1; }
    if (holo_file_replace_atomic(tmp, target, NULL, 0) != 0) { holo_remove(tmp); return -1; }
    return 0;
}

/* ------------------------------------------------------------------ */
/* pool lock (also used by history.c via holo/pool.h)                  */
/* ------------------------------------------------------------------ */

static char g_lock_path[PM_MAX_PATH];
static int g_lock_held = 0;

static int pm_lock_try(const char *path)
{
#ifdef _WIN32
    int fd = _open(path, _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644);
#endif
    char buf[64];
    int n;
    if (fd < 0) return -1;
    n = snprintf(buf, sizeof(buf), "pid=%ld\n", PPID_());
    (void)!write(fd, buf, (size_t)n);
#ifdef _WIN32
    _close(fd);
#else
    close(fd);
#endif
    return 0;
}

int holo_pool_lock_acquire(const char *pool, int timeout_ms, char *error, size_t error_len)
{
    char path[PM_MAX_PATH];
    int waited = 0;
    if (!pool || !pool[0]) { pm_err(error, error_len, "pool path required"); return HOLO_POOL_INVALID; }
    if (g_lock_held && pm_streq(g_lock_path, pool)) return 0;
    pm_join(path, sizeof(path), pool, "LOCK");
    for (;;) {
        if (pm_lock_try(path) == 0) { snprintf(g_lock_path, sizeof(g_lock_path), "%s", pool); g_lock_held = 1; return 0; }
        if (!pm_isdir(pool)) { pm_err(error, error_len, "pool does not exist: %s", pool); return HOLO_POOL_NOT_FOUND; }
        if (waited >= timeout_ms) { pm_err(error, error_len, "pool is locked by another writer (LOCK exists)"); return HOLO_POOL_LOCKED; }
        PSLEEP(20);
        waited += 20;
    }
}

void holo_pool_lock_release(const char *pool)
{
    char path[PM_MAX_PATH];
    if (!g_lock_held) return;
    if (pool && !pm_streq(g_lock_path, pool)) return;
    pm_join(path, sizeof(path), g_lock_path, "LOCK");
    holo_remove(path);
    g_lock_held = 0;
    g_lock_path[0] = '\0';
}

int holo_pool_lock_held(const char *pool)
{
    return g_lock_held && (!pool || pm_streq(g_lock_path, pool));
}

/* ------------------------------------------------------------------ */
/* pool files                                                          */
/* ------------------------------------------------------------------ */

typedef struct { char repo_id[128]; char path[PM_MAX_PATH]; } PmMember;
typedef struct { char sha[65]; long long size; char added_at[64]; } PmBlob;

typedef struct {
    PmMember members[PM_MAX_MEMBERS];
    int nmembers;
    int members_exists;
    PmBlob blobs[PM_MAX_BLOBS];
    int nblobs;
    int index_exists;
    char pending[PM_MAX_BLOBS][65];
    int npending;
    int pending_exists;
} PmLoad;

static int pm_jstr(const HoloJsonValue *obj, const char *key, char *out, size_t cap)
{
    const HoloJsonValue *v = holo_json_get(obj, key);
    const char *s;
    if (!v) return 0;
    s = holo_json_get_string(v, NULL);
    if (!s || strlen(s) >= cap) return 0;
    snprintf(out, cap, "%s", s);
    return 1;
}

static int pm_load_members(const char *pool, PmLoad *ls, char *error, size_t error_len)
{
    char p[PM_MAX_PATH], *text = NULL;
    size_t len = 0;
    HoloJson *doc;
    const HoloJsonValue *root, *arr, *v;
    char ferr[128], fmt[64];
    size_t i, n;
    pm_join(p, sizeof(p), pool, "members.json");
    {
        int ps = holo_path_state(p);
        if (ps == 0) return 0;
        if (ps < 0) { pm_err(error, error_len, "members.json cannot be inspected"); return HOLO_POOL_UNCERTAIN; }
    }
    if (pm_read_file(p, &text, &len) != 0) { pm_err(error, error_len, "members.json is unreadable"); return HOLO_POOL_UNCERTAIN; }
    ferr[0] = '\0';
    doc = holo_json_parse(text, len, ferr, sizeof(ferr));
    free(text);
    if (!doc) { pm_err(error, error_len, "members.json json: %s", ferr); return HOLO_POOL_CORRUPT; }
    root = holo_json_root(doc);
    if (!root || holo_json_type(root) != HOLO_JSON_OBJECT || !pm_jstr(root, "format", fmt, sizeof(fmt)) || !pm_streq(fmt, "holo.pool.members.v1")) {
        holo_json_free(doc); pm_err(error, error_len, "members.json format invalid"); return HOLO_POOL_CORRUPT;
    }
    arr = holo_json_get(root, "members");
    if (!arr || holo_json_type(arr) != HOLO_JSON_ARRAY) { holo_json_free(doc); pm_err(error, error_len, "members.json members invalid"); return HOLO_POOL_CORRUPT; }
    n = holo_json_size(arr);
    if (n > PM_MAX_MEMBERS) { holo_json_free(doc); pm_err(error, error_len, "too many pool members"); return HOLO_POOL_UNCERTAIN; }
    for (i = 0; i < n; i++) {
        const HoloJsonValue *e = holo_json_at(arr, i);
        PmMember *m = &ls->members[ls->nmembers];
        size_t k;
        if (!e || holo_json_type(e) != HOLO_JSON_OBJECT || !pm_jstr(e, "repo_id", m->repo_id, sizeof(m->repo_id)) || !m->repo_id[0] ||
            !pm_jstr(e, "path", m->path, sizeof(m->path)) || !m->path[0]) {
            holo_json_free(doc); pm_err(error, error_len, "members.json entry invalid"); return HOLO_POOL_CORRUPT;
        }
        for (k = 0; k < (size_t)ls->nmembers; k++) {
            if (pm_streq(ls->members[k].repo_id, m->repo_id) || pm_path_eq(ls->members[k].path, m->path)) {
                holo_json_free(doc); pm_err(error, error_len, "duplicate pool member %s", m->repo_id); return HOLO_POOL_CORRUPT;
            }
        }
        ls->nmembers++;
    }
    holo_json_free(doc);
    ls->members_exists = 1;
    return 0;
}

static int pm_load_index(const char *pool, PmLoad *ls, char *error, size_t error_len)
{
    char p[PM_MAX_PATH], *text = NULL;
    size_t len = 0;
    HoloJson *doc;
    const HoloJsonValue *root, *arr, *v;
    char ferr[128], fmt[64];
    size_t i, n;
    long long ll;
    int ps;
    pm_join(p, sizeof(p), pool, "blob-index.json");
    ps = holo_path_state(p);
    if (ps == 0) return 0;
    if (ps != 1 || pm_read_file(p, &text, &len) != 0) { pm_err(error, error_len, "blob-index.json is unreadable"); return HOLO_POOL_UNCERTAIN; }
    ferr[0] = '\0';
    doc = holo_json_parse(text, len, ferr, sizeof(ferr));
    free(text);
    if (!doc) { pm_err(error, error_len, "blob-index.json json: %s", ferr); return HOLO_POOL_CORRUPT; }
    root = holo_json_root(doc);
    if (!root || holo_json_type(root) != HOLO_JSON_OBJECT || !pm_jstr(root, "format", fmt, sizeof(fmt)) || !pm_streq(fmt, "holo.pool.blobs.v1")) {
        holo_json_free(doc); pm_err(error, error_len, "blob-index.json format invalid"); return HOLO_POOL_CORRUPT;
    }
    arr = holo_json_get(root, "blobs");
    if (!arr || holo_json_type(arr) != HOLO_JSON_ARRAY) { holo_json_free(doc); pm_err(error, error_len, "blob-index.json blobs invalid"); return HOLO_POOL_CORRUPT; }
    n = holo_json_size(arr);
    if (n > PM_MAX_BLOBS) { holo_json_free(doc); pm_err(error, error_len, "too many pool blobs"); return HOLO_POOL_UNCERTAIN; }
    for (i = 0; i < n; i++) {
        const HoloJsonValue *e = holo_json_at(arr, i);
        PmBlob *b = &ls->blobs[ls->nblobs];
        size_t k;
        if (!e || holo_json_type(e) != HOLO_JSON_OBJECT || !pm_jstr(e, "sha256", b->sha, sizeof(b->sha)) || !pm_hex64(b->sha)) {
            holo_json_free(doc); pm_err(error, error_len, "blob-index.json entry has a bad sha256"); return HOLO_POOL_CORRUPT;
        }
        v = holo_json_get(e, "size");
        if (!v || holo_json_get_integer(v, &ll) != 1 || ll < 0) { holo_json_free(doc); pm_err(error, error_len, "blob-index.json entry has a bad size"); return HOLO_POOL_CORRUPT; }
        b->size = ll;
        if (!pm_jstr(e, "added_at", b->added_at, sizeof(b->added_at))) b->added_at[0] = '\0';
        for (k = 0; k < (size_t)ls->nblobs; k++) if (pm_streq(ls->blobs[k].sha, b->sha)) { holo_json_free(doc); pm_err(error, error_len, "duplicate blob-index entry %s", b->sha); return HOLO_POOL_CORRUPT; }
        ls->nblobs++;
    }
    holo_json_free(doc);
    ls->index_exists = 1;
    return 0;
}

static int pm_load_pending(const char *pool, PmLoad *ls, char *error, size_t error_len)
{
    char p[PM_MAX_PATH], *text = NULL;
    size_t len = 0;
    HoloJson *doc;
    const HoloJsonValue *root, *arr, *v;
    char ferr[128], fmt[64];
    size_t i, n;
    int ps;
    pm_join(p, sizeof(p), pool, "reclaim.pending");
    ps = holo_path_state(p);
    if (ps == 0) return 0;
    if (ps != 1 || pm_read_file(p, &text, &len) != 0) { pm_err(error, error_len, "reclaim.pending is unreadable"); return HOLO_POOL_UNCERTAIN; }
    ferr[0] = '\0';
    doc = holo_json_parse(text, len, ferr, sizeof(ferr));
    free(text);
    if (!doc) { pm_err(error, error_len, "reclaim.pending json: %s", ferr); return HOLO_POOL_CORRUPT; }
    root = holo_json_root(doc);
    if (!root || holo_json_type(root) != HOLO_JSON_OBJECT || !pm_jstr(root, "format", fmt, sizeof(fmt)) || !pm_streq(fmt, "holo.pool.reclaim.v1")) {
        holo_json_free(doc); pm_err(error, error_len, "reclaim.pending format invalid"); return HOLO_POOL_CORRUPT;
    }
    arr = holo_json_get(root, "candidates");
    if (!arr || holo_json_type(arr) != HOLO_JSON_ARRAY) { holo_json_free(doc); pm_err(error, error_len, "reclaim.pending candidates invalid"); return HOLO_POOL_CORRUPT; }
    n = holo_json_size(arr);
    if (n > PM_MAX_BLOBS) { holo_json_free(doc); pm_err(error, error_len, "reclaim.pending too large"); return HOLO_POOL_UNCERTAIN; }
    for (i = 0; i < n; i++) {
        v = holo_json_at(arr, i);
        {
            const char *s = v ? holo_json_get_string(v, NULL) : NULL;
            if (!s || !pm_hex64(s)) { holo_json_free(doc); pm_err(error, error_len, "reclaim.pending has an invalid digest"); return HOLO_POOL_CORRUPT; }
            snprintf(ls->pending[ls->npending++], 65, "%s", s);
        }
    }
    holo_json_free(doc);
    ls->pending_exists = 1;
    return 0;
}

static int pm_cmp_member(const void *a, const void *b)
{
    return strcmp(((const PmMember *)a)->path, ((const PmMember *)b)->path);
}

static int pm_load(const char *pool, PmLoad *ls, char *error, size_t error_len)
{
    char p[PM_MAX_PATH], *text = NULL;
    size_t len = 0;
    PmEnt ents[256];
    int n, total, i, rc;
    memset(ls, 0, sizeof(*ls));
    if (!pool || !pool[0] || !pm_isdir(pool)) { pm_err(error, error_len, "pool does not exist: %s", pool ? pool : ""); return HOLO_POOL_NOT_FOUND; }
    pm_join(p, sizeof(p), pool, "FORMAT");
    if (pm_read_file(p, &text, &len) != 0 || len < 9 || memcmp(text, "HOLOPOOL1", 9) != 0) {
        if (text) free(text);
        pm_err(error, error_len, "pool FORMAT is missing or invalid"); return HOLO_POOL_NOT_FOUND;
    }
    free(text);
    n = pm_list_dir(pool, ents, 256, &total);
    if (n < 0) { pm_err(error, error_len, "cannot list pool root"); return HOLO_POOL_UNCERTAIN; }
    if (total > 256) { pm_err(error, error_len, "too many pool root entries"); return HOLO_POOL_UNCERTAIN; }
    for (i = 0; i < n; i++) {
        static const char *known[] = {"FORMAT", "LOCK", "members.json", "blob-index.json", "blobs", "tmp", "reclaim.pending", NULL};
        int k, ok = 0;
        for (k = 0; known[k]; k++) if (pm_streq(ents[i].name, known[k])) { ok = 1; break; }
        if (!ok) { pm_err(error, error_len, "unknown_pool_entry:%s", ents[i].name); return HOLO_POOL_UNCERTAIN; }
    }
    rc = pm_load_members(pool, ls, error, error_len);
    if (rc != 0) return rc;
    rc = pm_load_index(pool, ls, error, error_len);
    if (rc != 0) return rc;
    rc = pm_load_pending(pool, ls, error, error_len);
    if (rc != 0) return rc;
    /* blobs directory entries must be valid hex digests and listed in the index */
    {
        char bdir[PM_MAX_PATH];
        PmEnt bents[PM_MAX_BLOBS];
        int bn, btot, j;
        pm_join(bdir, sizeof(bdir), pool, "blobs");
        bn = pm_list_dir(bdir, bents, PM_MAX_BLOBS, &btot);
        if (bn < 0) { pm_err(error, error_len, "cannot list pool blobs"); return HOLO_POOL_UNCERTAIN; }
        if (btot > PM_MAX_BLOBS) { pm_err(error, error_len, "too many pool blobs"); return HOLO_POOL_UNCERTAIN; }
        for (j = 0; j < bn; j++) {
            int k, found = 0;
            if (bents[j].is_dir || !pm_hex64(bents[j].name)) { pm_err(error, error_len, "unknown_pool_blob:%s", bents[j].name); return HOLO_POOL_UNCERTAIN; }
            for (k = 0; k < ls->nblobs; k++) if (pm_streq(ls->blobs[k].sha, bents[j].name)) { found = 1; break; }
            if (!found) { pm_err(error, error_len, "unknown_pool_blob:%s", bents[j].name); return HOLO_POOL_UNCERTAIN; }
        }
        if (bn > 0 && !ls->index_exists) { pm_err(error, error_len, "blob-index.json is missing while pool has blobs"); return HOLO_POOL_CORRUPT; }
    }
    qsort(ls->members, (size_t)ls->nmembers, sizeof(PmMember), pm_cmp_member);
    return 0;
}

static int pm_save_members(const char *pool, const PmLoad *ls, char *error, size_t error_len)
{
    char p[PM_MAX_PATH];
    PmBuf b;
    int i, rc;
    pb_init(&b);
    pb_adds(&b, "{\"format\":\"holo.pool.members.v1\",\"members\":[");
    for (i = 0; i < ls->nmembers; i++) {
        if (i) pb_adds(&b, ",");
        pb_adds(&b, "{\"repo_id\":");
        pb_jstr(&b, ls->members[i].repo_id);
        pb_adds(&b, ",\"path\":");
        pb_jstr(&b, ls->members[i].path);
        pb_adds(&b, "}");
    }
    pb_adds(&b, "]}\n");
    pm_join(p, sizeof(p), pool, "members.json");
    rc = pm_write_atomic(pool, p, b.p, b.len);
    pb_free(&b);
    if (rc != 0) { pm_err(error, error_len, "cannot write members.json"); return HOLO_POOL_INVALID; }
    return 0;
}

static int pm_save_index(const char *pool, const PmLoad *ls, char *error, size_t error_len)
{
    char p[PM_MAX_PATH];
    PmBuf b;
    int i, rc;
    pb_init(&b);
    pb_adds(&b, "{\"format\":\"holo.pool.blobs.v1\",\"blobs\":[");
    for (i = 0; i < ls->nblobs; i++) {
        if (i) pb_adds(&b, ",");
        pb_printf(&b, "{\"sha256\":\"%s\",\"size\":%lld", ls->blobs[i].sha, ls->blobs[i].size);
        if (ls->blobs[i].added_at[0]) { pb_adds(&b, ",\"added_at\":"); pb_jstr(&b, ls->blobs[i].added_at); }
        pb_adds(&b, "}");
    }
    pb_adds(&b, "]}\n");
    pm_join(p, sizeof(p), pool, "blob-index.json");
    rc = pm_write_atomic(pool, p, b.p, b.len);
    pb_free(&b);
    if (rc != 0) { pm_err(error, error_len, "cannot write blob-index.json"); return HOLO_POOL_INVALID; }
    return 0;
}

static int pm_save_pending(const char *pool, const char *const *shas, int n, char *error, size_t error_len)
{
    char p[PM_MAX_PATH];
    PmBuf b;
    int i, rc;
    pb_init(&b);
    pb_adds(&b, "{\"format\":\"holo.pool.reclaim.v1\",\"candidates\":[");
    for (i = 0; i < n; i++) {
        if (i) pb_adds(&b, ",");
        pb_adds(&b, "\"");
        pb_adds(&b, shas[i]);
        pb_adds(&b, "\"");
    }
    pb_adds(&b, "]}\n");
    pm_join(p, sizeof(p), pool, "reclaim.pending");
    rc = pm_write_atomic(pool, p, b.p, b.len);
    pb_free(&b);
    if (rc != 0) { pm_err(error, error_len, "cannot write reclaim.pending"); return HOLO_POOL_INVALID; }
    return 0;
}

/* ------------------------------------------------------------------ */
/* init / status                                                       */
/* ------------------------------------------------------------------ */

int holo_pool_init(const char *pool, char **out_json, char *error, size_t error_len)
{
    char p[PM_MAX_PATH], sub[PM_MAX_PATH];
    int i, rc;
    PmLoad ls;
    PmBuf b;
    if (!pool || !pool[0]) { pm_err(error, error_len, "pool path required"); return HOLO_POOL_INVALID; }
    if (pm_exists(pool)) { pm_err(error, error_len, "pool already exists: %s", pool); return HOLO_POOL_CONFLICT; }
    if (pm_mkdir_p(pool) != 0) { pm_err(error, error_len, "cannot create pool directory"); return HOLO_POOL_INVALID; }
    pm_join(p, sizeof(p), pool, "FORMAT");
    if (pm_write_atomic(pool, p, "HOLOPOOL1\n", 10) != 0) { pm_err(error, error_len, "cannot write pool FORMAT"); return HOLO_POOL_INVALID; }
    for (i = 0; i < 2; i++) {
        pm_join(sub, sizeof(sub), pool, i == 0 ? "blobs" : "tmp");
        if (pm_mkdir_p(sub) != 0) { pm_err(error, error_len, "cannot create %s", sub); return HOLO_POOL_INVALID; }
    }
    memset(&ls, 0, sizeof(ls));
    rc = pm_save_members(pool, &ls, error, error_len);
    if (rc != 0) return rc;
    rc = pm_save_index(pool, &ls, error, error_len);
    if (rc != 0) return rc;
    pb_init(&b);
    pb_adds(&b, "{\"ok\":true,\"pool\":");
    pb_jstr(&b, pool);
    pb_adds(&b, ",\"format\":\"holo.pool.v1\"}\n");
    if (out_json) *out_json = pb_detach(&b); else pb_free(&b);
    return 0;
}

static int pm_csv_add(char list[][65], int *n, int cap, const char *csv)
{
    const char *p = csv;
    while (p && *p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == 64 && *n < cap) {
            memcpy(list[*n], p, 64);
            list[*n][64] = '\0';
            if (pm_hex64(list[*n])) (*n)++;
        }
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

static int pm_in_list(char list[][65], int n, const char *sha)
{
    int i;
    for (i = 0; i < n; i++) if (pm_streq(list[i], sha)) return 1;
    return 0;
}

int holo_pool_status_json(const char *pool, char **out_json, char *error, size_t error_len)
{
    PmLoad ls;
    int rc, i, j;
    char closure[PM_MAX_CLOSURE][65];
    int nclosure = 0;
    PmBuf b;
    if (!pool) { pm_err(error, error_len, "pool required"); return HOLO_POOL_INVALID; }
    rc = pm_load(pool, &ls, error, error_len);
    if (rc != 0) return rc;
    {
        char (*mc)[PM_MAX_CLOSURE][65] = (char (*)[PM_MAX_CLOSURE][65])calloc(PM_MAX_MEMBERS, sizeof(*mc));
        int *mrefs = (int *)calloc(PM_MAX_MEMBERS, sizeof(int));
        int *monline = (int *)calloc(PM_MAX_MEMBERS, sizeof(int));
        int *mreaders = (int *)calloc(PM_MAX_MEMBERS, sizeof(int));
        char (*merr)[160] = (char (*)[160])calloc(PM_MAX_MEMBERS, sizeof(*merr));
        if (!mc || !mrefs || !monline || !mreaders || !merr) { free(mc); free(mrefs); free(monline); free(mreaders); free(merr); pm_err(error, error_len, "out of memory"); return HOLO_POOL_INVALID; }
        for (i = 0; i < ls.nmembers; i++) {
            char *csv = NULL;
            int readers = 0;
            char e2[256];
            int src;
            if (!pm_isdir(ls.members[i].path)) { monline[i] = 0; snprintf(merr[i], 160, "member offline"); continue; }
            src = holo_history_pool_scan(ls.members[i].path, pool, 0, &csv, &readers, e2, sizeof(e2));
            if (src != 0) { monline[i] = 0; snprintf(merr[i], 160, "%s", e2[0] ? e2 : "scan failed"); if (csv) holo_history_free(csv); continue; }
            monline[i] = 1;
            mreaders[i] = readers;
            if (csv) {
                int before = nclosure;
                (void)before;
                pm_csv_add(mc[i], &mrefs[i], PM_MAX_CLOSURE, csv);
                for (j = 0; j < mrefs[i]; j++) {
                    if (!pm_in_list(closure, nclosure, mc[i][j]) && nclosure < PM_MAX_CLOSURE) snprintf(closure[nclosure++], 65, "%s", mc[i][j]);
                }
                holo_history_free(csv);
            }
        }
        pb_init(&b);
        pb_adds(&b, "{\"format\":\"holo.pool.status.v1\",\"pool\":");
        pb_jstr(&b, pool);
        pb_adds(&b, ",\"members\":[");
        for (i = 0; i < ls.nmembers; i++) {
            if (i) pb_adds(&b, ",");
            pb_adds(&b, "{\"repo_id\":");
            pb_jstr(&b, ls.members[i].repo_id);
            pb_adds(&b, ",\"path\":");
            pb_jstr(&b, ls.members[i].path);
            pb_printf(&b, ",\"online\":%s,\"refs\":%d,\"readers\":%d", monline[i] ? "true" : "false", mrefs[i], mreaders[i]);
            if (merr[i][0]) { pb_adds(&b, ",\"error\":"); pb_jstr(&b, merr[i]); }
            pb_adds(&b, "}");
        }
        pb_adds(&b, "],\"blobs\":[");
        for (i = 0; i < ls.nblobs; i++) {
            int refs = 0;
            if (i) pb_adds(&b, ",");
            for (j = 0; j < ls.nmembers; j++) {
                int k;
                for (k = 0; k < mrefs[j]; k++) if (pm_streq(mc[j][k], ls.blobs[i].sha)) { refs++; break; }
            }
            pb_printf(&b, "{\"sha256\":\"%s\",\"size\":%lld,\"referenced\":%s,\"refs\":%d}", ls.blobs[i].sha, ls.blobs[i].size, refs > 0 ? "true" : "false", refs);
        }
        pb_adds(&b, "],\"closure_count\":");
        pb_printf(&b, "%d", nclosure);
        pb_adds(&b, ",\"pending\":");
        pb_printf(&b, "%s", ls.pending_exists ? "true" : "false");
        pb_printf(&b, ",\"deep_verified\":0}\n");
        if (out_json) *out_json = pb_detach(&b); else pb_free(&b);
        free(mc); free(mrefs); free(monline); free(mreaders); free(merr);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* register / read blob (history.c helpers, caller holds pool lock)    */
/* ------------------------------------------------------------------ */

int holo_pool_register_blob(const char *pool, const char *repo_id, const char *repo_path, const char *sha, const unsigned char *data, size_t len, char *error, size_t error_len)
{
    PmLoad ls;
    int rc, i, found = -1;
    char bpath[PM_MAX_PATH], now[64];
    if (!pool || !repo_id || !repo_path || !sha || !pm_hex64(sha)) { pm_err(error, error_len, "invalid arguments to pool registration"); return HOLO_POOL_INVALID; }
    rc = pm_load(pool, &ls, error, error_len);
    if (rc != 0) return rc;
    for (i = 0; i < ls.nmembers; i++) {
        if (pm_streq(ls.members[i].repo_id, repo_id)) { found = i; break; }
    }
    if (found >= 0) {
        if (!pm_path_eq(ls.members[found].path, repo_path)) { pm_err(error, error_len, "repo_id %s already registered at a different path", repo_id); return HOLO_POOL_CONFLICT; }
    } else {
        if (ls.nmembers >= PM_MAX_MEMBERS) { pm_err(error, error_len, "too many pool members"); return HOLO_POOL_INVALID; }
        snprintf(ls.members[ls.nmembers].repo_id, sizeof(ls.members[ls.nmembers].repo_id), "%s", repo_id);
        snprintf(ls.members[ls.nmembers].path, sizeof(ls.members[ls.nmembers].path), "%s", repo_path);
        ls.nmembers++;
        qsort(ls.members, (size_t)ls.nmembers, sizeof(PmMember), pm_cmp_member);
        rc = pm_save_members(pool, &ls, error, error_len);
        if (rc != 0) return rc;
    }
    pm_join(bpath, sizeof(bpath), pool, "blobs");
    {
        char full[PM_MAX_PATH];
        int ps;
        pm_join(full, sizeof(full), bpath, sha);
        ps = holo_path_state(full);
        if (ps == 1) {
            char got[65];
            long long sz = 0;
            if (pm_file_sha(full, got, &sz) != 0 || !pm_streq(got, sha) || sz != (long long)len) {
                pm_err(error, error_len, "existing pool blob %s is corrupt", sha);
                return HOLO_POOL_CORRUPT;
            }
        } else if (ps == 0) {
            if (pm_write_atomic(pool, full, data, len) != 0) { pm_err(error, error_len, "cannot write pool blob %s", sha); return HOLO_POOL_INVALID; }
        } else {
            pm_err(error, error_len, "pool blob %s cannot be inspected", sha);
            return HOLO_POOL_UNCERTAIN;
        }
    }
    /* index entry */
    {
        int idx = -1;
        for (i = 0; i < ls.nblobs; i++) if (pm_streq(ls.blobs[i].sha, sha)) { idx = i; break; }
        if (idx >= 0) {
            if (ls.blobs[idx].size != (long long)len) { pm_err(error, error_len, "pool index size mismatch for %s", sha); return HOLO_POOL_CORRUPT; }
        } else {
            if (ls.nblobs >= PM_MAX_BLOBS) { pm_err(error, error_len, "too many pool blobs"); return HOLO_POOL_INVALID; }
            snprintf(ls.blobs[ls.nblobs].sha, sizeof(ls.blobs[ls.nblobs].sha), "%s", sha);
            ls.blobs[ls.nblobs].size = (long long)len;
            pm_now(now, sizeof(now));
            snprintf(ls.blobs[ls.nblobs].added_at, sizeof(ls.blobs[ls.nblobs].added_at), "%s", now);
            ls.nblobs++;
            rc = pm_save_index(pool, &ls, error, error_len);
            if (rc != 0) return rc;
        }
    }
    return 0;
}

int holo_pool_read_blob(const char *pool, const char *sha, unsigned char **out, size_t *len, char *error, size_t error_len)
{
    char p[PM_MAX_PATH], full[PM_MAX_PATH], got[65];
    long long sz = 0;
    int ps;
    if (out) *out = NULL;
    if (len) *len = 0;
    if (!pool || !sha || !pm_hex64(sha)) { pm_err(error, error_len, "invalid pool read arguments"); return HOLO_POOL_INVALID; }
    pm_join(p, sizeof(p), pool, "FORMAT");
    if (pm_exists(p) != 1) { pm_err(error, error_len, "shared pool is offline or not initialised: %s", pool); return HOLO_POOL_OFFLINE; }
    pm_join(full, sizeof(full), pool, "blobs");
    pm_join(full, sizeof(full), full, sha);
    ps = holo_path_state(full);
    if (ps == 0) { pm_err(error, error_len, "shared pool blob %s is missing (offline)", sha); return HOLO_POOL_OFFLINE; }
    if (ps != 1) { pm_err(error, error_len, "shared pool blob %s cannot be inspected", sha); return HOLO_POOL_CORRUPT; }
    if (pm_read_file(full, (char **)out, len) != 0) { pm_err(error, error_len, "cannot read shared pool blob %s", sha); return HOLO_POOL_CORRUPT; }
    if (pm_file_sha(full, got, &sz) != 0 || !pm_streq(got, sha)) {
        if (out && *out) { free(*out); *out = NULL; }
        if (len) *len = 0;
        pm_err(error, error_len, "shared pool blob %s digest mismatch (corrupt)", sha);
        return HOLO_POOL_CORRUPT;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* reclaim                                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    PmLoad ls;
    int member_online[PM_MAX_MEMBERS];
    int member_refs[PM_MAX_MEMBERS];
    int member_readers[PM_MAX_MEMBERS];
    char member_err[PM_MAX_MEMBERS][160];
    char closure[PM_MAX_CLOSURE][65];
    int nclosure;
    char reasons[PM_MAX_REASONS][256];
    int nreasons;
    char blocked[32][256];
    int nblocked;
    int offline;
    int pending_in_closure[PM_MAX_BLOBS];
    int pending_already_deleted[PM_MAX_BLOBS];
    int candidate[PM_MAX_BLOBS];
    int present[PM_MAX_BLOBS];
    int index_remove[PM_MAX_BLOBS];
} PmEval;

static void pe_reason(PmEval *ev, const char *fmt, ...)
{
    va_list ap;
    int idx;
    if (ev->nreasons >= PM_MAX_REASONS) return;
    idx = ev->nreasons++;
    va_start(ap, fmt);
    vsnprintf(ev->reasons[idx], sizeof(ev->reasons[idx]), fmt, ap);
    va_end(ap);
    if (strncmp(ev->reasons[idx], "offline", 7) == 0 || strncmp(ev->reasons[idx], "missing_pool", 12) == 0) ev->offline = 1;
}

static void pe_block(PmEval *ev, const char *fmt, ...)
{
    va_list ap;
    int idx;
    if (ev->nblocked >= 32) return;
    idx = ev->nblocked++;
    va_start(ap, fmt);
    vsnprintf(ev->blocked[idx], sizeof(ev->blocked[idx]), fmt, ap);
    va_end(ap);
}

static int pe_reason_code(const PmEval *ev)
{
    int i;
    if (ev->offline) return HOLO_POOL_OFFLINE;
    for (i = 0; i < ev->nreasons; i++) {
        if (strncmp(ev->reasons[i], "offline", 7) == 0 || strncmp(ev->reasons[i], "corrupt", 7) == 0 ||
            strncmp(ev->reasons[i], "missing", 7) == 0 || strncmp(ev->reasons[i], "unknown", 7) == 0 ||
            strncmp(ev->reasons[i], "members", 7) == 0 || strncmp(ev->reasons[i], "blob_index", 10) == 0 ||
            strncmp(ev->reasons[i], "duplicate", 9) == 0 || strncmp(ev->reasons[i], "pending", 7) == 0)
            return HOLO_POOL_CORRUPT;
    }
    return HOLO_POOL_UNCERTAIN;
}

static int pe_closure_has(const PmEval *ev, const char *sha)
{
    int i;
    for (i = 0; i < ev->nclosure; i++) if (pm_streq(ev->closure[i], sha)) return 1;
    return 0;
}

static int pe_index_of(const PmEval *ev, const char *sha)
{
    int i;
    for (i = 0; i < ev->ls.nblobs; i++) if (pm_streq(ev->ls.blobs[i].sha, sha)) return i;
    return -1;
}

static int pe_pending_has(const PmEval *ev, const char *sha)
{
    int i;
    for (i = 0; i < ev->ls.npending; i++) if (pm_streq(ev->ls.pending[i], sha)) return 1;
    return 0;
}

/* F-QC2: every closure SHA must be a valid digest present in blob-index, and
 * the closure may never be silently truncated.  Any violation is a recorded
 * uncertainty => zero physical deletion. */
static int pe_closure_add(PmEval *ev, const char *sha)
{
    if (!pm_hex64(sha)) { pe_reason(ev, "closure_invalid_sha:%s", sha ? sha : ""); return -1; }
    if (pe_index_of(ev, sha) < 0) { pe_reason(ev, "closure_unknown_blob:%s", sha); return -1; }
    if (pe_closure_has(ev, sha)) return 0;
    if (ev->nclosure >= PM_MAX_CLOSURE) { pe_reason(ev, "closure_overflow:%s", sha); return -1; }
    snprintf(ev->closure[ev->nclosure++], 65, "%s", sha);
    return 0;
}

/* Evaluates the pool. confirm != 0 implies all locks are held and deep hashing
 * is done. Never writes. */
static int peval(const char *pool, int confirm, PmEval *ev, char *error, size_t error_len)
{
    int rc, i, j;
    char errbuf[256];
    memset(ev, 0, sizeof(*ev));
    errbuf[0] = '\0';
    rc = pm_load(pool, &ev->ls, errbuf, sizeof(errbuf));
    if (rc != 0) {
        if (rc == HOLO_POOL_NOT_FOUND) { pm_err(error, error_len, "%s", errbuf[0] ? errbuf : "pool not found"); return rc; }
        pe_reason(ev, "%s", errbuf[0] ? errbuf : "pool_load_failed");
        return 0;
    }
    /* members */
    if (ev->ls.nmembers == 0 && (ev->ls.nblobs > 0 || ev->ls.pending_exists)) pe_reason(ev, "members: pool has blobs/pending but no member repositories");
    for (i = 0; i < ev->ls.nmembers; i++) {
        const char *mpath = ev->ls.members[i].path;
        char rdir[PM_MAX_PATH], csv[1] = "";
        char *closure = NULL;
        int readers = 0, src;
        (void)csv;
        if (!pm_isdir(mpath)) { pe_reason(ev, "offline_member:%s", ev->ls.members[i].repo_id); snprintf(ev->member_err[i], 160, "member directory is offline"); continue; }
        pm_join(rdir, sizeof(rdir), mpath, ".holorepo");
        if (!pm_isdir(rdir)) { pe_reason(ev, "offline_member:%s(.holorepo missing)", ev->ls.members[i].repo_id); snprintf(ev->member_err[i], 160, ".holorepo is missing"); continue; }
        {
            char readersdir[PM_MAX_PATH];
            PmEnt rents[128];
            int rn, rtot;
            pm_join(readersdir, sizeof(readersdir), rdir, "readers");
            rn = pm_list_dir(readersdir, rents, 128, &rtot);
            if (rn < 0) { pe_reason(ev, "unknown_readers:%s", ev->ls.members[i].repo_id); }
            else if (rtot > 0) {
                ev->member_readers[i] = rtot;
                pe_block(ev, "active_reader:%s(%d)", ev->ls.members[i].repo_id, rtot);
            }
        }
        src = holo_history_pool_scan(mpath, pool, confirm, &closure, &readers, errbuf, sizeof(errbuf));
        if (src != 0) {
            snprintf(ev->member_err[i], 160, "%s", errbuf[0] ? errbuf : "scan failed");
            if (src == HOLO_HIST_OFFLINE) pe_reason(ev, "offline_member_content:%s:%s", ev->ls.members[i].repo_id, ev->member_err[i]);
            else if (src == HOLO_HIST_CORRUPT) pe_reason(ev, "corrupt_member:%s:%s", ev->ls.members[i].repo_id, ev->member_err[i]);
            else pe_reason(ev, "uncertain_member:%s:%s", ev->ls.members[i].repo_id, ev->member_err[i]);
            if (closure) holo_history_free(closure);
            continue;
        }
        ev->member_online[i] = 1;
        if (readers > 0 && ev->member_readers[i] == 0) { ev->member_readers[i] = readers; pe_block(ev, "active_reader:%s(%d)", ev->ls.members[i].repo_id, readers); }
        if (closure) {
            const char *p = closure;
            while (*p) {
                const char *comma = strchr(p, ',');
                size_t len = comma ? (size_t)(comma - p) : strlen(p);
                if (len == 64) {
                    char sha[65];
                    memcpy(sha, p, 64); sha[64] = '\0';
                    if (pm_hex64(sha)) {
                        ev->member_refs[i]++;
                        (void)pe_closure_add(ev, sha);
                    }
                }
                if (!comma) break;
                p = comma + 1;
            }
            holo_history_free(closure);
        }
    }
    /* pending comprehension */
    for (i = 0; i < ev->ls.npending; i++) {
        const char *sha = ev->ls.pending[i];
        int idx = pe_index_of(ev, sha);
        if (pe_closure_has(ev, sha)) { ev->pending_in_closure[i] = 1; continue; }
        if (idx < 0) {
            char full[PM_MAX_PATH];
            pm_join(full, sizeof(full), pool, "blobs");
            pm_join(full, sizeof(full), full, sha);
            if (pm_exists(full) == 1) pe_reason(ev, "unknown_pool_blob:%s(pending)", sha);
            else ev->pending_already_deleted[i] = 1;
        }
    }
    /* blob/index consistency */
    {
        char bdir[PM_MAX_PATH];
        pm_join(bdir, sizeof(bdir), pool, "blobs");
        for (i = 0; i < ev->ls.nblobs; i++) {
            char full[PM_MAX_PATH];
            int ps, in_pending = pe_pending_has(ev, ev->ls.blobs[i].sha);
            pm_join(full, sizeof(full), bdir, ev->ls.blobs[i].sha);
            ps = holo_path_state(full);
            ev->present[i] = ps == 1 ? 1 : 0;
            if (ps < 0) { pe_reason(ev, "corrupt_pool_blob:%s(unreadable)", ev->ls.blobs[i].sha); continue; }
            if (ps == 0) {
                if (in_pending) { ev->index_remove[i] = 1; /* already deleted before a crash */ }
                else { pe_reason(ev, "missing_pool_blob:%s", ev->ls.blobs[i].sha); }
                continue;
            }
            if (confirm) {
                char got[65];
                long long sz = 0;
                if (pm_file_sha(full, got, &sz) != 0 || !pm_streq(got, ev->ls.blobs[i].sha) || sz != ev->ls.blobs[i].size) {
                    pe_reason(ev, "corrupt_pool_blob:%s", ev->ls.blobs[i].sha);
                }
            }
        }
    }
    /* candidates */
    for (i = 0; i < ev->ls.nblobs; i++) {
        if (ev->index_remove[i]) continue;
        if (pe_closure_has(ev, ev->ls.blobs[i].sha)) continue;
        if (ev->present[i] == 0) continue;
        ev->candidate[i] = 1;
    }
    return 0;
}

static char *pe_report(const char *pool, const PmEval *ev, int confirm, int deep_verified, const int *deleted, int ndeleted, long long bytes_freed, char **out_json)
{
    PmBuf b;
    int i;
    pb_init(&b);
    pb_adds(&b, "{\"format\":\"holo.pool.reclaim.v1\",\"pool\":");
    pb_jstr(&b, pool);
    pb_adds(&b, ",\"preview\":");
    pb_adds(&b, confirm ? "false" : "true");
    pb_adds(&b, ",\"authoritative\":");
    pb_adds(&b, confirm ? "true" : "false");
    pb_printf(&b, ",\"deep_verified\":%d", deep_verified);
    pb_adds(&b, ",\"members\":[");
    for (i = 0; i < ev->ls.nmembers; i++) {
        if (i) pb_adds(&b, ",");
        pb_adds(&b, "{\"repo_id\":");
        pb_jstr(&b, ev->ls.members[i].repo_id);
        pb_adds(&b, ",\"path\":");
        pb_jstr(&b, ev->ls.members[i].path);
        pb_printf(&b, ",\"online\":%s,\"refs\":%d,\"readers\":%d", ev->member_online[i] ? "true" : "false", ev->member_refs[i], ev->member_readers[i]);
        if (ev->member_err[i][0]) { pb_adds(&b, ",\"error\":"); pb_jstr(&b, ev->member_err[i]); }
        pb_adds(&b, "}");
    }
    pb_adds(&b, "],\"closure_shas\":[");
    for (i = 0; i < ev->nclosure; i++) { if (i) pb_adds(&b, ","); pb_adds(&b, "\""); pb_adds(&b, ev->closure[i]); pb_adds(&b, "\""); }
    pb_printf(&b, "],\"closure_count\":%d,\"candidates\":[", ev->nclosure);
    {
        int first = 1;
        if (ev->nreasons == 0) {
            for (i = 0; i < ev->ls.nblobs; i++) {
                if (!ev->candidate[i]) continue;
                if (!first) pb_adds(&b, ",");
                first = 0;
                pb_printf(&b, "{\"sha256\":\"%s\",\"size\":%lld,\"reason\":\"unreferenced_by_closure\"}", ev->ls.blobs[i].sha, ev->ls.blobs[i].size);
            }
        }
    }
    pb_adds(&b, "],\"kept\":[");
    {
        int first = 1;
        for (i = 0; i < ev->ls.nblobs; i++) {
            int is_deleted = 0, k;
            for (k = 0; k < ndeleted; k++) if (deleted[k] == i) { is_deleted = 1; break; }
            if (ev->index_remove[i] || is_deleted) continue;
            if (ev->nreasons != 0 && !confirm) { if (!pe_closure_has(ev, ev->ls.blobs[i].sha)) continue; }
            if (!first) pb_adds(&b, ",");
            first = 0;
            pb_printf(&b, "{\"sha256\":\"%s\",\"size\":%lld,\"referenced\":%s}", ev->ls.blobs[i].sha, ev->ls.blobs[i].size, pe_closure_has(ev, ev->ls.blobs[i].sha) ? "true" : "false");
        }
    }
    pb_adds(&b, "],\"deleted\":[");
    for (i = 0; i < ndeleted; i++) {
        if (i) pb_adds(&b, ",");
        pb_printf(&b, "{\"sha256\":\"%s\",\"size\":%lld}", ev->ls.blobs[deleted[i]].sha, ev->ls.blobs[deleted[i]].size);
    }
    pb_printf(&b, "],\"bytes_freed\":%lld,\"pending_before\":%s,\"blocked\":[", bytes_freed, ev->ls.pending_exists ? "true" : "false");
    for (i = 0; i < ev->nblocked; i++) { if (i) pb_adds(&b, ","); pb_jstr(&b, ev->blocked[i]); }
    pb_adds(&b, "],\"uncertain\":[");
    for (i = 0; i < ev->nreasons; i++) { if (i) pb_adds(&b, ","); pb_jstr(&b, ev->reasons[i]); }
    pb_adds(&b, "]}\n");
    if (out_json) { *out_json = pb_detach(&b); return *out_json; }
    pb_free(&b);
    return NULL;
}

static int pe_clean_tmp(const char *pool)
{
    char tdir[PM_MAX_PATH];
    PmEnt ents[128];
    int n, total, i;
    pm_join(tdir, sizeof(tdir), pool, "tmp");
    n = pm_list_dir(tdir, ents, 128, &total);
    for (i = 0; i < n; i++) {
        char full[PM_MAX_PATH];
        pm_join(full, sizeof(full), tdir, ents[i].name);
        holo_remove_tree_all(full);
    }
    return 0;
}

int holo_pool_reclaim(const char *pool, int confirm, int pause_ms, char **out_json, char *error, size_t error_len)
{
    PmEval ev;
    int rc;
    if (!pool) { pm_err(error, error_len, "pool required"); return HOLO_POOL_INVALID; }
    if (!confirm) {
        rc = peval(pool, 0, &ev, error, error_len);
        if (rc != 0) return rc;
        pe_report(pool, &ev, 0, 0, NULL, 0, 0, out_json);
        return 0;
    }
    rc = holo_pool_lock_acquire(pool, 500, error, error_len);
    if (rc != 0) return rc;
    {
        /* read members first to know which repo locks to take (sorted by path) */
        PmLoad preview;
        char e2[256];
        int i;
        char locked[PM_MAX_MEMBERS][PM_MAX_PATH];
        int nlocked = 0;
        memset(locked, 0, sizeof(locked));
        memset(&preview, 0, sizeof(preview));
        rc = pm_load_members(pool, &preview, e2, sizeof(e2));
        if (rc == HOLO_POOL_NOT_FOUND || rc == HOLO_POOL_CORRUPT || rc == HOLO_POOL_UNCERTAIN) {
            /* cannot determine the member set => zero deletion */
            int prc = rc;
            if (prc == HOLO_POOL_NOT_FOUND) { holo_pool_lock_release(pool); pm_err(error, error_len, "pool is not initialised"); return prc; }
            peval(pool, 1, &ev, error, error_len);
            pe_report(pool, &ev, 0, 0, NULL, 0, 0, out_json);
            holo_pool_lock_release(pool);
            pm_err(error, error_len, "refused: cannot read members.json (%s); zero deletion", e2[0] ? e2 : "invalid");
            return prc;
        }
        qsort(preview.members, (size_t)preview.nmembers, sizeof(PmMember), pm_cmp_member);
        for (i = 0; i < preview.nmembers; i++) {
            char lpath[PM_MAX_PATH], ldir[PM_MAX_PATH];
            pm_join(ldir, sizeof(ldir), preview.members[i].path, ".holorepo");
            if (!pm_isdir(ldir)) continue; /* offline member is reported by peval; no lock file to take */
            pm_join(lpath, sizeof(lpath), ldir, "LOCK");
            if (pm_lock_try(lpath) != 0) {
                int k;
                for (k = 0; k < nlocked; k++) holo_remove(locked[k]);
                holo_pool_lock_release(pool);
                pm_err(error, error_len, "refused: member %s is locked by another writer; zero deletion", preview.members[i].repo_id);
                return HOLO_POOL_LOCKED;
            }
            snprintf(locked[nlocked], PM_MAX_PATH, "%s", lpath);
            nlocked++;
        }
        if (pause_ms > 0) PSLEEP(pause_ms);
        rc = peval(pool, 1, &ev, error, error_len);
        if (rc != 0) {
            int k;
            for (k = 0; k < nlocked; k++) holo_remove(locked[k]);
            holo_pool_lock_release(pool);
            return rc;
        }
        if (ev.nreasons > 0 || ev.nblocked > 0) {
            int k, code;
            pe_report(pool, &ev, 0, 0, NULL, 0, 0, out_json);
            code = ev.nreasons > 0 ? pe_reason_code(&ev) : HOLO_POOL_UNCERTAIN;
            if (ev.nreasons > 0) pm_err(error, error_len, "refused: %s (zero physical deletion)", ev.reasons[0]);
            else pm_err(error, error_len, "refused: %s (zero physical deletion)", ev.blocked[0]);
            for (k = 0; k < nlocked; k++) holo_remove(locked[k]);
            holo_pool_lock_release(pool);
            return code;
        }
        {
            /* confirm execution: pending -> delete -> index -> pending removed */
            char pending_list[PM_MAX_BLOBS][65];
            int npending_new = 0;
            int deleted[PM_MAX_BLOBS];
            int ndeleted = 0;
            long long bytes = 0;
            const char *plist[PM_MAX_BLOBS];
            int i2;
            for (i2 = 0; i2 < ev.ls.nblobs; i2++) {
                if (ev.candidate[i2]) { snprintf(pending_list[npending_new], 65, "%s", ev.ls.blobs[i2].sha); plist[npending_new] = pending_list[npending_new]; npending_new++; }
            }
            if (npending_new > 0) {
                rc = pm_save_pending(pool, plist, npending_new, error, error_len);
                if (rc != 0) goto confirm_fail;
            }
            for (i2 = 0; i2 < ev.ls.nblobs; i2++) {
                char bdir[PM_MAX_PATH], full[PM_MAX_PATH];
                if (!ev.candidate[i2]) continue;
                pm_join(bdir, sizeof(bdir), pool, "blobs");
                pm_join(full, sizeof(full), bdir, ev.ls.blobs[i2].sha);
                if (pm_exists(full) == 1) {
                    if (holo_remove(full) != 0) { pm_err(error, error_len, "cannot remove pool blob %s", ev.ls.blobs[i2].sha); rc = HOLO_POOL_INVALID; goto confirm_fail; }
                    deleted[ndeleted++] = i2;
                    bytes += ev.ls.blobs[i2].size;
                }
            }
            /* write the new index (drop deleted candidates and already-deleted pending entries) */
            {
                PmLoad keep;
                int k;
                memset(&keep, 0, sizeof(keep));
                keep.nmembers = ev.ls.nmembers;
                memcpy(keep.members, ev.ls.members, sizeof(keep.members));
                for (k = 0; k < ev.ls.nblobs; k++) {
                    int isdel = 0, d;
                    for (d = 0; d < ndeleted; d++) if (deleted[d] == k) { isdel = 1; break; }
                    if (isdel || ev.index_remove[k]) continue;
                    keep.blobs[keep.nblobs++] = ev.ls.blobs[k];
                }
                rc = pm_save_index(pool, &keep, error, error_len);
                if (rc != 0) goto confirm_fail;
            }
            {
                char pp[PM_MAX_PATH];
                pm_join(pp, sizeof(pp), pool, "reclaim.pending");
                if (pm_exists(pp) == 1) holo_remove(pp);
            }
            pe_clean_tmp(pool);
            pe_report(pool, &ev, 1, 1, deleted, ndeleted, bytes, out_json);
            {
                int k;
                for (k = 0; k < nlocked; k++) holo_remove(locked[k]);
            }
            holo_pool_lock_release(pool);
            return 0;
        }
    confirm_fail:
        {
            int k;
            for (k = 0; k < nlocked; k++) holo_remove(locked[k]);
        }
        holo_pool_lock_release(pool);
        return rc;
    }
}

/* ------------------------------------------------------------------ */
/* CLI dispatcher: holotheca pool ...                                  */
/* ------------------------------------------------------------------ */

static const char *POOL_USAGE =
    "holotheca pool <subcommand> ...\n"
    "  init <pool>\n"
    "  status <pool>\n"
    "  reclaim <pool> [--confirm] [--pause-ms N]\n"
    "  help\n"
    "preview (no --confirm) is read-only and not a deletion authorization.\n"
    "Exit codes: 0 ok; 2 usage; otherwise 10 + code (22 not found, 24 offline,\n"
    "  25 corrupt, 26 uncertain, 28 locked, 32 conflict).\n";

static int pool_emit(char *json, int rc, char *error)
{
    if (json) {
        fputs(json, stdout);
        fflush(stdout);
        holo_pool_free(json);
    } else if (rc != 0) {
        printf("{\"ok\":false,\"code\":%d,\"error\":\"%s\"}\n", rc, error ? error : "");
        fflush(stdout);
    }
    return rc == 0 ? 0 : 10 + rc;
}

int holo_pool_main(int argc, char **argv)
{
    const char *sub, *pool = NULL;
    int confirm = 0, pause_ms = 0, i;
    char error[1024];
    char *json = NULL;
    int rc = 0;
    error[0] = '\0';
    if (argc < 3) { fputs(POOL_USAGE, stderr); return 2; }
    sub = argv[2];
    if (pm_streq(sub, "help") || pm_streq(sub, "--help") || pm_streq(sub, "-h")) { fputs(POOL_USAGE, stdout); return 0; }
    for (i = 3; i < argc; i++) {
        if (pm_streq(argv[i], "--confirm")) confirm = 1;
        else if (pm_streq(argv[i], "--json")) { }
        else if (pm_streq(argv[i], "--pause-ms") && i + 1 < argc) { pause_ms = atoi(argv[++i]); }
        else if (strncmp(argv[i], "--pause-ms=", 11) == 0) { pause_ms = atoi(argv[i] + 11); }
        else if (argv[i][0] == '-') { fputs(POOL_USAGE, stderr); return 2; }
        else if (!pool) pool = argv[i];
        else { fputs(POOL_USAGE, stderr); return 2; }
    }
    if (!pool) { fputs(POOL_USAGE, stderr); return 2; }
    if (pm_streq(sub, "init")) rc = holo_pool_init(pool, &json, error, sizeof(error));
    else if (pm_streq(sub, "status")) rc = holo_pool_status_json(pool, &json, error, sizeof(error));
    else if (pm_streq(sub, "reclaim")) rc = holo_pool_reclaim(pool, confirm, pause_ms, &json, error, sizeof(error));
    else { fputs(POOL_USAGE, stderr); return 2; }
    return pool_emit(json, rc, error);
}
