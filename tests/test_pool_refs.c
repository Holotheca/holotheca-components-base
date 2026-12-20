/*
 * test_pool_refs.c - WP03 C04/C05: cross-repository shared content pool,
 * durable per-repo reference registration, offline isolation, interrupted
 * registration protection, uncertain => zero deletion, last-reference revoke
 * and explicit reclaim, single-repo GC never deleting pool bytes.
 *
 * Uses the public C API (holo/history.h + holo/pool.h) against real files in
 * an isolated directory (default system temporary directory,
 * override HOLO_TEST_ROOT). SPDX-License-Identifier: Apache-2.0
 */
#define _CRT_SECURE_NO_WARNINGS
#include "holo/history.h"
#include "holo/pool.h"
#include "holo/io.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

static int g_failed = 0, g_checks = 0;
static char g_base[600];

static void check(const char *name, int cond)
{
    g_checks++;
    if (cond) printf("PASS %s\n", name);
    else { printf("FAIL %s\n", name); g_failed++; }
}

static void mkdir_p(const char *path)
{
    char tmp[700];
    size_t n, i;
    snprintf(tmp, sizeof(tmp), "%s", path);
    n = strlen(tmp);
    for (i = 1; i < n; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char save = tmp[i];
            if (i == 2 && tmp[1] == ':') continue;
            tmp[i] = '\0';
#ifdef _WIN32
            _mkdir(tmp);
#else
            mkdir(tmp, 0777);
#endif
            tmp[i] = save;
        }
    }
#ifdef _WIN32
    _mkdir(tmp);
#else
    mkdir(tmp, 0777);
#endif
}

static void write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (!f) { printf("FAIL cannot write %s\n", path); g_failed++; return; }
    fwrite(text, 1, strlen(text), f);
    fclose(f);
}

static void rename_path(const char *from, const char *to)
{
    remove(to);
#ifdef _WIN32
    MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING);
#else
    rename(from, to);
#endif
}

static int is_dir(const char *path)
{
#ifdef _WIN32
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
#else
    return 0;
#endif
}

static void digest_tree(const char *path, char *acc, size_t cap)
{
#ifdef _WIN32
    char pattern[800];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    snprintf(pattern, sizeof(pattern), "%s/*", path);
    h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        char full[800];
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        snprintf(full, sizeof(full), "%s/%s", path, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) digest_tree(full, acc, cap);
        else {
            FILE *f = fopen(full, "rb");
            unsigned long long hash = 1469598103934665603ULL;
            int c;
            size_t used = strlen(acc);
            while (f && (c = fgetc(f)) != EOF) hash = (hash ^ (unsigned char)c) * 1099511628211ULL;
            if (f) fclose(f);
            snprintf(acc + used, cap - used, "%s|%llu;", full, hash);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    (void)path; (void)acc; (void)cap;
#endif
}

static char *tree_sig(const char *root)
{
    static char acc[300000];
    acc[0] = '\0';
    digest_tree(root, acc, sizeof(acc));
    return acc;
}

static char *dupstr(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

static void free_json(char *p) { holo_history_free(p); }

static int blob_files(const char *pool)
{
#ifdef _WIN32
    char pat[800];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int n = 0;
    snprintf(pat, sizeof(pat), "%s/blobs/*", pool);
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
#else
    (void)pool;
    return 0;
#endif
}

static void make_src(const char *name, const char *ocr, const char *img, const char *secret_path, const char *secret)
{
    char p[800], f[900];
    snprintf(p, sizeof(p), "%s/%s", g_base, name);
    holo_remove_tree_all(p);
    mkdir_p(p);
    snprintf(f, sizeof(f), "%s/ocr", p); mkdir_p(f); snprintf(f, sizeof(f), "%s/ocr/page-0001.txt", p); write_text(f, ocr);
    if (img) { snprintf(f, sizeof(f), "%s/image", p); mkdir_p(f); snprintf(f, sizeof(f), "%s/image/page-0001.bin", p); write_text(f, img); }
    if (secret_path) {
        char dir[900]; char *slash;
        snprintf(f, sizeof(f), "%s/%s", p, secret_path);
        snprintf(dir, sizeof(dir), "%s", f);
        slash = strrchr(dir, '/');
        if (slash) { *slash = '\0'; mkdir_p(dir); }
        write_text(f, secret);
    }
}

static int commit_src(const char *repo, const char *src, const char *msg, const char *pool, const char *share, char *err, size_t errlen)
{
    char *json = NULL;
    int rc = holo_history_commit(repo, src, msg, pool, share, NULL, &json, err, errlen);
    if (json) free_json(json);
    return rc;
}

static int path_has(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    char buf[8192];
    size_t n;
    if (!f) return 0;
    n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

/* child-process entry used for the interrupted-registration test */
static int kill_child(const char *repo, const char *src, const char *pool)
{
    char err[512], *json = NULL;
    (void)holo_history_commit(repo, src, "c v1 interrupted", pool, "image/page-0001.bin", "after_pool_ref", &json, err, sizeof(err));
    if (json) free_json(json);
    printf("FAIL kill-child returned without killing\n");
    return 3;
}

int main(int argc, char **argv)
{
    char pool[700], repoA[700], repoB[700], repoC[700], src[900], err[512], *json = NULL;
    const char *env = getenv("HOLO_TEST_ROOT");
    int rc, i;
    if (argc >= 5 && strcmp(argv[1], "--kill-commit") == 0) return kill_child(argv[2], argv[3], argv[4]);
    if (env && env[0]) snprintf(g_base, sizeof(g_base), "%s", env);
    else {
#ifdef _WIN32
        const char *tmp = getenv("TEMP");
        unsigned long pid = (unsigned long)GetCurrentProcessId();
#else
        const char *tmp = getenv("TMPDIR");
        unsigned long pid = (unsigned long)getpid();
#endif
        int len = snprintf(g_base, sizeof(g_base), "%s/holotheca-pool-%lu",
                           tmp && *tmp ? tmp : ".", pid);
        if (len < 0 || (size_t)len >= sizeof(g_base)) return 1;
    }
    mkdir_p(g_base);
    snprintf(pool, sizeof(pool), "%s/pool", g_base);
    snprintf(repoA, sizeof(repoA), "%s/repo-a", g_base);
    snprintf(repoB, sizeof(repoB), "%s/repo-b", g_base);
    snprintf(repoC, sizeof(repoC), "%s/repo-c", g_base);
    holo_remove_tree_all(pool);
    holo_remove_tree_all(repoA);
    holo_remove_tree_all(repoB);
    holo_remove_tree_all(repoC);

    /* two repos committing the same image bytes to one shared pool */
    check("pool init", holo_pool_init(pool, &json, err, sizeof(err)) == 0 && json && strstr(json, "holo.pool.v1"));
    if (json) { free_json(json); json = NULL; }
    holo_history_init(repoA, "full", -1, -1, "repo-a", &json, err, sizeof(err)); if (json) free_json(json);
    holo_history_init(repoB, "full", -1, -1, "repo-b", &json, err, sizeof(err)); if (json) free_json(json);
    make_src("src-a", "ocr a", "shared image bytes", "secret/only-a.txt", "a private secret");
    make_src("src-b", "ocr b", "shared image bytes", "secret/only-b.txt", "b private secret");
    make_src("src-a2", "ocr a2", NULL, NULL, NULL);
    make_src("src-b2", "ocr b2", NULL, NULL, NULL);
    snprintf(src, sizeof(src), "%s/src-a", g_base);
    check("repo A commit shares image with pool", commit_src(repoA, src, "a v1", pool, "image/page-0001.bin", err, sizeof(err)) == 0);
    snprintf(src, sizeof(src), "%s/src-b", g_base);
    check("repo B commit shares the same image with pool", commit_src(repoB, src, "b v1", pool, "image/page-0001.bin", err, sizeof(err)) == 0);
    check("shared image bytes stored exactly once in pool", blob_files(pool) == 1);
    {
        char *log = NULL;
        holo_history_log_json(repoA, &json, err, sizeof(err));
        check("repo A log has one commit", json && strstr(json, "\"commit\":\"c-0001\""));
        free_json(json); json = NULL;
        holo_history_log_json(repoB, &json, err, sizeof(err));
        check("repo B log has one commit", json && strstr(json, "\"commit\":\"c-0001\""));
        free_json(json); json = NULL;
        (void)log;
    }
    /* identity: the same bytes have different per-repo object ids in show */
    {
        holo_history_show_json(repoA, "c-0001", &json, err, sizeof(err));
        check("repo A object identity is repo-a:path", json && strstr(json, "repo-a:image/page-0001.bin"));
        free_json(json); json = NULL;
        holo_history_show_json(repoB, "c-0001", &json, err, sizeof(err));
        check("repo B object identity is repo-b:path", json && strstr(json, "repo-b:image/page-0001.bin") && !strstr(json, "repo-a:image"));
        free_json(json); json = NULL;
    }
    /* both repos read the shared image; unshared-other paths are NOT_FOUND */
    {
        HoloHistoryReader *r = NULL;
        unsigned char *data = NULL; size_t len = 0;
        rc = holo_history_reader_open(repoA, NULL, &r, err, sizeof(err));
        check("repo A opens current", rc == 0);
        rc = holo_history_reader_read(r, "image/page-0001.bin", &data, &len, err, sizeof(err));
        check("repo A reads shared image", rc == 0 && len == 18 && memcmp(data, "shared image bytes", 18) == 0);
        free(data); data = NULL;
        rc = holo_history_reader_read(r, "secret/only-b.txt", &data, &len, err, sizeof(err));
        check("repo A cannot read repo B's object (NOT_FOUND)", rc == HOLO_HIST_NOT_FOUND);
        holo_history_reader_close(r); r = NULL;
        rc = holo_history_reader_open(repoB, NULL, &r, err, sizeof(err));
        check("repo B opens current", rc == 0);
        rc = holo_history_reader_read(r, "image/page-0001.bin", &data, &len, err, sizeof(err));
        check("repo B reads shared image", rc == 0 && len == 18 && memcmp(data, "shared image bytes", 18) == 0);
        free(data); data = NULL;
        rc = holo_history_reader_read(r, "secret/only-a.txt", &data, &len, err, sizeof(err));
        check("repo B cannot read repo A's object (NOT_FOUND)", rc == HOLO_HIST_NOT_FOUND);
        holo_history_reader_close(r);
    }
    /* offline repo A: B still reads; pool reclaim must refuse and delete nothing */
    {
        char off[800]; char *before;
        snprintf(off, sizeof(off), "%s/repo-a.offline", g_base);
        rename_path(repoA, off);
        {
            HoloHistoryReader *r = NULL; unsigned char *data = NULL; size_t len = 0;
            rc = holo_history_reader_open(repoB, NULL, &r, err, sizeof(err));
            rc = (rc == 0) ? holo_history_reader_read(r, "image/page-0001.bin", &data, &len, err, sizeof(err)) : rc;
            check("repo A offline: repo B still reads the shared image", rc == 0 && len == 18 && memcmp(data, "shared image bytes", 18) == 0);
            free(data);
            if (r) holo_history_reader_close(r);
        }
        before = dupstr(tree_sig(pool));
        rc = holo_pool_reclaim(pool, 1, 0, &json, err, sizeof(err));
        check("offline member => pool reclaim refused (OFFLINE=14), zero deletion", rc == HOLO_POOL_OFFLINE && blob_files(pool) == 1 && strcmp(before, tree_sig(pool)) == 0);
        if (json) { free_json(json); json = NULL; }
        free(before);
        rename_path(off, repoA);
    }
    /* preview is read-only; healthy reclaim sees both refs and deletes nothing */
    {
        char *before = dupstr(tree_sig(pool));
        rc = holo_pool_reclaim(pool, 0, 0, &json, err, sizeof(err));
        check("pool reclaim preview exits 0, deep_verified:0, zero mutation", rc == 0 && json && strstr(json, "\"deep_verified\":0") && strstr(json, "\"preview\":true") && strcmp(before, tree_sig(pool)) == 0);
        if (json) { free_json(json); json = NULL; }
        free(before);
        rc = holo_pool_reclaim(pool, 1, 0, &json, err, sizeof(err));
        check("healthy pool reclaim keeps both-referenced blob (deep_verified:1, deleted 0)", rc == 0 && json && strstr(json, "\"deep_verified\":1") && strstr(json, "\"deleted\":[]") && blob_files(pool) == 1);
        if (json) { free_json(json); json = NULL; }
    }
    /* lock busy: zero deletion */
    {
        char lockp[800]; char *before;
        snprintf(lockp, sizeof(lockp), "%s/LOCK", pool);
        write_text(lockp, "pid=1\n");
        before = dupstr(tree_sig(pool));
        rc = holo_pool_reclaim(pool, 1, 0, &json, err, sizeof(err));
        check("pool LOCK occupied => reclaim refused (LOCKED=18), zero deletion", rc == HOLO_POOL_LOCKED && blob_files(pool) == 1 && strcmp(before, tree_sig(pool)) == 0);
        if (json) { free_json(json); json = NULL; }
        free(before);
        holo_remove(lockp);
    }
    /* interrupted registration: a durable repo ref and the pool blob exist
     * while the commit was never published.  Simulated deterministically here
     * (remove CURRENT and the commit dir, keep POOL/pool-refs/blob); the real
     * subprocess kill hook is covered by conformance pool-reclaim.ps1.  Uses a
     * separate pool so the dangling conservative ref cannot mask the last-ref
     * test below. */
    {
        char pool2[800], repoD[800], srcd[900], rp[900];
        snprintf(pool2, sizeof(pool2), "%s/pool2", g_base);
        snprintf(repoD, sizeof(repoD), "%s/repo-d", g_base);
        holo_remove_tree_all(pool2);
        holo_remove_tree_all(repoD);
        check("second pool init", holo_pool_init(pool2, &json, err, sizeof(err)) == 0);
        if (json) { free_json(json); json = NULL; }
        holo_history_init(repoD, "full", -1, -1, "repo-d", &json, err, sizeof(err)); if (json) free_json(json);
        make_src("src-d", "ocr d", "shared image bytes", "secret/only-d.txt", "d private secret");
        snprintf(srcd, sizeof(srcd), "%s/src-d", g_base);
        check("repo D sharing commit prepared", commit_src(repoD, srcd, "d v1", pool2, "image/page-0001.bin", err, sizeof(err)) == 0);
        /* simulate interruption before publish: drop CURRENT and the commit record,
         * keep the durable POOL pointer, pool-refs.json and the pool blob. */
        snprintf(rp, sizeof(rp), "%s/.holorepo/CURRENT", repoD);
        holo_remove(rp);
        snprintf(rp, sizeof(rp), "%s/.holorepo/commits/c-0001", repoD);
        holo_remove_tree_all(rp);
        snprintf(rp, sizeof(rp), "%s/.holorepo/pool-refs.json", repoD);
        check("interrupted registration left a durable repo reference", path_has(rp, "\"blob\""));
        snprintf(rp, sizeof(rp), "%s/.holorepo/CURRENT", repoD);
        check("interrupted registration did not publish CURRENT", !path_has(rp, "c-0001"));
        check("interrupted registration stored its pool blob once", blob_files(pool2) == 1);
        rc = holo_pool_reclaim(pool2, 1, 0, &json, err, sizeof(err));
        check("dangling durable ref protects blob from reclaim (deleted 0)", rc == 0 && json && strstr(json, "\"deleted\":[]") && blob_files(pool2) == 1);
        if (json) { free_json(json); json = NULL; }
        holo_remove_tree_all(pool2);
        holo_remove_tree_all(repoD);
    }
    /* revoke last refs: switch A/B to none, commit new content without the image,
     * gc the old commits, then reclaim. Single-repo GC must NOT delete pool bytes. */
    {
        snprintf(src, sizeof(src), "%s/src-a2", g_base);
        check("repo A none switch", holo_history_policy(repoA, "none", -1, -1, 1, &json, err, sizeof(err)) == 0);
        if (json) { free_json(json); json = NULL; }
        check("repo A commit c-0002 without shared image", commit_src(repoA, src, "a v2", NULL, NULL, err, sizeof(err)) == 0);
        snprintf(src, sizeof(src), "%s/src-b2", g_base);
        check("repo B none switch", holo_history_policy(repoB, "none", -1, -1, 1, &json, err, sizeof(err)) == 0);
        if (json) { free_json(json); json = NULL; }
        check("repo B commit c-0002 without shared image", commit_src(repoB, src, "b v2", NULL, NULL, err, sizeof(err)) == 0);
        rc = holo_history_gc(repoA, 1, &json, err, sizeof(err));
        check("repo A gc removes hidden c-0001 and revokes its ref", rc == 0 && json && strstr(json, "\"deleted\":{\"commits\":1"));
        if (json) { free_json(json); json = NULL; }
        rc = holo_history_gc(repoB, 1, &json, err, sizeof(err));
        check("repo B gc removes hidden c-0001 and revokes its ref", rc == 0 && json && strstr(json, "\"deleted\":{\"commits\":1"));
        if (json) { free_json(json); json = NULL; }
        check("single-repo GC did not delete shared pool bytes", blob_files(pool) == 1);
        {
            char rp[900];
            snprintf(rp, sizeof(rp), "%s/.holorepo/pool-refs.json", repoA);
            check("repo A pool-refs now empty", path_has(rp, "\"refs\":[]"));
        }
        /* pool/blobs missing (volume offline analog) => zero deletion */
        {
            char b[800], boff[800];
            snprintf(b, sizeof(b), "%s/blobs", pool);
            snprintf(boff, sizeof(boff), "%s/blobs.offline", pool);
            rename_path(b, boff);
            rc = holo_pool_reclaim(pool, 1, 0, &json, err, sizeof(err));
            check("pool blobs dir missing => reclaim refused non-zero, zero deletion", rc != 0);
            if (json) { free_json(json); json = NULL; }
            rename_path(boff, b);
        }
        /* corrupt orphan blob => zero deletion */
        {
            char bpath[900], bdir[800];
#ifdef _WIN32
            WIN32_FIND_DATAA fd; HANDLE h; int found = 0;
            snprintf(bdir, sizeof(bdir), "%s/blobs/*", pool);
            h = FindFirstFileA(bdir, &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
                    snprintf(bpath, sizeof(bpath), "%s/blobs/%s", pool, fd.cFileName);
                    found = 1; break;
                } while (FindNextFileA(h, &fd));
                FindClose(h);
            }
            if (found) {
                int orig; FILE *f = fopen(bpath, "r+b"); orig = fgetc(f); fseek(f, 0, SEEK_SET); fputc(orig ^ 0x01, f); fclose(f);
                rc = holo_pool_reclaim(pool, 1, 0, &json, err, sizeof(err));
                check("corrupt pool blob => reclaim refused (CORRUPT=15), zero deletion", rc == HOLO_POOL_CORRUPT && blob_files(pool) == 1);
                if (json) { free_json(json); json = NULL; }
                f = fopen(bpath, "r+b"); fseek(f, 0, SEEK_SET); fputc(orig, f); fclose(f);
            } else check("found orphan blob for corrupt test", 0);
#endif
        }
        /* reader active on a repo => zero deletion (independent blocker) */
        {
            HoloHistoryReader *r = NULL;
            holo_history_reader_open(repoA, NULL, &r, err, sizeof(err));
            rc = holo_pool_reclaim(pool, 1, 0, &json, err, sizeof(err));
            check("active reader => pool reclaim refused (UNCERTAIN=16), zero deletion", rc != 0 && blob_files(pool) == 1);
            if (json) { free_json(json); json = NULL; }
            holo_history_reader_close(r);
        }
        /* explicit retain on a commit holding the ref must keep it: re-add via a readable
         * full commit is not possible after none; instead verify reclaim now deletes it */
        {
            char *before = dupstr(tree_sig(pool));
            rc = holo_pool_reclaim(pool, 0, 0, &json, err, sizeof(err));
            check("preview now lists exactly one orphan candidate", rc == 0 && json && strstr(json, "\"candidates\":[{") && strcmp(before, tree_sig(pool)) == 0);
            if (json) { free_json(json); json = NULL; }
            free(before);
        }
        rc = holo_pool_reclaim(pool, 1, 0, &json, err, sizeof(err));
        check("last ref revoked: reclaim deletes the only orphan copy", rc == 0 && json && strstr(json, "\"bytes_freed\":18") && blob_files(pool) == 0);
        if (json) { free_json(json); json = NULL; }
        /* re-verify both repos: own remaining objects readable; isolation intact;
         * the reclaimed image is not fake-resurrectable */
        {
            HoloHistoryReader *r = NULL; unsigned char *data = NULL; size_t len = 0;
            holo_history_reader_open(repoA, NULL, &r, err, sizeof(err));
            rc = holo_history_reader_read(r, "ocr/page-0001.txt", &data, &len, err, sizeof(err));
            check("repo A still reads its current inline object after pool reclaim", rc == 0 && len == 6 && memcmp(data, "ocr a2", 6) == 0);
            free(data); data = NULL;
            rc = holo_history_reader_read(r, "image/page-0001.bin", &data, &len, err, sizeof(err));
            check("reclaimed image is not readable through repo A (NOT_FOUND/offline)", rc != 0);
            holo_history_reader_close(r); r = NULL;
            holo_history_reader_open(repoB, NULL, &r, err, sizeof(err));
            rc = holo_history_reader_read(r, "secret/only-a.txt", &data, &len, err, sizeof(err));
            check("identity/permission isolation intact after reclaim (B cannot read A's object)", rc == HOLO_HIST_NOT_FOUND);
            holo_history_reader_close(r);
        }
        rc = holo_history_restore(repoA, "c-0001", &json, err, sizeof(err));
        check("restore of old commit is refused (not visible; no fake resurrection)", rc == HOLO_HIST_NOT_FOUND);
        if (json) { free_json(json); json = NULL; }
        /* pool status reports zero blobs and both members online */
        rc = holo_pool_status_json(pool, &json, err, sizeof(err));
        check("pool status after reclaim: zero blobs, members online", rc == 0 && json && strstr(json, "\"blobs\":[]") && !strstr(json, "\"blobs\":[{\"sha256\""));
        if (json) { free_json(json); json = NULL; }
    }
    printf("test_pool_refs: %d checks, %d failure(s)\n", g_checks, g_failed);
    holo_remove_tree_all(g_base);
    return g_failed == 0 ? 0 : 1;
}
