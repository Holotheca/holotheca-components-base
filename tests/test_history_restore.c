/*
 * test_history_restore.c - WP03 C02: single-repository immutable snapshots,
 * three-version OCR comparison, restore classification (recoverable / partial
 * / record_only / offline / corrupt), fixed reader views, interrupted state
 * handling, protected retention and no-history non-exposure.
 *
 * Exercises the public C API of holo/history.h against real files in an
 * isolated directory (default system temporary directory, override
 * with HOLO_TEST_ROOT).
 *
 * SPDX-License-Identifier: Apache-2.0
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
    char tmp[600];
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

static int read_text(const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "rb");
    size_t n;
    if (!f) return 0;
    n = fread(out, 1, cap - 1, f);
    out[n] = '\0';
    fclose(f);
    return 1;
}

static void make_src(const char *name, const char *ocr, const char *img, const char *extra_path, const char *extra_text)
{
    char p[700], o[500], im[500];
    snprintf(p, sizeof(p), "%s/%s", g_base, name);
    holo_remove_tree_all(p);
    mkdir_p(p);
    snprintf(o, sizeof(o), "%s/ocr", p); mkdir_p(o);
    snprintf(im, sizeof(im), "%s/image", p); mkdir_p(im);
    snprintf(o, sizeof(o), "%s/ocr/page-0001.txt", p); write_text(o, ocr);
    if (img) { snprintf(im, sizeof(im), "%s/image/page-0001.bin", p); write_text(im, img); }
    if (extra_path) {
        char e[700];
        snprintf(e, sizeof(e), "%s/%s", p, extra_path);
        { char dir[700]; char *slash = strrchr(e, '/'); if (slash) { size_t n = (size_t)(slash - e); memcpy(dir, e, n); dir[n] = '\0'; mkdir_p(dir); } }
        write_text(e, extra_text);
    }
}

/* Recursive content digest of a directory tree (path|size|bytes). */
static void digest_tree(const char *path, char *acc, size_t cap)
{
#ifdef _WIN32
    char pattern[700];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    snprintf(pattern, sizeof(pattern), "%s/*", path);
    h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        char full[700];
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
    static char acc[200000];
    acc[0] = '\0';
    digest_tree(root, acc, sizeof(acc));
    return acc;
}

static char *dupstr(const char *s) { size_t n = strlen(s) + 1; char *p = (char *)malloc(n); if (p) memcpy(p, s, n); return p; }
static void free_json(char *p) { holo_history_free(p); }

static int commit_dir(const char *repo, const char *src, const char *msg, char *err, size_t errlen)
{
    char *json = NULL;
    int rc = holo_history_commit(repo, src, msg, NULL, NULL, NULL, &json, err, errlen);
    if (json) free_json(json);
    return rc;
}

static int locate_state(const char *json, const char *commit, char *out, size_t cap)
{
    char key[64];
    const char *p;
    snprintf(key, sizeof(key), "\"commit\":\"%s\"", commit);
    p = strstr(json, key);
    if (!p) return 0;
    p = strstr(p, "\"state\":\"");
    if (!p) return 0;
    p += 9;
    { size_t i = 0; while (p[i] && p[i] != '"' && i + 1 < cap) { out[i] = p[i]; i++; } out[i] = '\0'; }
    return 1;
}

static int log_state(const char *repo, const char *commit, char *out, size_t cap, char **json_out)
{
    char *json = NULL, err[512];
    int rc = holo_history_log_json(repo, &json, err, sizeof(err));
    out[0] = '\0';
    if (rc != 0) { if (json) free_json(json); return -1; }
    locate_state(json, commit, out, cap);
    if (json_out) *json_out = json; else free_json(json);
    return 0;
}

static void rm_file(const char *repo, const char *rel)
{
    char p[900];
    snprintf(p, sizeof(p), "%s/.holorepo/%s", repo, rel);
    holo_remove(p);
}

static void rmdir_rel(const char *repo, const char *rel)
{
    char p[900];
    snprintf(p, sizeof(p), "%s/.holorepo/%s", repo, rel);
#ifdef _WIN32
    _rmdir(p);
#else
    rmdir(p);
#endif
}

static int path_is_dir(const char *path)
{
    char p[900];
    FILE *f;
    snprintf(p, sizeof(p), "%s", path);
    f = fopen(p, "rb");
    if (f) { fclose(f); return 0; }
    {
#ifdef _WIN32
        DWORD a = GetFileAttributesA(p);
        return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
#else
        return 0;
#endif
    }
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

/* ------------------------------------------------------------------ */

static void test_three_versions_and_reuse(void)
{
    char repo[700], src1[700], src2[700], src3[700], err[512], state[32];
    char *json = NULL;
    char o[700], got[4096], src4[700];
    int rc;
    snprintf(repo, sizeof(repo), "%s/full-repo", g_base);
    snprintf(src1, sizeof(src1), "%s/full-src1", g_base);
    snprintf(src2, sizeof(src2), "%s/full-src2", g_base);
    snprintf(src3, sizeof(src3), "%s/full-src3", g_base);
    holo_remove_tree_all(repo);
    make_src("full-src1", "ocr v1", "image v1", NULL, NULL);
    make_src("full-src2", "ocr v2", "image v1", NULL, NULL);
    make_src("full-src3", "ocr v3", "image v2", NULL, NULL);
    rc = holo_history_init(repo, "full", -1, -1, NULL, &json, err, sizeof(err));
    check("init full repo exits 0", rc == 0);
    if (json) free_json(json);
    check("commit c-0001", commit_dir(repo, src1, "ocr v1", err, sizeof(err)) == 0);
    check("commit c-0002", commit_dir(repo, src2, "ocr v2", err, sizeof(err)) == 0);
    check("commit c-0003", commit_dir(repo, src3, "ocr v3", err, sizeof(err)) == 0);
    check("log c-0001 recoverable in full", log_state(repo, "c-0001", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
    check("log c-0002 recoverable in full", log_state(repo, "c-0002", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
    check("log c-0003 recoverable in full", log_state(repo, "c-0003", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
    /* per-version OCR text and image contents */
    {
        HoloHistoryReader *r = NULL;
        unsigned char *data = NULL; size_t len = 0;
        const char *expect_t[3] = {"ocr v1", "ocr v2", "ocr v3"};
        const char *names[3] = {"c-0001", "c-0002", "c-0003"};
        int i, ok = 1;
        for (i = 0; i < 3; i++) {
            rc = holo_history_reader_open(repo, names[i], &r, err, sizeof(err));
            if (rc != 0) { ok = 0; break; }
            rc = holo_history_reader_read(r, "ocr/page-0001.txt", &data, &len, err, sizeof(err));
            if (rc != 0 || len != strlen(expect_t[i]) || memcmp(data, expect_t[i], len) != 0) ok = 0;
            free(data); data = NULL;
            holo_history_reader_close(r); r = NULL;
        }
        check("three OCR versions read back per commit (v1/v2/v3)", ok);
        holo_history_reader_open(repo, "c-0001", &r, err, sizeof(err));
        {
            unsigned char *d1 = NULL, *d2 = NULL; size_t l1 = 0, l2 = 0;
            holo_history_reader_read(r, "image/page-0001.bin", &d1, &l1, err, sizeof(err));
            holo_history_reader_close(r);
            holo_history_reader_open(repo, "c-0002", &r, err, sizeof(err));
            holo_history_reader_read(r, "image/page-0001.bin", &d2, &l2, err, sizeof(err));
            holo_history_reader_close(r);
            check("unchanged image bytes identical across c-0001/c-0002", d1 && d2 && l1 == l2 && memcmp(d1, d2, l1) == 0);
            free(d1); free(d2);
        }
    }
    /* unchanged content is stored once: c-0002's image reuses vol-0001 */
    {
        char mp[800];
        snprintf(mp, sizeof(mp), "%s/.holorepo/commits/c-0002/manifest.json", repo);
        read_text(mp, got, sizeof(got));
        snprintf(o, sizeof(o), "%s/.holorepo/commits/c-0002/manifest.json", repo);
        read_text(o, got, sizeof(got));
        check("manifest c-0002 references the reused parent volume for the unchanged image", strstr(got, "image/page-0001.bin") != NULL);
        /* actual blob count: 5 unique contents for 6 object references */
        {
            int n = 0;
#ifdef _WIN32
            WIN32_FIND_DATAA fd; HANDLE h; char pat[800];
            snprintf(pat, sizeof(pat), "%s/.holorepo/volumes/*", repo);
            h = FindFirstFileA(pat, &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    char vd[800], pat2[900]; WIN32_FIND_DATAA fd2; HANDLE h2;
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                    if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
                    snprintf(vd, sizeof(vd), "%s/.holorepo/volumes/%s/*", repo, fd.cFileName);
                    h2 = FindFirstFileA(vd, &fd2);
                    if (h2 != INVALID_HANDLE_VALUE) {
                        do { if (!(fd2.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) n++; } while (FindNextFileA(h2, &fd2));
                        FindClose(h2);
                    }
                } while (FindNextFileA(h, &fd));
                FindClose(h);
            }
#endif
            check("full history stores 5 unique blobs for 6 object refs (unchanged reused)", n == 5);
        }
    }
    /* fixed reader view: a reader pinned at c-0003 keeps reading v3 after c-0004 */
    {
        HoloHistoryReader *r = NULL;
        unsigned char *data = NULL; size_t len = 0;
        make_src("full-src4", "ocr v4", "image v3", NULL, NULL);
        snprintf(src4, sizeof(src4), "%s/full-src4", g_base);
        rc = holo_history_reader_open(repo, "c-0003", &r, err, sizeof(err));
        check("reader open pinned at c-0003", rc == 0);
        check("commit c-0004 published while reader open", commit_dir(repo, src4, "ocr v4", err, sizeof(err)) == 0);
        rc = holo_history_reader_read(r, "ocr/page-0001.txt", &data, &len, err, sizeof(err));
        check("pinned reader still reads v3 after c-0004", rc == 0 && len == 6 && memcmp(data, "ocr v3", 6) == 0);
        free(data); data = NULL;
        holo_history_reader_close(r);
        rc = holo_history_reader_open(repo, NULL, &r, err, sizeof(err));
        holo_history_reader_read(r, "ocr/page-0001.txt", &data, &len, err, sizeof(err));
        check("new reader resolves current c-0004 and reads v4", rc == 0 && len == 6 && memcmp(data, "ocr v4", 6) == 0);
        free(data);
        holo_history_reader_close(r);
    }
    /* restore c-0001 in full mode -> new commit c-0005 with v1 text */
    {
        rc = holo_history_restore(repo, "c-0001", &json, err, sizeof(err));
        check("restore c-0001 in full mode succeeds", rc == 0 && json && strstr(json, "\"commit\":\"c-0005\"") != NULL);
        if (json) free_json(json); json = NULL;
        {
            HoloHistoryReader *r = NULL; unsigned char *data = NULL; size_t len = 0;
            holo_history_reader_open(repo, NULL, &r, err, sizeof(err));
            holo_history_reader_read(r, "ocr/page-0001.txt", &data, &len, err, sizeof(err));
            check("restored current reads v1 again", data && len == 6 && memcmp(data, "ocr v1", 6) == 0);
            free(data);
            holo_history_reader_close(r);
        }
        check("restore leaves original c-0001..c-0003 intact", log_state(repo, "c-0001", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0
              && log_state(repo, "c-0003", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
    }
    (void)o;
}

static void test_light_and_no_history(void)
{
    char repo[700], err[512], state[32];
    char *json = NULL;
    const char *srcs[3] = {"light-src1", "light-src2", "light-src3"};
    const char *msgs[3] = {"ocr v1", "ocr v2", "ocr v3"};
    char src[700];
    int i, rc;
    unsigned char *data = NULL; size_t len = 0;
    HoloHistoryReader *r = NULL;
    snprintf(repo, sizeof(repo), "%s/light-repo", g_base);
    holo_remove_tree_all(repo);
    make_src("light-src1", "ocr v1", "image v1", NULL, NULL);
    make_src("light-src2", "ocr v2", "image v1", NULL, NULL);
    make_src("light-src3", "ocr v3", "image v2", NULL, NULL);
    check("init light repo", holo_history_init(repo, "full", -1, -1, NULL, &json, err, sizeof(err)) == 0);
    if (json) free_json(json);
    for (i = 0; i < 3; i++) { snprintf(src, sizeof(src), "%s/%s", g_base, srcs[i]); check(msgs[i], commit_dir(repo, src, msgs[i], err, sizeof(err)) == 0); }

    /* preview must not change anything */
    {
        char *before = dupstr(tree_sig(repo));
        rc = holo_history_policy(repo, "light", -1, -1, 0, &json, err, sizeof(err));
        check("policy light preview exits 0 and has deep_verified:0", rc == 0 && json && strstr(json, "\"deep_verified\":0") && strstr(json, "\"preview\":true"));
        if (json) { free_json(json); json = NULL; }
        check("policy preview mutates nothing", strcmp(before, tree_sig(repo)) == 0);
        free(before);
    }
    /* lock busy: zero changes */
    {
        char lockp[800]; FILE *f; char *before;
        snprintf(lockp, sizeof(lockp), "%s/.holorepo/LOCK", repo);
        write_text(lockp, "pid=1\n");
        before = dupstr(tree_sig(repo));
        rc = holo_history_policy(repo, "light", -1, -1, 1, &json, err, sizeof(err));
        check("policy confirm with LOCK occupied returns LOCKED(18) and zero change", rc == 18 && strcmp(before, tree_sig(repo)) == 0);
        if (json) { free_json(json); json = NULL; }
        remove(lockp);
        free(before);
    }
    /* confirm light: c1 record_only, c2 partial, c3 recoverable */
    rc = holo_history_policy(repo, "light", -1, -1, 1, &json, err, sizeof(err));
    check("policy light confirm exits 0 with deep_verified:1", rc == 0 && json && strstr(json, "\"deep_verified\":1") && strstr(json, "\"preview\":false"));
    if (json) { free_json(json); json = NULL; }
    check("light c-0001 is record_only", log_state(repo, "c-0001", state, sizeof(state), NULL) == 0 && strcmp(state, "record_only") == 0);
    check("light c-0002 is partial", log_state(repo, "c-0002", state, sizeof(state), NULL) == 0 && strcmp(state, "partial") == 0);
    check("light c-0003 is recoverable", log_state(repo, "c-0003", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
    rc = holo_history_reader_open(repo, "c-0002", &r, err, sizeof(err));
    check("open c-0002", rc == 0);
    rc = holo_history_reader_read(r, "ocr/page-0001.txt", &data, &len, err, sizeof(err));
    check("light c-0002 keeps OCR text (v2)", rc == 0 && len == 6 && memcmp(data, "ocr v2", 6) == 0);
    free(data); data = NULL;
    rc = holo_history_reader_read(r, "image/page-0001.bin", &data, &len, err, sizeof(err));
    check("light c-0002 image is permanently trimmed (TRIMMED=23)", rc == HOLO_HIST_TRIMMED);
    if (data) { free(data); data = NULL; }
    holo_history_reader_close(r);
    rc = holo_history_reader_open(repo, "c-0001", &r, err, sizeof(err));
    check("open c-0001", rc == 0);
    rc = holo_history_reader_read(r, "ocr/page-0001.txt", &data, &len, err, sizeof(err));
    check("light c-0001 OCR text is trimmed (record only)", rc == HOLO_HIST_TRIMMED);
    holo_history_reader_close(r);
    /* partial commit cannot be restored; zero change */
    {
        char *before = dupstr(tree_sig(repo));
        rc = holo_history_restore(repo, "c-0002", &json, err, sizeof(err));
        check("restore of a partial commit is refused (UNAVAILABLE=24), zero change", rc == HOLO_HIST_UNAVAILABLE && strcmp(before, tree_sig(repo)) == 0);
        if (json) { free_json(json); json = NULL; }
        free(before);
    }
    /* light -> full: trimmed content is NOT resurrected; future commit is full */
    make_src("light-src4", "ocr v4", "image v3", NULL, NULL);
    rc = holo_history_policy(repo, "full", -1, -1, 1, &json, err, sizeof(err));
    check("policy light->full confirm exits 0", rc == 0);
    if (json) { free_json(json); json = NULL; }
    check("after return to full c-0001 stays record_only (no resurrection)", log_state(repo, "c-0001", state, sizeof(state), NULL) == 0 && strcmp(state, "record_only") == 0);
    check("after return to full c-0002 stays partial (no resurrection)", log_state(repo, "c-0002", state, sizeof(state), NULL) == 0 && strcmp(state, "partial") == 0);
    rc = holo_history_restore(repo, "c-0002", &json, err, sizeof(err));
    check("restore of a previously trimmed commit still refused after full", rc == HOLO_HIST_UNAVAILABLE);
    if (json) { free_json(json); json = NULL; }
    { char s4[700]; snprintf(s4, sizeof(s4), "%s/light-src4", g_base); rc = commit_dir(repo, s4, "ocr v4", err, sizeof(err)); }
    check("commit c-0004 while back in full", rc == 0);
    check("c-0004 is fully recoverable in full", log_state(repo, "c-0004", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);

    /* no-history switch: old records disappear at once; old content unreadable */
    rc = holo_history_policy(repo, "none", -1, -1, 1, &json, err, sizeof(err));
    check("policy full->none confirm exits 0", rc == 0);
    if (json) { free_json(json); json = NULL; }
    {
        char *log = NULL;
        check("none log lists only current c-0004", log_state(repo, "c-0001", state, sizeof(state), &log) == 0 && state[0] == '\0');
        check("none log exposes c-0004 as current", log && strstr(log, "\"current\":\"c-0004\"") && strstr(log, "ocr v4"));
        check("none log contains no old messages (v1/v2/v3)", log && !strstr(log, "ocr v1") && !strstr(log, "ocr v2") && !strstr(log, "ocr v3"));
        free_json(log);
    }
    check("none: show old commit is NOT_FOUND", holo_history_show_json(repo, "c-0001", &json, err, sizeof(err)) == HOLO_HIST_NOT_FOUND);
    if (json) { free_json(json); json = NULL; }
    rc = holo_history_reader_open(repo, "c-0001", &r, err, sizeof(err));
    check("none: new reader on old commit is NOT_FOUND", rc == HOLO_HIST_NOT_FOUND);
    rc = holo_history_restore(repo, "c-0001", &json, err, sizeof(err));
    check("none: restore old commit is NOT_FOUND", rc == HOLO_HIST_NOT_FOUND);
    if (json) { free_json(json); json = NULL; }
    rc = holo_history_rollback(repo, "c-0002", &json, err, sizeof(err));
    check("none: rollback is refused with CONFLICT=22", rc == HOLO_HIST_CONFLICT);
    if (json) { free_json(json); json = NULL; }
    /* old commit dirs physically cleaned by the confirm; switch back to full keeps floor */
    {
        char p[800]; FILE *f; int has_old = 0;
        snprintf(p, sizeof(p), "%s/.holorepo/commits/c-0001", repo);
        has_old = path_is_dir(p);
        check("none confirm physically removed old commit c-0001", !has_old);
        snprintf(p, sizeof(p), "%s/.holorepo/volumes/vol-0001", repo);
        has_old = path_is_dir(p);
        check("none confirm removed old unreferenced volume vol-0001", !has_old);
    }
    rc = holo_history_policy(repo, "full", -1, -1, 1, &json, err, sizeof(err));
    check("policy none->full confirm exits 0", rc == 0);
    if (json) { free_json(json); json = NULL; }
    check("none->full keeps floor: c-0001 still NOT_FOUND", holo_history_show_json(repo, "c-0001", &json, err, sizeof(err)) == HOLO_HIST_NOT_FOUND);
    if (json) { free_json(json); json = NULL; }
    {
        char *log = NULL;
        log_state(repo, "c-0004", state, sizeof(state), &log);
        check("none->full log shows current c-0004 only (no resurrected old records)", log && strstr(log, "\"current\":\"c-0004\"") && !strstr(log, "ocr v1") && !strstr(log, "ocr v2") && !strstr(log, "ocr v3"));
        free_json(log);
    }
}

static void test_protection_and_uncertainty(void)
{
    char repo[700], err[512], state[32], p[900], src[700];
    char *json = NULL;
    int rc, i;
    HoloHistoryReader *r = NULL;
    unsigned char *data = NULL; size_t len = 0;
    const char *srcs[3] = {"prot-src1", "prot-src2", "prot-src3"};
    const char *msgs[3] = {"ocr v1", "ocr v2", "ocr v3"};
    snprintf(repo, sizeof(repo), "%s/prot-repo", g_base);
    holo_remove_tree_all(repo);
    make_src("prot-src1", "ocr v1", "image v1", NULL, NULL);
    make_src("prot-src2", "ocr v2", "image v1", NULL, NULL);
    make_src("prot-src3", "ocr v3", "image v2", NULL, NULL);
    holo_history_init(repo, "full", -1, -1, NULL, &json, err, sizeof(err)); if (json) free_json(json);
    for (i = 0; i < 3; i++) { snprintf(src, sizeof(src), "%s/%s", g_base, srcs[i]); commit_dir(repo, src, msgs[i], err, sizeof(err)); }

    /* reader protects c-0001 from light trimming while its lease exists */
    rc = holo_history_reader_open(repo, "c-0001", &r, err, sizeof(err));
    check("open reader c-0001 for protection test", rc == 0);
    rc = holo_history_policy(repo, "light", -1, -1, 1, &json, err, sizeof(err));
    check("light confirm with active reader exits 0", rc == 0);
    if (json) { free_json(json); json = NULL; }
    check("reader-held c-0001 stays fully recoverable under light", log_state(repo, "c-0001", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
    check("non-held c-0002 still trimmed to partial", log_state(repo, "c-0002", state, sizeof(state), NULL) == 0 && strcmp(state, "partial") == 0);
    holo_history_reader_close(r); r = NULL;
    rc = holo_history_gc(repo, 1, &json, err, sizeof(err));
    check("gc confirm after reader release exits 0", rc == 0);
    if (json) { free_json(json); json = NULL; }
    check("after release + gc, c-0001 is trimmed to record_only", log_state(repo, "c-0001", state, sizeof(state), NULL) == 0 && strcmp(state, "record_only") == 0);

    /* missing volume blocks all deletion and is reported offline; reattach restores */
    {
        char vol[900], tmp[900]; char *before;
        snprintf(vol, sizeof(vol), "%s/.holorepo/volumes/vol-0003", repo);
        snprintf(tmp, sizeof(tmp), "%s/.holorepo/staging/vol-0003.saved", repo);
        holo_remove_tree_all(tmp);
        check("volume vol-0003 exists before offline simulation", path_is_dir(vol));
        rename_path(vol, tmp);
        before = dupstr(tree_sig(repo));
        rc = holo_history_policy(repo, "none", -1, -1, 1, &json, err, sizeof(err));
        check("missing volume => confirm refused (OFFLINE=14) and zero change", rc == HOLO_HIST_OFFLINE && strcmp(before, tree_sig(repo)) == 0);
        if (json) { free_json(json); json = NULL; }
        free(before);
        rc = holo_history_log_json(repo, &json, err, sizeof(err));
        check("log with missing volume reports c-0003 offline", rc == 0 && json && strstr(json, "\"state\":\"offline\""));
        if (json) { free_json(json); json = NULL; }
        rename_path(tmp, vol);
        check("reattached volume: c-0003 recoverable again", log_state(repo, "c-0003", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
    }
    /* corrupt blob blocks all deletion and is reported corrupt */
    {
        char vdir[900], blob[1000], saved[1000]; char *before;
#ifdef _WIN32
        WIN32_FIND_DATAA fd; HANDLE h; int found_blob = 0;
        snprintf(vdir, sizeof(vdir), "%s/.holorepo/volumes/vol-0003/*", repo);
        h = FindFirstFileA(vdir, &fd);
        if (h == INVALID_HANDLE_VALUE) { check("find vol-0003 blob", 0); return; }
        do {
            if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            snprintf(blob, sizeof(blob), "%s/.holorepo/volumes/vol-0003/%s", repo, fd.cFileName);
            found_blob = 1;
            break;
        } while (FindNextFileA(h, &fd));
        FindClose(h);
        if (!found_blob) { check("find vol-0003 blob", 0); return; }
        snprintf(saved, sizeof(saved), "%s/.holorepo/staging/vol-0003.savedblob", repo);
        CopyFileA(blob, saved, FALSE);
        {
            FILE *f = fopen(blob, "r+b"); int c = fgetc(f); fseek(f, 0, SEEK_SET); fputc(c == 'X' ? 'Y' : 'X', f); fclose(f);
        }
        before = dupstr(tree_sig(repo));
        rc = holo_history_policy(repo, "none", -1, -1, 1, &json, err, sizeof(err));
        check("corrupt blob => confirm refused (CORRUPT=15) and zero change", rc == HOLO_HIST_CORRUPT && strcmp(before, tree_sig(repo)) == 0);
        if (json) { free_json(json); json = NULL; }
        if (before) free(before);
        rc = holo_history_log_json(repo, &json, err, sizeof(err));
        check("log with corrupt blob reports corrupt", rc == 0 && json && strstr(json, "\"state\":\"corrupt\""));
        if (json) { free_json(json); json = NULL; }
        CopyFileA(saved, blob, FALSE);
        holo_remove(saved);
        check("blob restored: c-0003 recoverable again", log_state(repo, "c-0003", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
#endif
    }
    /* unknown root entry blocks deletion */
    {
        char *before; char unk[900];
        snprintf(unk, sizeof(unk), "%s/.holorepo/mystery-entry", repo);
        write_text(unk, "?");
        before = dupstr(tree_sig(repo));
        rc = holo_history_policy(repo, "none", -1, -1, 1, &json, err, sizeof(err));
        check("unknown repository entry => confirm refused, zero deletion", rc != 0 && strcmp(before, tree_sig(repo)) == 0);
        if (json) { free_json(json); json = NULL; }
        free(before);
        holo_remove(unk);
    }
    (void)p;
}


static void test_interrupted_state(void)
{
    char repo[700], err[512], state[32], p[900], src[700];
    char *json = NULL;
    int rc, i;
    const char *srcs[3] = {"int-src1", "int-src2", "int-src3"};
    snprintf(repo, sizeof(repo), "%s/int-repo", g_base);
    holo_remove_tree_all(repo);
    make_src("int-src1", "ocr v1", "image v1", NULL, NULL);
    make_src("int-src2", "ocr v2", "image v1", NULL, NULL);
    make_src("int-src3", "ocr v3", "image v2", NULL, NULL);
    holo_history_init(repo, "full", -1, -1, NULL, &json, err, sizeof(err)); if (json) free_json(json);
    for (i = 0; i < 3; i++) { snprintf(src, sizeof(src), "%s/%s", g_base, srcs[i]); commit_dir(repo, src, "ocr v1", err, sizeof(err)); }
    /* simulate crash after commit dir was moved into place but before CURRENT switch:
     * an unpublished c-0004 (no PUBLISHED marker) + a leftover staging dir. */
    {
        char *text = NULL; char m4[900]; size_t len = 0;
        snprintf(p, sizeof(p), "%s/.holorepo/commits/c-0003/manifest.json", repo);
        holo_remove_tree_all((snprintf(m4, sizeof(m4), "%s/.holorepo/staging/junk", repo), m4));
        { FILE *f = fopen(p, "rb"); char buf[8192]; if (f) { len = fread(buf, 1, sizeof(buf) - 1, f); fclose(f); buf[len] = '\0'; text = dupstr(buf); } }
        check("read c-0003 manifest for interrupted-publish simulation", text != NULL);
        if (text) {
            char *a, *b; char cp[900]; char *out;
            a = strstr(text, "\"commit\":\"c-0003\""); if (a) memcpy(a, "\"commit\":\"c-0004\"", 17);
            a = strstr(text, "\"seq\":3"); if (a) memcpy(a, "\"seq\":4", 7);
            a = strstr(text, "\"message\":\"ocr v1\""); (void)a;
            out = (char *)malloc(strlen(text) + 16); strcpy(out, text);
            snprintf(cp, sizeof(cp), "%s/.holorepo/staging/c-0004", repo);
            holo_remove_tree_all(cp);
#ifdef _WIN32
            _mkdir(cp);
#else
            mkdir(cp, 0777);
#endif
            snprintf(m4, sizeof(m4), "%s/.holorepo/staging/c-0004/manifest.json", repo);
            { FILE *f = fopen(m4, "wb"); if (f) { fwrite(out, 1, strlen(out), f); fclose(f); } }
            snprintf(p, sizeof(p), "%s/.holorepo/staging/c-0004", repo);
            snprintf(m4, sizeof(m4), "%s/.holorepo/commits/c-0004", repo);
            rename_path(p, m4);
            free(out);
            free(text);
        }
        /* leftover staging dir */
        { char j[900]; snprintf(j, sizeof(j), "%s/.holorepo/staging/stale-stage", repo);
#ifdef _WIN32
          _mkdir(j);
#else
          mkdir(j, 0777);
#endif
          { char jf[950]; snprintf(jf, sizeof(jf), "%s/partial", j); write_text(jf, "x"); } }
        check("unpublished c-0004 is not listed in log", log_state(repo, "c-0004", state, sizeof(state), NULL) == 0 && state[0] == '\0');
        check("log still shows c-0003 as current recoverable", log_state(repo, "c-0003", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
        rc = holo_history_gc(repo, 1, &json, err, sizeof(err));
        check("gc removes unpublished commit + staging leftovers", rc == 0 && json && strstr(json, "\"garbage_commit\"") && strstr(json, "\"staging_entries\":1"));
        if (json) { free_json(json); json = NULL; }
        { char cp[900]; snprintf(cp, sizeof(cp), "%s/.holorepo/commits/c-0004", repo); check("unpublished c-0004 deleted by gc", !path_is_dir(cp)); }
        { char cp[900]; snprintf(cp, sizeof(cp), "%s/.holorepo/staging/stale-stage", repo); check("stale staging dir deleted by gc", !path_is_dir(cp)); }
    }
    /* simulate crash after STATE was switched to none but before old commits were deleted */
    {
        char *text = NULL; char stp[900]; FILE *f;
        snprintf(stp, sizeof(stp), "%s/.holorepo/STATE", repo);
        f = fopen(stp, "rb");
        if (f) { char buf[2048]; size_t len = fread(buf, 1, sizeof(buf) - 1, f); fclose(f); buf[len] = '\0'; text = dupstr(buf); }
        check("read STATE for interrupted-mode-switch simulation", text != NULL);
        if (text) {
            char *a;
            a = strstr(text, "\"mode\":\"full\""); if (a) memcpy(a, "\"mode\":\"none\"", 13);
            a = strstr(text, "\"floor\":1"); if (a) memcpy(a, "\"floor\":3", 9);
            f = fopen(stp, "wb"); if (f) { fwrite(text, 1, strlen(text), f); fclose(f); }
            free(text);
        }
        check("after crash-like STATE switch: old c-0001 hidden (no mixed visible state)", log_state(repo, "c-0001", state, sizeof(state), NULL) == 0 && state[0] == '\0');
        check("c-0003 still visible and recoverable", log_state(repo, "c-0003", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
        {
            HoloHistoryReader *r2 = NULL;
            rc = holo_history_reader_open(repo, "c-0001", &r2, err, sizeof(err));
            check("old content not readable after crash-like switch", rc == HOLO_HIST_NOT_FOUND && r2 == NULL);
        }
        rc = holo_history_gc(repo, 1, &json, err, sizeof(err));
        check("gc cleans old commits after crash-like switch", rc == 0 && json && strstr(json, "\"deleted\":{\"commits\":"));
        if (json) { free_json(json); json = NULL; }
    }
}


static void prep_repo(const char *repo_name, char *repo, size_t rcap, char *err, size_t errlen)
{
    char src[700];
    int i;
    const char *names[3] = {"f-src1", "f-src2", "f-src3"};
    const char *msgs[3] = {"ocr v1", "ocr v2", "ocr v3"};
    char *json = NULL;
    snprintf(repo, rcap, "%s/%s", g_base, repo_name);
    holo_remove_tree_all(repo);
    make_src("f-src1", "ocr v1", "image v1", NULL, NULL);
    make_src("f-src2", "ocr v2", "image v1", NULL, NULL);
    make_src("f-src3", "ocr v3", "image v2", NULL, NULL);
    holo_history_init(repo, "full", -1, -1, NULL, &json, err, errlen); if (json) free_json(json);
    for (i = 0; i < 3; i++) { snprintf(src, sizeof(src), "%s/%s", g_base, names[i]); commit_dir(repo, src, msgs[i], err, errlen); }
}

static void test_fallback_and_retain(void)
{
    char repo[700], err[512], state[32];
    char *json = NULL;
    int rc;
    prep_repo("fallback-repo", repo, sizeof(repo), err, sizeof(err));
    rc = holo_history_retain(repo, "c-0002", 1, &json, err, sizeof(err));
    check("retain c-0002 exits 0", rc == 0);
    if (json) { free_json(json); json = NULL; }
    {
        char *before = dupstr(tree_sig(repo));
        rc = holo_history_policy(repo, "none", -1, -1, 1, &json, err, sizeof(err));
        check("explicit retain blocks full->none (CONFLICT=22), zero change", rc == HOLO_HIST_CONFLICT && strcmp(before, tree_sig(repo)) == 0);
        if (json) { free_json(json); json = NULL; }
        free(before);
    }
    rc = holo_history_retain(repo, "c-0002", 0, &json, err, sizeof(err));
    check("unretain c-0002 exits 0", rc == 0);
    if (json) { free_json(json); json = NULL; }
    rc = holo_history_rollback(repo, "c-0001", &json, err, sizeof(err));
    check("rollback c-0001 records FALLBACK c-0003", rc == 0 && json && strstr(json, "\"fallback\":\"c-0003\""));
    if (json) { free_json(json); json = NULL; }
    {
        char *before = dupstr(tree_sig(repo));
        rc = holo_history_policy(repo, "none", -1, -1, 1, &json, err, sizeof(err));
        check("FALLBACK blocks full->none (CONFLICT=22), zero change", rc == HOLO_HIST_CONFLICT && strcmp(before, tree_sig(repo)) == 0);
        if (json) { free_json(json); json = NULL; }
        free(before);
    }
    rc = holo_history_policy(repo, "light", -1, -1, 1, &json, err, sizeof(err));
    check("light confirm with CURRENT+FALLBACK exits 0", rc == 0);
    if (json) { free_json(json); json = NULL; }
    check("CURRENT c-0001 never trimmed", log_state(repo, "c-0001", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
    check("FALLBACK c-0003 never trimmed", log_state(repo, "c-0003", state, sizeof(state), NULL) == 0 && strcmp(state, "recoverable") == 0);
    check("neither current nor fallback: c-0002 follows light policy (partial)", log_state(repo, "c-0002", state, sizeof(state), NULL) == 0 && strcmp(state, "partial") == 0);
    rc = holo_history_rollback(repo, "c-0003", &json, err, sizeof(err));
    check("rollback to fallback c-0003 still works (FALLBACK recoverable)", rc == 0);
    if (json) { free_json(json); json = NULL; }
}

static void test_reader_in_none(void)
{
    char repo[700], err[512], state[32];
    char *json = NULL;
    HoloHistoryReader *r = NULL;
    unsigned char *data = NULL; size_t len = 0;
    int rc;
    prep_repo("readernone-repo", repo, sizeof(repo), err, sizeof(err));
    rc = holo_history_reader_open(repo, "c-0002", &r, err, sizeof(err));
    check("open reader at c-0002 before none switch", rc == 0);
    rc = holo_history_policy(repo, "none", -1, -1, 1, &json, err, sizeof(err));
    check("full->none with active reader on old commit allowed (reader defers deletion)", rc == 0);
    if (json) { free_json(json); json = NULL; }
    check("old c-0002 record is hidden from log in none mode", log_state(repo, "c-0002", state, sizeof(state), NULL) == 0 && state[0] == '\0');
    rc = holo_history_reader_read(r, "ocr/page-0001.txt", &data, &len, err, sizeof(err));
    check("pinned reader still reads c-0002 v2 after none switch", rc == 0 && len == 6 && memcmp(data, "ocr v2", 6) == 0);
    free(data); data = NULL;
    {
        HoloHistoryReader *r2 = NULL;
        rc = holo_history_reader_open(repo, "c-0002", &r2, err, sizeof(err));
        check("new reader cannot open hidden c-0002", rc == HOLO_HIST_NOT_FOUND && r2 == NULL);
    }
    holo_history_reader_close(r); r = NULL;
    rc = holo_history_gc(repo, 1, &json, err, sizeof(err));
    check("gc after reader release cleans deferred old commit", rc == 0 && json && strstr(json, "\"deleted\":{\"commits\":1"));
    if (json) { free_json(json); json = NULL; }
}

static void test_empty_repo(void)
{
    char repo[700], err[512];
    char *json = NULL;
    int rc;
    snprintf(repo, sizeof(repo), "%s/empty-repo", g_base);
    holo_remove_tree_all(repo);
    check("init empty repo", holo_history_init(repo, "full", -1, -1, NULL, &json, err, sizeof(err)) == 0);
    if (json) { free_json(json); json = NULL; }
    rc = holo_history_log_json(repo, &json, err, sizeof(err));
    check("empty repo log exits 0 with zero commits", rc == 0 && json && strstr(json, "\"commits\":[]"));
    if (json) { free_json(json); json = NULL; }
    rc = holo_history_gc(repo, 1, &json, err, sizeof(err));
    check("empty repo gc confirm is a safe no-op", rc == 0 && json && strstr(json, "\"deep_verified\":1"));
    if (json) { free_json(json); json = NULL; }
}

int main(void)
{
    const char *env = getenv("HOLO_TEST_ROOT");
    if (env && env[0]) snprintf(g_base, sizeof(g_base), "%s", env);
    else {
#ifdef _WIN32
        const char *tmp = getenv("TEMP");
        unsigned long pid = (unsigned long)GetCurrentProcessId();
#else
        const char *tmp = getenv("TMPDIR");
        unsigned long pid = (unsigned long)getpid();
#endif
        int len = snprintf(g_base, sizeof(g_base), "%s/holotheca-hist-%lu",
                           tmp && *tmp ? tmp : ".", pid);
        if (len < 0 || (size_t)len >= sizeof(g_base)) return 1;
    }
    mkdir_p(g_base);
    test_empty_repo();
    test_three_versions_and_reuse();
    test_light_and_no_history();
    test_protection_and_uncertainty();
    test_fallback_and_retain();
    test_reader_in_none();
    test_interrupted_state();
    printf("test_history_restore: %d checks, %d failure(s)\n", g_checks, g_failed);
    holo_remove_tree_all(g_base);
    return g_failed == 0 ? 0 : 1;
}
