/*
 * test_export_plan.c - WP04 D01: pinned current-snapshot planning, edition
 * selection (standalone / reference), missing-item reporting, concurrent
 * modification during a paused export, and read-only previews.
 *
 * Exercises the public holo/release.h + holo/history.h + holo/pool.h APIs in
 * an isolated directory (HOLO_TEST_ROOT,
 * falling back to the system temp directory).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _CRT_SECURE_NO_WARNINGS
#include "holo/release.h"
#include "holo/history.h"
#include "holo/pool.h"
#include "holo/io.h"
#include "holo/sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#include <io.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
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
    if (!path || !path[0]) return;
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

static void write_text_at(const char *root, const char *rel, const char *text)
{
    char full[900];
    char *slash;
    snprintf(full, sizeof(full), "%s/%s", root, rel);
    slash = strrchr(full, '/');
    if (slash) { *slash = '\0'; mkdir_p(full); *slash = '/'; }
    write_text(full, text);
}

static void write_bytes_at(const char *root, const char *rel, const unsigned char *data, size_t len)
{
    char full[900];
    char *slash;
    FILE *f;
    snprintf(full, sizeof(full), "%s/%s", root, rel);
    slash = strrchr(full, '/');
    if (slash) { *slash = '\0'; mkdir_p(full); *slash = '/'; }
    f = fopen(full, "wb");
    if (!f) { printf("FAIL cannot write %s\n", full); g_failed++; return; }
    fwrite(data, 1, len, f);
    fclose(f);
}

static void remove_at(const char *root, const char *rel)
{
    char full[900];
    snprintf(full, sizeof(full), "%s/%s", root, rel);
    holo_remove(full);
}

static int file_exists(const char *path) { return holo_path_state(path) == 1; }

static int read_all(const char *path, unsigned char *buf, size_t cap, size_t *len)
{
    FILE *f = fopen(path, "rb");
    size_t n;
    if (!f) return 0;
    n = fread(buf, 1, cap, f);
    fclose(f);
    if (len) *len = n;
    return 1;
}

static int contains_bytes(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    long sz;
    char *buf;
    int found = 0;
    if (!f) return 0;
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return 0; }
    buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return 0; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return 0; }
    buf[sz] = '\0';
    found = strstr(buf, needle) != NULL;
    free(buf);
    fclose(f);
    return found;
}

#define RAW_IMAGE_LEN 256
static void make_image(unsigned char *buf, const char *tag)
{
    size_t i, n = strlen(tag);
    for (i = 0; i < RAW_IMAGE_LEN; i++) buf[i] = (unsigned char)((i * 37u + 11u) & 0xffu);
    memcpy(buf, tag, n < RAW_IMAGE_LEN ? n : RAW_IMAGE_LEN);
}

/* WP06/I4 verifier hardening regressions on a valid reference release:
 *   T50  warnings[] with a non-string element -> EUNTRUSTED;
 *   T36  structural "volumes"/"index" replaced by a regular file -> EUNTRUSTED
 *        (typological precheck before catalog/index pin reads, all editions);
 *   T41  missing empty structural volumes/ or index/ -> EOFFLINE;
 *   plus 0 entries -> EUNTRUSTED (same 1..512 range as check_release.py).
 * Every mutation is applied in place and restored; the final check proves the
 * original release still verifies. */
static void test_verifier_hardening(const char *rel)
{
    char rp[900], volp[900], volalt[920], idxp[900], idxalt[920], err[512];
    char *orig = NULL, *mut = NULL, *json = NULL;
    char mrepo[900], msrc[900], mpool[900], mdest[900];
    HoloReleaseOptions opts;
    FILE *f;
    long fsz;
    int rc;
    size_t olen, pre, post;

    snprintf(rp, sizeof(rp), "%s/release.json", rel);
    snprintf(volp, sizeof(volp), "%s/volumes", rel);
    snprintf(volalt, sizeof(volalt), "%s/volumes.off", rel);
    snprintf(idxp, sizeof(idxp), "%s/index", rel);
    snprintf(idxalt, sizeof(idxalt), "%s/index.off", rel);
    f = fopen(rp, "rb");
    if (!f) { check("hardening: release.json readable", 0); return; }
    fseek(f, 0, SEEK_END); fsz = ftell(f); fseek(f, 0, SEEK_SET);
    if (fsz <= 0) { fclose(f); check("hardening: release.json non-empty", 0); return; }
    olen = (size_t)fsz;
    orig = (char *)malloc(olen + 1);
    mut = (char *)malloc(olen + 64);
    if (!orig || !mut || fread(orig, 1, olen, f) != olen) {
        fclose(f); free(orig); free(mut);
        check("hardening: release.json readable", 0);
        return;
    }
    fclose(f);
    orig[olen] = '\0';

    /* T36 needs a 0-included reference release: its volumes/ directory is
     * empty, so replacing it with a regular file does not trip a missing
     * volume-manifest pin first and the physical type check is reached. */
    snprintf(mrepo, sizeof(mrepo), "%s/harden/mini-repo", g_base);
    snprintf(msrc, sizeof(msrc), "%s/harden/mini-src", g_base);
    snprintf(mpool, sizeof(mpool), "%s/harden/mini-pool", g_base);
    snprintf(mdest, sizeof(mdest), "%s/harden/mini-ref", g_base);
    holo_remove_tree_all(mrepo); holo_remove_tree_all(msrc);
    holo_remove_tree_all(mpool); holo_remove_tree_all(mdest);
    mkdir_p(mrepo); mkdir_p(msrc);
    rc = holo_pool_init(mpool, &json, err, sizeof(err));
    if (json) { holo_pool_free(json); json = NULL; }
    if (rc == 0) {
        rc = holo_history_init(mrepo, "full", -1, -1, "repo-harden", &json, err, sizeof(err));
        if (json) { holo_history_free(json); json = NULL; }
    }
    if (rc == 0) {
        write_text_at(msrc, "shared-only.bin", "shared-only-bytes\n");
        rc = holo_history_commit(mrepo, msrc, "harden v1", mpool, "shared-only.bin", NULL, &json, err, sizeof(err));
        if (json) { holo_history_free(json); json = NULL; }
    }
    if (rc == 0) {
        memset(&opts, 0, sizeof(opts));
        opts.name = "harden-ref"; opts.version = "1.0.0"; opts.edition = HOLO_RELEASE_EDITION_REFERENCE;
        rc = holo_release_export(mrepo, mdest, &opts, &json, err, sizeof(err));
        if (json) { holo_release_free(json); json = NULL; }
    }
    check("hardening fixture: 0-included reference release exported", rc == 0 && file_exists(mdest));

    /* T50: "warnings":["<fixed>"] -> "warnings":["<fixed>",123] */
    {
        char *w = strstr(orig, "\"warnings\":[\"");
        char *close = w ? strstr(w, "\"]") : NULL;
        if (!w || !close) { check("hardening: warnings array located", 0); }
        else {
            pre = (size_t)(close + 1 - orig);
            post = olen - pre;
            memcpy(mut, orig, pre);
            memcpy(mut + pre, ",123", 4);
            memcpy(mut + pre + 4, orig + pre, post);
            mut[pre + 4 + post] = '\0';
            write_text(rp, mut);
            err[0] = '\0';
            rc = holo_release_verify(rel, 0, &json, err, sizeof(err));
            if (json) { holo_release_free(json); json = NULL; }
            check("T50 warnings with non-string element => EUNTRUSTED (16)", rc == HOLO_RELEASE_EUNTRUSTED && strstr(err, "warnings") != NULL);
            write_text(rp, orig);
        }
    }
    /* entries:[] -> EUNTRUSTED (1..512 range) */
    {
        char *e = strstr(orig, "\"entries\":[");
        char *end = NULL;
        if (e) {
            char *q = e + 11; int depth = 1;
            for (; *q; q++) {
                if (*q == '"') {
                    q++;
                    while (*q && *q != '"') { if (*q == '\\' && q[1]) q++; q++; }
                    if (!*q) break;
                } else if (*q == '[') depth++;
                else if (*q == ']') { depth--; if (depth == 0) { end = q; break; } }
            }
        }
        if (!e || !end) { check("hardening: entries array located", 0); }
        else {
            pre = (size_t)(e + 11 - orig);      /* through '[' */
            post = olen - (size_t)(end + 1 - orig);
            memcpy(mut, orig, pre);
            mut[pre] = ']';
            memcpy(mut + pre + 1, end + 1, post);
            mut[pre + 1 + post] = '\0';
            write_text(rp, mut);
            err[0] = '\0';
            rc = holo_release_verify(rel, 0, &json, err, sizeof(err));
            if (json) { holo_release_free(json); json = NULL; }
            check("release entries[] with 0 entries => EUNTRUSTED (16)", rc == HOLO_RELEASE_EUNTRUSTED && strstr(err, "entries") != NULL);
            write_text(rp, orig);
        }
    }
    free(mut);
    mut = NULL;

    /* T36: volumes/ replaced by a regular file named volumes (0-included
     * reference release, whose empty volumes/ is otherwise legal) */
    {
        char mvolp[900], mvolalt[920];
        snprintf(mvolp, sizeof(mvolp), "%s/volumes", mdest);
        snprintf(mvolalt, sizeof(mvolalt), "%s/volumes.off", mdest);
        if (rename(mvolp, mvolalt) != 0) check("hardening: 0-included volumes dir can be renamed aside", 0);
        else {
            write_text(mvolp, "not-a-directory\n");
            err[0] = '\0';
            rc = holo_release_verify(mdest, 0, &json, err, sizeof(err));
            if (json) { holo_release_free(json); json = NULL; }
            check("T36 file named volumes => EUNTRUSTED (16), names the structural path",
                  rc == HOLO_RELEASE_EUNTRUSTED && strstr(err, "volumes") != NULL && strstr(err, "directory") != NULL);
            holo_remove(mvolp);
            rename(mvolalt, mvolp);
        }
        err[0] = '\0';
        rc = holo_release_verify(mdest, 0, &json, err, sizeof(err));
        if (json) { holo_release_free(json); json = NULL; }
        check("T36 0-included reference release verifies again after restoring empty volumes/", rc == HOLO_RELEASE_OK);
    }
    /* T36b: volumes/ replaced by a regular file on the populated release is
     * also the typed UNTRUSTED case (precheck runs before catalog pin reads). */
    if (rename(volp, volalt) != 0) check("hardening: volumes dir can be renamed aside", 0);
    else {
        write_text(volp, "not-a-directory\n");
        err[0] = '\0';
        rc = holo_release_verify(rel, 0, &json, err, sizeof(err));
        if (json) { holo_release_free(json); json = NULL; }
        check("T36b populated release with file named volumes => EUNTRUSTED (16)",
              rc == HOLO_RELEASE_EUNTRUSTED && strstr(err, "volumes") != NULL && strstr(err, "directory") != NULL);
        holo_remove(volp);
        rename(volalt, volp);
    }
    /* T36c/T36d: index/ replaced by a regular file.  Before the WP06 attempt-2
     * precheck this was OFFLINE 14 ("index snapshot is missing") because the
     * index pin read ran first; both editions must now be UNTRUSTED 16. */
    {
        char midxp[900], midxalt[920];
        snprintf(midxp, sizeof(midxp), "%s/index", mdest);
        snprintf(midxalt, sizeof(midxalt), "%s/index.off", mdest);
        if (rename(midxp, midxalt) != 0) check("hardening: 0-included index dir can be renamed aside (T36c)", 0);
        else {
            write_text(midxp, "not-a-directory\n");
            err[0] = '\0';
            rc = holo_release_verify(mdest, 0, &json, err, sizeof(err));
            if (json) { holo_release_free(json); json = NULL; }
            check("T36c 0-included reference release with file named index => EUNTRUSTED (16)",
                  rc == HOLO_RELEASE_EUNTRUSTED && strstr(err, "index") != NULL && strstr(err, "directory") != NULL);
            holo_remove(midxp);
            rename(midxalt, midxp);
        }
        err[0] = '\0';
        rc = holo_release_verify(mdest, 0, &json, err, sizeof(err));
        if (json) { holo_release_free(json); json = NULL; }
        check("T36c 0-included reference release verifies again after restoring index/", rc == HOLO_RELEASE_OK);
    }
    if (rename(idxp, idxalt) != 0) check("hardening: index dir can be renamed aside (T36d)", 0);
    else {
        write_text(idxp, "not-a-directory\n");
        err[0] = '\0';
        rc = holo_release_verify(rel, 0, &json, err, sizeof(err));
        if (json) { holo_release_free(json); json = NULL; }
        check("T36d populated reference release with file named index => EUNTRUSTED (16)",
              rc == HOLO_RELEASE_EUNTRUSTED && strstr(err, "index") != NULL && strstr(err, "directory") != NULL);
        holo_remove(idxp);
        rename(idxalt, idxp);
    }
    /* T41: structural volumes/ dir missing => EOFFLINE */
    if (rename(volp, volalt) != 0) check("hardening: volumes dir can be renamed aside (T41)", 0);
    else {
        err[0] = '\0';
        rc = holo_release_verify(rel, 0, &json, err, sizeof(err));
        if (json) { holo_release_free(json); json = NULL; }
        check("T41 missing volumes/ structural dir => EOFFLINE (CLI 14)", rc == HOLO_RELEASE_EOFFLINE && strstr(err, "volumes") != NULL);
        rename(volalt, volp);
    }
    /* T41: structural index/ dir missing => EOFFLINE */
    if (rename(idxp, idxalt) != 0) check("hardening: index dir can be renamed aside (T41)", 0);
    else {
        err[0] = '\0';
        rc = holo_release_verify(rel, 0, &json, err, sizeof(err));
        if (json) { holo_release_free(json); json = NULL; }
        check("T41 missing index/ structural dir => EOFFLINE (CLI 14)", rc == HOLO_RELEASE_EOFFLINE && strstr(err, "index") != NULL);
        rename(idxalt, idxp);
    }
    err[0] = '\0';
    rc = holo_release_verify(rel, 0, &json, err, sizeof(err));
    if (json) { holo_release_free(json); json = NULL; }
    check("hardening: original release still verifies after all mutations were restored", rc == HOLO_RELEASE_OK);
    free(orig);
}

/* Build the D19 three-version fixture in a fresh repository. */
static int build_three_versions(const char *repo, const char *src, const char *mode)
{
    char err[512] = {0}, *json = NULL;
    unsigned char img[RAW_IMAGE_LEN];
    int rc;
    holo_remove_tree_all(repo);
    holo_remove_tree_all(src);
    mkdir_p(repo);
    mkdir_p(src);
    rc = holo_history_init(repo, mode, -1, -1, "repo-plan", &json, err, sizeof(err));
    if (json) holo_history_free(json);
    if (rc != 0) { printf("FAIL history_init(%s): %s\n", mode, err); g_failed++; return 0; }

    /* v1: stable readme + shared composition + first OCR text + old image */
    write_text_at(src, "notes/readme.md", "stable-readme-content\n");
    write_text_at(src, "ocr/page-0001.txt", "alpha-v1-OLDONLY-MARKER\n");
    make_image(img, "OLDIMAGE-MARKER-V1-ONLY");
    write_bytes_at(src, "images/old.bin", img, RAW_IMAGE_LEN);
    write_text_at(src, "compositions/album.json", "{\"items\":[\"ocr/page-0001.txt\",\"images/new.bin\"]}\n");
    json = NULL;
    rc = holo_history_commit(repo, src, "msg-v1-OLDCOMMIT", NULL, NULL, NULL, &json, err, sizeof(err));
    if (json) holo_history_free(json);
    if (rc != 0) { printf("FAIL commit v1: %s\n", err); g_failed++; return 0; }

    /* v2: readme/composition/old image unchanged; only OCR text changes */
    write_text_at(src, "ocr/page-0001.txt", "beta-v2-OLDONLY-MARKER\n");
    json = NULL;
    rc = holo_history_commit(repo, src, "msg-v2-OLDCOMMIT", NULL, NULL, NULL, &json, err, sizeof(err));
    if (json) holo_history_free(json);
    if (rc != 0) { printf("FAIL commit v2: %s\n", err); g_failed++; return 0; }

    /* v3: third OCR text, old image deleted, new image added */
    write_text_at(src, "ocr/page-0001.txt", "gamma-v3-CURRENT-TEXT\n");
    remove_at(src, "images/old.bin");
    make_image(img, "NEWIMAGE-CURRENT-V3");
    write_bytes_at(src, "images/new.bin", img, RAW_IMAGE_LEN);
    json = NULL;
    rc = holo_history_commit(repo, src, "msg-v3-CURRENT", NULL, NULL, NULL, &json, err, sizeof(err));
    if (json) holo_history_free(json);
    if (rc != 0) { printf("FAIL commit v3: %s\n", err); g_failed++; return 0; }
    if (strcmp(mode, "light") == 0 || strcmp(mode, "none") == 0) {
        json = NULL;
        rc = holo_history_policy(repo, mode, 1, 1, 1, &json, err, sizeof(err));
        if (json) { holo_history_free(json); json = NULL; }
        if (rc != 0) { printf("FAIL policy %s: %s\n", mode, err); g_failed++; return 0; }
    }
    return 1;
}

static int text_contains(const char *haystack, const char *needle)
{
    return haystack && strstr(haystack, needle) != NULL;
}

static int wait_for_file(const char *path)
{
    int i;
    for (i = 0; i < 600; i++) {
        if (file_exists(path)) return 1;
#ifdef _WIN32
        Sleep(25);
#else
        usleep(25000);
#endif
    }
    return 0;
}

/* Child mode for the concurrent-modification test: wait for the export's
 * ready marker (snapshot pinned), then publish a fourth commit. */
static int child_concurrent_commit(const char *repo, const char *src, const char *ready)
{
    char err[512] = {0}, *json = NULL;
    int rc;
    if (!wait_for_file(ready)) return 3;
    write_text_at(src, "ocr/page-0001.txt", "FOURTH-V4-CONCURRENT-MUST-NOT-APPEAR\n");
    rc = holo_history_commit(repo, src, "msg-v4-CONCURRENT", NULL, NULL, NULL, &json, err, sizeof(err));
    if (json) holo_history_free(json);
    return rc == 0 ? 0 : 4;
}

static int spawn_child(const char *self, const char *repo, const char *src, const char *ready)
{
#ifdef _WIN32
    intptr_t h = _spawnl(_P_NOWAIT, self, self, "--child-commit", repo, src, ready, (char *)NULL);
    int status = 0;
    if (h < 0) return -1;
    _cwait(&status, h, 0);
    return status;
#else
    pid_t pid = fork();
    int status = 0;
    if (pid < 0) return -1;
    if (pid == 0) {
        execl(self, self, "--child-commit", repo, src, ready, (char *)NULL);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
#endif
}

/* One test case: a fresh repo with the given mode, plan/export checks. */
static void test_mode(const char *mode, const char *self)
{
    char repo[700], src[700], dest[700], dest_ref[700], buf[256];
    char err[512] = {0}, *json = NULL, *json2 = NULL;
    HoloReleaseOptions opts;
    unsigned char data[512];
    size_t len = 0;
    int rc;
    char label[128];

    snprintf(repo, sizeof(repo), "%s/plan-%s/repo", g_base, mode);
    snprintf(src, sizeof(src), "%s/plan-%s/src", g_base, mode);
    snprintf(dest, sizeof(dest), "%s/plan-%s/release-std", g_base, mode);
    snprintf(dest_ref, sizeof(dest_ref), "%s/plan-%s/release-ref", g_base, mode);
    holo_remove_tree_all(dest);
    holo_remove_tree_all(dest_ref);
    if (!build_three_versions(repo, src, mode)) return;

    /* preview: standalone complete, current snapshot only */
    rc = holo_release_plan(repo, HOLO_RELEASE_EDITION_STANDALONE, &json, err, sizeof(err));
    snprintf(label, sizeof(label), "%s plan standalone ok", mode);
    check(label, rc == 0 && json != NULL);
    if (mode && json) {
        snprintf(label, sizeof(label), "%s plan source commit c-0003", mode);
        check(label, text_contains(json, "\"commit\":\"c-0003\""));
        snprintf(label, sizeof(label), "%s plan mode %s", mode, mode);
        snprintf(buf, sizeof(buf), "\"history_mode\":\"%s\"", mode);
        check(label, text_contains(json, buf));
        snprintf(label, sizeof(label), "%s plan four current entries only", mode);
        check(label, text_contains(json, "\"objects\":4,\"bytes\":"));
        check("plan has no old marker in entries", !text_contains(json, "OLDONLY") && !text_contains(json, "images/old.bin"));
        check("plan standalone complete/independent", text_contains(json, "\"complete\":true,\"standalone\":true") &&
              text_contains(json, "\"search\":true,\"read\":true,\"image\":true,\"composition\":true,\"independent\":true"));
        check("plan includes embedded-history warning", text_contains(json, "user files may embed their own history; repository export cannot remove it"));
    }
    /* plan is read-only: no reader lease left and no release created */
    {
        char readers[800], p[900];
        snprintf(readers, sizeof(readers), "%s/.holorepo/readers", repo);
        check("plan leaves no reader lease", holo_dir_is_empty(readers) != 0 || !file_exists(readers));
        snprintf(p, sizeof(p), "%s/.holorepo/CURRENT", repo);
        check("plan leaves CURRENT c-0003", read_all(p, (unsigned char *)buf, sizeof(buf) - 1, &len) && (buf[len] = '\0', strncmp(buf, "c-0003", 6) == 0));
    }
    /* same digest across full/light/none is asserted separately below */
    if (json) { holo_release_free(json); json = NULL; }

    /* reference plan on a repo with no pool entries: same physical content,
     * edition reference => standalone false, complete true */
    rc = holo_release_plan(repo, HOLO_RELEASE_EDITION_REFERENCE, &json, err, sizeof(err));
    check("reference plan ok with no pool entries", rc == 0 && json && text_contains(json, "\"edition\":\"reference\"") &&
          text_contains(json, "\"complete\":true,\"standalone\":false"));
    if (json) { holo_release_free(json); json = NULL; }

    /* clean export and verify for this mode */
    memset(&opts, 0, sizeof(opts));
    opts.name = "plan-demo"; opts.version = "1.0.0"; opts.edition = HOLO_RELEASE_EDITION_STANDALONE;
    rc = holo_release_export(repo, dest, &opts, &json, err, sizeof(err));
    snprintf(label, sizeof(label), "%s export standalone (after v4) ok", mode);
    check(label, rc == 0 && json && text_contains(json, "\"published\":true"));
    check("export after v4 still pins c-0003", json && text_contains(json, "\"commit\":\"c-0003\""));
    if (json) { holo_release_free(json); json = NULL; }
    rc = holo_release_verify(dest, 1, &json, err, sizeof(err));
    snprintf(label, sizeof(label), "%s verify deep ok", mode);
    check(label, rc == 0 && json && text_contains(json, "\"complete\":true,\"standalone\":true"));
    if (json) { holo_release_free(json); json = NULL; }

    /* read + search on the exported release (no source access) */
    {
        unsigned char img[RAW_IMAGE_LEN], expect[RAW_IMAGE_LEN];
        uint8_t *rdata = NULL;
        size_t rlen = 0;
        make_image(expect, "NEWIMAGE-CURRENT-V3");
        rc = holo_release_read(dest, "images/new.bin", &rdata, &rlen, err, sizeof(err));
        check("export image matches current v3 bytes", rc == 0 && rlen == RAW_IMAGE_LEN && memcmp(rdata, expect, RAW_IMAGE_LEN) == 0);
        if (rdata) holo_release_free(rdata);
        rdata = NULL;
        rc = holo_release_read(dest, "ocr/page-0001.txt", &rdata, &rlen, err, sizeof(err));
        check("export text is current v3", rc == 0 && rlen > 0 && memcmp(rdata, "gamma-v3-CURRENT-TEXT", 21) == 0);
        check("no old v1/v2 marker in exported text", rlen > 0 && rlen < 400 && !strstr((char *)rdata, "OLDONLY"));
        if (rdata) holo_release_free(rdata);
        rdata = NULL;
        rc = holo_release_read(dest, "compositions/album.json", &rdata, &rlen, err, sizeof(err));
        check("composition preserved byte-for-byte", rc == 0 && rlen > 0 && rlen < 400 &&
              strstr((char *)rdata, "\"ocr/page-0001.txt\",\"images/new.bin\"") != NULL);
        if (rdata) holo_release_free(rdata);
        rc = holo_release_search(dest, "gamma-v3-CURRENT", &json, err, sizeof(err));
        check("release search finds v3 text with complete=true", rc == 0 && json && text_contains(json, "\"complete\":true") && text_contains(json, "\"count\":1"));
        if (json) { holo_release_free(json); json = NULL; }
        rc = holo_release_search(dest, "OLDONLY", &json, err, sizeof(err));
        check("release search finds no old-only text", rc == 0 && json && text_contains(json, "\"hits\":[]"));
        if (json) { holo_release_free(json); json = NULL; }
    }

    /* reference edition on a repo with no pool entries */
    memset(&opts, 0, sizeof(opts));
    opts.name = "plan-ref"; opts.version = "1.0.0"; opts.edition = HOLO_RELEASE_EDITION_REFERENCE;
    rc = holo_release_export(repo, dest_ref, &opts, &json, err, sizeof(err));
    check("reference export with no pool entries ok", rc == 0 && json && text_contains(json, "\"complete\":true,\"standalone\":false"));
    if (json) { holo_release_free(json); json = NULL; }
    rc = holo_release_verify(dest_ref, 0, &json, err, sizeof(err));
    check("reference verify (no pool entries) ok but standalone false", rc == 0 && json && text_contains(json, "\"complete\":true,\"standalone\":false"));
    if (json) { holo_release_free(json); json = NULL; }
    if (strcmp(mode, "full") == 0) test_verifier_hardening(dest_ref);

    /* history-unrelated old volume missing does not block export */
    {
        char v2[800], v2off[820], p[900];
        snprintf(v2, sizeof(v2), "%s/.holorepo/volumes/vol-0002", repo);
        snprintf(v2off, sizeof(v2off), "%s/.holorepo/volumes/vol-0002.off", repo);
        rename(v2, v2off);
        rc = holo_release_plan(repo, HOLO_RELEASE_EDITION_STANDALONE, &json, err, sizeof(err));
        check("plan tolerates missing history-unrelated volume", rc == 0 && json && text_contains(json, "\"complete\":true"));
        if (json) { holo_release_free(json); json = NULL; }
        snprintf(p, sizeof(p), "%s/plan-%s/release-unrelated", g_base, mode);
        holo_remove_tree_all(p);
        memset(&opts, 0, sizeof(opts));
        opts.name = "plan-unrelated"; opts.version = "1.0.0"; opts.edition = HOLO_RELEASE_EDITION_STANDALONE;
        rc = holo_release_export(repo, p, &opts, &json, err, sizeof(err));
        check("export succeeds when only history-unrelated volume is missing", rc == 0 && json);
        if (json) { holo_release_free(json); json = NULL; }
        rename(v2off, v2);
    }

    /* necessary current volume missing: standalone plan incomplete, export fails, no overwrite */
    {
        /* Path scratch must be at least as large as sentinel + the
         * "KEEP.txt" suffix: a fixed 64-byte buffer truncated under the
         * default Windows TEMP path (".../plan-full/release-missing-new/
         * KEEP.txt"), which made this test depend on a short HOLO_TEST_ROOT. */
        char v1[800], v1off[820], p[900], sentinel[900], sbuf[1024];
        size_t slen = 0;
        snprintf(v1, sizeof(v1), "%s/.holorepo/volumes/vol-0001", repo);
        snprintf(v1off, sizeof(v1off), "%s/.holorepo/volumes/vol-0001.off", repo);
        rename(v1, v1off);
        rc = holo_release_plan(repo, HOLO_RELEASE_EDITION_STANDALONE, &json, err, sizeof(err));
        check("plan reports missing necessary entries when current mixed volume is gone",
              rc == 0 && json && text_contains(json, "\"complete\":false") && text_contains(json, "\"missing_objects\":2"));
        if (json) { holo_release_free(json); json = NULL; }
        snprintf(p, sizeof(p), "%s/plan-%s/release-missing-new", g_base, mode);
        holo_remove_tree_all(p);
        memset(&opts, 0, sizeof(opts));
        opts.name = "plan-missing"; opts.version = "1.0.0"; opts.edition = HOLO_RELEASE_EDITION_STANDALONE;
        rc = holo_release_export(repo, p, &opts, &json, err, sizeof(err));
        check("standalone missing necessary volume refused with EINCOMPLETE", rc == HOLO_RELEASE_EINCOMPLETE);
        check("refused export creates no destination", !file_exists(p));
        if (json) { holo_release_free(json); json = NULL; }
        /* existing destination is never overwritten, even on a failing export */
        snprintf(sentinel, sizeof(sentinel), "%s/plan-%s/release-missing-new", g_base, mode);
        mkdir_p(sentinel);
        snprintf(sbuf, sizeof(sbuf), "%s/KEEP.txt", sentinel);
        write_text(sbuf, "existing-release-keep\n");
        rc = holo_release_export(repo, sentinel, &opts, &json, err, sizeof(err));
        check("existing destination refused", rc == HOLO_RELEASE_EEXISTS);
        if (json) { holo_release_free(json); json = NULL; }
        check("existing destination content unchanged", contains_bytes(sbuf, "existing-release-keep"));
        /* reference edition may still export local entries, listing missing */
        snprintf(p, sizeof(p), "%s/plan-%s/release-reference-missing", g_base, mode);
        holo_remove_tree_all(p);
        opts.edition = HOLO_RELEASE_EDITION_REFERENCE; opts.name = "plan-refmiss";
        rc = holo_release_export(repo, p, &opts, &json, err, sizeof(err));
        check("reference export lists missing local entries and never claims complete",
              rc == 0 && json && text_contains(json, "\"complete\":false") && text_contains(json, "\"standalone\":false") &&
              text_contains(json, "\"missing_objects\":2"));
        if (json) { holo_release_free(json); json = NULL; }
        if (file_exists(p)) {
            rc = holo_release_verify(p, 1, &json, err, sizeof(err));
            check("reference-with-missing verify ok but incomplete", rc == 0 && json && text_contains(json, "\"complete\":false") &&
                  text_contains(json, "\"state\":\"missing\""));
            if (json) { holo_release_free(json); json = NULL; }
            rc = holo_release_read(p, "notes/readme.md", (uint8_t **)&json2, &len, err, sizeof(err));
            check("read of a missing pinned entry returns EOFFLINE with pin details",
                  rc == HOLO_RELEASE_EOFFLINE && text_contains(err, "notes/readme.md") && text_contains(err, "missing at export time"));
            if (json2) { holo_release_free(json2); json2 = NULL; }
        }
        rename(v1off, v1);
    }

    /* source history state: CURRENT c-0004, full log still visible as before */
    {
        char p[900];
        snprintf(p, sizeof(p), "%s/.holorepo/CURRENT", repo);
        check("source CURRENT untouched by failed exports", read_all(p, (unsigned char *)buf, sizeof(buf) - 1, &len) &&
              (buf[len] = 0, strncmp(buf, "c-0003", 6) == 0));
        rc = holo_history_log_json(repo, &json, err, sizeof(err));
        check("source history log still readable after exports", rc == 0 && json != NULL);
        if (json) { holo_history_free(json); json = NULL; }
    }
}

static char g_self[900];

static void test_concurrent(void)
{
    char repo[700], src[700], ready[800], out[800], text[900], cur[900];
    char err[512] = {0}, *json = NULL;
    HoloReleaseOptions opts;
    unsigned char buf[512];
    size_t len = 0;
    int rc, status = -1;
    check("self executable path resolved for child spawn", g_self[0] != '\0');
    if (!g_self[0]) return;
    snprintf(repo, sizeof(repo), "%s/concurrent/repo", g_base);
    snprintf(src, sizeof(src), "%s/concurrent/src", g_base);
    snprintf(ready, sizeof(ready), "%s/concurrent/ready.txt", g_base);
    snprintf(out, sizeof(out), "%s/concurrent/release", g_base);
    holo_remove_tree_all(out);
    if (!build_three_versions(repo, src, "full")) return;
    holo_remove(ready);
    memset(&opts, 0, sizeof(opts));
    opts.name = "concurrent"; opts.version = "1.0.0";
    opts.edition = HOLO_RELEASE_EDITION_STANDALONE; opts.pause_ms = 1800; opts.ready_file = ready;
    {
#ifdef _WIN32
        intptr_t h = _spawnl(_P_NOWAIT, g_self, g_self, "--child-commit", repo, src, ready, (char *)NULL);
        rc = holo_release_export(repo, out, &opts, &json, err, sizeof(err));
        if (h >= 0) _cwait(&status, h, 0);
#else
        pid_t pid = fork();
        if (pid == 0) { execl(g_self, g_self, "--child-commit", repo, src, ready, (char *)NULL); _exit(127); }
        rc = holo_release_export(repo, out, &opts, &json, err, sizeof(err));
        if (pid > 0) { int st = 0; if (waitpid(pid, &st, 0) > 0 && WIFEXITED(st)) status = WEXITSTATUS(st); }
#endif
        check("export during concurrent commit succeeds", rc == 0 && json != NULL);
        check("concurrent child commit completed successfully", status == 0);
    }
    check("paused export pinned c-0003 despite later c-0004", json && text_contains(json, "\"commit\":\"c-0003\""));
    if (json) { holo_release_free(json); json = NULL; }
    snprintf(cur, sizeof(cur), "%s/.holorepo/CURRENT", repo);
    check("source repo really moved to c-0004 during export", read_all(cur, buf, sizeof(buf) - 1, &len) &&
          (buf[len] = 0, strncmp((char *)buf, "c-0004", 6) == 0));
    (void)text;
    {
        uint8_t *rdata = NULL; size_t rlen = 0;
        rc = holo_release_read(out, "ocr/page-0001.txt", &rdata, &rlen, err, sizeof(err));
        check("exported text is v3, not concurrent v4", rc == 0 && rlen < 400 &&
              strstr((char *)rdata, "gamma-v3-CURRENT-TEXT") != NULL && strstr((char *)rdata, "FOURTH-V4") == NULL);
        if (rdata) holo_release_free(rdata);
    }
    rc = holo_release_verify(out, 1, &json, err, sizeof(err));
    check("concurrent-snapshot release verifies deep", rc == 0 && json && text_contains(json, "\"complete\":true"));
    if (json) { holo_release_free(json); json = NULL; }
    /* a fresh export now picks the new CURRENT c-0004 with the v4 marker */
    snprintf(out, sizeof(out), "%s/concurrent/release-v4", g_base);
    holo_remove_tree_all(out);
    memset(&opts, 0, sizeof(opts));
    opts.name = "concurrent4"; opts.version = "1.0.0"; opts.edition = HOLO_RELEASE_EDITION_STANDALONE;
    rc = holo_release_export(repo, out, &opts, &json, err, sizeof(err));
    check("fresh export after the concurrent commit pins c-0004", rc == 0 && json && text_contains(json, "\"commit\":\"c-0004\""));
    if (json) { holo_release_free(json); json = NULL; }
    {
        uint8_t *rdata = NULL; size_t rlen = 0;
        rc = holo_release_read(out, "ocr/page-0001.txt", &rdata, &rlen, err, sizeof(err));
        check("fresh export contains v4 text", rc == 0 && rlen < 400 &&
              strstr((char *)rdata, "FOURTH-V4-CONCURRENT-MUST-NOT-APPEAR") != NULL);
        if (rdata) holo_release_free(rdata);
    }
    rc = holo_release_verify(out, 1, &json, err, sizeof(err));
    check("fresh v4 release verifies deep", rc == 0 && json && text_contains(json, "\"complete\":true"));
    if (json) { holo_release_free(json); json = NULL; }
}

/* Pool / reference edition tests: shared blobs become external references in
 * reference edition and are copied into fresh volumes in standalone edition. */
static void test_pool_editions(void)
{
    char repo[700], src[700], pool[700], ref[700], std[700], p[900], err[512] = {0};
    char *json = NULL;
    HoloReleaseOptions opts;
    unsigned char img[RAW_IMAGE_LEN];
    size_t len = 0;
    int rc;
    char blob_path[900], blob_off[920];

    snprintf(repo, sizeof(repo), "%s/poolplan/repo", g_base);
    snprintf(src, sizeof(src), "%s/poolplan/src", g_base);
    snprintf(pool, sizeof(pool), "%s/poolplan/pool", g_base);
    snprintf(ref, sizeof(ref), "%s/poolplan/ref", g_base);
    snprintf(std, sizeof(std), "%s/poolplan/std", g_base);
    holo_remove_tree_all(pool); holo_remove_tree_all(repo); holo_remove_tree_all(src);
    holo_remove_tree_all(ref); holo_remove_tree_all(std);
    mkdir_p(repo); mkdir_p(src);
    rc = holo_pool_init(pool, &json, err, sizeof(err));
    if (json) { holo_pool_free(json); json = NULL; }
    check("pool init for plan test", rc == 0);
    rc = holo_history_init(repo, "light", -1, -1, "repo-poolplan", &json, err, sizeof(err));
    if (json) { holo_history_free(json); json = NULL; }
    check("pool repo init", rc == 0);
    write_text_at(src, "notes/readme.md", "stable-local-readme\n");
    write_text_at(src, "ocr/page-0001.txt", "shared-v1-text-alpha\n");
    make_image(img, "POOLIMAGE-V1");
    write_bytes_at(src, "images/p.bin", img, RAW_IMAGE_LEN);
    json = NULL;
    rc = holo_history_commit(repo, src, "pool-v1", pool, "images/p.bin,ocr/page-0001.txt", NULL, &json, err, sizeof(err));
    if (json) { holo_history_free(json); json = NULL; }
    check("pool commit with shared image and text", rc == 0);

    /* reference plan: both shared entries external, readme included */
    rc = holo_release_plan(repo, HOLO_RELEASE_EDITION_REFERENCE, &json, err, sizeof(err));
    check("reference plan marks pool entries external",
          rc == 0 && json && text_contains(json, "\"external_objects\":2") &&
          text_contains(json, "\"included_objects\":1") && text_contains(json, "\"complete\":false,\"standalone\":false") &&
          text_contains(json, "\"state\":\"external\",\"reason\":\"shared_pool_reference\""));
    if (json) { holo_release_free(json); json = NULL; }

    /* standalone plan copies/reads pool entries too */
    rc = holo_release_plan(repo, HOLO_RELEASE_EDITION_STANDALONE, &json, err, sizeof(err));
    check("standalone plan includes pool entries",
          rc == 0 && json && text_contains(json, "\"included_objects\":3") &&
          text_contains(json, "\"external_objects\":0") && text_contains(json, "\"complete\":true,\"standalone\":true"));
    if (json) { holo_release_free(json); json = NULL; }

    /* reference export: pool entries not copied, search reports incomplete */
    memset(&opts, 0, sizeof(opts));
    opts.name = "pool-ref"; opts.version = "1.0.0"; opts.edition = HOLO_RELEASE_EDITION_REFERENCE;
    rc = holo_release_export(repo, ref, &opts, &json, err, sizeof(err));
    check("reference export ok, complete=false standalone=false",
          rc == 0 && json && text_contains(json, "\"complete\":false,\"standalone\":false"));
    if (json) { holo_release_free(json); json = NULL; }
    rc = holo_release_verify(ref, 1, &json, err, sizeof(err));
    check("reference verify ok (external listed)", rc == 0 && json && text_contains(json, "\"external_objects\":2") &&
          text_contains(json, "\"external\":[") && text_contains(json, "\"path\":\"images/p.bin\""));
    if (json) { holo_release_free(json); json = NULL; }
    rc = holo_release_read(ref, "images/p.bin", (uint8_t **)&json, &len, err, sizeof(err));
    check("read external image refused with pin details",
          rc == HOLO_RELEASE_EOFFLINE && text_contains(err, "images/p.bin") && text_contains(err, "external shared-pool reference"));
    if (json) { holo_release_free(json); json = NULL; }
    rc = holo_release_read(ref, "notes/readme.md", (uint8_t **)&json, &len, err, sizeof(err));
    {
        size_t k; int found = 0;
        for (k = 0; rc == 0 && json && k + 19 <= len; k++)
            if (memcmp(json + k, "stable-local-readme", 19) == 0) { found = 1; break; }
        check("read local file in reference release succeeds", rc == 0 && len > 0 && found);
    }
    if (json) { holo_release_free(json); json = NULL; }
    rc = holo_release_search(ref, "shared-v1-text", &json, err, sizeof(err));
    check("reference search with external text is incomplete (exit 17 mapping)",
          rc == HOLO_RELEASE_EINCOMPLETE && json && text_contains(json, "\"complete\":false") &&
          text_contains(json, "\"status\":\"incomplete\"") && text_contains(json, "\"uncovered_external\":[{\"path\":\"ocr/page-0001.txt\""));
    if (json) { holo_release_free(json); json = NULL; }
    rc = holo_release_search(ref, "stable-local-readme", &json, err, sizeof(err));
    check("reference search still returns local hit while incomplete",
          rc == HOLO_RELEASE_EINCOMPLETE && json && text_contains(json, "\"hits\":[{\"sha\":") && text_contains(json, "\"count\":1"));
    if (json) { holo_release_free(json); json = NULL; }

    /* standalone export copies both pool blobs */
    memset(&opts, 0, sizeof(opts));
    opts.name = "pool-std"; opts.version = "1.0.0"; opts.edition = HOLO_RELEASE_EDITION_STANDALONE;
    rc = holo_release_export(repo, std, &opts, &json, err, sizeof(err));
    check("standalone export includes pool blobs", rc == 0 && json && text_contains(json, "\"complete\":true,\"standalone\":true"));
    if (json) { holo_release_free(json); json = NULL; }
    rc = holo_release_search(std, "shared-v1-text", &json, err, sizeof(err));
    check("standalone search finds formerly pooled text", rc == 0 && json && text_contains(json, "\"complete\":true") && text_contains(json, "\"count\":1"));
    if (json) { holo_release_free(json); json = NULL; }

    /* now remove the shared image blob: source still has commit; standalone must fail, reference still exports */
    {
        char sha[65];
        holo_sha256_hex(img, RAW_IMAGE_LEN, sha);
        snprintf(blob_path, sizeof(blob_path), "%s/blobs/%s", pool, sha);
        snprintf(blob_off, sizeof(blob_off), "%s.off", blob_path);
        check("shared image blob exists in pool before removal", file_exists(blob_path));
        if (file_exists(blob_path)) rename(blob_path, blob_off);
    }
    rc = holo_release_plan(repo, HOLO_RELEASE_EDITION_STANDALONE, &json, err, sizeof(err));
    check("standalone plan after pool blob loss reports missing", rc == 0 && json && text_contains(json, "\"complete\":false") &&
          text_contains(json, "\"missing_objects\":1"));
    if (json) { holo_release_free(json); json = NULL; }
    {
        char newdest[800];
        snprintf(newdest, sizeof(newdest), "%s/poolplan/std-missing", g_base);
        holo_remove_tree_all(newdest);
        opts.edition = HOLO_RELEASE_EDITION_STANDALONE; opts.name = "pool-std2";
        rc = holo_release_export(repo, newdest, &opts, &json, err, sizeof(err));
        check("standalone export with missing pool blob refused (EINCOMPLETE), no dest",
              rc == HOLO_RELEASE_EINCOMPLETE && !file_exists(newdest));
        if (json) { holo_release_free(json); json = NULL; }
        snprintf(newdest, sizeof(newdest), "%s/poolplan/ref-missingpool", g_base);
        holo_remove_tree_all(newdest);
        opts.edition = HOLO_RELEASE_EDITION_REFERENCE; opts.name = "pool-ref2";
        rc = holo_release_export(repo, newdest, &opts, &json, err, sizeof(err));
        check("reference export still succeeds when pool blob is offline, never complete",
              rc == 0 && json && text_contains(json, "\"complete\":false"));
        if (json) { holo_release_free(json); json = NULL; }
    }
    /* restore pool blob for cleanliness */
    if (file_exists(blob_off)) rename(blob_off, blob_path);
    (void)p;
}

int main(int argc, char **argv)
{
    char err[256] = {0};
    if (argc >= 5 && strcmp(argv[1], "--child-commit") == 0)
        return child_concurrent_commit(argv[2], argv[3], argv[4]);
    {
        const char *env = getenv("HOLO_TEST_ROOT");
        const char *tmp = getenv("TEMP");
        if (env && env[0]) snprintf(g_base, sizeof(g_base), "%s", env);
        else if (tmp && tmp[0]) snprintf(g_base, sizeof(g_base), "%s/holo-wp04-plan-test", tmp);
        else snprintf(g_base, sizeof(g_base), "%s", "holo-wp04-plan-test");
    }
    mkdir_p(g_base);
    holo_remove_tree_all(g_base);
    mkdir_p(g_base);
#ifdef _WIN32
    if (!_fullpath(g_self, argv[0], sizeof(g_self))) g_self[0] = '\0';
#else
    if (!realpath(argv[0], g_self)) g_self[0] = '\0';
#endif
    printf("export-plan-test base=%s\n", g_base);

    test_mode("full", argv[0]);
    test_mode("light", argv[0]);
    test_mode("none", argv[0]);
    test_pool_editions();
    test_concurrent();

    /* three modes: snapshot digest must be identical for the same current tree */
    {
        char *j1 = NULL, *j2 = NULL, *j3 = NULL;
        char d1[65] = {0}, d2[65] = {0}, d3[65] = {0};
        char r[700];
        int a, b, c;
        snprintf(r, sizeof(r), "%s/plan-full/repo", g_base); a = holo_release_plan(r, 0, &j1, err, sizeof(err));
        snprintf(r, sizeof(r), "%s/plan-light/repo", g_base); b = holo_release_plan(r, 0, &j2, err, sizeof(err));
        snprintf(r, sizeof(r), "%s/plan-none/repo", g_base); c = holo_release_plan(r, 0, &j3, err, sizeof(err));
        check("plans for full/light/none all succeed", a == 0 && b == 0 && c == 0);
#define EXTRACT_DIGEST(j, out) do { const char *q = (j) ? strstr((j), "\"digest\":\"") : NULL; if (q) memcpy((out), q + 10, 64); } while (0)
        EXTRACT_DIGEST(j1, d1); EXTRACT_DIGEST(j2, d2); EXTRACT_DIGEST(j3, d3);
        check("same current tree gives the same snapshot digest across full/light/none",
              d1[0] && strcmp(d1, d2) == 0 && strcmp(d1, d3) == 0);
        if (j1) holo_release_free(j1);
        if (j2) holo_release_free(j2);
        if (j3) holo_release_free(j3);
    }

    printf("%s: %d checks, %d failed\n", g_failed ? "FAIL" : "PASS", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
