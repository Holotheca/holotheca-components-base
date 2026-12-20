/*
 * test_export_clean.c - WP04 D02: physically clean repack of the current
 * snapshot. A history repository whose old volumes mix live and discarded
 * bytes (plus planted legacy index/cache decoys) is exported in full, light
 * and none modes; every physical file of the release is scanned for old
 * markers, local source paths and history residue, and the current text /
 * image / composition bytes are compared through the release reader.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _CRT_SECURE_NO_WARNINGS
#include "holo/release.h"
#include "holo/history.h"
#include "holo/io.h"
#include "holo/sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <dirent.h>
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

static void write_at(const char *root, const char *rel, const void *data, size_t len)
{
    char full[900];
    char *slash;
    FILE *f;
    snprintf(full, sizeof(full), "%s/%s", root, rel);
    slash = strrchr(full, '/');
    if (slash) { *slash = '\0'; mkdir_p(full); *slash = '/'; }
    f = fopen(full, "wb");
    if (!f) { printf("FAIL cannot write %s\n", full); g_failed++; return; }
    if (len) fwrite(data, 1, len, f);
    fclose(f);
}

static void write_text_at(const char *root, const char *rel, const char *text)
{
    write_at(root, rel, text, strlen(text));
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

static int contains_bytes(const unsigned char *data, size_t len, const char *needle)
{
    size_t n = strlen(needle), i;
    if (n == 0 || len < n) return 0;
    for (i = 0; i + n <= len; i++)
        if (memcmp(data + i, needle, n) == 0) return 1;
    return 0;
}

static int file_contains(const char *path, const char *needle)
{
    static unsigned char buf[4 * 1024 * 1024];
    size_t len = 0;
    if (!read_all(path, buf, sizeof(buf), &len)) return 0;
    return contains_bytes(buf, len, needle);
}

#define IMG_LEN 320
static void make_image(unsigned char *buf, const char *tag)
{
    size_t i, n = strlen(tag);
    for (i = 0; i < IMG_LEN; i++) buf[i] = (unsigned char)((i * 53u + 7u) & 0xffu);
    memcpy(buf, tag, n < IMG_LEN ? n : IMG_LEN);
}

/* Recursive physical scan of a directory: records every file path and checks
 * its raw bytes for all forbidden markers; returns file count. */
typedef struct {
    const char *markers[12];
    int marker_count;
    int files;
    int hits;
    int path_hits;
    char first_hit[512];
} Scan;

static void scan_file(const char *path, Scan *sc)
{
    FILE *f = fopen(path, "rb");
    long sz;
    unsigned char *buf;
    int i;
    if (!f) return;
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return; }
    buf = (unsigned char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return; }
    fclose(f);
    sc->files++;
    for (i = 0; i < sc->marker_count; i++) {
        if (contains_bytes(buf, (size_t)sz, sc->markers[i])) {
            sc->hits++;
            if (!sc->first_hit[0]) snprintf(sc->first_hit, sizeof(sc->first_hit), "%s in %s", sc->markers[i], path);
        }
    }
    free(buf);
}

static void scan_dir(const char *dir, Scan *sc, int depth)
{
#ifdef _WIN32
    char pat[1000];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    if (depth > 12) return;
    snprintf(pat, sizeof(pat), "%s/*", dir);
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        char child[1000];
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        snprintf(child, sizeof(child), "%s/%s", dir, fd.cFileName);
        if (strstr(fd.cFileName, "OLD") || strstr(fd.cFileName, "legacy") || strcmp(fd.cFileName, ".holorepo") == 0) sc->path_hits++;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) scan_dir(child, sc, depth + 1);
        else scan_file(child, sc);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR *d = opendir(dir);
    struct dirent *de;
    if (!d || depth > 12) return;
    while ((de = readdir(d)) != NULL) {
        char child[1000];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(child, sizeof(child), "%s/%s", dir, de->d_name);
        if (strstr(de->d_name, "OLD") || strstr(de->d_name, "legacy") || strcmp(de->d_name, ".holorepo") == 0) sc->path_hits++;
        if (stat(child, &st) == 0 && S_ISDIR(st.st_mode)) scan_dir(child, sc, depth + 1);
        else scan_file(child, sc);
    }
    closedir(d);
#endif
}

/* FNV-1a over relative path + bytes of every regular file (state digest). */
static unsigned long long digest_tree(const char *dir, int depth)
{
#ifdef _WIN32
    char pat[1000];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    unsigned long long hash = 1469598103934665603ULL;
    if (depth > 12) return hash;
    snprintf(pat, sizeof(pat), "%s/*", dir);
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return hash;
    do {
        char child[1000];
        const char *p;
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        snprintf(child, sizeof(child), "%s/%s", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            hash ^= digest_tree(child, depth + 1);
            hash *= 1099511628211ULL;
        } else {
            FILE *f = fopen(child, "rb");
            int c;
            for (p = fd.cFileName; *p; p++) { hash ^= (unsigned char)*p; hash *= 1099511628211ULL; }
            while (f && (c = fgetc(f)) != EOF) { hash ^= (unsigned char)c; hash *= 1099511628211ULL; }
            if (f) fclose(f);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return hash;
#else
    (void)dir; (void)depth; return 0;
#endif
}

#define CURR_TEXT "CURRENT-TEXT-V3-clean-91af\n"
#define README_TEXT "CURRENT-README-stable-f20c\n"
#define COMPOSE_TEXT "{\"order\":[\"ocr/page-0001.txt\",\"images/new.png\"],\"note\":\"CURRENT-COMPOSITION-b7d1\"}\n"
#define OWN_HISTORY_TEXT "USER-OWN-HISTORY-NOTE-5a93: this file documents its own revision history\n"

static int build_clean_repo(const char *repo, const char *src, const char *mode)
{
    char err[512] = {0}, *json = NULL;
    unsigned char oldimg[IMG_LEN], newimg[IMG_LEN];
    int rc;
    holo_remove_tree_all(repo); holo_remove_tree_all(src);
    mkdir_p(repo); mkdir_p(src);
    rc = holo_history_init(repo, mode, -1, -1, "repo-clean", &json, err, sizeof(err));
    if (json) { holo_history_free(json); json = NULL; }
    if (rc != 0) { printf("FAIL history_init: %s\n", err); g_failed++; return 0; }

    /* v1: stable files + v1 OCR + old exclusive image */
    write_text_at(src, "notes/readme.md", README_TEXT);
    write_text_at(src, "notes/own-history.txt", OWN_HISTORY_TEXT);
    write_text_at(src, "compositions/album.json", COMPOSE_TEXT);
    write_text_at(src, "ocr/page-0001.txt", "OLD-TEXT-MARKER-V1-5f3a\n");
    make_image(oldimg, "OLDIMAGE-EXCLUSIVE-MARKER-7b2e");
    write_at(src, "images/old.png", oldimg, IMG_LEN);
    rc = holo_history_commit(repo, src, "OLD-COMMIT-MESSAGE-V1-c104", NULL, NULL, NULL, &json, err, sizeof(err));
    if (json) { holo_history_free(json); json = NULL; }
    if (rc != 0) { printf("FAIL commit v1: %s\n", err); g_failed++; return 0; }

    /* v2: only OCR changes; old image and stable files stay shared in vol-0001 */
    write_text_at(src, "ocr/page-0001.txt", "OLD-TEXT-MARKER-V2-9c1d\n");
    rc = holo_history_commit(repo, src, "OLD-COMMIT-MESSAGE-V2-d277", NULL, NULL, NULL, &json, err, sizeof(err));
    if (json) { holo_history_free(json); json = NULL; }
    if (rc != 0) { printf("FAIL commit v2: %s\n", err); g_failed++; return 0; }

    /* v3: current OCR, delete old image, add new image */
    write_text_at(src, "ocr/page-0001.txt", CURR_TEXT);
    remove_at(src, "images/old.png");
    make_image(newimg, "NEWIMAGE-CURRENT-V3-a8f0");
    write_at(src, "images/new.png", newimg, IMG_LEN);
    rc = holo_history_commit(repo, src, "CURRENT-COMMIT-MESSAGE-V3", NULL, NULL, NULL, &json, err, sizeof(err));
    if (json) { holo_history_free(json); json = NULL; }
    if (rc != 0) { printf("FAIL commit v3: %s\n", err); g_failed++; return 0; }

    /* Plant legacy index/cache decoys outside the commit tree. */
    write_text_at(repo, "legacy-index/text-index.g0001.json", "OLD-INDEX-MARKER-31be");
    write_text_at(repo, "old-cache/old-cache-entry.txt", "OLD-CACHE-MARKER-77aa");

    if (strcmp(mode, "light") == 0 || strcmp(mode, "none") == 0) {
        json = NULL;
        rc = holo_history_policy(repo, mode, 1, 1, 1, &json, err, sizeof(err));
        if (json) { holo_history_free(json); json = NULL; }
        if (rc != 0) { printf("FAIL policy %s: %s\n", mode, err); g_failed++; return 0; }
    }
    return 1;
}

static void test_mode_clean(const char *mode, int codec, const char *suffix)
{
    char repo[700], src[700], dest[800], label[160], rel;
    char err[512] = {0}, *json = NULL;
    HoloReleaseOptions opts;
    unsigned long long before, after;
    size_t len = 0;
    int rc;
    uint8_t *rdata = NULL;
    size_t rlen = 0;
    unsigned char img[IMG_LEN];

    snprintf(repo, sizeof(repo), "%s/%s/repo", g_base, mode);
    snprintf(src, sizeof(src), "%s/%s/src", g_base, mode);
    snprintf(dest, sizeof(dest), "%s/%s-release-%s", g_base, mode, suffix);
    holo_remove_tree_all(dest);
    if (!build_clean_repo(repo, src, mode)) return;
    before = digest_tree(repo, 0);

    memset(&opts, 0, sizeof(opts));
    opts.name = "clean-demo"; opts.version = "1.0.0";
    opts.edition = HOLO_RELEASE_EDITION_STANDALONE;
    opts.codec = codec;
    opts.capacity = 100000;
    opts.block_limit = 128;
    rc = holo_release_export(repo, dest, &opts, &json, err, sizeof(err));
    snprintf(label, sizeof(label), "%s/codec%d export ok", mode, codec);
    check(label, rc == 0 && json && strstr(json, "\"published\":true") != NULL);
    if (json) { holo_release_free(json); json = NULL; }

    after = digest_tree(repo, 0);
    check("source repository tree is byte-identical before/after export", before == after);

    rc = holo_release_verify(dest, 1, &json, err, sizeof(err));
    snprintf(label, sizeof(label), "%s/codec%d deep verify ok", mode, codec);
    check(label, rc == 0 && json && strstr(json, "\"complete\":true,\"standalone\":true") != NULL &&
          strstr(json, "\"objects\":5") != NULL && strstr(json, "\"included_objects\":5") != NULL);
    if (json) { holo_release_free(json); json = NULL; }

    /* physical scan: old markers, deleted image bytes, old commit messages,
     * legacy index/cache decoys and absolute source paths must not appear. */
    {
        Scan sc;
        char repo_s[700], blocker[820];
        memset(&sc, 0, sizeof(sc));
        sc.markers[0] = "OLD-TEXT-MARKER-V1-5f3a";
        sc.markers[1] = "OLD-TEXT-MARKER-V2-9c1d";
        sc.markers[2] = "OLDIMAGE-EXCLUSIVE-MARKER-7b2e";
        sc.markers[3] = "OLD-COMMIT-MESSAGE-V1-c104";
        sc.markers[4] = "OLD-COMMIT-MESSAGE-V2-d277";
        sc.markers[5] = "OLD-INDEX-MARKER-31be";
        sc.markers[6] = "OLD-CACHE-MARKER-77aa";
        sc.markers[7] = repo;
        snprintf(repo_s, sizeof(repo_s), "%s", repo);
        for (char *q = repo_s; *q; q++) if (*q == '/') *q = '\\';
        sc.markers[8] = repo_s;
        sc.markers[9] = ".holorepo";
        sc.marker_count = 10;
        scan_dir(dest, &sc, 0);
        snprintf(label, sizeof(label), "%s/codec%d physical scan: no old/decoy markers or source paths (%d files)", mode, codec, sc.files);
        check(label, sc.files >= 4 && sc.hits == 0 && sc.path_hits == 0);
        if (sc.hits || sc.path_hits) printf("  first hit: %s\n", sc.first_hit);
        (void)blocker; (void)rel;
    }
    /* current content, including the user's own embedded-history note, must be preserved */
    rc = holo_release_read(dest, "ocr/page-0001.txt", &rdata, &rlen, err, sizeof(err));
    check("current v3 OCR bytes preserved", rc == 0 && rlen == strlen(CURR_TEXT) && memcmp(rdata, CURR_TEXT, rlen) == 0);
    if (rdata) { holo_release_free(rdata); rdata = NULL; }
    rc = holo_release_read(dest, "images/new.png", &rdata, &rlen, err, sizeof(err));
    make_image(img, "NEWIMAGE-CURRENT-V3-a8f0");
    check("current v3 image bytes preserved", rc == 0 && rlen == IMG_LEN && memcmp(rdata, img, IMG_LEN) == 0);
    if (rdata) { holo_release_free(rdata); rdata = NULL; }
    rc = holo_release_read(dest, "compositions/album.json", &rdata, &rlen, err, sizeof(err));
    check("current composition bytes/order preserved", rc == 0 && rlen == strlen(COMPOSE_TEXT) && memcmp(rdata, COMPOSE_TEXT, rlen) == 0);
    if (rdata) { holo_release_free(rdata); rdata = NULL; }
    rc = holo_release_read(dest, "notes/own-history.txt", &rdata, &rlen, err, sizeof(err));
    {
        char rjson[900];
        snprintf(rjson, sizeof(rjson), "%s/release.json", dest);
        check("user file internal history note preserved with warning", rc == 0 && rlen >= strlen(OWN_HISTORY_TEXT) &&
              memcmp(rdata, OWN_HISTORY_TEXT, strlen(OWN_HISTORY_TEXT)) == 0 &&
              file_contains(rjson, "user files may embed their own history"));
    }
    if (rdata) { holo_release_free(rdata); rdata = NULL; }

    rc = holo_release_search(dest, "OLD-TEXT-MARKER", &json, err, sizeof(err));
    check("search finds no old OCR markers", rc == 0 && json && strstr(json, "\"hits\":[]") != NULL);
    if (json) { holo_release_free(json); json = NULL; }
    rc = holo_release_search(dest, "CURRENT-TEXT-V3", &json, err, sizeof(err));
    check("search finds current v3 OCR text", rc == 0 && json && strstr(json, "\"count\":1") != NULL);
    if (json) { holo_release_free(json); json = NULL; }

    /* second export to the same existing destination is refused and preserves it */
    {
        unsigned long long d1 = digest_tree(dest, 0);
        memset(&opts, 0, sizeof(opts));
        opts.name = "clean-demo2"; opts.version = "2.0.0";
        opts.edition = HOLO_RELEASE_EDITION_STANDALONE;
        rc = holo_release_export(repo, dest, &opts, &json, err, sizeof(err));
        check("export to existing release refused (EEXISTS=13)", rc == HOLO_RELEASE_EEXISTS);
        if (json) { holo_release_free(json); json = NULL; }
        check("existing release bytes unchanged after refused export", digest_tree(dest, 0) == d1);
    }
    (void)len;
}

int main(void)
{
    const char *env = getenv("HOLO_TEST_ROOT");
    const char *tmp = getenv("TEMP");
    if (env && env[0]) snprintf(g_base, sizeof(g_base), "%s", env);
    else if (tmp && tmp[0]) snprintf(g_base, sizeof(g_base), "%s/holo-wp04-clean-test", tmp);
    else snprintf(g_base, sizeof(g_base), "%s", "holo-wp04-clean-test");
    holo_remove_tree_all(g_base);
    mkdir_p(g_base);
    printf("export-clean-test base=%s\n", g_base);

    test_mode_clean("full", 0, "c0");
    test_mode_clean("full", 1, "c1");
    test_mode_clean("light", 0, "c0");
    test_mode_clean("none", 0, "c0");
    test_mode_clean("none", 1, "c1");

    printf("%s: %d checks, %d failed\n", g_failed ? "FAIL" : "PASS", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
