/* SPDX-License-Identifier: Apache-2.0
 *
 * B05: append commit and atomic publish.
 *   - short chunk write, manifest write failure, failure after chunks,
 *     simulated and real catalog replace failure;
 *   - occupied volume id is skipped, never overwritten;
 *   - write lock held by a live pid refuses a writer; a stale lock is reclaimed;
 *   - two concurrent writer processes both land (one retries on the lock);
 *   - after every failure the old catalog and every old volume byte are
 *     unchanged and reopening sees exactly the old state; after success old
 *     volumes are unchanged and the new state is complete;
 *   - a first create that fails leaves no catalog ("explicitly absent").
 *
 * Writes only under %TEMP%/holo-b05-<pid> (the harness sets TEMP to G:).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#include <windows.h>
#define get_pid() _getpid()
#define test_mkdir(p) _mkdir(p)
#define test_sleep(ms) Sleep((DWORD)(ms))
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_pid() getpid()
#define test_mkdir(p) mkdir(p, 0777)
#define test_sleep(ms) usleep((useconds_t)((ms) * 1000))
#endif

#include "holo/io.h"
#include "holo/json.h"
#include "holo/sha256.h"
#include "holo/volume.h"

static int failures = 0;
static int checks = 0;

static void check(const char *name, int condition) {
    checks++;
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static char g_base[512];

static void tpath(char *out, size_t cap, const char *name) {
    snprintf(out, cap, "%s/%s", g_base, name);
}

static unsigned char *read_all(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) {
        fclose(f);
        return NULL;
    }
    unsigned char *buf = (unsigned char *)malloc((size_t)n + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    buf[n] = 0;
    *len = (size_t)n;
    return buf;
}

static int write_all(const char *path, const void *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return -1;
    }
    int ok = (len == 0 || fwrite(data, 1, len, f) == len);
    fclose(f);
    return ok ? 0 : -1;
}

static int file_sha_hex(const char *path, char out[65]) {
    size_t len = 0;
    unsigned char *data = read_all(path, &len);
    if (data == NULL) {
        return -1;
    }
    holo_sha256_hex(data, len, out);
    free(data);
    return 0;
}

typedef struct Snap {
    char catalog[65];
    int count;
    char label[128][256];
    char sha[128][65];
} Snap;

/* Snapshots the catalog plus every manifest and part reachable from it. */
static int snap_set(const char *dir, Snap *s) {
    memset(s, 0, sizeof(*s));
    char cpath[700];
    snprintf(cpath, sizeof(cpath), "%s/volume-set.json", dir);
    if (file_sha_hex(cpath, s->catalog) != 0) {
        return -1;
    }
    size_t len = 0;
    unsigned char *bytes = read_all(cpath, &len);
    if (bytes == NULL) {
        return -1;
    }
    char jerr[128] = {0};
    HoloJson *doc = holo_json_parse((const char *)bytes, len, jerr, sizeof(jerr));
    free(bytes);
    if (doc == NULL) {
        return -1;
    }
    const HoloJsonValue *root = holo_json_root(doc);
    const HoloJsonValue *vols = holo_json_get(root, "volumes");
    for (size_t i = 0; vols != NULL && i < holo_json_size(vols); i++) {
        const HoloJsonValue *v = holo_json_at(vols, i);
        const char *id = holo_json_get_string(holo_json_get(v, "id"), NULL);
        const char *man = holo_json_get_string(holo_json_get(v, "manifest"), NULL);
        if (id == NULL || man == NULL) {
            continue;
        }
        char ppath[900];
        snprintf(ppath, sizeof(ppath), "%s/%s", dir, man);
        char hex[65];
        if (file_sha_hex(ppath, hex) == 0 && s->count < 128) {
            snprintf(s->label[s->count], sizeof(s->label[s->count]), "manifest/%s", id);
            memcpy(s->sha[s->count], hex, 65);
            s->count++;
        }
        const HoloJsonValue *parts = holo_json_get(v, "parts");
        for (size_t p = 0; parts != NULL && p < holo_json_size(parts); p++) {
            const char *rel = holo_json_get_string(
                holo_json_get(holo_json_at(parts, p), "path"), NULL);
            if (rel == NULL) {
                continue;
            }
            snprintf(ppath, sizeof(ppath), "%s/%s", dir, rel);
            if (file_sha_hex(ppath, hex) == 0 && s->count < 128) {
                snprintf(s->label[s->count], sizeof(s->label[s->count]), "part/%s", rel);
                memcpy(s->sha[s->count], hex, 65);
                s->count++;
            }
        }
    }
    holo_json_free(doc);
    return 0;
}

/* every pre-existing file in `old` still has the same digest in `now` */
static int snap_old_files_unchanged(const Snap *old, const Snap *now) {
    for (int i = 0; i < old->count; i++) {
        int found = 0;
        for (int j = 0; j < now->count; j++) {
            if (strcmp(old->label[i], now->label[j]) == 0) {
                found = strcmp(old->sha[i], now->sha[j]) == 0;
                break;
            }
        }
        if (!found) {
            return 0;
        }
    }
    return 1;
}

static int status_ok(const char *dir, int want_objects, int want_generation, int want_new_volume) {
    char *json = NULL, error[512] = {0};
    int rc = holo_volume_status(dir, &json, error, sizeof(error));
    if (rc != 0 || json == NULL) {
        free(json);
        return 0;
    }
    char want[128];
    int ok = 1;
    snprintf(want, sizeof(want), "\"status\":\"ok\"");
    ok = ok && strstr(json, want) != NULL;
    snprintf(want, sizeof(want), "\"objects\":%d", want_objects);
    ok = ok && strstr(json, want) != NULL;
    snprintf(want, sizeof(want), "\"generation\":%d", want_generation);
    ok = ok && strstr(json, want) != NULL;
    if (want_new_volume >= 1) {
        snprintf(want, sizeof(want), "\"id\":\"vol-%04d\"", want_new_volume);
        ok = ok && strstr(json, want) != NULL;
    }
    if (!ok) {
        printf("INFO status was: %.600s\n", json);
    }
    holo_volume_free(json);
    return ok;
}

static int verify_deep_ok(const char *dir) {
    char *json = NULL, error[512] = {0};
    int rc = holo_volume_verify(dir, 1, &json, error, sizeof(error));
    int ok = rc == 0 && json != NULL && strstr(json, "\"verified\":true") != NULL;
    if (!ok) {
        printf("INFO verify rc=%d err=%s json=%.400s\n", rc, error,
               json == NULL ? "" : json);
    }
    holo_volume_free(json);
    return ok;
}

static const char *TEXT = "alpha beta gamma";
static const char *IMG = "PNG-IMAGE-BYTES-0123";
static const char *NEW_NOTE = "collation note one";
static const char *NEW_NOTE2 = "collation note two";

static int base_inputs(HoloVolumeInput *in, const char **text_name, const char **img_name) {
    static const char *tn = "texts/a.txt";
    static const char *im = "images/p.bin";
    *text_name = tn;
    *img_name = im;
    in[0].name = tn;
    in[0].purpose = "text";
    in[0].kind = "text";
    in[0].group = "text";
    in[0].names = NULL;
    in[0].name_count = 0;
    in[0].data = (const uint8_t *)TEXT;
    in[0].len = strlen(TEXT);
    in[0].deps = NULL;
    in[0].dep_count = 0;
    in[1].name = im;
    in[1].purpose = "images";
    in[1].kind = "image";
    in[1].group = "images";
    in[1].names = NULL;
    in[1].name_count = 0;
    in[1].data = (const uint8_t *)IMG;
    in[1].len = strlen(IMG);
    in[1].deps = NULL;
    in[1].dep_count = 0;
    return 2;
}

static void base_opts(HoloVolumePlanOptions *o, const char *set_id) {
    memset(o, 0, sizeof(*o));
    o->set_id = set_id;
    o->strategy = HOLO_VOLUME_STRATEGY_PURPOSE;
    o->capacity = 256;
    o->block_limit = 64;
    o->codec = 0;
}

static void note_input(HoloVolumeInput *in, const char *name, const char *content) {
    memset(in, 0, sizeof(*in));
    in->name = name;
    in->purpose = "notes";
    in->kind = "collation";
    in->group = "notes";
    in->data = (const uint8_t *)content;
    in->len = strlen(content);
}

static int read_matches(const char *dir, const char *name, const char *expect) {
    uint8_t *data = NULL;
    size_t len = 0;
    char error[512] = {0};
    int rc = holo_volume_read(dir, name, &data, &len, error, sizeof(error));
    int ok = rc == 0 && len == strlen(expect) && memcmp(data, expect, len) == 0;
    if (!ok) {
        printf("INFO read %s rc=%d err=%s len=%lu\n", name, rc, error,
               (unsigned long)len);
    }
    free(data);
    return ok;
}

static int new_vol_files(const char *dir, int id, int *chunks_present) {
    char path[700];
    int present = 0;
    *chunks_present = 0;
    snprintf(path, sizeof(path), "%s/volumes/vol-%04d.json", dir, id);
    present += holo_path_state(path) == 1;
    for (int c = 1; c <= 8; c++) {
        snprintf(path, sizeof(path), "%s/volumes/vol-%04d.part-%04d.chunk", dir, id, c);
        if (holo_path_state(path) == 1) {
            present++;
            (*chunks_present)++;
        }
    }
    return present;
}

/* worker mode: append one object, retrying while the write lock is held */
static int worker_main(const char *dir, const char *payload, const char *name) {
    HoloVolumeInput in;
    note_input(&in, name, payload);
    for (int attempt = 0; attempt < 600; attempt++) {
        HoloVolumePlanOptions o;
        base_opts(&o, "unused");
        char error[512] = {0};
        int rc = holo_volume_append(dir, &in, 1, &o, NULL, error, sizeof(error));
        if (rc == 0) {
            return 0;
        }
        if (rc != HOLO_VOLUME_ELOCKED) {
            fprintf(stderr, "worker %s: append failed rc=%d err=%s\n", name, rc, error);
            return 1;
        }
        test_sleep(3);
    }
    fprintf(stderr, "worker %s: gave up on the lock\n", name);
    return 1;
}

int main(int argc, char **argv) {
    if (argc >= 5 && strcmp(argv[1], "--worker") == 0) {
        return worker_main(argv[2], argv[3], argv[4]);
    }
    char error[1024] = {0};
    const char *tmp = getenv("TEMP");
    if (tmp == NULL || tmp[0] == '\0') {
        tmp = getenv("TMP");
    }
    if (tmp == NULL || tmp[0] == '\0') {
        tmp = ".";
    }
    snprintf(g_base, sizeof(g_base), "%s/holo-b05-%d", tmp, (int)get_pid());
    test_mkdir(g_base);

    HoloVolumeInput base[2];
    const char *tn = NULL, *im = NULL;
    base_inputs(base, &tn, &im);

    /* 1. first create fails: the set explicitly does not exist afterwards */
    {
        char dir[512];
        tpath(dir, sizeof(dir), "first-fail");
        HoloVolumePlanOptions o;
        base_opts(&o, "first-fail");
        holo_volume_set_fault(HOLO_VOLUME_FAULT_SHORT_CHUNK);
        error[0] = 0;
        int rc = holo_volume_create(dir, base, 2, &o, NULL, error, sizeof(error));
        holo_volume_set_fault(HOLO_VOLUME_FAULT_NONE);
        check("create with a short chunk write fails", rc != 0);
        char cpath[700];
        snprintf(cpath, sizeof(cpath), "%s/volume-set.json", dir);
        check("failed first create leaves no catalog", holo_path_state(cpath) == 0);
        char *json = NULL;
        error[0] = 0;
        int src = holo_volume_status(dir, &json, error, sizeof(error));
        check("status of the failed first create is NOT_FOUND (not an empty set)",
              src == HOLO_VOLUME_ENOTFOUND && json == NULL);
        error[0] = 0;
        src = holo_volume_verify(dir, 0, &json, error, sizeof(error));
        check("verify of the failed first create is NOT_FOUND", src == HOLO_VOLUME_ENOTFOUND);
        error[0] = 0;
        uint8_t *data = NULL;
        size_t len = 0;
        src = holo_volume_read(dir, "texts/a.txt", &data, &len, error, sizeof(error));
        check("read of the failed first create is NOT_FOUND",
              src == HOLO_VOLUME_ENOTFOUND && data == NULL);
        free(data);
        check("failed first create did not leave the target directory",
              holo_path_state(dir) == 0);
        /* retry without the fault succeeds */
        error[0] = 0;
        rc = holo_volume_create(dir, base, 2, &o, NULL, error, sizeof(error));
        check("retrying the first create succeeds", rc == 0);
        check("first create: old/new state is complete", verify_deep_ok(dir));
    }

    /* 2. base set for the append failure matrix */
    char set_dir[512];
    tpath(set_dir, sizeof(set_dir), "base");
    HoloVolumePlanOptions opts;
    base_opts(&opts, "b05");
    error[0] = 0;
    int rc = holo_volume_create(set_dir, base, 2, &opts, NULL, error, sizeof(error));
    check("base create succeeds", rc == 0);
    Snap before;
    check("base snapshot readable", snap_set(set_dir, &before) == 0 && before.count >= 3);
    check("base status is ok with 2 objects and generation 1",
          status_ok(set_dir, 2, 1, -1));
    check("base deep verify passes", verify_deep_ok(set_dir));

    /* 2a. short chunk write during append */
    {
        HoloVolumeInput in;
        note_input(&in, "notes/one.txt", NEW_NOTE);
        HoloVolumePlanOptions o;
        base_opts(&o, "b05");
        holo_volume_set_fault(HOLO_VOLUME_FAULT_SHORT_CHUNK);
        error[0] = 0;
        rc = holo_volume_append(set_dir, &in, 1, &o, NULL, error, sizeof(error));
        holo_volume_set_fault(HOLO_VOLUME_FAULT_NONE);
        check("append with a short chunk write fails", rc != 0);
        Snap now;
        snap_set(set_dir, &now);
        check("short write: old catalog and old volumes are byte-identical",
              strcmp(before.catalog, now.catalog) == 0 &&
                  snap_old_files_unchanged(&before, &now));
        check("short write: reopening sees exactly the old state",
              status_ok(set_dir, 2, 1, -1) && read_matches(set_dir, "texts/a.txt", TEXT));
        int chunks = 0;
        check("short write: the transaction's new volume files were reclaimed",
              new_vol_files(set_dir, 3, &chunks) == 0);
    }
    /* 2b. manifest write failure */
    {
        HoloVolumeInput in;
        note_input(&in, "notes/one.txt", NEW_NOTE);
        HoloVolumePlanOptions o;
        base_opts(&o, "b05");
        holo_volume_set_fault(HOLO_VOLUME_FAULT_MANIFEST_WRITE);
        error[0] = 0;
        rc = holo_volume_append(set_dir, &in, 1, &o, NULL, error, sizeof(error));
        holo_volume_set_fault(HOLO_VOLUME_FAULT_NONE);
        check("append with a manifest write failure fails", rc != 0);
        Snap now;
        snap_set(set_dir, &now);
        check("manifest failure: old catalog and volumes unchanged",
              strcmp(before.catalog, now.catalog) == 0 &&
                  snap_old_files_unchanged(&before, &now));
        int chunks = 0;
        check("manifest failure: new volume files reclaimed",
              new_vol_files(set_dir, 3, &chunks) == 0);
        check("manifest failure: reopening sees the old state", status_ok(set_dir, 2, 1, -1));
    }
    /* 2c. failure after chunks were written */
    {
        HoloVolumeInput in;
        note_input(&in, "notes/one.txt", NEW_NOTE);
        HoloVolumePlanOptions o;
        base_opts(&o, "b05");
        holo_volume_set_fault(HOLO_VOLUME_FAULT_AFTER_CHUNKS);
        error[0] = 0;
        rc = holo_volume_append(set_dir, &in, 1, &o, NULL, error, sizeof(error));
        holo_volume_set_fault(HOLO_VOLUME_FAULT_NONE);
        check("append failing after chunks fails", rc != 0);
        Snap now;
        snap_set(set_dir, &now);
        check("after-chunks failure: old state unchanged",
              strcmp(before.catalog, now.catalog) == 0 &&
                  snap_old_files_unchanged(&before, &now));
        int chunks = 0;
        check("after-chunks failure: written chunks were reclaimed",
              new_vol_files(set_dir, 3, &chunks) == 0);
    }
    /* 2d. simulated catalog replace failure */
    {
        HoloVolumeInput in;
        note_input(&in, "notes/one.txt", NEW_NOTE);
        HoloVolumePlanOptions o;
        base_opts(&o, "b05");
        holo_volume_set_fault(HOLO_VOLUME_FAULT_CATALOG_REPLACE);
        error[0] = 0;
        rc = holo_volume_append(set_dir, &in, 1, &o, NULL, error, sizeof(error));
        holo_volume_set_fault(HOLO_VOLUME_FAULT_NONE);
        check("append with a catalog replace failure fails", rc != 0);
        Snap now;
        snap_set(set_dir, &now);
        check("replace failure: old catalog is still the commit point",
              strcmp(before.catalog, now.catalog) == 0 &&
                  snap_old_files_unchanged(&before, &now));
        int chunks = 0;
        check("replace failure: new volumes were reclaimed",
              new_vol_files(set_dir, 3, &chunks) == 0);
        check("replace failure: reopening sees only the old complete state",
              status_ok(set_dir, 2, 1, -1) && verify_deep_ok(set_dir));
    }
#ifdef _WIN32
    /* 2e. real replace failure: a reader holds the catalog without
     * FILE_SHARE_DELETE, so MoveFileEx cannot replace it. */
    {
        char cpath[700];
        snprintf(cpath, sizeof(cpath), "%s/volume-set.json", set_dir);
        wchar_t wide[700];
        MultiByteToWideChar(CP_UTF8, 0, cpath, -1, wide, 700);
        HANDLE hold = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        check("can hold the catalog open without delete sharing", hold != INVALID_HANDLE_VALUE);
        HoloVolumeInput in;
        note_input(&in, "notes/one.txt", NEW_NOTE);
        HoloVolumePlanOptions o;
        base_opts(&o, "b05");
        error[0] = 0;
        rc = holo_volume_append(set_dir, &in, 1, &o, NULL, error, sizeof(error));
        if (hold != INVALID_HANDLE_VALUE) {
            CloseHandle(hold);
        }
        check("real replace failure: append reports failure", rc != 0);
        Snap now;
        snap_set(set_dir, &now);
        check("real replace failure: old catalog bytes are unchanged",
              strcmp(before.catalog, now.catalog) == 0 &&
                  snap_old_files_unchanged(&before, &now));
        int chunks = 0;
        check("real replace failure: new volume files reclaimed",
              new_vol_files(set_dir, 3, &chunks) == 0);
        check("real replace failure: old state reopens completely",
              status_ok(set_dir, 2, 1, -1) && verify_deep_ok(set_dir));
    }
#endif
    /* 3. a successful append: old volumes unchanged, new state complete */
    {
        HoloVolumeInput in;
        note_input(&in, "notes/one.txt", NEW_NOTE);
        HoloVolumePlanOptions o;
        base_opts(&o, "b05");
        error[0] = 0;
        rc = holo_volume_append(set_dir, &in, 1, &o, NULL, error, sizeof(error));
        check("append after the failures succeeds", rc == 0);
        Snap now;
        snap_set(set_dir, &now);
        check("success: catalog changed but every old volume file is byte-identical",
              strcmp(before.catalog, now.catalog) != 0 &&
                  snap_old_files_unchanged(&before, &now));
        check("success: new state complete (3 objects, generation 2, vol-0003)",
              status_ok(set_dir, 3, 2, 3));
        check("success: old and new objects read back", read_matches(set_dir, "texts/a.txt", TEXT) &&
                                                            read_matches(set_dir, "notes/one.txt", NEW_NOTE));
        check("success: deep verify passes", verify_deep_ok(set_dir));
        check("success: no lock file is left behind", holo_path_state(
                  (snprintf(error, sizeof(error), "%s/volume-set.lock", set_dir), error)) == 0);
        /* idempotent content: appending the same bytes again merges the name and
         * does not create another data copy */
        HoloVolumeInput dup;
        note_input(&dup, "notes/one-alias.txt", NEW_NOTE);
        error[0] = 0;
        rc = holo_volume_append(set_dir, &dup, 1, &o, NULL, error, sizeof(error));
        check("appending duplicate content succeeds", rc == 0);
        check("duplicate append merges the alias into the existing object",
              status_ok(set_dir, 3, 3, -1) && read_matches(set_dir, "notes/one-alias.txt", NEW_NOTE));
    }

    /* 4. occupied volume id is skipped and its file is left untouched */
    {
        char dir[512];
        tpath(dir, sizeof(dir), "occupied");
        HoloVolumePlanOptions o;
        base_opts(&o, "occupied");
        error[0] = 0;
        rc = holo_volume_create(dir, base, 2, &o, NULL, error, sizeof(error));
        check("occupied-set base create succeeds", rc == 0);
        char occ[700];
        tpath(occ, sizeof(occ), "occupied/volumes/vol-0003.json");
        const char *garbage = "{\"occupied\":\"do not overwrite\"}\n";
        write_all(occ, garbage, strlen(garbage));
        char occ_sha[65];
        check("occupied file can be hashed", file_sha_hex(occ, occ_sha) == 0);
        HoloVolumeInput in;
        note_input(&in, "notes/one.txt", NEW_NOTE);
        error[0] = 0;
        rc = holo_volume_append(dir, &in, 1, &o, NULL, error, sizeof(error));
        check("append skips the occupied vol-0003 and succeeds", rc == 0);
        char after_sha[65];
        check("occupied file is not overwritten", file_sha_hex(occ, after_sha) == 0 &&
                                                       strcmp(occ_sha, after_sha) == 0);
        char chk[700];
        tpath(chk, sizeof(chk), "occupied/volumes/vol-0004.json");
        check("the new volume is allocated as vol-0004", holo_path_state(chk) == 1);
        check("object appended past the occupied id is readable",
              read_matches(dir, "notes/one.txt", NEW_NOTE));
        check("occupied-set deep verify passes", verify_deep_ok(dir));
    }

    /* 5. write lock: a live pid blocks the writer; a stale lock is reclaimed */
    {
        char lockpath[700];
        tpath(lockpath, sizeof(lockpath), "base/volume-set.lock");
        char text[128];
        int n = snprintf(text, sizeof(text), "pid=%ld\n", (long)get_pid());
        write_all(lockpath, text, (size_t)n);
        Snap before_lock;
        snap_set(set_dir, &before_lock);
        HoloVolumeInput in;
        note_input(&in, "notes/two.txt", NEW_NOTE2);
        HoloVolumePlanOptions o;
        base_opts(&o, "b05");
        error[0] = 0;
        rc = holo_volume_append(set_dir, &in, 1, &o, NULL, error, sizeof(error));
        check("a lock held by a live pid refuses the writer", rc == HOLO_VOLUME_ELOCKED);
        Snap now_lock;
        snap_set(set_dir, &now_lock);
        check("refused writer leaves the old catalog and volumes unchanged",
              strcmp(before_lock.catalog, now_lock.catalog) == 0 &&
                  snap_old_files_unchanged(&before_lock, &now_lock));
        check("the live lock file still exists (the refused writer did not remove it)",
              holo_path_state(lockpath) == 1);
        /* stale lock: a pid that is not alive is reclaimed */
        n = snprintf(text, sizeof(text), "pid=3999992\n");
        write_all(lockpath, text, (size_t)n);
        error[0] = 0;
        rc = holo_volume_append(set_dir, &in, 1, &o, NULL, error, sizeof(error));
        check("a stale lock is reclaimed and the append succeeds", rc == 0);
        check("stale-lock append is visible after reopen", read_matches(set_dir, "notes/two.txt", NEW_NOTE2));
        check("no lock is left after the stale-lock append", holo_path_state(lockpath) == 0);
    }

    /* 6. two concurrent writer processes both land */
    {
        char dir[512];
        tpath(dir, sizeof(dir), "concurrent");
        HoloVolumePlanOptions o;
        base_opts(&o, "concurrent");
        error[0] = 0;
        rc = holo_volume_create(dir, base, 2, &o, NULL, error, sizeof(error));
        check("concurrent-set base create succeeds", rc == 0);
        char self[600];
        snprintf(self, sizeof(self), "%s", argv[0]);
#ifdef _WIN32
        intptr_t p1 = _spawnl(_P_NOWAIT, self, self, "--worker", dir,
                              "worker-one-payload", "notes/w1.txt", (char *)NULL);
        intptr_t p2 = _spawnl(_P_NOWAIT, self, self, "--worker", dir,
                              "worker-two-payload", "notes/w2.txt", (char *)NULL);
        int st1 = -1, st2 = -1;
        if (p1 > 0) {
            _cwait(&st1, p1, 0);
        }
        if (p2 > 0) {
            _cwait(&st2, p2, 0);
        }
        check("both writer processes were started", p1 > 0 && p2 > 0);
        check("both concurrent writers exit successfully", st1 == 0 && st2 == 0);
#else
        check("concurrent writers skipped on POSIX in this harness", 1);
#endif
        check("both concurrent appends are present after reopen",
              read_matches(dir, "notes/w1.txt", "worker-one-payload") &&
                  read_matches(dir, "notes/w2.txt", "worker-two-payload"));
        check("concurrent result has 4 objects and generation 3",
              status_ok(dir, 4, 3, -1));
        check("concurrent result deep-verifies", verify_deep_ok(dir));
    }

    holo_remove_tree_all(g_base);
    printf("volume publish tests: %s (%d checks, %d failures)\n",
           failures == 0 ? "ok" : "FAILED", checks, failures);
    return failures == 0 ? 0 : 1;
}
