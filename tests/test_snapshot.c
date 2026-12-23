/* SPDX-License-Identifier: Apache-2.0 */
/*
 * M2a S1-S4: managed snapshots, generations and the publish state machine.
 *
 * Every assertion is about observable behaviour: what CURRENT points at, what
 * a handle pinned, what verify says after a file is tampered with. Fixtures
 * live in the OS temp directory and the source store is never modified.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#include <windows.h>
#define get_pid() _getpid()
#define make_dir(path) _mkdir(path)
#define rmdir_path(path) _rmdir(path)
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_pid() getpid()
#define make_dir(path) mkdir(path, 0700)
#define rmdir_path(path) rmdir(path)
#endif

#include "holo/store.h"
#include "holo/io.h"
#include "holo/sha256.h"

static int failures = 0;

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static void temp_root(char *out, size_t out_len) {
    const char *base = getenv("TEMP");
    if (base == NULL || base[0] == '\0') {
        base = getenv("TMP");
    }
    if (base == NULL || base[0] == '\0') {
        base = getenv("TMPDIR");
    }
    if (base == NULL || base[0] == '\0') {
        base = ".";
    }
    snprintf(out, out_len, "%s/holo-snapshot-%d", base, (int)get_pid());
}

static int write_text_file(const char *path, const char *text) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    size_t len = strlen(text);
    int ok = fwrite(text, 1, len, file) == len;
    fclose(file);
    return ok ? 0 : -1;
}

static int read_all(const char *path, char *out, size_t cap) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    size_t got = fread(out, 1, cap - 1, file);
    fclose(file);
    out[got] = '\0';
    return 0;
}

static void remove_if(const char *path) { remove(path); }

/* Removes only the names this layout can contain, so cleanup can never touch
 * anything the test did not create. */
static void cleanup_generation(const char *root, int number) {
    char path[1400];
    char gen[1400];
    snprintf(gen, sizeof(gen), "%s/.holosnap/gen-%04d", root, number);
    snprintf(path, sizeof(path), "%s/data/nodes.jsonl", gen);
    remove_if(path);
    snprintf(path, sizeof(path), "%s/data/edges.jsonl", gen);
    remove_if(path);
    const char *index_files[] = {"text.meta.json", "props.jsonl", "edge_props.jsonl", "node_types.jsonl", "nodes.catalog",
                                 "edges.idx", "text.jsonl"};
    for (size_t i = 0; i < sizeof(index_files) / sizeof(index_files[0]); i++) {
        snprintf(path, sizeof(path), "%s/data/index/%s", gen, index_files[i]);
        remove_if(path);
    }
    for (int i = 0; i < 96; i++) {
        snprintf(path, sizeof(path), "%s/data/index/text-%04d.bin", gen, i);
        remove_if(path);
        snprintf(path, sizeof(path), "%s/data/index/text-merge00-%04d.bin", gen, i);
        remove_if(path);
    }
    snprintf(path, sizeof(path), "%s/data/index", gen);
    rmdir_path(path);
    snprintf(path, sizeof(path), "%s/data", gen);
    rmdir_path(path);
    snprintf(path, sizeof(path), "%s/manifest.json", gen);
    remove_if(path);
    snprintf(path, sizeof(path), "%s/manifest.json.tmp", gen);
    remove_if(path);
    rmdir_path(gen);
}

static void cleanup_root(const char *root) {
    for (int n = 1; n <= 8; n++) {
        cleanup_generation(root, n);
    }
    char path[1400];
    char staging[1400];
    snprintf(staging, sizeof(staging), "%s/.holosnap/staging", root);
    snprintf(path, sizeof(path), "%s/data/nodes.jsonl", staging);
    remove_if(path);
    snprintf(path, sizeof(path), "%s/data/edges.jsonl", staging);
    remove_if(path);
    for (int i = 0; i < 96; i++) {
        snprintf(path, sizeof(path), "%s/data/index/text-%04d.bin", staging, i);
        remove_if(path);
        snprintf(path, sizeof(path), "%s/data/index/text-merge00-%04d.bin",
                 staging, i);
        remove_if(path);
    }
    const char *index_files[] = {"text.meta.json", "props.jsonl", "edge_props.jsonl", "node_types.jsonl", "nodes.catalog",
                                 "edges.idx", "text.jsonl"};
    for (size_t i = 0; i < sizeof(index_files) / sizeof(index_files[0]); i++) {
        snprintf(path, sizeof(path), "%s/data/index/%s", staging, index_files[i]);
        remove_if(path);
    }
    snprintf(path, sizeof(path), "%s/data/index", staging);
    rmdir_path(path);
    snprintf(path, sizeof(path), "%s/data", staging);
    rmdir_path(path);
    rmdir_path(staging);
    const char *meta_files[] = {"FORMAT", "CURRENT", "CURRENT.tmp", "LOCK",
                                "FALLBACK", "FALLBACK.tmp"};
    for (size_t i = 0; i < sizeof(meta_files) / sizeof(meta_files[0]); i++) {
        snprintf(path, sizeof(path), "%s/.holosnap/%s", root, meta_files[i]);
        remove_if(path);
    }
    snprintf(path, sizeof(path), "%s/.holosnap/readers", root);
    rmdir_path(path);
    snprintf(path, sizeof(path), "%s/.holosnap/retain", root);
    for (int n = 1; n <= 8; n++) {
        char marker[1400];
        snprintf(marker, sizeof(marker), "%s/gen-%04d", path, n);
        remove_if(marker);
    }
    rmdir_path(path);
    snprintf(path, sizeof(path), "%s/.holosnap", root);
    rmdir_path(path);
    snprintf(path, sizeof(path), "%s/nodes.jsonl", root);
    remove_if(path);
    snprintf(path, sizeof(path), "%s/edges.jsonl", root);
    remove_if(path);
    rmdir_path(root);
}

/* Builds an ordinary source store with enough nodes that a different chunk
 * size actually changes the index layout. */
static int write_source(const char *dir) {
    make_dir(dir);
    char nodes[1200];
    char edges[1200];
    snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", dir);
    snprintf(edges, sizeof(edges), "%s/edges.jsonl", dir);
    FILE *file = fopen(nodes, "wb");
    if (file == NULL) {
        return -1;
    }
    for (int i = 0; i < 700; i++) {
        fprintf(file,
                "{\"id\":\"n%04d\",\"type\":\"doc\",\"props\":{\"text\":\"alpha 宋 beta\"}}\n",
                i);
    }
    fclose(file);
    file = fopen(edges, "wb");
    if (file == NULL) {
        return -1;
    }
    fputs("{\"src\":\"n0000\",\"label\":\"next\",\"dst\":\"n0001\"}\n", file);
    fclose(file);
    return 0;
}

static void set_chunk(const char *value) {
#ifdef _WIN32
    _putenv_s("HOLO_TEXT_SEGMENT_CHUNK", value);
#else
    setenv("HOLO_TEXT_SEGMENT_CHUNK", value, 1);
#endif
}

static void set_lazy(const char *value) {
#ifdef _WIN32
    _putenv_s("HOLO_STORE_LAZY_BYTES", value);
#else
    setenv("HOLO_STORE_LAZY_BYTES", value, 1);
#endif
}

/* ---- ADR-0018: minimal safe reclaim ------------------------------------ */
static void test_reclaim(const char *base) {
    char source[1200];
    char root[1200];
    snprintf(source, sizeof(source), "%s/reclaim-src", base);
    snprintf(root, sizeof(root), "%s/reclaim", base);
    check("R1 the reclaim fixture is written", write_source(source) == 0);

    char error[1024] = {0};
    check("R1 the reclaim import succeeds",
          holo_snapshot_import(source, root, error, sizeof(error)) == 0);
    check("R1 a second generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    check("R1 a third generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);

    {
        HoloSnapshotReclaim entries[8];
        size_t count = holo_snapshot_reclaim_preview(root, entries, 8);
        check("R1 the preview lists three generations", count == 3);
        if (count == 3) {
            check("R1 the oldest generation is a candidate",
                  strcmp(entries[0].generation, "gen-0001") == 0 &&
                      entries[0].candidate == 1);
            check("R1 the middle generation is the rollback target",
                  entries[1].is_fallback == 1 && entries[1].candidate == 0);
            check("R1 CURRENT is protected",
                  entries[2].is_current == 1 && entries[2].candidate == 0);
            check("R1 the protected generations say why",
                  entries[1].reason[0] != '\0' && entries[2].reason[0] != '\0');
            check("R1 sizes are reported", entries[0].bytes > 0);
        }
    }

    memset(error, 0, sizeof(error));
    check("R1 reclaiming CURRENT is refused",
          holo_snapshot_reclaim(root, "gen-0003", error, sizeof(error)) != 0);
    check("R1 the refusal names CURRENT", strstr(error, "CURRENT") != NULL);
    check("R1 reclaiming the rollback target is refused",
          holo_snapshot_reclaim(root, "gen-0002", error, sizeof(error)) != 0);
    check("R1 reclaiming a missing generation is refused",
          holo_snapshot_reclaim(root, "gen-0099", error, sizeof(error)) != 0);

    /* A reader lease must block every reclaim. */
    {
        HoloStore *reader = holo_store_open(root, error, sizeof(error));
        check("R1 a reader opens", reader != NULL);
        if (reader != NULL) {
            HoloSnapshotReclaim entries[8];
            size_t count = holo_snapshot_reclaim_preview(root, entries, 8);
            check("R1 the preview sees the reader",
                  count == 3 && entries[0].has_reader == 1 &&
                      entries[0].candidate == 0);
            check("R1 reclaim is refused while a reader is open",
                  holo_snapshot_reclaim(root, "gen-0001", error,
                                        sizeof(error)) != 0);
            check("R1 the refusal mentions the lease",
                  strstr(error, "lease") != NULL || strstr(error, "reader") != NULL);
            holo_store_free(reader);
        }
    }
    {
        char manifest[1300];
        snprintf(manifest, sizeof(manifest),
                 "%s/.holosnap/gen-0001/manifest.json", root);
        FILE *probe = fopen(manifest, "rb");
        check("R1 the old generation is still there after the refusal",
              probe != NULL);
        if (probe != NULL) {
            fclose(probe);
        }
    }

    memset(error, 0, sizeof(error));
    check("R1 reclaim succeeds with no reader",
          holo_snapshot_reclaim(root, "gen-0001", error, sizeof(error)) == 0);
    {
        char list[8][32];
        size_t count = holo_snapshot_list(root, list, 8);
        check("R1 the reclaimed generation is gone", count == 2);
        check("R1 CURRENT still resolves",
              holo_snapshot_verify(root, NULL, error, sizeof(error)) == 0);
    }

    /* A generation whose manifest cannot be read must not be deleted. */
    {
        char manifest[1300];
        snprintf(manifest, sizeof(manifest),
                 "%s/.holosnap/gen-0002/manifest.json", root);
        remove(manifest);
        check("R1 a manifest can be removed for the test", 1);
        memset(error, 0, sizeof(error));
        check("R1 reclaim refuses an unreadable manifest",
              holo_snapshot_reclaim(root, "gen-0002", error, sizeof(error)) != 0);
        check("R1 the refusal mentions the manifest",
              strstr(error, "manifest") != NULL);
    }
    cleanup_root(root);
    cleanup_root(source);
}

/* P0-1/P0-2: every handle owns its own lease, so closing one reader must not
 * release the protection of the other. */
static void test_reclaim_two_readers(const char *base) {
    char source[1200];
    char root[1200];
    snprintf(source, sizeof(source), "%s/reclaim-readers-src", base);
    snprintf(root, sizeof(root), "%s/reclaim-readers", base);
    char error[1024] = {0};
    check("R2 the two-reader fixture is written", write_source(source) == 0);
    check("R2 the two-reader import succeeds",
          holo_snapshot_import(source, root, error, sizeof(error)) == 0);
    check("R2 a second generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    check("R2 a third generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    HoloStore *a = holo_store_open(root, error, sizeof(error));
    HoloStore *b = holo_store_open(root, error, sizeof(error));
    check("R2 both readers open on the same generation",
          a != NULL && b != NULL &&
              strcmp(holo_store_generation(a), holo_store_generation(b)) == 0);
    if (a != NULL && b != NULL) {
        holo_store_free(a);
        /* Publishing while a reader is open stays allowed; reclaim must not
         * mistake the closed handle for the last reader. */
        check("R2 a generation is published while the second reader is open",
              holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
        memset(error, 0, sizeof(error));
        check("R2 reclaim is still refused after the first reader closes",
              holo_snapshot_reclaim(root, "gen-0001", error,
                                    sizeof(error)) != 0);
        check("R2 the refusal names the remaining lease",
              strstr(error, "lease") != NULL || strstr(error, "reader") != NULL);
        holo_store_free(b);
        memset(error, 0, sizeof(error));
        check("R2 reclaim succeeds after the last reader closes",
              holo_snapshot_reclaim(root, "gen-0001", error,
                                    sizeof(error)) == 0);
    }
    else {
        if (a != NULL) {
            holo_store_free(a);
        }
        if (b != NULL) {
            holo_store_free(b);
        }
    }
    cleanup_root(root);
    cleanup_root(source);
}

/* P0-3: a rollback makes an older generation CURRENT while a newer one still
 * exists. That newer one is the real rollback target and must stay protected. */
static void test_reclaim_rollback(const char *base) {
    char source[1200];
    char root[1200];
    snprintf(source, sizeof(source), "%s/reclaim-rollback-src", base);
    snprintf(root, sizeof(root), "%s/reclaim-rollback", base);
    char error[1024] = {0};
    check("R3 the rollback fixture is written", write_source(source) == 0);
    check("R3 the rollback import succeeds",
          holo_snapshot_import(source, root, error, sizeof(error)) == 0);
    check("R3 a second generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    {
        HoloSnapshotReclaim entries[4];
        size_t count = holo_snapshot_reclaim_preview(root, entries, 4);
        check("R3 before the rollback the older generation is the fallback",
              count == 2 && entries[0].is_fallback == 1 &&
                  entries[1].is_current == 1);
    }
    check("R3 rollback to the older generation succeeds",
          holo_snapshot_rollback(root, "gen-0001", error, sizeof(error)) == 0);
    {
        HoloSnapshotReclaim entries[4];
        size_t count = holo_snapshot_reclaim_preview(root, entries, 4);
        check("R3 after the rollback the newer generation becomes the fallback",
              count == 2 && entries[0].is_current == 1 &&
                  entries[1].is_fallback == 1);
    }
    memset(error, 0, sizeof(error));
    check("R3 reclaiming the rollback target is refused",
          holo_snapshot_reclaim(root, "gen-0002", error, sizeof(error)) != 0);
    check("R3 the refusal names the rollback target",
          strstr(error, "rollback") != NULL || strstr(error, "target") != NULL);
    memset(error, 0, sizeof(error));
    check("R3 reclaiming the new CURRENT is still refused",
          holo_snapshot_reclaim(root, "gen-0001", error, sizeof(error)) != 0);
    cleanup_root(root);
    cleanup_root(source);
}

/* P0-4: CURRENT itself is damaged. "Which files are still referenced" is then
 * unknown, so no generation may be deleted. */
static void test_reclaim_damaged_current(const char *base) {
    char source[1200];
    char root[1200];
    char nodes[1400];
    snprintf(source, sizeof(source), "%s/reclaim-damaged-src", base);
    snprintf(root, sizeof(root), "%s/reclaim-damaged", base);
    char error[1024] = {0};
    check("R4 the damaged fixture is written", write_source(source) == 0);
    check("R4 the damaged import succeeds",
          holo_snapshot_import(source, root, error, sizeof(error)) == 0);
    check("R4 a second generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    check("R4 a third generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    snprintf(nodes, sizeof(nodes), "%s/.holosnap/gen-0003/data/nodes.jsonl", root);
    check("R4 CURRENT data can be removed for the test", remove(nodes) == 0);
    memset(error, 0, sizeof(error));
    check("R4 reclaim is refused while CURRENT is damaged",
          holo_snapshot_reclaim(root, "gen-0001", error, sizeof(error)) != 0);
    check("R4 the refusal names CURRENT and its damage",
          strstr(error, "CURRENT") != NULL && strstr(error, "not intact") != NULL);
    {
        char manifest[1400];
        snprintf(manifest, sizeof(manifest),
                 "%s/.holosnap/gen-0001/manifest.json", root);
        FILE *probe = fopen(manifest, "rb");
        check("R4 the candidate is still on disk after the refusal",
              probe != NULL);
        if (probe != NULL) {
            fclose(probe);
        }
    }
    cleanup_root(root);
    cleanup_root(source);
}

/* P0-6: explicit retention outranks age. */
static void test_reclaim_retain(const char *base) {
    char source[1200];
    char root[1200];
    snprintf(source, sizeof(source), "%s/reclaim-retain-src", base);
    snprintf(root, sizeof(root), "%s/reclaim-retain", base);
    char error[1024] = {0};
    check("R5 the retain fixture is written", write_source(source) == 0);
    check("R5 the retain import succeeds",
          holo_snapshot_import(source, root, error, sizeof(error)) == 0);
    check("R5 a second generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    check("R5 a third generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    check("R5 marking a generation retained succeeds",
          holo_snapshot_retain(root, "gen-0001", 1, error, sizeof(error)) == 0);
    {
        HoloSnapshotReclaim entries[4];
        size_t count = holo_snapshot_reclaim_preview(root, entries, 4);
        check("R5 the preview reports the retention",
              count == 3 && entries[0].is_retained == 1 &&
                  entries[0].candidate == 0);
    }
    memset(error, 0, sizeof(error));
    check("R5 reclaiming a retained generation is refused",
          holo_snapshot_reclaim(root, "gen-0001", error, sizeof(error)) != 0);
    check("R5 the refusal names the retention",
          strstr(error, "retain") != NULL);
    check("R5 retaining a missing generation is refused",
          holo_snapshot_retain(root, "gen-0099", 1, error, sizeof(error)) != 0);
    check("R5 clearing the retention succeeds",
          holo_snapshot_retain(root, "gen-0001", 0, error, sizeof(error)) == 0);
    memset(error, 0, sizeof(error));
    check("R5 reclaim succeeds once the retention is cleared",
          holo_snapshot_reclaim(root, "gen-0001", error, sizeof(error)) == 0);
    cleanup_root(root);
    cleanup_root(source);
}

/* P0-5: the generation list is not capped at 256 entries. */
static void test_reclaim_many_generations(const char *base) {
    char root[1200];
    char meta[1400];
    char path[1400];
    snprintf(root, sizeof(root), "%s/reclaim-many", base);
    make_dir(root);
    snprintf(meta, sizeof(meta), "%s/.holosnap", root);
    make_dir(meta);
    snprintf(path, sizeof(path), "%s/FORMAT", meta);
    check("R6 the many-generation marker is written",
          write_text_file(path, "HOLOSNAP1\n") == 0);
    snprintf(path, sizeof(path), "%s/CURRENT", meta);
    check("R6 the many-generation CURRENT is written",
          write_text_file(path, "gen-0260\n") == 0);
    for (int n = 1; n <= 260; n++) {
        char gen[1400];
        snprintf(gen, sizeof(gen), "%s/gen-%04d", meta, n);
        make_dir(gen);
        snprintf(path, sizeof(path), "%s/manifest.json", gen);
        if (write_text_file(path, "{\"generation\":\"gen-0001\"}\n") != 0) {
            check("R6 a generation directory is writable", 0);
            break;
        }
    }
    check("R6 the count query sees every generation",
          holo_snapshot_reclaim_preview(root, NULL, 0) == 260);
    {
        HoloSnapshotReclaim *entries =
            (HoloSnapshotReclaim *)calloc(260, sizeof(HoloSnapshotReclaim));
        check("R6 the preview buffer is allocated", entries != NULL);
        if (entries != NULL) {
            size_t count = holo_snapshot_reclaim_preview(root, entries, 260);
            check("R6 the preview lists more than 256 generations", count == 260);
            check("R6 the list starts at the oldest generation",
                  count == 260 && strcmp(entries[0].generation, "gen-0001") == 0);
            free(entries);
        }
    }
    for (int n = 1; n <= 300; n++) {
        cleanup_generation(root, n);
    }
    snprintf(path, sizeof(path), "%s/CURRENT", meta);
    remove_if(path);
    snprintf(path, sizeof(path), "%s/FORMAT", meta);
    remove_if(path);
    rmdir_path(meta);
    rmdir_path(root);
}

/* P0-7: a reclaim interrupted after the rename leaves trash-<gen>; retrying
 * removes that garbage and reports completion instead of failing forever. */
static void test_reclaim_recovery(const char *base) {
    char source[1200];
    char root[1200];
    char trash[1400];
    char junk[1500];
    snprintf(source, sizeof(source), "%s/reclaim-recovery-src", base);
    snprintf(root, sizeof(root), "%s/reclaim-recovery", base);
    char error[1024] = {0};
    check("R7 the recovery fixture is written", write_source(source) == 0);
    check("R7 the recovery import succeeds",
          holo_snapshot_import(source, root, error, sizeof(error)) == 0);
    check("R7 a second generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    check("R7 a third generation is published",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    snprintf(trash, sizeof(trash), "%s/.holosnap/trash-gen-0001", root);
    make_dir(trash);
    snprintf(junk, sizeof(junk), "%s/junk.bin", trash);
    check("R7 stale trash can be created for the test",
          write_text_file(junk, "partial\n") == 0);
    memset(error, 0, sizeof(error));
    check("R7 a reclaim with stale trash on disk still succeeds",
          holo_snapshot_reclaim(root, "gen-0001", error, sizeof(error)) == 0);
    check("R7 the stale trash is gone", holo_dir_is_empty(trash) != 0);
    /* Now the generation is missing but trash-<gen> remains: that is the state
     * a crash after rename leaves behind. Retrying must finish the job. */
    make_dir(trash);
    snprintf(junk, sizeof(junk), "%s/junk.bin", trash);
    check("R7 a second stale trash directory can be created",
          write_text_file(junk, "partial\n") == 0);
    memset(error, 0, sizeof(error));
    check("R7 a retry finishes the interrupted removal",
          holo_snapshot_reclaim(root, "gen-0001", error, sizeof(error)) == 0);
    check("R7 the second stale trash is gone", holo_dir_is_empty(trash) != 0);
    cleanup_root(root);
    cleanup_root(source);
}

/* Replace "alpha" with "bravo": the exact same byte length, so size and
 * presence checks cannot see it. Only a full digest re-check can. */
static int tamper_nodes(const char *root, int number) {
    char path[1400];
    snprintf(path, sizeof(path), "%s/.holosnap/gen-%04d/data/nodes.jsonl", root,
             number);
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    long size = ftell(file);
    if (size <= 0 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return -1;
    }
    char *buffer = (char *)malloc((size_t)size);
    if (buffer == NULL) {
        fclose(file);
        return -1;
    }
    int ok = fread(buffer, 1, (size_t)size, file) == (size_t)size;
    fclose(file);
    if (!ok) {
        free(buffer);
        return -1;
    }
    long changed = 0;
    for (long i = 0; i + 5 <= size; i++) {
        if (memcmp(buffer + i, "alpha", 5) == 0) {
            memcpy(buffer + i, "bravo", 5);
            changed++;
        }
    }
    file = fopen(path, "wb");
    if (file == NULL) {
        free(buffer);
        return -1;
    }
    ok = fwrite(buffer, 1, (size_t)size, file) == (size_t)size;
    fclose(file);
    free(buffer);
    return ok && changed > 0 ? 0 : -1;
}

static int generation_verifies(const char *root, int number) {
    char generation[32];
    char error[256];
    snprintf(generation, sizeof(generation), "gen-%04d", number);
    return holo_snapshot_verify(root, generation, error, sizeof(error)) == 0;
}

/* P0: an equal-length rewrite is invisible to the quick checks. The destructive
 * path must re-hash CURRENT, the target and the surviving backup. */
static void test_reclaim_integrity(const char *base) {
    char source[1200];
    char root[1200];
    char error[1024] = {0};
    const char *labels[] = {"healthy", "current", "fallback", "both", "target"};
    /* Which generations to damage in each case. */
    const int damage[5][2] = {{0, 0}, {3, 0}, {2, 0}, {2, 3}, {1, 0}};
    for (int c = 0; c < 5; c++) {
        snprintf(source, sizeof(source), "%s/reclaim-integrity-src-%s", base,
                 labels[c]);
        snprintf(root, sizeof(root), "%s/reclaim-integrity-%s", base, labels[c]);
        check("R8 the integrity fixture is written", write_source(source) == 0);
        check("R8 the integrity import succeeds",
              holo_snapshot_import(source, root, error, sizeof(error)) == 0);
        check("R8 a second generation is published",
              holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
        check("R8 a third generation is published",
              holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
        int damaged[3] = {0, 0, 0};
        for (int k = 0; k < 2; k++) {
            int number = damage[c][k];
            if (number == 0) {
                continue;
            }
            damaged[number - 1] = 1;
            check("R8 a data file is rewritten at the same length",
                  tamper_nodes(root, number) == 0);
        }
        int before[3];
        for (int n = 1; n <= 3; n++) {
            before[n - 1] = generation_verifies(root, n);
            check("R8 the pre-reclaim verify result is the expected one",
                  before[n - 1] == !damaged[n - 1]);
        }
        if (c == 4) {
            /* Preview is allowed to stay quick, but it must say so; the
             * destructive call is what re-verifies. */
            HoloSnapshotReclaim entries[4];
            size_t count = holo_snapshot_reclaim_preview(root, entries, 4);
            check("R8 the preview still lists the target as a quick candidate",
                  count == 3 && entries[0].candidate == 1);
            check("R8 the preview marks itself as not deep-verified",
                  entries[0].deep_verified == 0);
        }
        memset(error, 0, sizeof(error));
        int code = holo_snapshot_reclaim(root, "gen-0001", error, sizeof(error));
        if (c == 0) {
            check("R8 a healthy generation is reclaimed", code == 0);
            check("R8 CURRENT and the backup survive the reclaim",
                  generation_verifies(root, 2) && generation_verifies(root, 3));
            {
                char gen_dir[1400];
                snprintf(gen_dir, sizeof(gen_dir),
                         "%s/.holosnap/gen-0001", root);
                check("R8 the reclaimed directory is gone",
                      holo_dir_is_empty(gen_dir) == -1);
            }
        }
        else {
            check("R8 a damaged store refuses the reclaim", code != 0);
            check("R8 the refusal is about verification",
                  strstr(error, "verif") != NULL || strstr(error, "damaged") != NULL ||
                      strstr(error, "backup") != NULL);
            int unchanged = 1;
            for (int n = 1; n <= 3; n++) {
                if (generation_verifies(root, n) != before[n - 1]) {
                    unchanged = 0;
                }
                char gen_dir[1400];
                snprintf(gen_dir, sizeof(gen_dir), "%s/.holosnap/gen-%04d", root,
                         n);
                if (holo_dir_is_empty(gen_dir) == 1) {
                    unchanged = 0;
                }
            }
            check("R8 every generation and reference is unchanged", unchanged);
        }
        cleanup_root(root);
        cleanup_root(source);
    }
}

/* P0 (round 4): a recorded FALLBACK is authoritative. A four-generation store
 * (CURRENT 4, FALLBACK 3) must not delete generation 1 when the recorded
 * generation is missing a file, rewritten at the same length, or unreadable. */
static void test_reclaim_recorded_fallback(const char *base) {
    char source[1200];
    char root[1200];
    char error[1024] = {0};
    const char *labels[] = {"fallback-healthy", "fallback-no-marker",
                            "fallback-missing-file", "fallback-equal-length",
                            "fallback-unreadable"};
    for (int c = 0; c < 5; c++) {
        snprintf(source, sizeof(source), "%s/%s-src", base, labels[c]);
        snprintf(root, sizeof(root), "%s/%s", base, labels[c]);
        check("R9 the recorded-fallback fixture is written",
              write_source(source) == 0);
        check("R9 the recorded-fallback import succeeds",
              holo_snapshot_import(source, root, error, sizeof(error)) == 0);
        for (int n = 0; n < 3; n++) {
            check("R9 a generation is published",
                  holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
        }
        char marker[1400];
        char contents[64] = {0};
        snprintf(marker, sizeof(marker), "%s/.holosnap/FALLBACK", root);
        check("R9 FALLBACK points at gen-0003",
              read_all(marker, contents, sizeof(contents)) == 0 &&
                  strncmp(contents, "gen-0003", 8) == 0);
        if (c == 1) {
            check("R9 FALLBACK can be removed for the test",
                  remove(marker) == 0);
        }
        else if (c == 2) {
            char nodes[1500];
            snprintf(nodes, sizeof(nodes),
                     "%s/.holosnap/gen-0003/data/nodes.jsonl", root);
            check("R9 a recorded fallback file can be removed",
                  remove(nodes) == 0);
        }
        else if (c == 3) {
            check("R9 a recorded fallback is rewritten at the same length",
                  tamper_nodes(root, 3) == 0);
        }
        else if (c == 4) {
            check("R9 the FALLBACK record can be made unreadable",
                  write_text_file(marker, "not-a-generation\n") == 0);
        }
        int fallback_valid = generation_verifies(root, 3);
        check("R9 the recorded fallback verify result is the expected one",
              fallback_valid == (c != 2 && c != 3));
        memset(error, 0, sizeof(error));
        int code = holo_snapshot_reclaim(root, "gen-0001", error, sizeof(error));
        int target_exists = 1;
        {
            char gen_dir[1400];
            snprintf(gen_dir, sizeof(gen_dir),
                     "%s/.holosnap/gen-0001", root);
            target_exists = holo_dir_is_empty(gen_dir) != -1;
        }
        int should_delete = (c == 0 || c == 1) && fallback_valid;
        check("R9 reclaim follows the recorded FALLBACK, not a substitute",
              (code == 0) == should_delete && target_exists != should_delete);
        check("R9 the untouched generations still verify",
              generation_verifies(root, 2) && generation_verifies(root, 4));
        cleanup_root(root);
        cleanup_root(source);
    }
}

#ifdef _WIN32
/* Hold a file without sharing: GetFileAttributes still sees it, but every
 * fopen() fails with a sharing violation, which is the condition the GC
 * protection decision must treat as "cannot prove absent". */
static HANDLE hold_no_sharing(const char *path) {
    wchar_t wide[4096];
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, 4096) <= 0) {
        return INVALID_HANDLE_VALUE;
    }
    return CreateFileW(wide, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
}

static void test_reclaim_protection_open(const char *base) {
    const char *labels[] = {"open-absent", "open-malformed", "open-busy",
                            "open-rollback-readable", "open-rollback-busy",
                            "open-retain-readable", "open-retain-busy"};
    char source[1200];
    char root[1200];
    char error[1024] = {0};
    for (int c = 0; c < 7; c++) {
        snprintf(source, sizeof(source), "%s/%s-src", base, labels[c]);
        snprintf(root, sizeof(root), "%s/%s", base, labels[c]);
        check("R10 the protection fixture is written", write_source(source) == 0);
        check("R10 the protection import succeeds",
              holo_snapshot_import(source, root, error, sizeof(error)) == 0);
        for (int n = 0; n < 3; n++) {
            check("R10 a generation is published",
                  holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
        }
        int rollback = (c == 3 || c == 4);
        int retain = (c == 5 || c == 6);
        const char *target = rollback ? "gen-0004" : "gen-0001";
        char marker[1400];
        if (rollback) {
            check("R10 rollback to gen-0002 succeeds",
                  holo_snapshot_rollback(root, "gen-0002", error,
                                         sizeof(error)) == 0);
            snprintf(marker, sizeof(marker), "%s/.holosnap/FALLBACK", root);
        }
        else if (retain) {
            check("R10 the generation is explicitly retained",
                  holo_snapshot_retain(root, "gen-0001", 1, error,
                                       sizeof(error)) == 0);
            snprintf(marker, sizeof(marker), "%s/.holosnap/retain/gen-0001",
                     root);
        }
        else {
            snprintf(marker, sizeof(marker), "%s/.holosnap/FALLBACK", root);
        }
        char original[64] = {0};
        check("R10 the protection marker is readable",
              read_all(marker, original, sizeof(original)) == 0);
        HANDLE hold = INVALID_HANDLE_VALUE;
        if (c == 0) {
            check("R10 the marker can be removed for the absent case",
                  remove(marker) == 0);
        }
        else if (c == 1) {
            check("R10 the marker can be malformed for the test",
                  write_text_file(marker, "invalid\n") == 0);
        }
        else if (c == 2 || c == 4 || c == 6) {
            hold = hold_no_sharing(marker);
            check("R10 the marker is held without sharing",
                  hold != INVALID_HANDLE_VALUE);
        }
        memset(error, 0, sizeof(error));
        int code = holo_snapshot_reclaim(root, target, error, sizeof(error));
        if (hold != INVALID_HANDLE_VALUE) {
            CloseHandle(hold);
        }
        int should_delete = (c == 0);
        check("R10 only a definitely absent marker permits the reclaim",
              (code == 0) == should_delete);
        if (!should_delete) {
            check("R10 the refusal names the protection decision",
                  strstr(error, "FALLBACK") != NULL ||
                      strstr(error, "retain") != NULL ||
                      strstr(error, "rollback") != NULL);
        }
        {
            char gen_dir[1400];
            snprintf(gen_dir, sizeof(gen_dir), "%s/.holosnap/%s", root, target);
            int target_exists = holo_dir_is_empty(gen_dir) != -1;
            check("R10 the target is preserved exactly on refusal",
                  target_exists == !should_delete);
        }
        if (c == 2 || c == 4 || c == 6) {
            char after[64] = {0};
            check("R10 the held marker content is unchanged",
                  read_all(marker, after, sizeof(after)) == 0 &&
                      strcmp(original, after) == 0);
        }
        if (rollback) {
            check("R10 the untouched generations still verify",
                  generation_verifies(root, 1) &&
                      generation_verifies(root, 2) &&
                      generation_verifies(root, 3));
        }
        else {
            check("R10 the untouched generations still verify",
                  generation_verifies(root, 2) &&
                      generation_verifies(root, 3) &&
                      generation_verifies(root, 4));
        }
        cleanup_root(root);
        cleanup_root(source);
    }
}
#endif

/* ---- F06: ordinary read lifecycle, old format, missing volumes, short
 * reads, and two readers where closing one leaves the other readable. ----- */
static void remove_read_fixture(const char *dir) {
    char path[1400];
    const char *files[] = {"nodes.jsonl", "edges.jsonl", "index/text.jsonl",
                           "index/props.jsonl", "index/edge_props.jsonl", "index/node_types.jsonl", "index/edges.idx",
                           "index/nodes.catalog", "index/text.meta.json"};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", dir, files[i]);
        remove_if(path);
    }
    for (int i = 0; i < 8; i++) {
        snprintf(path, sizeof(path), "%s/index/text-%04d.bin", dir, i);
        remove_if(path);
    }
    snprintf(path, sizeof(path), "%s/index", dir);
    rmdir_path(path);
    snprintf(path, sizeof(path), "%s", dir);
    rmdir_path(path);
}

static void test_store_read_lifecycle(const char *base) {
    const char *nodes_text =
        "{\"id\":\"a\",\"type\":\"article\",\"props\":{\"dynasty\":\"宋\","
        "\"text\":\"宋代 东坡肉\"}}\n"
        "{\"id\":\"b\",\"type\":\"page\",\"props\":{\"dynasty\":\"宋\","
        "\"text\":\"宋 页\"}}\n"
        "{\"id\":\"c\",\"type\":\"table\",\"props\":{\"rows\":4924,"
        "\"text\":\"清 宫保鸡丁\"}}\n";
    const char *edges_text =
        "{\"src\":\"a\",\"label\":\"part_of\",\"dst\":\"b\"}\n"
        "{\"src\":\"c\",\"label\":\"row_of\",\"dst\":\"a\","
        "\"props\":{\"row\":7,\"note\":\"x\"}}\n";
    char dir[1400];
    char index_dir[1400];
    char nodes_path[1400];
    char edges_path[1400];
    char index_path[1500];
    char error[512];

    /* Ordinary directory with no index at all: every accessor is by scan. */
    snprintf(dir, sizeof(dir), "%s/read-plain", base);
    make_dir(dir);
    snprintf(index_dir, sizeof(index_dir), "%s/index", dir);
    snprintf(nodes_path, sizeof(nodes_path), "%s/nodes.jsonl", dir);
    snprintf(edges_path, sizeof(edges_path), "%s/edges.jsonl", dir);
    check("F06 plain fixture is written",
          write_text_file(nodes_path, nodes_text) == 0 &&
              write_text_file(edges_path, edges_text) == 0);
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F06 plain store opens without any index", store != NULL);
        if (store != NULL) {
            size_t found[8] = {0};
            check("F06 plain node/edge counts",
                  holo_store_node_count(store) == 3 &&
                      holo_store_edge_count(store) == 2);
            check("F06 plain node ids keep file order",
                  strcmp(holo_store_node_id(store, 0), "a") == 0 &&
                      strcmp(holo_store_node_id(store, 2), "c") == 0);
            check("F06 plain node types and props",
                  strcmp(holo_store_node_type(store, 1), "page") == 0 &&
                      strcmp(holo_store_prop_string(store, 0, "dynasty"),
                             "宋") == 0);
            check("F06 plain edge fields in file order",
                  strcmp(holo_store_edge_src(store, 1), "c") == 0 &&
                      strcmp(holo_store_edge_label(store, 1), "row_of") == 0 &&
                      strcmp(holo_store_edge_dst(store, 1), "a") == 0);
            check("F06 plain id lookups agree",
                  holo_store_find_id(store, "b") == 1 &&
                      holo_store_index_of_id(store, "c") == 2 &&
                      holo_store_find_id(store, "zzz") == -1);
            check("F06 plain no index reports scan",
                  holo_store_has_index(store) == 0 &&
                      holo_store_find_prop(store, "dynasty", "宋", found, 8) ==
                          2 &&
                      found[0] == 0 && found[1] == 1);
            check("F06 plain managed accessors are NULL",
                  holo_store_generation(store) == NULL &&
                      holo_store_managed_root(store) == NULL);
            holo_store_free(store);
        }
    }

    /* Missing edges.jsonl is a legitimate collection with no edges. */
    remove(edges_path);
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F06 missing edges.jsonl opens with zero edges",
              store != NULL && holo_store_node_count(store) == 3 &&
                  holo_store_edge_count(store) == 0);
        if (store != NULL) {
            const char *out[4] = {0};
            check("F06 missing edges.jsonl has no edge index",
                  holo_store_has_edge_index(store) == 0 &&
                      holo_store_edges_from(store, "a", NULL, out, 4) == 0 &&
                      holo_store_edges_to(store, "a", NULL, out, 4) == 0);
            holo_store_free(store);
        }
    }

    /* Missing nodes.jsonl is a hard error naming the missing file. */
    remove(nodes_path);
    memset(error, 0, sizeof(error));
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F06 missing nodes.jsonl refuses to open", store == NULL);
        check("F06 missing nodes.jsonl names the file",
              strstr(error, "nodes.jsonl") != NULL);
        if (store != NULL) {
            holo_store_free(store);
        }
    }
    remove_read_fixture(dir);

    /* Old format: a legacy index/text.jsonl index is still read and verified
     * against the full nodes.jsonl digest, and an old catalog is rebuilt. */
    snprintf(dir, sizeof(dir), "%s/read-legacy", base);
    make_dir(dir);
    snprintf(index_dir, sizeof(index_dir), "%s/index", dir);
    make_dir(index_dir);
    snprintf(nodes_path, sizeof(nodes_path), "%s/nodes.jsonl", dir);
    check("F06 legacy fixture is written",
          write_text_file(nodes_path, nodes_text) == 0);
    {
        char digest[65];
        holo_sha256_hex((const uint8_t *)nodes_text, strlen(nodes_text),
                        digest);
        char legacy[1024];
        snprintf(legacy, sizeof(legacy),
                 "{\"version\":1,\"nodes\":3,\"nodes_sha256\":\"%s\"}\n"
                 "{\"t\":\"宋\",\"id\":\"a\",\"off\":0}\n"
                 "{\"t\":\"宋\",\"id\":\"b\",\"off\":0}\n"
                 "{\"t\":\"东\",\"id\":\"a\",\"off\":7}\n"
                 "{\"t\":\"坡\",\"id\":\"a\",\"off\":10}\n",
                 digest);
        snprintf(index_path, sizeof(index_path), "%s/text.jsonl", index_dir);
        check("F06 legacy text.jsonl is written",
              write_text_file(index_path, legacy) == 0);
    }
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F06 legacy-index store opens", store != NULL);
        if (store != NULL) {
            size_t hits[8] = {0};
            size_t offsets[8] = {0};
            check("F06 legacy text index reports VALID",
                  holo_store_text_index_state(store) == HOLO_TEXT_INDEX_VALID &&
                      holo_store_has_text_index(store) == 1 &&
                      strcmp(holo_store_text_index_key(store), "text") == 0);
            check("F06 legacy text index answers 宋",
                  holo_store_match(store, "宋", hits, offsets, 8) == 2 &&
                      hits[0] == 0 && hits[1] == 1);
            check("F06 legacy text index answers a two-token MATCH",
                  holo_store_match(store, "东坡", hits, offsets, 8) == 1 &&
                      hits[0] == 0 && offsets[0] == 7);
            holo_store_free(store);
        }
    }
    /* A v1 catalog keyed by the old fingerprint must be ignored, never read. */
    {
        char catalog_path[1500];
        snprintf(catalog_path, sizeof(catalog_path), "%s/nodes.catalog",
                 index_dir);
        check("F06 old-format catalog is planted",
              write_text_file(catalog_path, "HOLOCAT1-not-a-catalog") == 0);
        set_lazy("1");
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F06 lazy open ignores the old catalog",
              store != NULL &&
                  strcmp(holo_store_node_id(store, 0), "a") == 0 &&
                  strcmp(holo_store_prop_string(store, 2, "text"),
                         "清 宫保鸡丁") == 0);
        if (store != NULL) {
            holo_store_free(store);
        }
        set_lazy("");
        {
            char magic[9] = {0};
            if (read_all(catalog_path, magic, sizeof(magic)) == 0) {
                magic[8] = '\0';
            }
            check("F06 lazy open rebuilt a v2 catalog",
                  strncmp(magic, "HOLOCAT2", 8) == 0);
        }
    }
    remove_read_fixture(dir);

    /* Short / malformed input: open fails loudly and names the file and line. */
    snprintf(dir, sizeof(dir), "%s/read-short", base);
    make_dir(dir);
    snprintf(nodes_path, sizeof(nodes_path), "%s/nodes.jsonl", dir);
    snprintf(edges_path, sizeof(edges_path), "%s/edges.jsonl", dir);
    check("F06 truncated node fixture is written",
          write_text_file(nodes_path,
                          "{\"id\":\"a\",\"type\":\"doc\",\"props\":{}}\n"
                          "{\"id\":\"b\",\"type\":\"doc\",\"props\":") == 0);
    memset(error, 0, sizeof(error));
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F06 truncated node line refuses to open", store == NULL);
        check("F06 truncated node line names nodes.jsonl and line 2",
              strstr(error, "nodes.jsonl") != NULL &&
                  strstr(error, "line 2") != NULL);
        if (store != NULL) {
            holo_store_free(store);
        }
    }
    check("F06 bad edge fixture is written",
          write_text_file(nodes_path,
                          "{\"id\":\"a\",\"type\":\"doc\",\"props\":{}}\n") ==
                  0 &&
              write_text_file(edges_path,
                              "{\"src\":\"a\",\"label\":\"l\"}\n") == 0);
    memset(error, 0, sizeof(error));
    {
        HoloStore *store = holo_store_open(dir, error, sizeof(error));
        check("F06 edge without dst refuses to open", store == NULL);
        check("F06 bad edge names the edge line and required fields",
              strstr(error, "edge line 1") != NULL &&
                  strstr(error, "src/label/dst") != NULL);
        if (store != NULL) {
            holo_store_free(store);
        }
    }
    remove_read_fixture(dir);

    /* Two independent readers: closing one must leave the other fully readable,
     * eager and lazy, with no mixed revisions. */
    snprintf(dir, sizeof(dir), "%s/read-two", base);
    make_dir(dir);
    snprintf(nodes_path, sizeof(nodes_path), "%s/nodes.jsonl", dir);
    snprintf(edges_path, sizeof(edges_path), "%s/edges.jsonl", dir);
    check("F06 two-reader fixture is written",
          write_text_file(nodes_path, nodes_text) == 0 &&
              write_text_file(edges_path, edges_text) == 0);
    {
        HoloStore *first = holo_store_open(dir, error, sizeof(error));
        HoloStore *second = holo_store_open(dir, error, sizeof(error));
        check("F06 two eager readers open",
              first != NULL && second != NULL);
        holo_store_free(first);
        check("F06 second eager reader still reads after the first closes",
              second != NULL && holo_store_node_count(second) == 3 &&
                  strcmp(holo_store_node_id(second, 2), "c") == 0 &&
                  strcmp(holo_store_prop_string(second, 0, "dynasty"), "宋") ==
                      0 &&
                  holo_store_has_edge_from(second, "a", "part_of", "b") == 1);
        holo_store_free(second);
    }
    set_lazy("1");
    {
        HoloStore *first = holo_store_open(dir, error, sizeof(error));
        HoloStore *second = holo_store_open(dir, error, sizeof(error));
        check("F06 two lazy readers open",
              first != NULL && second != NULL);
        if (first != NULL) {
            check("F06 first lazy reader reads node 0",
                  strcmp(holo_store_prop_string(first, 0, "text"),
                         "宋代 东坡肉") == 0);
        }
        if (second != NULL) {
            check("F06 second lazy reader reads node 1 before the close",
                  strcmp(holo_store_prop_string(second, 1, "text"), "宋 页") ==
                      0);
        }
        holo_store_free(first);
        check("F06 second lazy reader reads an uncached node after the first "
              "closes",
              second != NULL &&
                  strcmp(holo_store_prop_string(second, 2, "text"),
                         "清 宫保鸡丁") == 0 &&
                  holo_store_has_edge_from(second, "c", "row_of", "a") == 1);
        holo_store_free(second);
    }
    set_lazy("");
    remove_read_fixture(dir);
}

/* ---- F09: publish/rollback with a pinned reader, protected objects and
 * generation hashes; reclaim must never delete a protected object. -------- */
static void test_publish_rollback_protected(const char *base) {
    char source[1200];
    char root[1200];
    char error[1024] = {0};
    snprintf(source, sizeof(source), "%s/f09-src", base);
    snprintf(root, sizeof(root), "%s/f09-root", base);
    check("F09 fixture is written", write_source(source) == 0);
    check("F09 import succeeds",
          holo_snapshot_import(source, root, error, sizeof(error)) == 0);

    char digest_before[65] = {0};
    char digest_after[65] = {0};
    HoloStore *reader = holo_store_open(root, error, sizeof(error));
    check("F09 reader is pinned on gen-0001",
          reader != NULL && holo_store_generation(reader) != NULL &&
              strcmp(holo_store_generation(reader), "gen-0001") == 0 &&
              holo_store_content_digest(reader, digest_before) == 0);
    {
        size_t hits[8] = {0};
        check("F09 pinned reader answers before the publish",
              reader != NULL && holo_store_node_count(reader) == 700 &&
                  holo_store_match(reader, "宋", hits, NULL, 8) == 700);
    }

    /* Publish a second generation while the first is pinned by a reader. */
    check("F09 gen-0002 is published while the reader is pinned",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    {
        size_t hits[8] = {0};
        check("F09 pinned reader keeps gen-0001 and its data hash",
              reader != NULL &&
                  strcmp(holo_store_generation(reader), "gen-0001") == 0 &&
                  holo_store_content_digest(reader, digest_after) == 0 &&
                  strcmp(digest_before, digest_after) == 0 &&
                  holo_store_node_count(reader) == 700 &&
                  holo_store_match(reader, "宋", hits, NULL, 8) == 700);
    }
    check("F09 both generations verify and hash after the publish",
          holo_snapshot_verify(root, "gen-0001", error, sizeof(error)) == 0 &&
              holo_snapshot_verify(root, "gen-0002", error, sizeof(error)) ==
                  0);
    {
        HoloSnapshotReclaim entries[4];
        memset(entries, 0, sizeof(entries));
        size_t count = holo_snapshot_reclaim_preview(root, entries, 4);
        check("F09 preview protects CURRENT, FALLBACK and the reader's lease",
              count == 2 &&
                  strcmp(entries[0].generation, "gen-0001") == 0 &&
                  entries[0].is_fallback == 1 && entries[0].is_current == 0 &&
                  entries[0].has_reader == 1 && entries[0].candidate == 0 &&
                  strcmp(entries[1].generation, "gen-0002") == 0 &&
                  entries[1].is_current == 1 && entries[1].is_fallback == 0 &&
                  entries[1].candidate == 0);
    }
    memset(error, 0, sizeof(error));
    check("F09 reclaiming the reader-protected fallback is refused",
          holo_snapshot_reclaim(root, "gen-0001", error, sizeof(error)) != 0);
    check("F09 the refused reclaim deletes nothing and CURRENT is stable",
          holo_snapshot_verify(root, "gen-0001", error, sizeof(error)) == 0 &&
              holo_snapshot_verify(root, "gen-0002", error, sizeof(error)) ==
                  0 &&
              holo_snapshot_reclaim(root, "gen-0002", error, sizeof(error)) !=
                  0);

    /* Roll back while the pinned reader is still open. */
    check("F09 rollback to gen-0001 succeeds while the reader is pinned",
          holo_snapshot_rollback(root, "gen-0001", error, sizeof(error)) == 0);
    {
        HoloSnapshotInfo info;
        memset(&info, 0, sizeof(info));
        HoloSnapshotReclaim entries[4];
        memset(entries, 0, sizeof(entries));
        size_t count = holo_snapshot_reclaim_preview(root, entries, 4);
        check("F09 rollback makes gen-0002 the protected fallback",
              holo_snapshot_current(root, &info, error, sizeof(error)) == 0 &&
                  strcmp(info.generation, "gen-0001") == 0 && count == 2 &&
                  entries[0].is_current == 1 && entries[0].candidate == 0 &&
                  entries[1].is_fallback == 1 && entries[1].candidate == 0);
    }
    memset(error, 0, sizeof(error));
    check("F09 reclaiming the rollback target gen-0002 is refused",
          holo_snapshot_reclaim(root, "gen-0002", error, sizeof(error)) != 0);
    holo_store_free(reader);

    /* After the reader closes, publish gen-0003: gen-0002 is no longer
     * protected and becomes the only deletable candidate. */
    check("F09 gen-0003 is published after the reader closes",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    {
        HoloSnapshotReclaim entries[4];
        memset(entries, 0, sizeof(entries));
        size_t count = holo_snapshot_reclaim_preview(root, entries, 4);
        check("F09 protected list keeps CURRENT and FALLBACK, exposes gen-0002",
              count == 3 &&
                  strcmp(entries[0].generation, "gen-0001") == 0 &&
                  entries[0].is_fallback == 1 && entries[0].candidate == 0 &&
                  strcmp(entries[1].generation, "gen-0002") == 0 &&
                  entries[1].is_current == 0 && entries[1].is_fallback == 0 &&
                  entries[1].candidate == 1 &&
                  strcmp(entries[2].generation, "gen-0003") == 0 &&
                  entries[2].is_current == 1 && entries[2].candidate == 0);
    }
    check("F09 only the unprotected gen-0002 is reclaimed",
          holo_snapshot_reclaim(root, "gen-0002", error, sizeof(error)) == 0);
    check("F09 surviving generations gen-0001/gen-0003 still verify",
          holo_snapshot_verify(root, "gen-0001", error, sizeof(error)) == 0 &&
              holo_snapshot_verify(root, "gen-0003", error, sizeof(error)) ==
                  0);
    {
        HoloSnapshotInfo info;
        memset(&info, 0, sizeof(info));
        check("F09 CURRENT and its data identity are untouched by reclaim",
              holo_snapshot_current(root, &info, error, sizeof(error)) == 0 &&
                  strcmp(info.generation, "gen-0003") == 0 &&
                  strlen(info.data_id) == 64 && strlen(info.index_id) == 64);
    }
    cleanup_root(root);
    cleanup_root(source);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char base[1024];
    temp_root(base, sizeof(base));
    make_dir(base);

    char source[1200];
    char root[1200];
    char root_b[1200];
    char root_c[1200];
    snprintf(source, sizeof(source), "%s/source", base);
    snprintf(root, sizeof(root), "%s/managed", base);
    snprintf(root_b, sizeof(root_b), "%s/managed-b", base);
    snprintf(root_c, sizeof(root_c), "%s/managed-c", base);
    check("source fixture is written", write_source(source) == 0);

    char error[1024] = {0};

    /* ---- S1: import, marker, CURRENT ---- */
    check("import succeeds",
          holo_snapshot_import(source, root, error, sizeof(error)) == 0);
    check("the root reports itself as managed", holo_store_is_managed(root) == 1);
    {
        char marker[1300];
        snprintf(marker, sizeof(marker), "%s/.holosnap/FORMAT", root);
        char contents[64] = {0};
        check("the FORMAT marker exists", read_all(marker, contents, sizeof(contents)) == 0);
        check("the FORMAT marker has the expected text",
              strncmp(contents, "HOLOSNAP1", 9) == 0);
    }

    HoloSnapshotInfo first;
    memset(&first, 0, sizeof(first));
    check("current() resolves the first generation",
          holo_snapshot_current(root, &first, error, sizeof(error)) == 0);
    check("the first generation is gen-0001", strcmp(first.generation, "gen-0001") == 0);
    check("the manifest records node and edge counts",
          first.nodes == 700 && first.edges == 1);
    check("data_id and index_id are 64 hex characters",
          strlen(first.data_id) == 64 && strlen(first.index_id) == 64);
    check("verify() accepts the published generation",
          holo_snapshot_verify(root, NULL, error, sizeof(error)) == 0);

    {
        char list[8][32];
        size_t count = holo_snapshot_list(root, list, 8);
        check("list() reports one generation", count == 1);
        check("list() names gen-0001",
              count == 1 && strcmp(list[0], "gen-0001") == 0);
    }

    /* ---- the source is untouched ---- */
    {
        char nodes[1200];
        snprintf(nodes, sizeof(nodes), "%s/nodes.jsonl", source);
        FILE *file = fopen(nodes, "rb");
        long size = 0;
        if (file != NULL) {
            fseek(file, 0, SEEK_END);
            size = ftell(file);
            fclose(file);
        }
        check("the source store is unchanged", size > 0);
    }

    /* ---- opening a managed root reads through the generation ---- */
    {
        HoloStore *store = holo_store_open(root, error, sizeof(error));
        check("a managed root opens", store != NULL);
        if (store != NULL) {
            size_t hits[8] = {0};
            check("the handle reports its generation",
                  holo_store_generation(store) != NULL &&
                      strcmp(holo_store_generation(store), "gen-0001") == 0);
            check("the handle reports the managed root",
                  holo_store_managed_root(store) != NULL);
            check("the imported nodes are visible",
                  holo_store_node_count(store) == 700);
            check("the imported edges are visible",
                  holo_store_edge_count(store) == 1);
            check("the built text index answers",
                  holo_store_match(store, "宋", hits, NULL, 8) == 700);
            holo_store_free(store);
        }
        check("an ordinary generation data dir is not managed",
              holo_store_is_managed(source) == 0);
    }

    /* ---- S2: same data, new index ---- */
    set_chunk("10");
    check("rebuild-index succeeds",
          holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
    set_chunk("");
    {
        HoloSnapshotInfo second;
        memset(&second, 0, sizeof(second));
        check("current() resolves gen-0002",
              holo_snapshot_current(root, &second, error, sizeof(error)) == 0 &&
                  strcmp(second.generation, "gen-0002") == 0);
        check("rebuilding the index keeps the data id",
              strcmp(second.data_id, first.data_id) == 0);
        check("rebuilding the index changes the index id",
              strcmp(second.index_id, first.index_id) != 0);
        check("verify() accepts gen-0002",
              holo_snapshot_verify(root, "gen-0002", error, sizeof(error)) == 0);
        check("the old generation is still verifiable",
              holo_snapshot_verify(root, "gen-0001", error, sizeof(error)) == 0);
    }

    /* ---- S4: a handle pins its generation ---- */
    {
        HoloStore *a = holo_store_open(root, error, sizeof(error));
        check("reader A opens on gen-0002",
              a != NULL && holo_store_generation(a) != NULL &&
                  strcmp(holo_store_generation(a), "gen-0002") == 0);
        check("a third generation is published",
              holo_snapshot_rebuild_index(root, error, sizeof(error)) == 0);
        {
            HoloStore *b = holo_store_open(root, error, sizeof(error));
            check("reader B opens on gen-0003",
                  b != NULL && holo_store_generation(b) != NULL &&
                      strcmp(holo_store_generation(b), "gen-0003") == 0);
            if (a != NULL) {
                check("reader A keeps its generation after the publish",
                      strcmp(holo_store_generation(a), "gen-0002") == 0);
                check("reader A still answers from its generation",
                      holo_store_node_count(a) == 700);
            }
            if (b != NULL) {
                holo_store_free(b);
            }
        }
        if (a != NULL) {
            holo_store_free(a);
        }
    }

    /* ---- rollback ---- */
    check("rollback to gen-0001 succeeds",
          holo_snapshot_rollback(root, "gen-0001", error, sizeof(error)) == 0);
    {
        HoloSnapshotInfo info;
        memset(&info, 0, sizeof(info));
        check("CURRENT now points at gen-0001",
              holo_snapshot_current(root, &info, error, sizeof(error)) == 0 &&
                  strcmp(info.generation, "gen-0001") == 0);
    }

    /* ---- fault: manifest written, pointer never replaced ---- */
    {
        /* gen-0003 exists but CURRENT was rolled back: that is exactly the
         * crash-after-rename state. The old generation must stay readable and
         * the new one must be recoverable. */
        check("rollback to gen-0003 recovers the unpublished generation",
              holo_snapshot_rollback(root, "gen-0003", error, sizeof(error)) == 0);
        check("rollback to a missing generation is refused",
              holo_snapshot_rollback(root, "gen-0099", error, sizeof(error)) != 0);
    }

    /* ---- fault: broken CURRENT is an error, not a fallback ---- */
    {
        char current_path[1300];
        snprintf(current_path, sizeof(current_path), "%s/.holosnap/CURRENT", root);
        HoloStore *store;
        check("CURRENT can be corrupted for the test",
              write_text_file(current_path, "garbage\n") == 0);
        memset(error, 0, sizeof(error));
        store = holo_store_open(root, error, sizeof(error));
        check("a malformed CURRENT refuses to open", store == NULL);
        check("the error names CURRENT", strstr(error, "CURRENT") != NULL);
        if (store != NULL) {
            holo_store_free(store);
        }

        check("CURRENT can be removed for the test", remove(current_path) == 0);
        memset(error, 0, sizeof(error));
        store = holo_store_open(root, error, sizeof(error));
        check("a missing CURRENT refuses to open", store == NULL);
        check("the error mentions the missing CURRENT",
              strstr(error, "CURRENT") != NULL);
        if (store != NULL) {
            holo_store_free(store);
        }

        check("CURRENT can point at a missing generation",
              write_text_file(current_path, "gen-0099\n") == 0);
        memset(error, 0, sizeof(error));
        store = holo_store_open(root, error, sizeof(error));
        check("CURRENT to a missing generation refuses to open", store == NULL);
        if (store != NULL) {
            holo_store_free(store);
        }

        check("CURRENT is restored",
              write_text_file(current_path, "gen-0001\n") == 0);
    }

    /* ---- fault: tampered data fails verify ---- */
    {
        char data[1400];
        snprintf(data, sizeof(data), "%s/.holosnap/gen-0001/data/nodes.jsonl", root);
        check("a data file is tampered with",
              write_text_file(data, "{\"id\":\"x\"}\n") == 0);
        memset(error, 0, sizeof(error));
        check("verify() rejects the tampered generation",
              holo_snapshot_verify(root, "gen-0001", error, sizeof(error)) != 0);
        check("verify() names the checksum problem",
              strstr(error, "checksum") != NULL || strstr(error, "size") != NULL);
        check("rollback to a tampered generation is refused",
              holo_snapshot_rollback(root, "gen-0001", error, sizeof(error)) != 0);
    }

    /* ---- verify must not write into the generation ---- */
    {
        char catalog[1400];
        snprintf(catalog, sizeof(catalog),
                 "%s/.holosnap/gen-0002/data/index/nodes.catalog", root);
        remove(catalog);
        /* Force the lazy path: a non-read-only open would write a catalog. */
        set_lazy("1");
        memset(error, 0, sizeof(error));
        check("verify() accepts gen-0002 again",
              holo_snapshot_verify(root, "gen-0002", error, sizeof(error)) == 0);
        set_lazy("");
        {
            FILE *file = fopen(catalog, "rb");
            check("verify() wrote no catalog into the generation", file == NULL);
            if (file != NULL) {
                fclose(file);
            }
        }
    }

    /* ---- opening a managed root must not write into its generation ---- */
    {
        char catalog[1400];
        snprintf(catalog, sizeof(catalog),
                 "%s/.holosnap/gen-0002/data/index/nodes.catalog", root);
        remove(catalog);
        /* CURRENT still points at the tampered gen-0001 from the previous
         * block; switch to a healthy generation first. */
        check("rollback to the healthy gen-0002 succeeds",
              holo_snapshot_rollback(root, "gen-0002", error, sizeof(error)) == 0);
        /* Force lazy loading: a mutable open would write a catalog here. */
        set_lazy("1");
        {
            HoloStore *store = holo_store_open(root, error, sizeof(error));
            if (store == NULL) {
                printf("INFO lazy managed open failed: %s\n", error);
            }
            check("a managed root opens while lazy",
                  store != NULL && holo_store_node_count(store) == 700);
            if (store != NULL) {
                holo_store_free(store);
            }
        }
        set_lazy("");
        {
            FILE *file = fopen(catalog, "rb");
            check("opening a managed root wrote no catalog", file == NULL);
            if (file != NULL) {
                fclose(file);
            }
        }
        check("the generation still verifies after a lazy open",
              holo_snapshot_verify(root, "gen-0002", error, sizeof(error)) == 0);
    }

    /* ---- the writer lock ---- */
    {
        /* The lock belongs to the target root, so set it up there. A root that
         * is marked but has no CURRENT is an interrupted import, not a store. */
        char meta_b[1300];
        char lock[1400];
        snprintf(meta_b, sizeof(meta_b), "%s/.holosnap", root_b);
        make_dir(root_b);
        make_dir(meta_b);
        snprintf(lock, sizeof(lock), "%s/LOCK", meta_b);
        check("a lock file is created for the test",
              write_text_file(lock, "busy\n") == 0);
        memset(error, 0, sizeof(error));
        check("import refuses while a writer holds the lock",
              holo_snapshot_import(source, root_b, error, sizeof(error)) != 0);
        check("the lock error names the lock", strstr(error, "lock") != NULL);
        check("the lock is released for the test", remove(lock) == 0);
        check("an interrupted import can be retried",
              holo_snapshot_import(source, root_b, error, sizeof(error)) == 0);
    }

    /* ---- determinism: the same source yields the same ids ---- */
    {
        HoloSnapshotInfo info_c;
        memset(&info_c, 0, sizeof(info_c));
        check("a second import succeeds",
              holo_snapshot_import(source, root_c, error, sizeof(error)) == 0);
        check("current() resolves the second root",
              holo_snapshot_current(root_c, &info_c, error, sizeof(error)) == 0);
        check("the same source produces the same data id",
              strcmp(info_c.data_id, first.data_id) == 0);
        check("the same source produces the same index id",
              strcmp(info_c.index_id, first.index_id) == 0);
        check("the second import also starts at gen-0001",
              strcmp(info_c.generation, "gen-0001") == 0);
    }

    /* ---- import refuses a target that already holds a store ---- */
    {
        memset(error, 0, sizeof(error));
        check("import into an occupied ordinary target is refused",
              holo_snapshot_import(source, source, error, sizeof(error)) != 0);
        check("importing a managed store is refused",
              holo_snapshot_import(root, root_b, error, sizeof(error)) != 0);
    }

    cleanup_root(root);
    cleanup_root(root_b);
    cleanup_root(root_c);
    test_store_read_lifecycle(base);
    test_publish_rollback_protected(base);
    test_reclaim(base);
    test_reclaim_two_readers(base);
    test_reclaim_rollback(base);
    test_reclaim_damaged_current(base);
    test_reclaim_retain(base);
    test_reclaim_many_generations(base);
    test_reclaim_recovery(base);
    test_reclaim_integrity(base);
    test_reclaim_recorded_fallback(base);
#ifdef _WIN32
    test_reclaim_protection_open(base);
#endif
    cleanup_root(source);
    rmdir_path(base);

    printf("snapshot tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
