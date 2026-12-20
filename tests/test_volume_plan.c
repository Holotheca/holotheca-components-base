/* SPDX-License-Identifier: Apache-2.0 */
/*
 * B04: volume planning strategies, capacity, split objects, identity and
 * references. Compares the three strategies, reordering and capacity changes,
 * and checks that the text group with its dependencies stays searchable when
 * the image volumes are offline.
 *
 * Writes only under %TEMP%/holo-b04-<pid> (the harness sets TEMP to G:).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define get_pid() _getpid()
#define test_mkdir(p) _mkdir(p)
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_pid() getpid()
#define test_mkdir(p) mkdir(p, 0777)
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

static const char *jstr(const HoloJsonValue *v, const char *key) {
    return holo_json_get_string(holo_json_get(v, key), NULL);
}

static long long jint(const HoloJsonValue *v, const char *key) {
    long long n = -999;
    holo_json_get_integer(holo_json_get(v, key), &n);
    return n;
}

static const HoloJsonValue *find_plan_object(const HoloJsonValue *root, const char *sha) {
    const HoloJsonValue *objs = holo_json_get(root, "objects");
    if (objs == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < holo_json_size(objs); i++) {
        const HoloJsonValue *o = holo_json_at(objs, i);
        const char *s = jstr(o, "sha256");
        if (s != NULL && strcmp(s, sha) == 0) {
            return o;
        }
    }
    return NULL;
}

static size_t plan_object_count(const HoloJsonValue *root) {
    const HoloJsonValue *objs = holo_json_get(root, "objects");
    return objs == NULL ? 0 : holo_json_size(objs);
}

static size_t plan_volume_count(const HoloJsonValue *root) {
    const HoloJsonValue *vols = holo_json_get(root, "volumes");
    return vols == NULL ? 0 : holo_json_size(vols);
}

static int plan_has_same_shas(const HoloJsonValue *a, const HoloJsonValue *b) {
    if (plan_object_count(a) != plan_object_count(b)) {
        return 0;
    }
    const HoloJsonValue *objs = holo_json_get(a, "objects");
    for (size_t i = 0; i < holo_json_size(objs); i++) {
        const char *sha = jstr(holo_json_at(objs, i), "sha256");
        if (sha == NULL || find_plan_object(b, sha) == NULL) {
            return 0;
        }
    }
    return 1;
}

/* Returns the volume id of the first segment of an object, or NULL. */
static const char *object_first_volume(const HoloJsonValue *root, const char *sha) {
    const HoloJsonValue *o = find_plan_object(root, sha);
    if (o == NULL) {
        return NULL;
    }
    const HoloJsonValue *segs = holo_json_get(o, "segments");
    if (segs == NULL || holo_json_size(segs) == 0) {
        return NULL;
    }
    return jstr(holo_json_at(segs, 0), "volume");
}

static int call_plan(const HoloVolumeInput *inputs, size_t count,
                     const HoloVolumePlanOptions *opts, char **json, char *error,
                     size_t error_len) {
    *json = NULL;
    return holo_volume_plan(inputs, count, opts, json, error, error_len);
}

int main(void) {
    int rc;
    char error[1024] = {0};
    const char *tmp = getenv("TEMP");
    if (tmp == NULL || tmp[0] == '\0') {
        tmp = getenv("TMP");
    }
    if (tmp == NULL || tmp[0] == '\0') {
        tmp = ".";
    }
    snprintf(g_base, sizeof(g_base), "%s/holo-b04-%d", tmp, (int)get_pid());
    test_mkdir(g_base);

    const char *text1 = "alpha beta gamma alpha";
    const char *text2 = "delta epsilon zeta";
    const unsigned char image1_bytes[96] = {
        0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 1, 2, 3, 4, 5, 6, 7,
        8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6,
        7, 7, 7, 7, 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10,
        11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13,
    };
    unsigned char image2_bytes[64];
    for (size_t i = 0; i < sizeof(image2_bytes); i++) {
        image2_bytes[i] = (unsigned char)(0x40 + (i * 7) % 50);
    }
    const char *note1 = "collation alpha note";
    const char *card1 = "illustrated card for alpha";
    char sha_text1[65], sha_text2[65], sha_image1[65], sha_image2[65], sha_note1[65],
        sha_card1[65];
    holo_sha256_hex((const uint8_t *)text1, strlen(text1), sha_text1);
    holo_sha256_hex((const uint8_t *)text2, strlen(text2), sha_text2);
    holo_sha256_hex(image1_bytes, sizeof(image1_bytes), sha_image1);
    holo_sha256_hex(image2_bytes, sizeof(image2_bytes), sha_image2);
    holo_sha256_hex((const uint8_t *)note1, strlen(note1), sha_note1);
    holo_sha256_hex((const uint8_t *)card1, strlen(card1), sha_card1);

    const char *note_deps[1] = {sha_text1};
    const char *card_deps[1] = {sha_image1};
    HoloVolumeInput inputs[6] = {
        {"texts/alpha.txt", "text", "text", NULL, NULL, 0, (const uint8_t *)text1, strlen(text1), NULL, 0},
        {"texts/delta.txt", "text", "text", NULL, NULL, 0, (const uint8_t *)text2, strlen(text2), NULL, 0},
        {"images/p1.png", "images", "image", NULL, NULL, 0, image1_bytes, sizeof(image1_bytes), NULL, 0},
        {"images/p2.png", "images", "image", NULL, NULL, 0, image2_bytes, sizeof(image2_bytes), NULL, 0},
        {"notes/collation-a.txt", "notes", "collation", "notes", NULL, 0, (const uint8_t *)note1, strlen(note1), note_deps, 1},
        {"notes/card-a.txt", "notes", "report", "notes", NULL, 0, (const uint8_t *)card1, strlen(card1), card_deps, 1},
    };

    HoloVolumePlanOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.set_id = "b04";
    opts.strategy = HOLO_VOLUME_STRATEGY_CAPACITY;
    opts.capacity = 4096;
    opts.block_limit = 4096;
    opts.codec = 0;
    char *plan_cap = NULL;
    rc = call_plan(inputs, 6, &opts, &plan_cap, error, sizeof(error));
    check("capacity plan succeeds", rc == 0 && plan_cap != NULL);
    if (plan_cap == NULL) {
        printf("plan error: %s\n", error);
        return 1;
    }
    char *cap_copy = strdup(plan_cap);
    {
        char jerr[128] = {0};
        HoloJson *doc = holo_json_parse(plan_cap, strlen(plan_cap), jerr, sizeof(jerr));
        check("capacity plan is valid JSON", doc != NULL);
        const HoloJsonValue *root = holo_json_root(doc);
        check("capacity plan has 6 unique objects", plan_object_count(root) == 6);
        check("capacity plan at 4096 bytes uses one volume", plan_volume_count(root) == 1);
        check("capacity plan volume purpose is mixed",
              holo_json_size(holo_json_get(root, "volumes")) == 1 &&
                  jstr(holo_json_at(holo_json_get(root, "volumes"), 0), "purpose") != NULL &&
                  strcmp(jstr(holo_json_at(holo_json_get(root, "volumes"), 0), "purpose"),
                         "mixed") == 0);
        check("capacity plan counts.bytes equals the unique content bytes",
              jint(holo_json_get(root, "counts"), "bytes") ==
                  (long long)(strlen(text1) + strlen(text2) + sizeof(image1_bytes) +
                              sizeof(image2_bytes) + strlen(note1) + strlen(card1)));
        const HoloJsonValue *o = find_plan_object(root, sha_note1);
        check("note object is planned with the independently computed content id", o != NULL);
        check("note deps reference the text object",
              o != NULL && holo_json_size(holo_json_get(o, "deps")) == 1 &&
                  strcmp(holo_json_get_string(holo_json_at(holo_json_get(o, "deps"), 0), NULL),
                         sha_text1) == 0);
        holo_json_free(doc);
    }

    /* purpose strategy: text, images, notes become separate volume groups */
    memset(&opts, 0, sizeof(opts));
    opts.set_id = "b04";
    opts.strategy = HOLO_VOLUME_STRATEGY_PURPOSE;
    opts.capacity = 96;
    opts.block_limit = 32;
    opts.codec = 0;
    char *plan_purpose = NULL;
    rc = call_plan(inputs, 6, &opts, &plan_purpose, error, sizeof(error));
    check("purpose plan succeeds", rc == 0 && plan_purpose != NULL);
    if (plan_purpose == NULL) {
        printf("plan error: %s\n", error);
        return 1;
    }
    char *purpose_copy = strdup(plan_purpose);
    {
        char jerr[128] = {0};
        HoloJson *doc = holo_json_parse(plan_purpose, strlen(plan_purpose), jerr, sizeof(jerr));
        const HoloJsonValue *root = holo_json_root(doc);
        check("purpose plan is valid JSON", doc != NULL);
        check("purpose plan keeps all 6 objects", plan_object_count(root) == 6);
        size_t nv = plan_volume_count(root);
        check("purpose plan makes at least three volumes", nv >= 3);
        const HoloJsonValue *vols = holo_json_get(root, "volumes");
        int seen_text = 0, seen_images = 0, seen_notes = 0, capacity_ok = 1;
        for (size_t i = 0; i < nv; i++) {
            const HoloJsonValue *v = holo_json_at(vols, i);
            const char *p = jstr(v, "purpose");
            if (p != NULL && strcmp(p, "text") == 0) seen_text = 1;
            if (p != NULL && strcmp(p, "images") == 0) seen_images = 1;
            if (p != NULL && strcmp(p, "notes") == 0) seen_notes = 1;
            if (jint(v, "plain_bytes") > 96) capacity_ok = 0;
        }
        check("purpose plan has text, images and notes groups",
              seen_text && seen_images && seen_notes);
        check("no purpose volume exceeds the capacity", capacity_ok);
        const char *vt1 = object_first_volume(root, sha_text1);
        const char *vt2 = object_first_volume(root, sha_text2);
        const char *vi1 = object_first_volume(root, sha_image1);
        const char *vn1 = object_first_volume(root, sha_note1);
        check("both text objects live in the text group volume(s)",
              vt1 != NULL && vt2 != NULL && strcmp(vt1, vt2) == 0);
        check("text and image groups are in different volumes",
              vt1 != NULL && vi1 != NULL && strcmp(vt1, vi1) != 0);
        check("notes group is separate from images",
              vn1 != NULL && vi1 != NULL && strcmp(vn1, vi1) != 0);
        check("purpose plan preserves object ids",
              plan_has_same_shas(root, holo_json_root(
                  holo_json_parse(cap_copy, strlen(cap_copy), jerr, sizeof(jerr)))));
        /* cross-volume references: note -> text and card -> image */
        const HoloJsonValue *card = find_plan_object(root, sha_card1);
        const char *vc = card == NULL ? NULL : object_first_volume(root, sha_card1);
        check("card object references the image object in another volume",
              card != NULL && vc != NULL && vi1 != NULL && strcmp(vc, vi1) != 0 &&
                  holo_json_size(holo_json_get(card, "deps")) == 1 &&
                  strcmp(holo_json_get_string(
                             holo_json_at(holo_json_get(card, "deps"), 0), NULL),
                         sha_image1) == 0);
        check("note object's dependency resolves across groups",
              find_plan_object(root, sha_text1) != NULL && vn1 != NULL &&
                  vt1 != NULL && strcmp(vn1, vt1) != 0);
        holo_json_free(doc);
    }

    /* object-set strategy: explicit groups, independent of purpose */
    HoloVolumeInput grouped[6];
    memcpy(grouped, inputs, sizeof(grouped));
    grouped[0].group = "core";
    grouped[1].group = "text-only";
    grouped[2].group = "core";
    grouped[3].group = "images";
    grouped[4].group = "notes";
    grouped[5].group = "notes";
    HoloVolumePlanOptions gopts;
    memset(&gopts, 0, sizeof(gopts));
    gopts.set_id = "b04";
    gopts.strategy = HOLO_VOLUME_STRATEGY_OBJECT_SET;
    gopts.capacity = 128;
    gopts.block_limit = 32;
    gopts.codec = 0;
    char *plan_set = NULL;
    rc = call_plan(grouped, 6, &gopts, &plan_set, error, sizeof(error));
    check("object-set plan succeeds", rc == 0 && plan_set != NULL);
    if (plan_set != NULL) {
        char jerr[128] = {0};
        HoloJson *doc = holo_json_parse(plan_set, strlen(plan_set), jerr, sizeof(jerr));
        const HoloJsonValue *root = holo_json_root(doc);
        const HoloJsonValue *vols = holo_json_get(root, "volumes");
        int seen_core = 0, seen_textonly = 0, seen_images = 0, seen_notes = 0;
        const char *vcore = NULL, *vtextonly = NULL;
        for (size_t i = 0; i < plan_volume_count(root); i++) {
            const char *p = jstr(holo_json_at(vols, i), "purpose");
            if (p && strcmp(p, "core") == 0) seen_core = 1;
            if (p && strcmp(p, "text-only") == 0) seen_textonly = 1;
            if (p && strcmp(p, "images") == 0) seen_images = 1;
            if (p && strcmp(p, "notes") == 0) seen_notes = 1;
        }
        vcore = object_first_volume(root, sha_text1);
        vtextonly = object_first_volume(root, sha_text2);
        check("object-set plan creates the explicit groups",
              seen_core && seen_textonly && seen_images && seen_notes);
        check("object-set puts text1 and image1 in the core group",
              vcore != NULL && strcmp(vcore, object_first_volume(root, sha_image1)) == 0);
        check("object-set keeps text2 out of the core group",
              vtextonly != NULL && vcore != NULL && strcmp(vcore, vtextonly) != 0);
        check("object-set plan preserves object ids",
              plan_has_same_shas(root, holo_json_root(
                  holo_json_parse(purpose_copy, strlen(purpose_copy), jerr, sizeof(jerr)))));
        holo_json_free(doc);
    }

    /* reordering the input list keeps identities and references */
    {
        HoloVolumeInput reversed[6];
        for (int i = 0; i < 6; i++) {
            reversed[i] = inputs[5 - i];
        }
        memset(&opts, 0, sizeof(opts));
        opts.set_id = "b04";
        opts.strategy = HOLO_VOLUME_STRATEGY_PURPOSE;
        opts.capacity = 64;
        opts.block_limit = 16;
        opts.codec = 0;
        char *plan_rev = NULL;
        rc = call_plan(reversed, 6, &opts, &plan_rev, error, sizeof(error));
        check("reordered purpose plan succeeds", rc == 0 && plan_rev != NULL);
        if (plan_rev != NULL) {
            char jerr[128] = {0};
            HoloJson *doc = holo_json_parse(plan_rev, strlen(plan_rev), jerr, sizeof(jerr));
            HoloJson *pdoc = holo_json_parse(purpose_copy, strlen(purpose_copy), jerr,
                                             sizeof(jerr));
            const HoloJsonValue *root = holo_json_root(doc);
            check("reordering keeps every object identity",
                  plan_has_same_shas(root, holo_json_root(pdoc)));
            check("reordering keeps cross-volume references resolvable",
                  find_plan_object(root, sha_note1) != NULL &&
                      find_plan_object(root, sha_text1) != NULL &&
                      find_plan_object(root, sha_card1) != NULL &&
                      find_plan_object(root, sha_image1) != NULL);
            holo_json_free(doc);
            holo_json_free(pdoc);
        }
        holo_volume_free(plan_rev);
    }

    /* capacity change keeps identities */
    {
        memset(&opts, 0, sizeof(opts));
        opts.set_id = "b04";
        opts.strategy = HOLO_VOLUME_STRATEGY_PURPOSE;
        opts.capacity = 1024;
        opts.block_limit = 1024;
        opts.codec = 0;
        char *plan_big = NULL;
        rc = call_plan(inputs, 6, &opts, &plan_big, error, sizeof(error));
        check("large-capacity plan succeeds", rc == 0 && plan_big != NULL);
        if (plan_big != NULL) {
            char jerr[128] = {0};
            HoloJson *doc = holo_json_parse(plan_big, strlen(plan_big), jerr, sizeof(jerr));
            HoloJson *pdoc = holo_json_parse(purpose_copy, strlen(purpose_copy), jerr,
                                             sizeof(jerr));
            check("changing capacity keeps identity and references",
                  plan_has_same_shas(holo_json_root(doc), holo_json_root(pdoc)));
            check("changing capacity changes the volume layout (more volumes at 96 than 1024 bytes)",
                  plan_volume_count(holo_json_root(doc)) <
                      plan_volume_count(holo_json_root(pdoc)));
            holo_json_free(doc);
            holo_json_free(pdoc);
        }
        holo_volume_free(plan_big);
    }

    /* split oversized object: 100 bytes / block 32 / capacity 64 -> 4 segments,
     * two volumes */
    {
        unsigned char big[100];
        for (size_t i = 0; i < sizeof(big); i++) {
            big[i] = (unsigned char)i;
        }
        HoloVolumeInput one = {"images/big.bin", "images", "image", "images", NULL, 0,
                               big, sizeof(big), NULL, 0};
        memset(&opts, 0, sizeof(opts));
        opts.set_id = "b04";
        opts.strategy = HOLO_VOLUME_STRATEGY_PURPOSE;
        opts.capacity = 64;
        opts.block_limit = 32;
        opts.codec = 1;
        char *plan_big = NULL;
        rc = call_plan(&one, 1, &opts, &plan_big, error, sizeof(error));
        check("split plan succeeds", rc == 0 && plan_big != NULL);
        if (plan_big != NULL) {
            char jerr[128] = {0};
            HoloJson *doc = holo_json_parse(plan_big, strlen(plan_big), jerr, sizeof(jerr));
            const HoloJsonValue *root = holo_json_root(doc);
            char sha[65];
            holo_sha256_hex(big, sizeof(big), sha);
            const HoloJsonValue *o = find_plan_object(root, sha);
            check("split object keeps its content id", o != NULL);
            if (o != NULL) {
                const HoloJsonValue *segs = holo_json_get(o, "segments");
                check("split object has 4 ordered segments", holo_json_size(segs) == 4);
                int lens_ok = 1, sha_ok = 1, offset_ok = 1;
                const char *vols[4];
                for (size_t i = 0; i < holo_json_size(segs) && i < 4; i++) {
                    const HoloJsonValue *s = holo_json_at(segs, i);
                    unsigned long long want = i == 3 ? 4 : 32;
                    /* each segment is alone in its chunk here, so the
                     * chunk-relative offset is 0; object order is the segment
                     * list order */
                    if (jint(s, "length") != (long long)want || jint(s, "offset") != 0) {
                        lens_ok = 0;
                        offset_ok = 0;
                    }
                    char want_sha[65];
                    holo_sha256_hex(big + i * 32, (size_t)want, want_sha);
                    const char *got = jstr(s, "sha256");
                    if (got == NULL || strcmp(got, want_sha) != 0) {
                        sha_ok = 0;
                    }
                    vols[i] = jstr(s, "volume");
                }
                check("split segments cover 32/32/32/4 bytes with per-segment hashes",
                      lens_ok && sha_ok && offset_ok);
                check("first two segments share one volume, the rest the next",
                      vols[0] != NULL && vols[1] != NULL && vols[2] != NULL &&
                          vols[3] != NULL && strcmp(vols[0], vols[1]) == 0 &&
                          strcmp(vols[2], vols[3]) == 0 &&
                          strcmp(vols[0], vols[2]) != 0);
            }
            holo_json_free(doc);
        }
        holo_volume_free(plan_big);
    }
    /* too many segments is an explicit oversize rejection, not a silent truncation */
    {
        size_t n = 5000;
        unsigned char *big = (unsigned char *)malloc(n);
        memset(big, 'x', n);
        HoloVolumeInput one = {"images/huge.bin", "images", "image", "images", NULL, 0,
                               big, n, NULL, 0};
        memset(&opts, 0, sizeof(opts));
        opts.set_id = "b04";
        opts.strategy = HOLO_VOLUME_STRATEGY_CAPACITY;
        opts.capacity = 8192;
        opts.block_limit = 1;
        opts.codec = 0;
        char *json = NULL;
        error[0] = 0;
        rc = call_plan(&one, 1, &opts, &json, error, sizeof(error));
        check("object needing >4096 segments is explicitly oversize",
              rc == HOLO_VOLUME_EOVERSIZE && json == NULL && strstr(error, "segment") != NULL);
        holo_volume_free(json);
        free(big);
    }
    /* duplicate content dedups to one object with two names */
    {
        HoloVolumeInput dup[2] = {
            {"texts/alpha.txt", "text", "text", "text", NULL, 0, (const uint8_t *)text1,
             strlen(text1), NULL, 0},
            {"texts/alpha-copy.txt", "text", "text", "text", NULL, 0,
             (const uint8_t *)text1, strlen(text1), NULL, 0},
        };
        memset(&opts, 0, sizeof(opts));
        opts.set_id = "b04";
        opts.strategy = HOLO_VOLUME_STRATEGY_CAPACITY;
        opts.capacity = 1024;
        opts.block_limit = 1024;
        char *json = NULL;
        rc = call_plan(dup, 2, &opts, &json, error, sizeof(error));
        check("duplicate content plan succeeds", rc == 0 && json != NULL);
        if (json != NULL) {
            char jerr[128] = {0};
            HoloJson *doc = holo_json_parse(json, strlen(json), jerr, sizeof(jerr));
            const HoloJsonValue *root = holo_json_root(doc);
            check("duplicate content is one object", plan_object_count(root) == 1);
            const HoloJsonValue *o = find_plan_object(root, sha_text1);
            check("duplicate content keeps both names",
                  o != NULL && holo_json_size(holo_json_get(o, "names")) == 2);
            holo_json_free(doc);
        }
        holo_volume_free(json);
    }
    /* name collision with different content is rejected */
    {
        HoloVolumeInput dup[2] = {
            {"texts/alpha.txt", "text", "text", "text", NULL, 0, (const uint8_t *)text1,
             strlen(text1), NULL, 0},
            {"texts/alpha.txt", "text", "text", "text", NULL, 0, (const uint8_t *)text2,
             strlen(text2), NULL, 0},
        };
        memset(&opts, 0, sizeof(opts));
        opts.strategy = HOLO_VOLUME_STRATEGY_CAPACITY;
        opts.capacity = 1024;
        opts.block_limit = 1024;
        char *json = NULL;
        error[0] = 0;
        rc = call_plan(dup, 2, &opts, &json, error, sizeof(error));
        check("same name with different content is a conflict",
              rc == HOLO_VOLUME_ECONFLICT && json == NULL);
        holo_volume_free(json);
    }
    /* unknown dependency is rejected */
    {
        const char *bogus[1] = {"0000000000000000000000000000000000000000000000000000000000000000"};
        HoloVolumeInput one = {"texts/x.txt", "text", "text", "text", NULL, 0,
                               (const uint8_t *)text1, strlen(text1), bogus, 1};
        memset(&opts, 0, sizeof(opts));
        opts.strategy = HOLO_VOLUME_STRATEGY_CAPACITY;
        opts.capacity = 1024;
        opts.block_limit = 1024;
        char *json = NULL;
        error[0] = 0;
        rc = call_plan(&one, 1, &opts, &json, error, sizeof(error));
        check("unknown dependency is a conflict", rc == HOLO_VOLUME_ECONFLICT && json == NULL);
        holo_volume_free(json);
    }

    /* materialise the purpose plan and check the text group is searchable with
     * the image volumes offline (B04/B06 integration point) */
    {
        char set_dir[512];
        tpath(set_dir, sizeof(set_dir), "set-purpose");
        memset(&opts, 0, sizeof(opts));
        opts.set_id = "b04";
        opts.strategy = HOLO_VOLUME_STRATEGY_PURPOSE;
        opts.capacity = 96;
        opts.block_limit = 32;
        opts.codec = 0;
        rc = holo_volume_create(set_dir, inputs, 6, &opts, NULL, error, sizeof(error));
        check("materialising the purpose plan succeeds", rc == 0);
        char *status = NULL;
        error[0] = 0;
        rc = holo_volume_status(set_dir, &status, error, sizeof(error));
        check("status of the created set is ok", rc == 0 && status != NULL &&
                                                    strstr(status, "\"status\":\"ok\"") != NULL);
        holo_volume_free(status);
        /* derive image volumes from the plan JSON rather than text scanning */
        {
            char jerr[128] = {0};
            HoloJson *pdoc = holo_json_parse(purpose_copy, strlen(purpose_copy), jerr,
                                             sizeof(jerr));
            const HoloJsonValue *pvols = holo_json_get(holo_json_root(pdoc), "volumes");
            for (size_t i = 0; i < holo_json_size(pvols); i++) {
                const HoloJsonValue *pv = holo_json_at(pvols, i);
                const char *purpose = jstr(pv, "purpose");
                if (purpose == NULL || strcmp(purpose, "images") != 0) {
                    continue;
                }
                const char *id = jstr(pv, "id");
                char path[600];
                snprintf(path, sizeof(path), "%s/set-purpose/volumes/%s.json", g_base, id);
                remove(path);
                const HoloJsonValue *parts = holo_json_get(pv, "parts");
                for (size_t c = 0; c < holo_json_size(parts); c++) {
                    const char *pp = jstr(holo_json_at(parts, c), "path");
                    if (pp != NULL) {
                        snprintf(path, sizeof(path), "%s/set-purpose/%s", g_base, pp);
                        remove(path);
                    }
                }
            }
            holo_json_free(pdoc);
        }
        char *sjson = NULL;
        error[0] = 0;
        rc = holo_volume_search(set_dir, "alpha", &sjson, error, sizeof(error));
        check("text search still succeeds with the image volumes removed",
              rc == 0 && sjson != NULL && strstr(sjson, "\"complete\":true") != NULL &&
                  strstr(sjson, "\"status\":\"ok\"") != NULL);
        check("search finds both the text object and the collation note",
              sjson != NULL && strstr(sjson, sha_text1) != NULL &&
                  strstr(sjson, sha_note1) != NULL);
        holo_volume_free(sjson);
        uint8_t *data = NULL;
        size_t dlen = 0;
        error[0] = 0;
        rc = holo_volume_read(set_dir, "texts/alpha.txt", &data, &dlen, error, sizeof(error));
        check("text object is readable offline from the text volume",
              rc == 0 && dlen == strlen(text1) && memcmp(data, text1, dlen) == 0);
        free(data);
        data = NULL;
        dlen = 0;
        error[0] = 0;
        rc = holo_volume_read(set_dir, "notes/collation-a.txt", &data, &dlen, error,
                              sizeof(error));
        check("collation note (dependency in the text group) is readable offline",
              rc == 0 && dlen == strlen(note1) && memcmp(data, note1, dlen) == 0);
        free(data);
        data = NULL;
        dlen = 0;
        error[0] = 0;
        rc = holo_volume_read(set_dir, "images/p1.png", &data, &dlen, error, sizeof(error));
        check("image object in the removed volume is reported offline, not empty",
              rc == HOLO_VOLUME_EOFFLINE && data == NULL);
        free(data);
        char *st2 = NULL;
        error[0] = 0;
        rc = holo_volume_status(set_dir, &st2, error, sizeof(error));
        check("status classifies the set as offline but writable",
              rc == 0 && st2 != NULL && strstr(st2, "\"status\":\"offline\"") != NULL &&
                  strstr(st2, "\"writable\":true") != NULL);
        holo_volume_free(st2);
    }

    /* F3: textual objects (text/collation) must be valid UTF-8 so the index
     * snapshot is always a valid UTF-8 JSON document; binary kinds are free. */
    {
        static const uint8_t bad_text[] = {'o', 'k', ' ', 0x89, 0xff, 0xfe, ' ', 'x'};
        static const uint8_t overlong[] = {0xC0, 0xAF};
        static const uint8_t surrogate[] = {0xED, 0xA0, 0x80};
        static const uint8_t valid_utf8[] = {0xE5, 0x88, 0x86, 0xE5, 0x8D, 0xB7};
        char err[512] = {0};
        char *j = NULL;
        HoloVolumeInput one = {"notes/bad-utf8.txt", "notes", "text", "notes", NULL, 0,
                               bad_text, sizeof(bad_text), NULL, 0};
        int rc = holo_volume_plan(&one, 1, NULL, &j, err, sizeof(err));
        check("non-UTF-8 text object is refused with EINVAL",
              rc == HOLO_VOLUME_EINVAL && j == NULL && strstr(err, "UTF-8") != NULL);
        one.kind = "image";
        err[0] = 0;
        rc = holo_volume_plan(&one, 1, NULL, &j, err, sizeof(err));
        check("the same bytes are accepted for a binary kind (image)",
              rc == 0 && j != NULL);
        holo_volume_free(j);
        j = NULL;
        one.kind = "collation";
        one.data = overlong;
        one.len = sizeof(overlong);
        err[0] = 0;
        rc = holo_volume_plan(&one, 1, NULL, &j, err, sizeof(err));
        check("overlong UTF-8 sequence is refused for a collation note",
              rc == HOLO_VOLUME_EINVAL && j == NULL);
        one.data = surrogate;
        one.len = sizeof(surrogate);
        err[0] = 0;
        rc = holo_volume_plan(&one, 1, NULL, &j, err, sizeof(err));
        check("UTF-16 surrogate bytes are refused for a collation note",
              rc == HOLO_VOLUME_EINVAL && j == NULL);
        one.kind = "text";
        one.data = valid_utf8;
        one.len = sizeof(valid_utf8);
        err[0] = 0;
        rc = holo_volume_plan(&one, 1, NULL, &j, err, sizeof(err));
        check("valid multi-byte UTF-8 text is accepted", rc == 0 && j != NULL);
        holo_volume_free(j);
    }

    holo_volume_free(plan_cap);
    holo_volume_free(plan_purpose);
    holo_volume_free(plan_set);
    free(cap_copy);
    free(purpose_copy);
    holo_remove_tree_all(g_base);
    printf("volume plan tests: %s (%d checks, %d failures)\n",
           failures == 0 ? "ok" : "FAILED", checks, failures);
    return failures == 0 ? 0 : 1;
}
