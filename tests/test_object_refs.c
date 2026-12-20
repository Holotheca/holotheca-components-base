/* SPDX-License-Identifier: Apache-2.0 */
/*
 * holo-object-refs self-test (M4.1 / card A02 / J01).
 *
 * Covers the A02 acceptance surface against the K1 contract
 * (repos/holotheca-spec/docs/object-refs-v1.md) using the public G01 golden
 * bytes/digests for the text side:
 *
 *   - two entry points for one representation: the p07r01 ocr-text facet and
 *     its promoted node node-p07r01 read item by item and compare equal
 *     (content digest, selected digest, selected bytes), while object
 *     identity differs and old facet references keep resolving;
 *   - one blob reused: content is content-addressed and stored once
 *     (`stored_copies == 1`), dedup counts observable, promotion copies no
 *     bytes;
 *   - logical hits are not duplicated: facet + node entries for the same
 *     (repo, snapshot, unit, space, start, end, needle) collapse into one
 *     hit (facet route canonical, node route alias); identical content at a
 *     different position (p03r02 vs p07r01) stays two hits;
 *   - wrong-generation references are rejected at the K1 code/outcome:
 *     old snapshot + new digest -> DIGEST_MISMATCH, node before introduction
 *     -> OBJECT_NOT_IN_VERSION, generation pin outside the mounted snapshot
 *     -> VERSION_NOT_FOUND, and so on;
 *   - unknown objects/facets, bad digests, forbidden identity forms
 *     (path/URL/volume/part/cursor/CURRENT/FALLBACK/latest/`*`), selector
 *     boundaries, UTF-8, rect/precision and unavailable-image states;
 *   - idempotent re-registration, named-registry atomicity with injected
 *     write failures (old state intact, no half records), corrupt/missing/
 *     unknown-version registry files, read-only resolution and result-buffer
 *     ownership, and reopen persistence.
 *
 * Attempt-2 regression coverage (R1 F1-F7): K1 maximum-length identities
 * (64-byte repo/unit, 128-byte object/snapshot, 127-byte generation, 64-byte
 * entry_id/annotation key) round-trip through commit/reopen/resolve and +1 is
 * rejected; zero-byte spaces cannot be committed; binding-derived base
 * objects cannot be switched to an explicit `introduced` list and `introduced`
 * entries must map the object's unit to a generation where it has a
 * representation; snapshot ids starting with "cursor" are CURSOR_NOT_IDENTITY;
 * tampered manifests with ghost/dangling index or provenance targets (or a
 * mismatched provenance content pin) are REGISTRY_CORRUPT on open; K1
 * unavailable codes produce outcome=unavailable; index needles must occur in
 * the selected bytes; annotations are allowed on any registered object;
 * cross-row text-file ranges map by the row containing `start` (or reject
 * SNAPSHOT_CORRUPT when no mapped row contains it).
 *
 * All fixtures are written under the OS temp directory, never in the repo,
 * and all expected digests are either G01 public constants or recomputed in
 * this file from the embedded G01 bytes.  Image facet bytes in this test are
 * small synthetic RGB888 stand-ins (4x4 page, 2x2 crop): A02 stores opaque
 * image bytes and crops them for rect-px; G01's 600x800 PNG decode and
 * 17926ba7... crop digest belong to A03.
 *
 * Entry point: zig build test (test_object_refs), or standalone:
 *   gcc -std=c99 -I include src/json.c src/sha256.c src/io.c src/set.c \
 *       src/object_refs.c tests/test_object_refs.c -o test_object_refs
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define get_pid() _getpid()
#define make_dir(path) _mkdir(path)
#else
#include <sys/stat.h>
#include <unistd.h>
#define get_pid() getpid()
#define make_dir(path) mkdir(path, 0700)
#endif

#include "holo/io.h"
#include "holo/object_refs.h"
#include "holo/sha256.h"

static int failures = 0;
static int passes = 0;

static void check(const char *name, int condition) {
    if (condition) {
        passes++;
        printf("PASS %s\n", name);
    } else {
        failures++;
        printf("FAIL %s\n", name);
    }
}

static int str_eq(const char *a, const char *b) {
    return a != NULL && b != NULL && strcmp(a, b) == 0;
}

/* ------------------------------------------------------------------------- */
/* G01 public golden constants (A01 fixture / G01 expected.json)              */
/* ------------------------------------------------------------------------- */
#define SHA_PAGES3 \
    "a230edf284886a57558059e0c953ea59e83bff8d3033bf33aa0823b8d45f3a61"
#define SHA_PAGES2 \
    "db139376baa6727b497b6d1a47e42c05ec59eeac969223271652d69eb91310ad"
#define SHA_TEXT \
    "4e15edc147d8e5c3111228b6552b0906cf2ccdd8f1f41fef25a9685529820334"
#define SHA_TEXT_OLD \
    "f72910c039e8b9d0a37d1887b217e386b1303329dbc032d390f67ddeceda4ce4"
#define SHA_JIANGYU \
    "7bdfde86f6411b561e6f7b0e2215d570436aa6ce36ae7df74e8167616487cc4c"
#define SHA_JIANGTU \
    "bc6c7a532b2d1a35436cb25523aa36124dccc28e9f3536f9100e6ee58c5f810d"
#define SHA_P04R01 \
    "101b20ee17031449a678328642c82052af3e64d2a70b3194e1ead44c336f0d9d"
#define SHA_P04R02 \
    "01ed8cd5f3a5a547ada12d849ebfaf41bbf3fca0ac73614dd6d89844c98079ab"
#define SHA_TIDI \
    "b652d626c930c23beb5ac98f598461b737f1b3bdb82cb601cf34549f279a46c9"
#define SHA_NOTE \
    "975cb8df8982e8ad3d4409d6275bd004a08e6295e387b811d471a23d827d9cc2"
#define SHA_ROW7 \
    "a7f2f90e6e95c471cff20dc5d787ff791d399c49b5635cfa873c89e7d63651af"
#define SHA_CRLF \
    "7eb70257593da06f682a3ddda54a9d260d4fc514f645237f5ca74b08f8da61a6"
#define SHA_NOTE_HEAD \
    "d5825b01d742241f085b0b55a3ff16b1eff1b59c728d14d2e746b321c7a1dad8"
/* Synthetic 4x4 RGB888 page image and its [0,0,2,2] crop (A02 stand-ins). */
#define SHA_IMG \
    "5485953093d16efcab809ef49f787fabd6b324097594d4ddfa791aa80afb2679"
#define SHA_CROP \
    "b135a12ef8d0325f82fefce156ee5f3c3cb356203134d947b62aa5de599c808d"

static const char pages3_text[] =
    "page\tdoc\tregion\ttext\r\n"
    "1\tdocA\tp01r01\t地方志略卷一\r\n"
    "1\tdocA\tp01r02\t本卷记述山川与城邑。\r\n"
    "2\tdocA\tp02r01\t城邑沿革，备载于后。\r\n"
    "2\tdocA\tp02r02\t土贡物产，各从其类。\r\n"
    "3\tdocA\tp03r01\t水道津梁，关隘要冲。\r\n"
    "3\tdocA\tp03r02\t本卷所载地方治理与疆域沿革\r\n"
    "4\tdocA\tp04r01\t民风土俗，岁时节令。\r\n"
    "4\tdocA\tp04r02\t堤堰陂塘，灌溉所资。\r\n"
    "5\tdocB\tp05r01\t风物志 卷二\r\n"
    "5\tdocB\tp05r02\t是卷续录前编，兼及四境。\r\n"
    "6\tdocB\tp06r01\t四境所至，各有分划也。\r\n"
    "7\tdocB\tp07r01\t本卷所载地方治理与疆域沿革\r\n"
    "7\tdocB\tp07r02\t山川险要，具见图说。\r\n"
    "7\tdocB\tp07r03\t右录沿革大略，以备参稽。\r\n"
    "8\tdocB\tp08r01\t校勘记：第四页图版原缺，文字据录文。\r\n"
    "8\tdocB\tp08r02\t全卷终。\r\n";

static const char note_text[] =
    "# 合成说明（note-01）\n"
    "\n"
    "本说明由 G01 合成样本作者自写，用于验证“来源记录与读取依赖分离”：\n"
    "外仓离线时，本仓说明与源仓已随卷保存的内容仍可读取；外仓插图引用应明确报告不可用。\n"
    "\n"
    "- 本文件为合成文本，不含任何真实语料。\n"
    "- 来源版本固定为 unit-docs@gen-0003 与 unit-ext@gen-0001。\n";

static char pages2_text[772]; /* gen-0002: 域 -> 土 at the two OCR sites */
static unsigned char page_img[48];
static unsigned char page_crop[12];
static unsigned char bad_bytes[2] = {0xFF, 0xFE};

/* ------------------------------------------------------------------------- */
/* Filesystem / test helpers                                                 */
/* ------------------------------------------------------------------------- */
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
    snprintf(out, out_len, "%s/holo-objref-%d", base, (int)get_pid());
}

static int read_whole(const char *path, char **out, size_t *out_len) {
    FILE *file = holo_fopen(path, "rb");
    long size;
    char *data;
    size_t got;
    *out = NULL;
    *out_len = 0;
    if (file == NULL) {
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    size = ftell(file);
    rewind(file);
    if (size < 0) {
        fclose(file);
        return -1;
    }
    data = (char *)malloc((size_t)size + 1);
    if (data == NULL) {
        fclose(file);
        return -1;
    }
    got = size > 0 ? fread(data, 1, (size_t)size, file) : 0;
    fclose(file);
    if (got != (size_t)size) {
        free(data);
        return -1;
    }
    data[got] = '\0';
    *out = data;
    *out_len = got;
    return 0;
}

static int write_whole(const char *path, const void *data, size_t len) {
    FILE *file = holo_fopen(path, "wb");
    int ok;
    if (file == NULL) {
        return -1;
    }
    ok = len == 0 || fwrite(data, 1, len, file) == len;
    if (fclose(file) != 0) {
        ok = 0;
    }
    return ok ? 0 : -1;
}

/* Replace exactly one occurrence of `from` with the same-length `to` in a
 * text file (used to corrupt a committed manifest for tamper tests). */
static int replace_once_in_file(const char *path, const char *from,
                                const char *to) {
    char *data = NULL;
    size_t len = 0;
    size_t flen = strlen(from), tlen = strlen(to);
    char *pos;
    int rc;
    if (flen == 0 || flen != tlen || read_whole(path, &data, &len) != 0) {
        free(data);
        return -1;
    }
    pos = strstr(data, from);
    if (pos == NULL) {
        free(data);
        return -1;
    }
    memcpy(pos, to, tlen);
    rc = write_whole(path, data, len);
    free(data);
    return rc;
}

static int file_sha(const char *path, char out[65]) {
    char *data = NULL;
    size_t len = 0;
    if (read_whole(path, &data, &len) != 0) {
        out[0] = '\0';
        return -1;
    }
    holo_sha256_hex(data, len, out);
    free(data);
    return 0;
}

static int path_exists(const char *path) {
    return holo_path_state(path) == 1;
}

static void check_ok(const char *name, HoloObjRefError err, const char *detail) {
    int ok = err == HOLO_OBJREF_OK;
    if (!ok) {
        printf("DETAIL %s: got %s (%s)\n", name,
               holo_objref_error_name(err), detail != NULL ? detail : "");
    }
    check(name, ok);
}

/* ------------------------------------------------------------------------- */
/* Spec builders                                                             */
/* ------------------------------------------------------------------------- */
static void facet_text(HoloObjRefFacetSpec *f, const char *role,
                       const unsigned char *content, size_t len,
                       const char *space, const unsigned char *space_bytes,
                       size_t space_len, int has_span, long long span_start,
                       long long span_end, long long page, const char *doc,
                       const char *region, int has_line,
                       long long line_offset) {
    memset(f, 0, sizeof(*f));
    f->role = role;
    f->content = content;
    f->content_len = len;
    f->space = space;
    f->space_bytes = space_bytes;
    f->space_len = space_len;
    f->has_span = has_span;
    f->span_start = span_start;
    f->span_end = span_end;
    f->page = page;
    f->doc = doc;
    f->region = region;
    f->has_line_offset = has_line;
    f->line_offset = line_offset;
}

static void facet_image(HoloObjRefFacetSpec *f, const char *role,
                        const unsigned char *content, size_t len, long long w,
                        long long h, const char *precision, long long page,
                        const char *doc, const char *region) {
    memset(f, 0, sizeof(*f));
    f->role = role;
    f->content = content;
    f->content_len = len;
    f->width = w;
    f->height = h;
    f->precision = precision;
    f->page = page;
    f->doc = doc;
    f->region = region;
}

static HoloObjRefError add_repo(HoloObjRefRegistry *reg, const char *repo,
                                const char *kind, const char *status,
                                const char *mounted, const char *current,
                                const char *fallback, char *ebuf,
                                size_t elen) {
    HoloObjRefRepoSpec s;
    memset(&s, 0, sizeof(s));
    s.repo = repo;
    s.kind = kind;
    s.status = status;
    s.mounted = mounted;
    s.current = current;
    s.fallback = fallback;
    return holo_objref_add_repo(reg, &s, ebuf, elen);
}

static HoloObjRefError add_snap(HoloObjRefRegistry *reg, const char *repo,
                                const char *id, const char *status,
                                const char *retention, const char *unit,
                                const char *generation, const char *pin_source,
                                const char *pin_sha, char *ebuf, size_t elen) {
    HoloObjRefSnapshotSpec s;
    HoloObjRefUnitSpec u;
    HoloObjRefSourcePin p;
    memset(&s, 0, sizeof(s));
    memset(&u, 0, sizeof(u));
    memset(&p, 0, sizeof(p));
    s.repo = repo;
    s.id = id;
    s.status = status;
    s.retention = retention;
    if (unit != NULL) {
        u.unit = unit;
        u.generation = generation;
        s.units = &u;
        s.unit_count = 1;
    }
    if (pin_source != NULL) {
        p.source = pin_source;
        p.sha256 = pin_sha;
        s.pins = &p;
        s.pin_count = 1;
    }
    return holo_objref_add_snapshot(reg, &s, ebuf, elen);
}

static HoloObjRefError reg_obj(HoloObjRefRegistry *reg, const char *repo,
                               const char *object, const char *kind,
                               const char *unit, const char *generation,
                               const char *default_facet,
                               HoloObjRefFacetSpec *facets, size_t facet_count,
                               const char *const *introduced,
                               size_t introduced_count, char *ebuf,
                               size_t elen) {
    HoloObjRefObjectSpec s;
    memset(&s, 0, sizeof(s));
    s.repo = repo;
    s.object = object;
    s.kind = kind;
    s.unit = unit;
    s.generation = generation;
    s.default_facet = default_facet;
    s.facets = facets;
    s.facet_count = facet_count;
    s.introduced = introduced;
    s.introduced_count = introduced_count;
    return holo_objref_register_object(reg, &s, ebuf, elen);
}

static HoloObjRefError promote(HoloObjRefRegistry *reg, const char *repo,
                               const char *source_object,
                               const char *source_facet,
                               const char *from_snapshot,
                               const char *new_object, const char *kind,
                               const char *const *introduced,
                               size_t introduced_count, char *ebuf,
                               size_t elen) {
    HoloObjRefPromoteSpec s;
    memset(&s, 0, sizeof(s));
    s.repo = repo;
    s.source_object = source_object;
    s.source_facet = source_facet;
    s.from_snapshot = from_snapshot;
    s.new_object = new_object;
    s.kind = kind;
    s.introduced = introduced;
    s.introduced_count = introduced_count;
    return holo_objref_promote(reg, &s, ebuf, elen);
}

/* Promotion with the optional K1 §7.1 provenance metadata. */
static HoloObjRefError promote_meta(HoloObjRefRegistry *reg, const char *repo,
                                    const char *source_object,
                                    const char *source_facet,
                                    const char *from_snapshot,
                                    const char *new_object, const char *kind,
                                    const char *const *introduced,
                                    size_t introduced_count,
                                    const char *operation_ref,
                                    const char *recorded_at,
                                    const char *recorded_by, char *ebuf,
                                    size_t elen) {
    HoloObjRefPromoteSpec s;
    memset(&s, 0, sizeof(s));
    s.repo = repo;
    s.source_object = source_object;
    s.source_facet = source_facet;
    s.from_snapshot = from_snapshot;
    s.new_object = new_object;
    s.kind = kind;
    s.introduced = introduced;
    s.introduced_count = introduced_count;
    s.operation_ref = operation_ref;
    s.recorded_at = recorded_at;
    s.recorded_by = recorded_by;
    return holo_objref_promote(reg, &s, ebuf, elen);
}

static HoloObjRefError add_index(HoloObjRefRegistry *reg, const char *entry_id,
                                 const char *route, const char *ref_json,
                                 const char *needle, char *ebuf, size_t elen) {
    HoloObjRefIndexSpec s;
    memset(&s, 0, sizeof(s));
    s.entry_id = entry_id;
    s.route = route;
    s.ref_json = ref_json;
    s.needle = needle;
    return holo_objref_index_add(reg, &s, ebuf, elen);
}

static int resolve_ok(const HoloObjRefRegistry *reg, const char *ref_json,
                      HoloObjRefResult *out) {
    memset(out, 0, sizeof(*out));
    if (holo_objref_resolve(reg, ref_json, out, NULL, 0) != HOLO_OBJREF_OK ||
        out->outcome != HOLO_OBJREF_OUTCOME_OK || out->error != HOLO_OBJREF_OK) {
        printf("DETAIL resolve failed: %s (%s)\n",
               out->error_name[0] ? out->error_name : "?",
               out->error_detail);
        return 0;
    }
    return 1;
}

static void check_reject(const char *name, const HoloObjRefRegistry *reg,
                         const char *ref_json, HoloObjRefError want) {
    HoloObjRefResult r;
    HoloObjRefError e;
    int ok;
    memset(&r, 0, sizeof(r));
    e = holo_objref_resolve(reg, ref_json, &r, NULL, 0);
    ok = e == want && r.error == want &&
         r.outcome == holo_objref_error_outcome(want) &&
         str_eq(r.error_name, holo_objref_error_name(want)) &&
         r.selected == NULL;
    if (!ok) {
        printf("DETAIL %s: got %s [%s] outcome=%s selected=%s; want %s\n", name,
               holo_objref_error_name(e), r.error_detail,
               holo_objref_outcome_name(r.outcome),
               r.selected != NULL ? "non-null" : "null",
               holo_objref_error_name(want));
    }
    check(name, ok);
    holo_objref_result_clear(&r);
}

/* Asserts both the concrete K1 error and its K1 default outcome. */
static void check_outcome(const char *name, const HoloObjRefRegistry *reg,
                          const char *ref_json, HoloObjRefError want_err,
                          HoloObjRefOutcome want_out) {
    HoloObjRefResult r;
    HoloObjRefError e;
    int ok;
    memset(&r, 0, sizeof(r));
    e = holo_objref_resolve(reg, ref_json, &r, NULL, 0);
    ok = e == want_err && r.error == want_err && r.outcome == want_out &&
         str_eq(r.error_name, holo_objref_error_name(want_err)) &&
         r.selected == NULL;
    if (!ok) {
        printf("DETAIL %s: got %s [%s] outcome=%s; want %s/%s\n", name,
               holo_objref_error_name(e), r.error_detail,
               holo_objref_outcome_name(r.outcome),
               holo_objref_error_name(want_err),
               holo_objref_outcome_name(want_out));
    }
    check(name, ok);
    holo_objref_result_clear(&r);
}

/* ------------------------------------------------------------------------- */
/* Independent G01 byte / digest self-check                                  */
/* ------------------------------------------------------------------------- */
static void prepare_g01(void) {
    char sha[65];
    size_t y, x;

    memcpy(pages2_text, pages3_text, sizeof(pages2_text));
    pages2_text[285] = (char)0x9C; /* p03r02 text: 域 -> 土, middle byte */
    pages2_text[565] = (char)0x9C; /* p07r01 text: 域 -> 土, middle byte */
    pages2_text[771] = '\0';
    for (y = 0; y < 4; y++) {
        for (x = 0; x < 4; x++) {
            size_t off = (y * 4 + x) * 3;
            page_img[off + 0] = (unsigned char)(x * 50);
            page_img[off + 1] = (unsigned char)(y * 60);
            page_img[off + 2] = (unsigned char)(100 + x + y);
        }
    }
    for (y = 0; y < 2; y++) {
        for (x = 0; x < 2; x++) {
            size_t off = (y * 2 + x) * 3;
            page_crop[off + 0] = (unsigned char)(x * 50);
            page_crop[off + 1] = (unsigned char)(y * 60);
            page_crop[off + 2] = (unsigned char)(100 + x + y);
        }
    }

    check("G01 pages.tsv gen-0003 is 771 bytes", strlen(pages3_text) == 771);
    holo_sha256_hex(pages3_text, 771, sha);
    check("G01 pages.tsv gen-0003 digest", str_eq(sha, SHA_PAGES3));
    check("G01 pages.tsv gen-0002 is 771 bytes", strlen(pages2_text) == 771);
    holo_sha256_hex(pages2_text, 771, sha);
    check("G01 pages.tsv gen-0002 digest", str_eq(sha, SHA_PAGES2));

    holo_sha256_hex(pages3_text + 534, 39, sha);
    check("G01 p07r01 ocr-text content digest", str_eq(sha, SHA_TEXT));
    check("G01 p07r01 ocr-text content bytes",
          memcmp(pages3_text + 534, "本卷所载地方治理与疆域沿革", 39) == 0);
    holo_sha256_hex(pages3_text + 254, 39, sha);
    check("G01 p03r02 ocr-text content digest (same text)",
          str_eq(sha, SHA_TEXT));
    holo_sha256_hex(pages3_text + 561, 6, sha);
    check("G01 [561,567) is 疆域 with the published digest",
          memcmp(pages3_text + 561, "疆域", 6) == 0 && str_eq(sha, SHA_JIANGYU));
    holo_sha256_hex(pages2_text + 534, 39, sha);
    check("G01 gen-0002 p07r01 content is 疆土 text with old digest",
          str_eq(sha, SHA_TEXT_OLD));
    holo_sha256_hex(pages2_text + 561, 6, sha);
    check("G01 gen-0002 [561,567) is 疆土 with the old selected digest",
          memcmp(pages2_text + 561, "疆土", 6) == 0 && str_eq(sha, SHA_JIANGTU));

    holo_sha256_hex(pages3_text + 309, 30, sha);
    check("G01 p04r01 content digest",
          str_eq(sha, SHA_P04R01) &&
              memcmp(pages3_text + 309, "民风土俗，岁时节令。", 30) == 0);
    holo_sha256_hex(pages3_text + 355, 30, sha);
    check("G01 p04r02 content digest",
          str_eq(sha, SHA_P04R02) &&
              memcmp(pages3_text + 355, "堤堰陂塘，灌溉所资。", 30) == 0);
    holo_sha256_hex(pages3_text + 355, 6, sha);
    check("G01 堤堰 selected digest", str_eq(sha, SHA_TIDI));
    holo_sha256_hex(pages3_text + 520, 55, sha);
    check("G01 row 7 span digest", str_eq(sha, SHA_ROW7));
    holo_sha256_hex("\r\n", 2, sha);
    check("G01 CRLF selected digest", str_eq(sha, SHA_CRLF));

    check("G01 note is 378 bytes", strlen(note_text) == 378);
    holo_sha256_hex(note_text, strlen(note_text), sha);
    check("G01 note digest", str_eq(sha, SHA_NOTE));
    holo_sha256_hex(note_text, 5, sha);
    check("note [0,5) is '# 合' with independent digest",
          memcmp(note_text, "# 合", 5) == 0 && str_eq(sha, SHA_NOTE_HEAD));

    holo_sha256_hex(page_img, sizeof(page_img), sha);
    check("synthetic page RGB digest", str_eq(sha, SHA_IMG));
    holo_sha256_hex(page_crop, sizeof(page_crop), sha);
    check("synthetic [0,0,2,2] crop digest", str_eq(sha, SHA_CROP));
    check("synthetic crop matches the 2x2 top-left pixels",
          memcmp(page_img, page_crop, 6) == 0 &&
              memcmp(page_img + 12, page_crop + 6, 6) == 0);
    /* Mark 0x9C as the only changed byte vs gen-0003 at the two OCR sites. */
    check("gen-0002 differs from gen-0003 only at bytes 285 and 565",
          pages3_text[285] == (char)0x9F && pages3_text[565] == (char)0x9F &&
              pages2_text[285] == (char)0x9C && pages2_text[565] == (char)0x9C);
}

/* ------------------------------------------------------------------------- */
/* Main registry fixture: G01-shaped repo-src + repo-other + repo-album +    */
/* repo-ext + repo-off.  No promotion/index entries here (tested in main).   */
/* ------------------------------------------------------------------------- */
static int setup_main(HoloObjRefRegistry *reg) {
    char ebuf[512];
    HoloObjRefError e;
    HoloObjRefFacetSpec facets[2];
    const char *intro_bad[2] = {"snap-0003", "snap-0004"};
    int start_failures = failures;

    ebuf[0] = '\0';
    e = add_repo(reg, "repo-src", "local", "mounted", "snap-0003", "snap-0004",
                 "snap-0003", ebuf, sizeof(ebuf));
    check_ok("register repo-src (CURRENT=snap-0004, mounted=snap-0003)", e,
             ebuf);
    e = add_repo(reg, "repo-album", "local", "mounted", "snap-0001", "snap-0001",
                 NULL, ebuf, sizeof(ebuf));
    check_ok("register repo-album", e, ebuf);
    e = add_repo(reg, "repo-other", "local", "mounted", "snap-0001", "snap-0001",
                 NULL, ebuf, sizeof(ebuf));
    check_ok("register repo-other", e, ebuf);
    e = add_repo(reg, "repo-ext", "external", "offline", NULL, "snap-0002",
                 "snap-0001", ebuf, sizeof(ebuf));
    check_ok("register repo-ext (external, offline)", e, ebuf);
    e = add_repo(reg, "repo-off", "local", "unmounted", NULL, NULL, NULL, ebuf,
                 sizeof(ebuf));
    check_ok("register repo-off (local, unmounted)", e, ebuf);

    e = add_snap(reg, "repo-src", "snap-0001", "committed", "text-only",
                 "unit-docs", "gen-0003", "pages", SHA_PAGES3, ebuf,
                 sizeof(ebuf));
    check_ok("register repo-src/snap-0001 (text-only, gen-0003)", e, ebuf);
    e = add_snap(reg, "repo-src", "snap-0002", "committed", "page-preserving",
                 "unit-docs", "gen-0002", "pages", SHA_PAGES2, ebuf,
                 sizeof(ebuf));
    check_ok("register repo-src/snap-0002 (gen-0002)", e, ebuf);
    e = add_snap(reg, "repo-src", "snap-0003", "committed", "page-preserving",
                 "unit-docs", "gen-0003", "pages", SHA_PAGES3, ebuf,
                 sizeof(ebuf));
    check_ok("register repo-src/snap-0003 (gen-0003)", e, ebuf);
    e = add_snap(reg, "repo-src", "snap-0004", "committed", "page-preserving",
                 "unit-docs", "gen-0003", "pages", SHA_PAGES3, ebuf,
                 sizeof(ebuf));
    check_ok("register repo-src/snap-0004 (repacked copy of gen-0003)", e,
             ebuf);
    e = add_snap(reg, "repo-src", "snap-bad", "committed", "page-preserving",
                 "unit-docs", "gen-0003", "pages",
                 "0000000000000000000000000000000000000000000000000000000000000000",
                 ebuf, sizeof(ebuf));
    check_ok("register repo-src/snap-bad (wrong pages pin)", e, ebuf);
    e = add_snap(reg, "repo-src", "snap-reclaimed", "reclaimed",
                 "page-preserving", "unit-docs", "gen-0002", NULL, NULL, ebuf,
                 sizeof(ebuf));
    check_ok("register repo-src/snap-reclaimed (reclaimed, gen-0002)", e, ebuf);
    e = add_snap(reg, "repo-album", "snap-0001", "committed",
                 "notes-and-compositions", NULL, NULL, NULL, NULL, ebuf,
                 sizeof(ebuf));
    check_ok("register repo-album/snap-0001", e, ebuf);
    e = add_snap(reg, "repo-other", "snap-0001", "committed",
                 "page-preserving", "unit-mirror", "gen-0001", "pages",
                 SHA_PAGES3, ebuf, sizeof(ebuf));
    check_ok("register repo-other/snap-0001", e, ebuf);
    e = add_snap(reg, "repo-ext", "snap-0001", "committed", "page-preserving",
                 "unit-ext", "gen-0001", NULL, NULL, ebuf, sizeof(ebuf));
    check_ok("register repo-ext/snap-0001", e, ebuf);
    e = add_snap(reg, "repo-ext", "snap-0002", "committed", "page-preserving",
                 "unit-ext", "gen-0002", NULL, NULL, ebuf, sizeof(ebuf));
    check_ok("register repo-ext/snap-0002 (CURRENT informational only)", e,
             ebuf);

    /* ---- repo-src objects ---- */
    /* p07r01, gen-0003: text + region-image sharing page-0007's [0,0,2,2] crop */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 534, 39, "pages",
               (const unsigned char *)pages3_text, 771, 1, 520, 575, 7, "docB",
               "p07r01", 1, 520);
    facet_image(&facets[1], "region-image", page_crop, sizeof(page_crop), 2, 2,
                "block", 7, "docB", "p07r01");
    e = reg_obj(reg, "repo-src", "p07r01", "region", "unit-docs", "gen-0003",
                "ocr-text", facets, 2, NULL, 0, ebuf, sizeof(ebuf));
    check_ok("register p07r01@gen-0003 (ocr-text + region-image)", e, ebuf);

    /* p07r01, gen-0002: old OCR text (疆土), same offsets/span/geometry */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages2_text + 534, 39, "pages",
               (const unsigned char *)pages2_text, 771, 1, 520, 575, 7, "docB",
               "p07r01", 1, 520);
    facet_image(&facets[1], "region-image", page_crop, sizeof(page_crop), 2, 2,
                "block", 7, "docB", "p07r01");
    e = reg_obj(reg, "repo-src", "p07r01", "region", "unit-docs", "gen-0002",
                "ocr-text", facets, 2, NULL, 0, ebuf, sizeof(ebuf));
    check_ok("register p07r01@gen-0002 (old OCR text, same geometry)", e, ebuf);

    /* p03r02: same text content as p07r01 at a different position (page 3) */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 254, 39, "pages", NULL, 0,
               1, 240, 295, 3, "docA", "p03r02", 1, 240);
    facet_image(&facets[1], "region-image", page_crop, sizeof(page_crop), 2, 2,
                "block", 3, "docA", "p03r02");
    e = reg_obj(reg, "repo-src", "p03r02", "region", "unit-docs", "gen-0003",
                "ocr-text", facets, 2, NULL, 0, ebuf, sizeof(ebuf));
    check_ok("register p03r02 (same content, different position)", e, ebuf);

    /* p04r01: text readable, region image missing in page-preserving snap-0003 */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 309, 30, "pages", NULL, 0,
               1, 295, 341, 4, "docA", "p04r01", 1, 295);
    facet_image(&facets[1], "region-image", NULL, 0, 0, 0, "block", 4, "docA",
                "p04r01");
    e = reg_obj(reg, "repo-src", "p04r01", "region", "unit-docs", "gen-0003",
                "ocr-text", facets, 2, NULL, 0, ebuf, sizeof(ebuf));
    check_ok("register p04r01 (text + declared-missing region-image)", e, ebuf);

    /* p04r02: single facet, no default_facet -> implicit selection (N94 note) */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 355, 30, "pages", NULL, 0,
               1, 341, 387, 4, "docA", "p04r02", 1, 341);
    e = reg_obj(reg, "repo-src", "p04r02", "region", "unit-docs", "gen-0003",
                NULL, facets, 1, NULL, 0, ebuf, sizeof(ebuf));
    check_ok("register p04r02 (single facet, no explicit default)", e, ebuf);

    /* pages-unit-docs: text-file; content is the whole pages.tsv logical space */
    facet_text(&facets[0], "text-file", NULL, 0, "pages", NULL, 0, 0, 0, 0, 0,
               NULL, NULL, 0, 0);
    e = reg_obj(reg, "repo-src", "pages-unit-docs", "text-file", "unit-docs",
                "gen-0003", "text-file", facets, 1, NULL, 0, ebuf,
                sizeof(ebuf));
    check_ok("register pages-unit-docs@gen-0003 (text-file = pages space)", e,
             ebuf);
    facet_text(&facets[0], "text-file", NULL, 0, "pages", NULL, 0, 0, 0, 0, 0,
               NULL, NULL, 0, 0);
    e = reg_obj(reg, "repo-src", "pages-unit-docs", "text-file", "unit-docs",
                "gen-0002", "text-file", facets, 1, NULL, 0, ebuf,
                sizeof(ebuf));
    check_ok("register pages-unit-docs@gen-0002", e, ebuf);

    /* page-0007: synthetic 4x4 RGB888 stand-in for rect-px tests */
    facet_image(&facets[0], "page-image", page_img, sizeof(page_img), 4, 4,
                "block", 7, NULL, NULL);
    e = reg_obj(reg, "repo-src", "page-0007", "page-image", "unit-docs",
                "gen-0003", "page-image", facets, 1, NULL, 0, ebuf,
                sizeof(ebuf));
    check_ok("register page-0007@gen-0003 (4x4 synthetic page image)", e, ebuf);
    e = reg_obj(reg, "repo-src", "page-0007", "page-image", "unit-docs",
                "gen-0002", "page-image", facets, 1, NULL, 0, ebuf,
                sizeof(ebuf));
    check_ok("register page-0007@gen-0002", e, ebuf);

    /* page-0004: declared page image with no bytes (missing page in snap-0003) */
    facet_image(&facets[0], "page-image", NULL, 0, 0, 0, "block", 4, NULL, NULL);
    e = reg_obj(reg, "repo-src", "page-0004", "page-image", "unit-docs",
                "gen-0003", "page-image", facets, 1, NULL, 0, ebuf,
                sizeof(ebuf));
    check_ok("register page-0004 (declared page image, no bytes)", e, ebuf);

    /* p07r01-bare: two facets, no default -> FACET_REQUIRED when unspecified */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 534, 39, "pages", NULL, 0,
               1, 520, 575, 7, "docB", "p07r01", 1, 520);
    facet_image(&facets[1], "region-image", page_crop, sizeof(page_crop), 2, 2,
                "block", 7, "docB", "p07r01");
    e = reg_obj(reg, "repo-src", "p07r01-bare", "region", "unit-docs",
                "gen-0003", NULL, facets, 2, NULL, 0, ebuf, sizeof(ebuf));
    check_ok("register p07r01-bare (two facets, no default)", e, ebuf);

    /* bad-utf8: a note whose bytes are not UTF-8; explicit introduced list */
    facet_text(&facets[0], "note", bad_bytes, sizeof(bad_bytes), NULL, NULL, 0,
               1, 0, 2, 0, NULL, NULL, 0, 0);
    e = reg_obj(reg, "repo-src", "bad-utf8", "note", "unit-docs", "gen-0003",
                "note", facets, 1, intro_bad, 2, ebuf, sizeof(ebuf));
    check_ok("register bad-utf8 (invalid UTF-8 note, introduced 0003/0004)", e,
             ebuf);

    /* ---- repo-other mirror: byte-identical content, different identity ---- */
    facet_text(&facets[0], "ocr-text",
               (const unsigned char *)pages3_text + 534, 39, "pages",
               (const unsigned char *)pages3_text, 771, 1, 520, 575, 7, "docB",
               "p07r01", 1, 520);
    e = reg_obj(reg, "repo-other", "mirror-0001", "region", "unit-mirror",
                "gen-0001", "ocr-text", facets, 1, NULL, 0, ebuf,
                sizeof(ebuf));
    check_ok("register repo-other/mirror-0001 (same content, other repo)", e,
             ebuf);

    /* ---- repo-album local note (unitless object, self space) ---- */
    facet_text(&facets[0], "note", (const unsigned char *)note_text,
               strlen(note_text), NULL, NULL, 0, 0, 0, 0, 0, NULL, NULL, 0, 0);
    e = reg_obj(reg, "repo-album", "note-01", "note", NULL, NULL, "note",
                facets, 1, NULL, 0, ebuf, sizeof(ebuf));
    check_ok("register repo-album/note-01 (unitless note, self space)", e, ebuf);

    if (failures == start_failures) {
        HoloObjRefStats st;
        memset(&st, 0, sizeof(st));
        check("stats after setup",
              holo_objref_stats(reg, &st) == HOLO_OBJREF_OK && st.repos == 5 &&
                  st.snapshots == 10 && st.spaces == 3 && st.objects == 11 &&
                  st.bindings == 19 && st.blobs == 10 && st.provenance == 0 &&
                  st.index_entries == 0 && st.annotations == 0);
        if (!(st.repos == 5 && st.snapshots == 10 && st.spaces == 3 &&
              st.objects == 11 && st.bindings == 19 && st.blobs == 10)) {
            printf("DETAIL stats: repos=%zu snapshots=%zu spaces=%zu "
                   "objects=%zu bindings=%zu blobs=%zu\n",
                   st.repos, st.snapshots, st.spaces, st.objects, st.bindings,
                   st.blobs);
        }
    }
    return failures == start_failures ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* Refs used across sections (K1 holo.object-ref.v1 JSON)                    */
/* ------------------------------------------------------------------------- */
#define V_SNAP3 "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}"
#define V_SNAP2 "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0002\"}"
#define V_SNAP1 "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0001\"}"
#define V_SNAP4 "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0004\"}"
#define V_GEN3 \
    "\"version\":{\"kind\":\"generation\",\"unit\":\"unit-docs\",\"generation\":\"gen-0003\"}"
#define V_GEN2 \
    "\"version\":{\"kind\":\"generation\",\"unit\":\"unit-docs\",\"generation\":\"gen-0002\"}"

#define REF_P07_FULL                                                          \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"p07r01\"," V_SNAP3 ",\"facet\":{\"role\":\"ocr-text\"}}"
#define REF_P07_HIT                                                           \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"p07r01\"," V_SNAP3                                          \
    ",\"facet\":{\"role\":\"ocr-text\"},\"selector\":{\"kind\":\"utf8-bytes\"," \
    "\"start\":561,\"end\":567},\"check\":{\"content_sha256\":\"" SHA_JIANGYU  \
    "\"}}"
#define REF_P07_HIT_NOCHECK                                                   \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"p07r01\"," V_SNAP3                                          \
    ",\"facet\":{\"role\":\"ocr-text\"},\"selector\":{\"kind\":\"utf8-bytes\"," \
    "\"start\":561,\"end\":567}}"
#define REF_P07_OLD_FULL                                                      \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"p07r01\"," V_SNAP2 ",\"facet\":{\"role\":\"ocr-text\"}}"
#define REF_P07_OLD_HIT                                                       \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"p07r01\"," V_SNAP2                                          \
    ",\"facet\":{\"role\":\"ocr-text\"},\"selector\":{\"kind\":\"utf8-bytes\"," \
    "\"start\":561,\"end\":567},\"check\":{\"content_sha256\":\"" SHA_JIANGTU  \
    "\"}}"
#define REF_NODE_FULL                                                         \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"node-p07r01\"," V_SNAP3                                     \
    ",\"facet\":{\"role\":\"ocr-text\"}}"
#define REF_NODE_HIT                                                          \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"node-p07r01\"," V_SNAP3                                     \
    ",\"facet\":{\"role\":\"ocr-text\"},\"selector\":{\"kind\":\"utf8-bytes\"," \
    "\"start\":561,\"end\":567},\"check\":{\"content_sha256\":\"" SHA_JIANGYU  \
    "\"}}"
#define REF_TEXTFILE_HIT                                                      \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"pages-unit-docs\"," V_SNAP3                                 \
    ",\"facet\":{\"role\":\"text-file\"},\"selector\":{\"kind\":\"utf8-bytes\"," \
    "\"start\":561,\"end\":567},\"check\":{\"content_sha256\":\"" SHA_JIANGYU  \
    "\"}}"
#define REF_TEXTFILE_FULL                                                     \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"pages-unit-docs\"," V_SNAP3                                 \
    ",\"facet\":{\"role\":\"text-file\"},\"check\":{\"content_sha256\":\""     \
    SHA_PAGES3 "\"}}"
#define REF_P03_HIT                                                           \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"p03r02\"," V_SNAP3                                          \
    ",\"facet\":{\"role\":\"ocr-text\"},\"selector\":{\"kind\":\"utf8-bytes\"," \
    "\"start\":281,\"end\":287},\"check\":{\"content_sha256\":\"" SHA_JIANGYU  \
    "\"}}"
#define REF_P04R02_HIT                                                        \
    "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","               \
    "\"object\":\"p04r02\"," V_SNAP3                                          \
    ",\"facet\":{\"role\":\"ocr-text\"},\"selector\":{\"kind\":\"utf8-bytes\"," \
    "\"start\":355,\"end\":361},\"check\":{\"content_sha256\":\"" SHA_TIDI     \
    "\"}}"

/* ------------------------------------------------------------------------- */
/* Ref builders for the main sections                                        */
/* ------------------------------------------------------------------------- */
static void sel_utf8(char *out, size_t cap, long long start, long long end) {
    snprintf(out, cap,
             "\"selector\":{\"kind\":\"utf8-bytes\",\"start\":%lld,\"end\":%lld}",
             start, end);
}

static void sel_rect(char *out, size_t cap, long long x, long long y, long long w,
                     long long h, const char *precision) {
    snprintf(out, cap,
             "\"selector\":{\"kind\":\"rect-px\",\"x\":%lld,\"y\":%lld,\"w\":%lld,"
             "\"h\":%lld,\"precision\":\"%s\"}",
             x, y, w, h, precision);
}

/* Composes a syntactically valid ref.  `role == NULL` omits the facet,
 * `selector == NULL` omits the selector, `check_sha == NULL` omits check. */
static void build_ref(char *out, size_t cap, const char *repo,
                      const char *object, const char *version_json,
                      const char *role, const char *selector,
                      const char *check_sha) {
    char buf[2048];
    size_t n = 0;
    n += (size_t)snprintf(buf + n, sizeof(buf) - n,
                          "{\"format\":\"holo.object-ref.v1\",\"repo\":\"%s\","
                          "\"object\":\"%s\",%s",
                          repo, object, version_json);
    if (role != NULL) {
        n += (size_t)snprintf(buf + n, sizeof(buf) - n,
                              ",\"facet\":{\"role\":\"%s\"}", role);
    }
    if (selector != NULL) {
        n += (size_t)snprintf(buf + n, sizeof(buf) - n, ",%s", selector);
    }
    if (check_sha != NULL) {
        n += (size_t)snprintf(buf + n, sizeof(buf) - n,
                              ",\"check\":{\"content_sha256\":\"%s\"}",
                              check_sha);
    }
    snprintf(buf + n, sizeof(buf) - n, "}");
    snprintf(out, cap, "%s", buf);
}

/* r_utf8 / r_image / r_full are shorthands for common repo-src references. */
static void r_utf8(char *out, size_t cap, const char *object,
                   const char *version_json, const char *role, long long start,
                   long long end, const char *check_sha) {
    char sel[160];
    sel_utf8(sel, sizeof(sel), start, end);
    build_ref(out, cap, "repo-src", object, version_json, role, sel, check_sha);
}

static void r_image(char *out, size_t cap, const char *object,
                    const char *version_json, const char *role,
                    const char *selector, const char *check_sha) {
    build_ref(out, cap, "repo-src", object, version_json, role, selector,
              check_sha);
}

/* Formal result-level equality between two successful reads of the same
 * representation (facet entry vs promoted node entry). */
static int same_representation(const HoloObjRefResult *a,
                               const HoloObjRefResult *b) {
    return str_eq(a->content_sha256, b->content_sha256) &&
           str_eq(a->selected_sha256, b->selected_sha256) &&
           a->selected_len == b->selected_len &&
           (a->selected_len == 0 ||
            memcmp(a->selected, b->selected, a->selected_len) == 0) &&
           a->has_selector_range == b->has_selector_range &&
           a->selected_start == b->selected_start &&
           a->selected_end == b->selected_end &&
           a->has_logical_span == b->has_logical_span &&
           a->span_start == b->span_start && a->span_end == b->span_end &&
           str_eq(a->logical_space, b->logical_space) &&
           a->has_mapping == b->has_mapping && a->page == b->page &&
           str_eq(a->doc, b->doc) && str_eq(a->region, b->region) &&
           a->has_line_offset == b->has_line_offset &&
           a->line_offset == b->line_offset;
}

static void check_err(const char *name, HoloObjRefError err,
                      HoloObjRefError want, const char *detail) {
    int ok = err == want;
    if (!ok) {
        printf("DETAIL %s: got %s (%s); want %s\n", name,
               holo_objref_error_name(err), detail != NULL ? detail : "",
               holo_objref_error_name(want));
    }
    check(name, ok);
}

/* Defined after main (atomicity / corruption section uses its own registries). */
static void run_atomicity_tests(const char *root);

/* ------------------------------------------------------------------------- */
/* Main test                                                                 */
/* ------------------------------------------------------------------------- */
int main(void) {
    char root[700];
    char regdir[800];
    char errbuf[512];
    char manifest_path[900];
    char chunk_path[900];
    HoloObjRefRegistry *reg = NULL;
    HoloObjRefError err;
    char before_manifest[65], before_chunk[65];
    char after_manifest[65], after_chunk[65];

    setvbuf(stdout, NULL, _IONBF, 0);
    temp_root(root, sizeof(root));
    holo_remove_tree_all(root);
    if (make_dir(root) != 0) {
        printf("FAIL cannot create temp root %s\n", root);
        return 1;
    }
    printf("object_refs temp root: %s\n", root);
    prepare_g01();

    snprintf(regdir, sizeof(regdir), "%s/main", root);
    snprintf(manifest_path, sizeof(manifest_path), "%s/registry.json", regdir);
    snprintf(chunk_path, sizeof(chunk_path), "%s/blobs.chunk", regdir);

    errbuf[0] = '\0';
    err = holo_objref_open(regdir, 0, &reg, errbuf, sizeof(errbuf));
    check("open without create on missing registry -> NOT_FOUND",
          err == HOLO_OBJREF_ERR_NOT_FOUND && reg == NULL);
    err = holo_objref_open(regdir, 1, &reg, errbuf, sizeof(errbuf));
    check("create registry", err == HOLO_OBJREF_OK && reg != NULL);
    if (reg == NULL) {
        printf("FAIL create registry (%s)\n", errbuf);
        holo_remove_tree_all(root);
        return 1;
    }
    {
        char fmt_path[900];
        char *data = NULL;
        size_t len = 0;
        snprintf(fmt_path, sizeof(fmt_path), "%s/FORMAT", regdir);
        check("new registry writes FORMAT marker",
              read_whole(fmt_path, &data, &len) == 0 && len == 12 &&
                  memcmp(data, "HOLOOBJREG1\n", 12) == 0);
        free(data);
        data = NULL;
        len = 0;
        check("new registry writes an empty v1 manifest",
              read_whole(manifest_path, &data, &len) == 0 && len > 0 &&
                  strstr(data, "\"format\":\"holo.object-registry.v1\"") !=
                      NULL &&
                  strstr(data, "\"objects\":[]") != NULL);
        free(data);
    }
    if (!setup_main(reg)) {
        printf("FAIL setup did not complete; aborting main sections\n");
        failures++;
        holo_objref_close(reg);
        holo_remove_tree_all(root);
        return 1;
    }

    /* ===================================================================== */
    /* 1. Facet entry before promotion (G01 p07r01 / snap-0003)              */
    /* ===================================================================== */
    {
        char ref[1024];
        HoloObjRefResult r;
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 561, 567,
               SHA_JIANGYU);
        check("facet entry: resolve p07r01 [561,567) with published check",
              resolve_ok(reg, ref, &r));
        check("facet entry: content digest is G01 4e15edc1...0334",
              str_eq(r.content_sha256, SHA_TEXT));
        check("facet entry: selected digest is G01 7bdfde86...cc4c",
              str_eq(r.selected_sha256, SHA_JIANGYU));
        check("facet entry: selected bytes are 疆域 (6 B, NUL-terminated)",
              r.selected != NULL && r.selected_len == 6 &&
                  memcmp(r.selected, "疆域", 6) == 0 && r.selected[6] == '\0');
        check("facet entry: mapping page 7 / docB / p07r01 / line 520",
              r.has_mapping && r.page == 7 && str_eq(r.doc, "docB") &&
                  str_eq(r.region, "p07r01") && r.has_line_offset &&
                  r.line_offset == 520);
        check("facet entry: range [561,567), logical span [520,575)",
              r.has_selector_range && r.selected_start == 561 &&
                  r.selected_end == 567 && r.has_logical_span &&
                  r.span_start == 520 && r.span_end == 575);
        check("facet entry: snapshot/gen/unit/space reported",
              str_eq(r.resolved_snapshot, "snap-0003") &&
                  str_eq(r.resolved_generation, "gen-0003") &&
                  str_eq(r.unit, "unit-docs") && r.has_logical_space &&
                  str_eq(r.logical_space, "pages"));
        check("facet entry: not a promoted node", r.promoted == 0);
        holo_objref_result_clear(&r);
    }
    {
        HoloObjRefResult r;
        check("facet entry: resolve p07r01 full",
              resolve_ok(reg, REF_P07_FULL, &r));
        check("facet entry: full content is 本卷所载地方治理与疆域沿革 (39 B), "
              "digest 4e15...",
              r.selected != NULL && r.selected_len == 39 &&
                  memcmp(r.selected, "本卷所载地方治理与疆域沿革", 39) == 0 &&
                  str_eq(r.content_sha256, SHA_TEXT) &&
                  str_eq(r.selected_sha256, SHA_TEXT));
        check("facet entry: full read keeps mapping and span",
              r.page == 7 && r.has_logical_span && r.span_start == 520 &&
                  r.span_end == 575 && r.has_logical_space);
        holo_objref_result_clear(&r);
    }
    check_reject("before promotion node-p07r01 is OBJECT_NOT_FOUND", reg,
                 REF_NODE_FULL, HOLO_OBJREF_ERR_OBJECT_NOT_FOUND);

    /* ===================================================================== */
    /* 2. Same object, two versions (snap-0002 gen-0002 vs snap-0003)        */
    /* ===================================================================== */
    {
        HoloObjRefResult r;
        char ref[1024];
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP2, "ocr-text", 561, 567,
               SHA_JIANGTU);
        check("old version: snap-0002 [561,567) resolves 疆土 with old check",
              resolve_ok(reg, ref, &r));
        check("old version: content digest f72910c0...4ce4",
              str_eq(r.content_sha256, SHA_TEXT_OLD));
        check("old version: selected digest bc6c7a53...810d",
              str_eq(r.selected_sha256, SHA_JIANGTU));
        check("old version: selected bytes are 疆土 (6 B)",
              r.selected != NULL && r.selected_len == 6 &&
                  memcmp(r.selected, "疆土", 6) == 0);
        check("old version: same offsets/span/mapping as gen-0003",
              r.has_selector_range && r.selected_start == 561 &&
                  r.selected_end == 567 && r.has_logical_span &&
                  r.span_start == 520 && r.span_end == 575 && r.page == 7 &&
                  r.line_offset == 520 && str_eq(r.resolved_snapshot, "snap-0002") &&
                  str_eq(r.resolved_generation, "gen-0002"));
        holo_objref_result_clear(&r);
    }
    {
        HoloObjRefResult r;
        check("old version: full p07r01@snap-0002 is the 疆土 text",
              resolve_ok(reg, REF_P07_OLD_FULL, &r) &&
                  r.selected != NULL && r.selected_len == 39 &&
                  memcmp(r.selected, "本卷所载地方治理与疆土沿革", 39) == 0 &&
                  str_eq(r.content_sha256, SHA_TEXT_OLD));
        holo_objref_result_clear(&r);
    }
    {
        /* N47: old version with a gen-0003 digest -> DIGEST_MISMATCH */
        char ref[1024];
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP2, "ocr-text", 561, 567,
               SHA_JIANGYU);
        check_reject("wrong generation: snap-0002 + gen-0003 selected digest -> "
                     "DIGEST_MISMATCH",
                     reg, ref, HOLO_OBJREF_ERR_DIGEST_MISMATCH);
    }
    {
        HoloObjRefResult r;
        char ref[1024];
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP2, "ocr-text", 561, 567,
               SHA_JIANGTU);
        check("old version: matching old selected digest accepted",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.selected_sha256, SHA_JIANGTU));
        holo_objref_result_clear(&r);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 561, 567,
               SHA_JIANGTU);
        check_reject("new version: snap-0003 + 疆土 digest -> DIGEST_MISMATCH",
                     reg, ref, HOLO_OBJREF_ERR_DIGEST_MISMATCH);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 561, 567,
               SHA_TEXT);
        check_reject("check pins selected bytes, not the whole facet (N48)",
                     reg, ref, HOLO_OBJREF_ERR_DIGEST_MISMATCH);
        build_ref(ref, sizeof(ref), "repo-src", "p07r01", V_SNAP3, "ocr-text",
                  NULL, SHA_JIANGYU);
        check_reject("full read with selected digest -> DIGEST_MISMATCH", reg,
                     ref, HOLO_OBJREF_ERR_DIGEST_MISMATCH);
        build_ref(ref, sizeof(ref), "repo-src", "p07r01", V_SNAP3, "ocr-text",
                  NULL, SHA_TEXT);
        check("full read with full content digest accepted",
              resolve_ok(reg, ref, &r) && str_eq(r.content_sha256, SHA_TEXT));
        holo_objref_result_clear(&r);
    }

    /* ===================================================================== */
    /* 3. Promotion: node entry + old facet entry, one blob, annotations     */
    /* ===================================================================== */
    check("before promotion: no provenance edge",
          holo_objref_provenance_count(reg) == 0);
    check("before promotion: manifest/chunk hashes readable",
          file_sha(manifest_path, before_manifest) == 0 &&
              file_sha(chunk_path, before_chunk) == 0);
    {
        const char *introduced[2] = {"snap-0003", "snap-0004"};
        err = promote_meta(reg, "repo-src", "p07r01", "ocr-text", "snap-0003",
                           "node-p07r01", "ocr-node", introduced, 2,
                           "op-promo-0001", "2026-12-17T15:00:00+08:00",
                           "a02-exec", errbuf, sizeof(errbuf));
        check_ok("promote p07r01/ocr-text@snap-0003 -> node-p07r01", err,
                 errbuf);
    }
    check("promotion reuses the existing blob table (no byte copy)",
          holo_objref_blob_count(reg) == 10);
    check("promotion leaves blobs.chunk byte-identical",
          file_sha(chunk_path, after_chunk) == 0 &&
              str_eq(before_chunk, after_chunk));
    check("promotion rewrites only the manifest",
          file_sha(manifest_path, after_manifest) == 0 &&
              !str_eq(before_manifest, after_manifest));
    {
        HoloObjRefStats st;
        memset(&st, 0, sizeof(st));
        check("stats after promotion: objects 12, bindings 20, provenance 1",
              holo_objref_stats(reg, &st) == HOLO_OBJREF_OK &&
                  st.objects == 12 && st.bindings == 20 &&
                  st.provenance == 1 && st.blobs == 10);
    }
    {
        HoloObjRefResult facet, node;
        check("facet entry still resolves after promotion",
              resolve_ok(reg, REF_P07_FULL, &facet));
        check("node entry resolves (full content)",
              resolve_ok(reg, REF_NODE_FULL, &node));
        check("two entries agree: content digest, selected digest, selected "
              "bytes, span, mapping",
              same_representation(&facet, &node));
        check("two entries differ in object identity",
              str_eq(facet.object, "p07r01") &&
                  str_eq(node.object, "node-p07r01"));
        check("node entry reports promoted_from repo-src/p07r01/ocr-text@"
              "snap-0003",
              node.promoted == 1 &&
                  str_eq(node.promoted_repo, "repo-src") &&
                  str_eq(node.promoted_object, "p07r01") &&
                  str_eq(node.promoted_facet, "ocr-text") &&
                  str_eq(node.promoted_snapshot, "snap-0003"));
        check("old facet reference is byte-identical to pre-promotion G01 read",
              str_eq(facet.content_sha256, SHA_TEXT) &&
                  str_eq(facet.selected_sha256, SHA_TEXT) &&
                  facet.selected_len == 39 &&
                  memcmp(facet.selected, "本卷所载地方治理与疆域沿革", 39) == 0);
        holo_objref_result_clear(&facet);
        holo_objref_result_clear(&node);
    }
    {
        char ref[1024];
        HoloObjRefResult facet, node;
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 561, 567,
               SHA_JIANGYU);
        check("facet entry resolves [561,567)",
              resolve_ok(reg, ref, &facet));
        r_utf8(ref, sizeof(ref), "node-p07r01", V_SNAP3, "ocr-text", 561, 567,
               SHA_JIANGYU);
        check("node entry resolves [561,567)",
              resolve_ok(reg, ref, &node));
        check("two entries agree item by item on 疆域",
              same_representation(&facet, &node) &&
                  str_eq(facet.selected_sha256, SHA_JIANGYU) &&
                  str_eq(node.selected_sha256, SHA_JIANGYU) &&
                  str_eq(facet.content_sha256, SHA_TEXT) &&
                  str_eq(node.content_sha256, SHA_TEXT) &&
                  facet.has_selector_range && node.has_selector_range &&
                  facet.selected_start == 561 && node.selected_start == 561 &&
                  facet.selected_end == 567 && node.selected_end == 567 &&
                  facet.page == 7 && node.page == 7 &&
                  str_eq(facet.region, "p07r01") &&
                  str_eq(node.region, "p07r01") &&
                  facet.line_offset == 520 && node.line_offset == 520);
        check("node's logical byte space and span equal the source's",
              str_eq(node.logical_space, "pages") && node.has_logical_span &&
                  node.span_start == 520 && node.span_end == 575);
        holo_objref_result_clear(&facet);
        holo_objref_result_clear(&node);
    }
    {
        HoloObjRefResult r;
        check("old-version facet read still returns 疆土 after promotion",
              resolve_ok(reg, REF_P07_OLD_HIT, &r) &&
                  str_eq(r.selected_sha256, SHA_JIANGTU) &&
                  r.selected_len == 6 &&
                  memcmp(r.selected, "疆土", 6) == 0);
        holo_objref_result_clear(&r);
    }

    /* Node version membership: introduced snap-0003 + snap-0004 only. */
    {
        char ref[1024];
        build_ref(ref, sizeof(ref), "repo-src", "node-p07r01", V_SNAP2,
                  "ocr-text", NULL, NULL);
        check_reject("node @ snap-0002 (before promotion) -> "
                     "OBJECT_NOT_IN_VERSION",
                     reg, ref, HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION);
        build_ref(ref, sizeof(ref), "repo-src", "node-p07r01", V_SNAP1,
                  "ocr-text", NULL, NULL);
        check_reject("node @ snap-0001 (earlier, same gen) -> "
                     "OBJECT_NOT_IN_VERSION",
                     reg, ref, HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION);
    }
    {
        char ref[1024];
        HoloObjRefResult r;
        build_ref(ref, sizeof(ref), "repo-src", "node-p07r01", V_SNAP4,
                  "ocr-text", NULL, NULL);
        check("node @ snap-0004 resolves with the same content digest",
              resolve_ok(reg, ref, &r) && str_eq(r.content_sha256, SHA_TEXT) &&
                  str_eq(r.selected_sha256, SHA_TEXT) &&
                  str_eq(r.resolved_snapshot, "snap-0004"));
        holo_objref_result_clear(&r);
        build_ref(ref, sizeof(ref), "repo-src", "node-p07r01", V_GEN3,
                  "ocr-text", NULL, NULL);
        check("node generation pin gen-0003 resolves via mounted snap-0003",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.resolved_snapshot, "snap-0003") &&
                  str_eq(r.content_sha256, SHA_TEXT));
        holo_objref_result_clear(&r);
    }
    /* --- idempotent re-promotion: manifest byte-identical --- */
    {
        char before[65], after[65];
        const char *introduced[2] = {"snap-0003", "snap-0004"};
        HoloObjRefStats s1, s2;
        check("capture manifest before idempotent re-promotion",
              file_sha(manifest_path, before) == 0);
        memset(&s1, 0, sizeof(s1));
        memset(&s2, 0, sizeof(s2));
        holo_objref_stats(reg, &s1);
        err = promote(reg, "repo-src", "p07r01", "ocr-text", "snap-0003",
                      "node-p07r01", "ocr-node", introduced, 2, errbuf,
                      sizeof(errbuf));
        check_ok("identical re-promotion is a no-op", err, errbuf);
        check("idempotent re-promotion leaves registry.json byte-identical",
              file_sha(manifest_path, after) == 0 && str_eq(before, after));
        holo_objref_stats(reg, &s2);
        check("idempotent re-promotion leaves counts unchanged",
              s1.objects == s2.objects && s1.bindings == s2.bindings &&
                  s1.provenance == s2.provenance && s1.blobs == s2.blobs);
        check("re-promotion touches no new blob",
              file_sha(chunk_path, after) == 0 && str_eq(after, after_chunk));
    }
    /* --- promotion failure modes: nothing becomes visible --- */
    {
        const char *no_from[1] = {"snap-0004"};
        const char *bad_gen[2] = {"snap-0003", "snap-0002"};
        const char *bad_snap[2] = {"snap-0003", "snap-9999"};
        char ref[1024];
        HoloObjRefStats st;

        err = promote(reg, "repo-src", "nope", "ocr-text", "snap-0003",
                      "node-bad", "ocr-node", NULL, 0, errbuf, sizeof(errbuf));
        check_err("promote unknown source object -> OBJECT_NOT_FOUND", err,
                  HOLO_OBJREF_ERR_OBJECT_NOT_FOUND, errbuf);
        err = promote(reg, "repo-src", "p07r01", "note", "snap-0003",
                      "node-bad", "ocr-node", NULL, 0, errbuf, sizeof(errbuf));
        check_err("promote source facet absent -> FACET_NOT_FOUND", err,
                  HOLO_OBJREF_ERR_FACET_NOT_FOUND, errbuf);
        err = promote(reg, "repo-src", "p07r01", "ocr-text", "snap-reclaimed",
                      "node-bad", "ocr-node", NULL, 0, errbuf, sizeof(errbuf));
        check_err("promote from reclaimed snapshot -> VERSION_NOT_RETAINED", err,
                  HOLO_OBJREF_ERR_VERSION_NOT_RETAINED, errbuf);
        err = promote(reg, "repo-src", "p07r01", "ocr-text", "snap-9999",
                      "node-bad", "ocr-node", NULL, 0, errbuf, sizeof(errbuf));
        check_err("promote from unknown snapshot -> VERSION_NOT_FOUND", err,
                  HOLO_OBJREF_ERR_VERSION_NOT_FOUND, errbuf);
        err = promote(reg, "repo-src", "p07r01", "ocr-text", "snap-0003",
                      "p07r01", "ocr-node", NULL, 0, errbuf, sizeof(errbuf));
        check_err("promote to the source object itself -> REGISTRATION_CONFLICT",
                  err, HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, errbuf);
        err = promote(reg, "repo-src", "p03r02", "ocr-text", "snap-0003",
                      "node-p07r01", "ocr-node", NULL, 0, errbuf,
                      sizeof(errbuf));
        check_err("re-promote node from a different source -> "
                  "REGISTRATION_CONFLICT",
                  err, HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, errbuf);
        err = promote(reg, "repo-src", "p07r01", "ocr-text", "snap-0002",
                      "node-p07r01", "ocr-node", NULL, 0, errbuf,
                      sizeof(errbuf));
        check_err("re-promote node from a different snapshot -> "
                  "REGISTRATION_CONFLICT",
                  err, HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, errbuf);
        err = promote(reg, "repo-src", "p07r01", "region-image", "snap-0001",
                      "node-bad-img1", "ocr-node", NULL, 0, errbuf,
                      sizeof(errbuf));
        check_err("promote image from text-only snapshot -> "
                  "IMAGE_TEXT_ONLY_VARIANT",
                  err, HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT, errbuf);
        err = promote(reg, "repo-src", "p04r01", "region-image", "snap-0003",
                      "node-bad-img2", "ocr-node", NULL, 0, errbuf,
                      sizeof(errbuf));
        check_err("promote missing image -> IMAGE_MISSING_PAGE_IMAGE", err,
                  HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE, errbuf);
        err = promote(reg, "repo-src", "p07r01", "ocr-text", "snap-0003",
                      "node-bad-intro1", "ocr-node", no_from, 1, errbuf,
                      sizeof(errbuf));
        check_err("introduced list without from_snapshot -> INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
        err = promote(reg, "repo-src", "p07r01", "ocr-text", "snap-0003",
                      "node-bad-intro2", "ocr-node", bad_gen, 2, errbuf,
                      sizeof(errbuf));
        check_err("introduced snapshot with another generation -> "
                  "INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
        err = promote(reg, "repo-src", "p07r01", "ocr-text", "snap-0003",
                      "node-bad-intro3", "ocr-node", bad_snap, 2, errbuf,
                      sizeof(errbuf));
        check_err("introduced unknown snapshot -> VERSION_NOT_FOUND", err,
                  HOLO_OBJREF_ERR_VERSION_NOT_FOUND, errbuf);
        memset(&st, 0, sizeof(st));
        holo_objref_stats(reg, &st);
        check("failed promotions leave no object/binding/edge/blob",
              st.objects == 12 && st.bindings == 20 && st.provenance == 1 &&
                  st.blobs == 10);
        build_ref(ref, sizeof(ref), "repo-src", "node-bad-img1", V_SNAP3,
                  "ocr-text", NULL, NULL);
        check_reject("failed promotion leaves node-bad-img1 unknown", reg, ref,
                     HOLO_OBJREF_ERR_OBJECT_NOT_FOUND);
    }
    /* --- promoted_from and provenance accessors --- */
    {
        HoloObjRefPromotedFrom pf;
        HoloObjRefProvenanceEdge edge;
        memset(&pf, 0, sizeof(pf));
        check("promoted_from(node-p07r01) reports repo-src/p07r01/ocr-text@"
              "snap-0003",
              holo_objref_promoted_from(reg, "repo-src", "node-p07r01", &pf) ==
                      HOLO_OBJREF_OK &&
                  pf.present == 1 && str_eq(pf.repo, "repo-src") &&
                  str_eq(pf.object, "p07r01") &&
                  str_eq(pf.facet, "ocr-text") &&
                  str_eq(pf.snapshot, "snap-0003"));
        memset(&pf, 0, sizeof(pf));
        check("promoted_from(p07r01) succeeds with present == 0",
              holo_objref_promoted_from(reg, "repo-src", "p07r01", &pf) ==
                      HOLO_OBJREF_OK &&
                  pf.present == 0);
        check("promoted_from(unknown object) -> OBJECT_NOT_FOUND",
              holo_objref_promoted_from(reg, "repo-src", "nope", &pf) ==
                  HOLO_OBJREF_ERR_OBJECT_NOT_FOUND);
        check("promoted_from(unknown repo) -> REPO_UNKNOWN",
              holo_objref_promoted_from(reg, "repo-nope", "p07r01", &pf) ==
                  HOLO_OBJREF_ERR_REPO_UNKNOWN);
        check("exactly one promoted_from provenance edge recorded",
              holo_objref_provenance_count(reg) == 1);
        memset(&edge, 0, sizeof(edge));
        check("provenance edge 0 is promoted_from node-p07r01/ocr-text -> "
              "p07r01/ocr-text @ snap-0003 with K1 §7.1 pin + metadata",
              holo_objref_provenance_get(reg, 0, &edge) == HOLO_OBJREF_OK &&
                  str_eq(edge.kind, "promoted_from") &&
                  str_eq(edge.from_repo, "repo-src") &&
                  str_eq(edge.from_object, "node-p07r01") &&
                  str_eq(edge.from_facet, "ocr-text") &&
                  str_eq(edge.to_repo, "repo-src") &&
                  str_eq(edge.to_object, "p07r01") &&
                  str_eq(edge.to_facet, "ocr-text") &&
                  str_eq(edge.snapshot, "snap-0003") &&
                  str_eq(edge.to_content_sha256, SHA_TEXT) &&
                  str_eq(edge.operation_ref, "op-promo-0001") &&
                  str_eq(edge.recorded_at, "2026-12-17T15:00:00+08:00") &&
                  str_eq(edge.recorded_by, "a02-exec"));
        check("provenance_get out of range -> NOT_FOUND",
              holo_objref_provenance_get(reg, 1, &edge) ==
                  HOLO_OBJREF_ERR_NOT_FOUND);
    }
    /* --- add_introduced: explicit membership API --- */
    {
        check("add_introduced existing snapshot is idempotent",
              holo_objref_add_introduced(reg, "repo-src", "node-p07r01",
                                         "snap-0004", errbuf,
                                         sizeof(errbuf)) == HOLO_OBJREF_OK);
        check_err("add_introduced snapshot of another generation -> "
                  "INVALID_ARGUMENT",
                  holo_objref_add_introduced(reg, "repo-src", "node-p07r01",
                                             "snap-0002", errbuf,
                                             sizeof(errbuf)),
                  HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
        check_err("add_introduced unknown snapshot -> VERSION_NOT_FOUND",
                  holo_objref_add_introduced(reg, "repo-src", "node-p07r01",
                                             "snap-9999", errbuf,
                                             sizeof(errbuf)),
                  HOLO_OBJREF_ERR_VERSION_NOT_FOUND, errbuf);
        check_err("add_introduced unknown object -> OBJECT_NOT_FOUND",
                  holo_objref_add_introduced(reg, "repo-src", "nope",
                                             "snap-0003", errbuf,
                                             sizeof(errbuf)),
                  HOLO_OBJREF_ERR_OBJECT_NOT_FOUND, errbuf);
    }

    /* --- annotations on the promoted node: metadata only, content untouched */
    {
        char before[65], after[65];
        HoloObjRefResult facet, node;
        HoloObjRefStats st;
        check("annotate node-p07r01 key label",
              holo_objref_annotation_set(reg, "repo-src", "node-p07r01",
                                         "label", "疆域节点", errbuf,
                                         sizeof(errbuf)) == HOLO_OBJREF_OK);
        check("annotate node-p07r01 key tag",
              holo_objref_annotation_set(reg, "repo-src", "node-p07r01", "tag",
                                         "p07r01", errbuf,
                                         sizeof(errbuf)) == HOLO_OBJREF_OK);
        check("node-p07r01 has two annotations",
              holo_objref_annotation_count(reg, "repo-src", "node-p07r01") == 2);
        check("annotation accessors return key/value in insertion order",
              str_eq(holo_objref_annotation_key(reg, "repo-src", "node-p07r01",
                                                0),
                     "label") &&
                  str_eq(holo_objref_annotation_value(reg, "repo-src",
                                                      "node-p07r01", 0),
                         "疆域节点") &&
                  str_eq(holo_objref_annotation_key(reg, "repo-src", "node-p07r01",
                                                    1),
                     "tag") &&
                  str_eq(holo_objref_annotation_value(reg, "repo-src",
                                                      "node-p07r01", 1),
                         "p07r01") &&
                  holo_objref_annotation_key(reg, "repo-src", "node-p07r01",
                                             2) == NULL);
        check("source facet p07r01 has no annotations",
              holo_objref_annotation_count(reg, "repo-src", "p07r01") == 0);
        check("annotation does not change facet/node content digests",
              resolve_ok(reg, REF_P07_HIT, &facet) &&
                  resolve_ok(reg, REF_NODE_HIT, &node) &&
                  same_representation(&facet, &node) &&
                  str_eq(facet.content_sha256, SHA_TEXT) &&
                  str_eq(node.content_sha256, SHA_TEXT) &&
                  str_eq(node.selected_sha256, SHA_JIANGYU));
        holo_objref_result_clear(&facet);
        holo_objref_result_clear(&node);
        check("annotation leaves the content chunk byte-identical",
              file_sha(chunk_path, after) == 0 && str_eq(after, after_chunk));
        memset(&st, 0, sizeof(st));
        holo_objref_stats(reg, &st);
        check("annotation does not create bindings/edges/blobs",
              st.objects == 12 && st.bindings == 20 && st.provenance == 1 &&
                  st.blobs == 10 && st.annotations == 2);

        /* update replaces in place; then identical set is byte-idempotent */
        check("update annotation value in place",
              holo_objref_annotation_set(reg, "repo-src", "node-p07r01",
                                         "label", "疆域可标注节点", errbuf,
                                         sizeof(errbuf)) == HOLO_OBJREF_OK &&
                  holo_objref_annotation_count(reg, "repo-src", "node-p07r01") ==
                      2 &&
                  str_eq(holo_objref_annotation_value(reg, "repo-src",
                                                      "node-p07r01", 0),
                         "疆域可标注节点") &&
                  str_eq(holo_objref_annotation_value(reg, "repo-src",
                                                      "node-p07r01", 1),
                         "p07r01"));
        check("capture manifest before idempotent annotation set",
              file_sha(manifest_path, before) == 0);
        check("setting the same annotation value is a no-op",
              holo_objref_annotation_set(reg, "repo-src", "node-p07r01",
                                         "label", "疆域可标注节点", errbuf,
                                         sizeof(errbuf)) == HOLO_OBJREF_OK);
        check("idempotent annotation set leaves registry.json byte-identical",
              file_sha(manifest_path, after) == 0 && str_eq(before, after));

        check("removing an annotation with NULL value",
              holo_objref_annotation_set(reg, "repo-src", "node-p07r01", "tag",
                                         NULL, errbuf,
                                         sizeof(errbuf)) == HOLO_OBJREF_OK &&
                  holo_objref_annotation_count(reg, "repo-src", "node-p07r01") ==
                      1 &&
                  str_eq(holo_objref_annotation_key(reg, "repo-src",
                                                    "node-p07r01", 0),
                         "label"));
        check("removing an absent annotation is a no-op",
              holo_objref_annotation_set(reg, "repo-src", "node-p07r01",
                                         "missing", NULL, errbuf,
                                         sizeof(errbuf)) == HOLO_OBJREF_OK &&
                  holo_objref_annotation_count(reg, "repo-src", "node-p07r01") ==
                      1);
        check_err("annotation key with a space -> INVALID_ARGUMENT",
                  holo_objref_annotation_set(reg, "repo-src", "node-p07r01",
                                             "bad key", "x", errbuf,
                                             sizeof(errbuf)),
                  HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
        check_err("annotation on unknown object -> OBJECT_NOT_FOUND",
                  holo_objref_annotation_set(reg, "repo-src", "nope", "k", "v",
                                             errbuf, sizeof(errbuf)),
                  HOLO_OBJREF_ERR_OBJECT_NOT_FOUND, errbuf);
    }

    /* ===================================================================== */
    /* 4. One Blob reused / content dedup                                    */
    /* ===================================================================== */
    {
        HoloObjRefBlobInfo bi;
        check("blob table has exactly 10 distinct content digests",
              holo_objref_blob_count(reg) == 10);
        memset(&bi, 0, sizeof(bi));
        check("TEXT blob: stored once, 39 B, 5 bindings on 5 objects, 0 spaces",
              holo_objref_blob_info(reg, SHA_TEXT, &bi) == HOLO_OBJREF_OK &&
                  bi.stored_copies == 1 && bi.bytes == 39 &&
                  bi.binding_count == 5 && bi.object_count == 5 &&
                  bi.space_count == 0);
        check("CROP blob: stored once, 12 B, 4 bindings on 3 objects",
              holo_objref_blob_info(reg, SHA_CROP, &bi) == HOLO_OBJREF_OK &&
                  bi.stored_copies == 1 && bi.bytes == 12 &&
                  bi.binding_count == 4 && bi.object_count == 3 &&
                  bi.space_count == 0);
        check("IMG blob: stored once, 48 B, 2 bindings on 1 page object",
              holo_objref_blob_info(reg, SHA_IMG, &bi) == HOLO_OBJREF_OK &&
                  bi.stored_copies == 1 && bi.bytes == 48 &&
                  bi.binding_count == 2 && bi.object_count == 1 &&
                  bi.space_count == 0);
        check("PAGES3 blob: 1 text-file binding, 2 logical spaces (2 repos)",
              holo_objref_blob_info(reg, SHA_PAGES3, &bi) == HOLO_OBJREF_OK &&
                  bi.stored_copies == 1 && bi.bytes == 771 &&
                  bi.binding_count == 1 && bi.object_count == 1 &&
                  bi.space_count == 2);
        check("PAGES2 blob: 1 text-file binding, 1 logical space",
              holo_objref_blob_info(reg, SHA_PAGES2, &bi) == HOLO_OBJREF_OK &&
                  bi.stored_copies == 1 && bi.bytes == 771 &&
                  bi.binding_count == 1 && bi.object_count == 1 &&
                  bi.space_count == 1);
        check("NOTE blob: stored once, 378 B, 1 binding",
              holo_objref_blob_info(reg, SHA_NOTE, &bi) == HOLO_OBJREF_OK &&
                  bi.stored_copies == 1 && bi.bytes == 378 &&
                  bi.binding_count == 1 && bi.object_count == 1);
        check("unknown digest -> NOT_FOUND",
              holo_objref_blob_info(
                  reg,
                  "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                  &bi) == HOLO_OBJREF_ERR_NOT_FOUND);
    }
    {
        /* Two repos, same content, different object identity (K1 §1.2). */
        char ref[1024];
        HoloObjRefResult a, b;
        check("two repos: repo-src/p07r01 resolves",
              resolve_ok(reg, REF_P07_FULL, &a));
        build_ref(ref, sizeof(ref), "repo-other", "mirror-0001", V_SNAP1,
                  "ocr-text", NULL, NULL);
        check("two repos: repo-other/mirror-0001 resolves",
              resolve_ok(reg, ref, &b));
        check("two repos share the content digest but not the identity",
              str_eq(a.content_sha256, SHA_TEXT) &&
                  str_eq(b.content_sha256, SHA_TEXT) &&
                  str_eq(a.selected_sha256, b.selected_sha256) &&
                  a.selected_len == b.selected_len &&
                  memcmp(a.selected, b.selected, a.selected_len) == 0 &&
                  str_eq(a.repo, "repo-src") &&
                  str_eq(b.repo, "repo-other") &&
                  str_eq(a.object, "p07r01") &&
                  str_eq(b.object, "mirror-0001"));
        holo_objref_result_clear(&a);
        holo_objref_result_clear(&b);
        build_ref(ref, sizeof(ref), "repo-other", "mirror-0001", V_SNAP3,
                  "ocr-text", NULL, NULL);
        check_reject("repo-other does not know repo-src's snapshot snap-0003",
                     reg, ref, HOLO_OBJREF_ERR_VERSION_NOT_FOUND);
        build_ref(ref, sizeof(ref), "repo-src", "mirror-0001", V_SNAP3,
                  "ocr-text", NULL, NULL);
        check_reject("repo-src does not know repo-other's object", reg, ref,
                     HOLO_OBJREF_ERR_OBJECT_NOT_FOUND);
    }

    /* ===================================================================== */
    /* 5. Version pins, mounted context, CURRENT independence               */
    /* ===================================================================== */
    {
        char ref[1024];
        HoloObjRefResult r;
        r_utf8(ref, sizeof(ref), "p07r01", V_GEN3, "ocr-text", 561, 567,
               SHA_JIANGYU);
        check("generation pin gen-0003 resolves via mounted snap-0003",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.resolved_snapshot, "snap-0003") &&
                  str_eq(r.resolved_generation, "gen-0003") &&
                  str_eq(r.selected_sha256, SHA_JIANGYU));
        holo_objref_result_clear(&r);
        r_utf8(ref, sizeof(ref), "p07r01", V_GEN2, "ocr-text", 561, 567,
               SHA_JIANGYU);
        check_reject("generation pin gen-0002 outside mounted snap-0003 -> "
                     "VERSION_NOT_FOUND",
                     reg, ref, HOLO_OBJREF_ERR_VERSION_NOT_FOUND);
        build_ref(ref, sizeof(ref), "repo-src", "p07r01",
                  "\"version\":{\"kind\":\"generation\",\"unit\":\"unit-nope\","
                  "\"generation\":\"gen-0003\"}",
                  "ocr-text", NULL, NULL);
        check_reject("generation pin unknown unit -> UNIT_UNKNOWN", reg, ref,
                     HOLO_OBJREF_ERR_UNIT_UNKNOWN);
    }
    {
        char ref[1024];
        HoloObjRefResult r;
        build_ref(ref, sizeof(ref), "repo-off", "p07r01", V_SNAP1, "ocr-text",
                  NULL, NULL);
        check_reject("local unmounted repo -> REPO_NOT_MOUNTED", reg, ref,
                     HOLO_OBJREF_ERR_REPO_NOT_MOUNTED);
        build_ref(ref, sizeof(ref), "repo-ext", "e01r01", V_SNAP1, "ocr-text",
                  NULL, NULL);
        check_reject("external offline repo -> EXTERNAL_REPO_OFFLINE", reg, ref,
                     HOLO_OBJREF_ERR_EXTERNAL_REPO_OFFLINE);
        build_ref(ref, sizeof(ref), "repo-nope", "p07r01", V_SNAP1, "ocr-text",
                  NULL, NULL);
        check_reject("unknown repo -> REPO_UNKNOWN", reg, ref,
                     HOLO_OBJREF_ERR_REPO_UNKNOWN);
        build_ref(ref, sizeof(ref), "repo-src", "p07r01",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-9999\"}",
                  "ocr-text", NULL, NULL);
        check_reject("unknown snapshot -> VERSION_NOT_FOUND", reg, ref,
                     HOLO_OBJREF_ERR_VERSION_NOT_FOUND);
        build_ref(ref, sizeof(ref), "repo-src", "p07r01",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-reclaimed\"}",
                  "ocr-text", NULL, NULL);
        check_reject("reclaimed snapshot -> VERSION_NOT_RETAINED", reg, ref,
                     HOLO_OBJREF_ERR_VERSION_NOT_RETAINED);
        build_ref(ref, sizeof(ref), "repo-src", "p07r01",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-bad\"}",
                  "ocr-text", NULL, NULL);
        check_reject("snapshot with a wrong source pin -> SNAPSHOT_CORRUPT", reg,
                     ref, HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT);
        build_ref(ref, sizeof(ref), "repo-src", "pages-unit-docs",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-bad\"}",
                  "text-file", NULL, NULL);
        check_reject("text-file read from corrupt snapshot -> SNAPSHOT_CORRUPT",
                     reg, ref, HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT);
        build_ref(ref, sizeof(ref), "repo-src", "page-0007",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-bad\"}",
                  "page-image", NULL, NULL);
        check_reject("page-image read from a snapshot whose pages pin is wrong "
                     "-> SNAPSHOT_CORRUPT (pin check is snapshot-wide)",
                     reg, ref, HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT);
        build_ref(ref, sizeof(ref), "repo-other", "mirror-0001", V_GEN3,
                  "ocr-text", NULL, NULL);
        check_reject("generation pin for a unit absent from repo-other's "
                     "mounted snapshot -> UNIT_UNKNOWN",
                     reg, ref, HOLO_OBJREF_ERR_UNIT_UNKNOWN);
        build_ref(ref, sizeof(ref), "repo-other", "mirror-0001",
                  "\"version\":{\"kind\":\"generation\",\"unit\":\"unit-mirror\","
                  "\"generation\":\"gen-0002\"}",
                  "ocr-text", NULL, NULL);
        check_reject("repo-other mounted gen-0001 does not have gen-0002 -> "
                     "VERSION_NOT_FOUND",
                     reg, ref, HOLO_OBJREF_ERR_VERSION_NOT_FOUND);
        build_ref(ref, sizeof(ref), "repo-other", "mirror-0001",
                  "\"version\":{\"kind\":\"generation\",\"unit\":\"unit-mirror\","
                  "\"generation\":\"gen-0001\"}",
                  "ocr-text", NULL, NULL);
        check("repo-other generation pin gen-0001 resolves",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.resolved_snapshot, "snap-0001") &&
                  str_eq(r.content_sha256, SHA_TEXT));
        holo_objref_result_clear(&r);
        build_ref(ref, sizeof(ref), "repo-src", "p03r02", V_SNAP2, "ocr-text",
                  NULL, NULL);
        check_reject("p03r02 not registered in gen-0002 -> "
                     "OBJECT_NOT_IN_VERSION",
                     reg, ref, HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION);
        build_ref(ref, sizeof(ref), "repo-src", "p07r01-bare", V_SNAP2,
                  "ocr-text", NULL, NULL);
        check_reject("p07r01-bare not registered in gen-0002 -> "
                     "OBJECT_NOT_IN_VERSION",
                     reg, ref, HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION);
        build_ref(ref, sizeof(ref), "repo-src", "bad-utf8", V_SNAP1, "note",
                  NULL, NULL);
        check_reject("bad-utf8 introduced list excludes snap-0001 -> "
                     "OBJECT_NOT_IN_VERSION",
                     reg, ref, HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION);
        build_ref(ref, sizeof(ref), "repo-src", "page-0004", V_SNAP2,
                  "page-image", NULL, NULL);
        check_reject("page-0004 has no gen-0002 binding -> "
                     "OBJECT_NOT_IN_VERSION",
                     reg, ref, HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION);
    }
    {
        /* Mounted-snapshot context follows the mount API, never CURRENT. */
        char ref[1024];
        HoloObjRefResult r;
        check("mount snap-0004",
              holo_objref_mount(reg, "repo-src", "snap-0004", errbuf,
                                sizeof(errbuf)) == HOLO_OBJREF_OK);
        r_utf8(ref, sizeof(ref), "p07r01", V_GEN3, "ocr-text", 561, 567,
               SHA_JIANGYU);
        check("with snap-0004 mounted, gen-0003 pin resolves to snap-0004",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.resolved_snapshot, "snap-0004") &&
                  str_eq(r.selected_sha256, SHA_JIANGYU));
        holo_objref_result_clear(&r);
        build_ref(ref, sizeof(ref), "repo-src", "p07r01", V_SNAP3, "ocr-text",
                  NULL, NULL);
        check("snapshot-pinned snap-0003 still resolves to snap-0003 while "
              "snap-0004 is mounted",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.resolved_snapshot, "snap-0003") &&
                  str_eq(r.content_sha256, SHA_TEXT));
        holo_objref_result_clear(&r);
        build_ref(ref, sizeof(ref), "repo-src", "node-p07r01", V_GEN3,
                  "ocr-text", NULL, NULL);
        check("node generation pin resolves to snap-0004 while mounted",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.resolved_snapshot, "snap-0004") &&
                  str_eq(r.content_sha256, SHA_TEXT));
        holo_objref_result_clear(&r);

        check("mount snap-0002",
              holo_objref_mount(reg, "repo-src", "snap-0002", errbuf,
                                sizeof(errbuf)) == HOLO_OBJREF_OK);
        r_utf8(ref, sizeof(ref), "p07r01", V_GEN3, "ocr-text", 561, 567,
               SHA_JIANGYU);
        check_reject("mounted snap-0002 lacks gen-0003 -> VERSION_NOT_FOUND",
                     reg, ref, HOLO_OBJREF_ERR_VERSION_NOT_FOUND);
        r_utf8(ref, sizeof(ref), "p07r01", V_GEN2, "ocr-text", 561, 567,
               SHA_JIANGTU);
        check("mounted snap-0002: gen-0002 pin resolves the old 疆土 text",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.resolved_snapshot, "snap-0002") &&
                  str_eq(r.selected_sha256, SHA_JIANGTU) &&
                  str_eq(r.content_sha256, SHA_TEXT_OLD));
        holo_objref_result_clear(&r);
        build_ref(ref, sizeof(ref), "repo-src", "p07r01", V_SNAP3, "ocr-text",
                  NULL, NULL);
        check("snapshot pin snap-0003 is independent of mounted snap-0002",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.resolved_snapshot, "snap-0003") &&
                  str_eq(r.content_sha256, SHA_TEXT));
        holo_objref_result_clear(&r);
        build_ref(ref, sizeof(ref), "repo-src", "node-p07r01", V_GEN3,
                  "ocr-text", NULL, NULL);
        check_reject("node generation pin while snap-0002 is mounted -> "
                     "VERSION_NOT_FOUND",
                     reg, ref, HOLO_OBJREF_ERR_VERSION_NOT_FOUND);

        check("mount snap-0001 (text-only)",
              holo_objref_mount(reg, "repo-src", "snap-0001", errbuf,
                                sizeof(errbuf)) == HOLO_OBJREF_OK);
        r_utf8(ref, sizeof(ref), "p07r01", V_GEN3, "ocr-text", 561, 567,
               SHA_JIANGYU);
        check("text-only snapshot mounted: text facet normal via gen-0003 pin",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.resolved_snapshot, "snap-0001") &&
                  str_eq(r.selected_sha256, SHA_JIANGYU) &&
                  str_eq(r.content_sha256, SHA_TEXT));
        holo_objref_result_clear(&r);
        r_image(ref, sizeof(ref), "p07r01", V_GEN3, "region-image", NULL, NULL);
        check_reject("text-only mounted snapshot: region-image -> "
                     "IMAGE_TEXT_ONLY_VARIANT",
                     reg, ref, HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT);
        build_ref(ref, sizeof(ref), "repo-src", "node-p07r01", V_GEN3,
                  "ocr-text", NULL, NULL);
        check_reject("node generation pin @ text-only snap-0001 -> "
                     "OBJECT_NOT_IN_VERSION",
                     reg, ref, HOLO_OBJREF_ERR_OBJECT_NOT_IN_VERSION);
        build_ref(ref, sizeof(ref), "repo-src", "p04r01", V_GEN3, "ocr-text",
                  NULL, NULL);
        check("p04r01 text is readable from text-only snap-0001",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.content_sha256, SHA_P04R01));
        holo_objref_result_clear(&r);

        check_err("mount reclaimed snapshot -> VERSION_NOT_RETAINED",
                  holo_objref_mount(reg, "repo-src", "snap-reclaimed", errbuf,
                                    sizeof(errbuf)),
                  HOLO_OBJREF_ERR_VERSION_NOT_RETAINED, errbuf);
        check_err("mount unknown snapshot -> VERSION_NOT_FOUND",
                  holo_objref_mount(reg, "repo-src", "snap-9999", errbuf,
                                    sizeof(errbuf)),
                  HOLO_OBJREF_ERR_VERSION_NOT_FOUND, errbuf);
        check_err("mount CURRENT -> MUTABLE_CURRENT_FORBIDDEN",
                  holo_objref_mount(reg, "repo-src", "CURRENT", errbuf,
                                    sizeof(errbuf)),
                  HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN, errbuf);
        check_err("mount on unknown repo -> REPO_UNKNOWN",
                  holo_objref_mount(reg, "repo-nope", "snap-0001", errbuf,
                                    sizeof(errbuf)),
                  HOLO_OBJREF_ERR_REPO_UNKNOWN, errbuf);
        check("restore mount snap-0003",
              holo_objref_mount(reg, "repo-src", "snap-0003", errbuf,
                                sizeof(errbuf)) == HOLO_OBJREF_OK);
    }
    /* ===================================================================== */
    /* 6. Index entries and logical-hit dedup (K1 §4.4, fixture P18)         */
    /* ===================================================================== */
    {
        char ref[1024];
        char ebuf[512];
        char before[65], after[65];
        HoloObjRefHit hits[8];
        HoloObjRefAlias aliases[4];
        size_t total = 0, atotal = 0;
        HoloObjRefStats st;

        ebuf[0] = '\0';
        err = add_index(reg, "idx-0001", "facet", REF_P07_HIT, "疆域", ebuf,
                        sizeof(ebuf));
        check_ok("index add idx-0001 (facet p07r01 [561,567))", err, ebuf);
        err = add_index(reg, "idx-0002", "node", REF_NODE_HIT, "疆域", ebuf,
                        sizeof(ebuf));
        check_ok("index add idx-0002 (node node-p07r01 [561,567))", err, ebuf);
        err = add_index(reg, "idx-0003", "facet", REF_P03_HIT, "疆域", ebuf,
                        sizeof(ebuf));
        check_ok("index add idx-0003 (facet p03r02 [281,287))", err, ebuf);
        err = add_index(reg, "idx-0004", "facet", REF_P04R02_HIT, "堤堰", ebuf,
                        sizeof(ebuf));
        check_ok("index add idx-0004 (facet p04r02 [355,361))", err, ebuf);
        memset(&st, 0, sizeof(st));
        holo_objref_stats(reg, &st);
        check("index holds 4 entries", st.index_entries == 4);

        /* 4 entries -> 2 logical hits for 疆域: idx-0003 (p03r02) and
         * idx-0001+idx-0002 (p07r01 facet + promoted node). */
        memset(hits, 0, sizeof(hits));
        total = 0;
        check("query 疆域 returns 2 logical hits from 3 entries",
              holo_objref_index_query(reg, "疆域", hits, 8, &total) ==
                      HOLO_OBJREF_OK &&
                  total == 2);
        check("hit 0 is canonical facet idx-0003 (p03r02, [281,287), no alias)",
              str_eq(hits[0].entry_id, "idx-0003") &&
                  str_eq(hits[0].route, "facet") &&
                  str_eq(hits[0].repo, "repo-src") &&
                  str_eq(hits[0].object, "p03r02") &&
                  str_eq(hits[0].facet, "ocr-text") &&
                  str_eq(hits[0].needle, "疆域") &&
                  str_eq(hits[0].resolved_snapshot, "snap-0003") &&
                  str_eq(hits[0].unit, "unit-docs") &&
                  str_eq(hits[0].space_key, "pages") &&
                  hits[0].start == 281 && hits[0].end == 287 &&
                  hits[0].alias_count == 0);
        check("hit 1 is canonical facet idx-0001 (p07r01, [561,567)) with 1 "
              "alias",
              str_eq(hits[1].entry_id, "idx-0001") &&
                  str_eq(hits[1].route, "facet") &&
                  str_eq(hits[1].object, "p07r01") &&
                  str_eq(hits[1].needle, "疆域") &&
                  hits[1].start == 561 && hits[1].end == 567 &&
                  hits[1].alias_count == 1);
        check("same content at p03r02 and p07r01 is NOT merged (two hits)",
              str_eq(hits[0].object, "p03r02") &&
                  str_eq(hits[1].object, "p07r01") && hits[0].start != hits[1].start);

        memset(aliases, 0, sizeof(aliases));
        atotal = 0;
        check("aliases of idx-0001: idx-0002 (node route, resolvable)",
              holo_objref_index_aliases(reg, "idx-0001", aliases, 4, &atotal) ==
                      HOLO_OBJREF_OK &&
                  atotal == 1 && str_eq(aliases[0].entry_id, "idx-0002") &&
                  str_eq(aliases[0].route, "node") &&
                  str_eq(aliases[0].repo, "repo-src") &&
                  str_eq(aliases[0].object, "node-p07r01") &&
                  str_eq(aliases[0].facet, "ocr-text") &&
                  str_eq(aliases[0].outcome, "ok") &&
                  aliases[0].resolvable == 1);
        atotal = 99;
        check("idx-0003 has no aliases",
              holo_objref_index_aliases(reg, "idx-0003", aliases, 4, &atotal) ==
                      HOLO_OBJREF_OK &&
                  atotal == 0);
        check_err("alias lookup of a non-canonical entry -> NOT_FOUND",
                  holo_objref_index_aliases(reg, "idx-0002", aliases, 4,
                                            &atotal),
                  HOLO_OBJREF_ERR_NOT_FOUND, "");
        check_err("alias lookup of an unknown entry -> NOT_FOUND",
                  holo_objref_index_aliases(reg, "idx-nope", aliases, 4,
                                            &atotal),
                  HOLO_OBJREF_ERR_NOT_FOUND, "");

        memset(hits, 0, sizeof(hits));
        total = 0;
        check("query 堤堰 returns idx-0004 only",
              holo_objref_index_query(reg, "堤堰", hits, 8, &total) ==
                      HOLO_OBJREF_OK &&
                  total == 1 && str_eq(hits[0].entry_id, "idx-0004") &&
                  str_eq(hits[0].object, "p04r02") && hits[0].start == 355 &&
                  hits[0].end == 361 && hits[0].alias_count == 0);
        memset(hits, 0, sizeof(hits));
        total = 0;
        check("query all (NULL) returns 3 logical hits in logical order",
              holo_objref_index_query(reg, NULL, hits, 8, &total) ==
                      HOLO_OBJREF_OK &&
                  total == 3 && str_eq(hits[0].entry_id, "idx-0003") &&
                  str_eq(hits[1].entry_id, "idx-0004") &&
                  str_eq(hits[2].entry_id, "idx-0001"));
        {
            HoloObjRefHit one[1];
            memset(one, 0, sizeof(one));
            total = 0;
            check("cap=1 fills one hit and still reports total 3",
                  holo_objref_index_query(reg, NULL, one, 1, &total) ==
                          HOLO_OBJREF_OK &&
                      total == 3 && str_eq(one[0].entry_id, "idx-0003"));
        }
        total = 99;
        check("query a needle with no entries returns 0",
              holo_objref_index_query(reg, "不存在", NULL, 0, &total) ==
                      HOLO_OBJREF_OK &&
                  total == 0);

        /* Same range + same needle + a different entry route collapses; a
         * different needle that really occurs in the same selected bytes is a
         * different logical hit.  (Here the selection is 疆域; needle 域 is a
         * real 3-byte substring, while 疆土 is NOT present and is rejected.) */
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 561, 567,
               SHA_JIANGYU);
        err = add_index(reg, "idx-0005", "facet", ref, "域", ebuf,
                        sizeof(ebuf));
        check_ok("index add idx-0005 (same range, real needle 域)", err, ebuf);
        memset(hits, 0, sizeof(hits));
        total = 0;
        check("same range with a different needle stays a separate hit",
              holo_objref_index_query(reg, "域", hits, 8, &total) ==
                      HOLO_OBJREF_OK &&
                  total == 1 && str_eq(hits[0].entry_id, "idx-0005") &&
                  str_eq(hits[0].needle, "域") && hits[0].start == 561 &&
                  hits[0].end == 567);
        total = 0;
        check("query all now has 4 logical hits",
              holo_objref_index_query(reg, NULL, NULL, 0, &total) ==
                      HOLO_OBJREF_OK &&
                  total == 4);
        err = add_index(reg, "idx-bad-needle", "facet", ref, "疆土", ebuf,
                        sizeof(ebuf));
        check_err("needle that does not occur in the selected bytes -> "
                  "INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, ebuf);
        err = add_index(reg, "idx-empty-needle", "facet", ref, "", ebuf,
                        sizeof(ebuf));
        check_err("empty needle -> INVALID_ARGUMENT", err,
                  HOLO_OBJREF_ERR_INVALID_ARGUMENT, ebuf);

        /* Canonical preference: node entry registered before the facet entry
         * for the same logical key -> the facet route is still canonical. */
        err = add_index(reg, "idx-0007", "node", REF_NODE_FULL, "疆域", ebuf,
                        sizeof(ebuf));
        check_ok("index add idx-0007 (node full, [520,575), no selector)",
                 err, ebuf);
        err = add_index(reg, "idx-0008", "facet", REF_P07_FULL, "疆域", ebuf,
                        sizeof(ebuf));
        check_ok("index add idx-0008 (facet full, same logical key)", err, ebuf);
        memset(hits, 0, sizeof(hits));
        total = 0;
        check("query 疆域 gives 3 logical hits: p03r02, full p07r01, hit p07r01",
              holo_objref_index_query(reg, "疆域", hits, 8, &total) ==
                      HOLO_OBJREF_OK &&
                  total == 3 && str_eq(hits[0].entry_id, "idx-0003") &&
                  str_eq(hits[1].entry_id, "idx-0008") &&
                  str_eq(hits[2].entry_id, "idx-0001"));
        check("facet route wins canonical even when the node entry came first",
              str_eq(hits[1].entry_id, "idx-0008") &&
                  str_eq(hits[1].route, "facet") &&
                  str_eq(hits[1].object, "p07r01") &&
                  hits[1].start == 520 && hits[1].end == 575 &&
                  hits[1].alias_count == 1);
        memset(aliases, 0, sizeof(aliases));
        atotal = 0;
        check("idx-0008 alias is the earlier node entry idx-0007",
              holo_objref_index_aliases(reg, "idx-0008", aliases, 4, &atotal) ==
                      HOLO_OBJREF_OK &&
                  atotal == 1 && str_eq(aliases[0].entry_id, "idx-0007") &&
                  str_eq(aliases[0].route, "node") &&
                  str_eq(aliases[0].object, "node-p07r01"));
        check_err("idx-0007 is not canonical -> NOT_FOUND",
                  holo_objref_index_aliases(reg, "idx-0007", aliases, 4,
                                            &atotal),
                  HOLO_OBJREF_ERR_NOT_FOUND, "");

        /* Idempotency, conflicts and rejected refs. */
        check("capture manifest before idempotent index add",
              file_sha(manifest_path, before) == 0);
        err = add_index(reg, "idx-0008", "facet", REF_P07_FULL, "疆域", ebuf,
                        sizeof(ebuf));
        check_ok("identical index entry re-add is a no-op", err, ebuf);
        check("idempotent index add leaves registry.json byte-identical",
              file_sha(manifest_path, after) == 0 && str_eq(before, after));
        err = add_index(reg, "idx-0001", "facet", REF_P03_HIT, "疆域", ebuf,
                        sizeof(ebuf));
        check_err("same entry_id with a different logical hit -> "
                  "REGISTRATION_CONFLICT",
                  err, HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, ebuf);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP2, "ocr-text", 561, 567,
               SHA_JIANGYU);
        err = add_index(reg, "idx-bad-ref", "facet", ref, "疆域", ebuf,
                        sizeof(ebuf));
        check_err("index add with an unresolvable ref returns the K1 error",
                  err, HOLO_OBJREF_ERR_DIGEST_MISMATCH, ebuf);
        build_ref(ref, sizeof(ref), "repo-src", "page-0007", V_SNAP3,
                  "page-image", NULL, NULL);
        err = add_index(reg, "idx-bad-image", "facet", ref, "疆域", ebuf,
                        sizeof(ebuf));
        check_err("index add of an image facet -> INVALID_ARGUMENT", err,
                  HOLO_OBJREF_ERR_INVALID_ARGUMENT, ebuf);
        err = add_index(reg, "idx-bad-route", "node", REF_P07_HIT, "疆域",
                        ebuf, sizeof(ebuf));
        check_err("route node on a non-promoted base object -> "
                  "INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, ebuf);
        memset(&st, 0, sizeof(st));
        holo_objref_stats(reg, &st);
        check("rejected index adds store nothing (7 entries)", st.index_entries == 7);
        memset(&st, 0, sizeof(st));
        holo_objref_stats(reg, &st);
        check("7 index entries over 5 logical hits", st.index_entries == 7);
        total = 0;
        check("query all confirms 5 logical hits",
              holo_objref_index_query(reg, NULL, NULL, 0, &total) ==
                      HOLO_OBJREF_OK &&
                  total == 5);
    }

    /* ===================================================================== */
    /* 7. Logical UTF-8 byte ranges, boundaries and UTF-8 validity           */
    /* ===================================================================== */
    {
        char ref[1024];
        HoloObjRefResult r;
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 520, 575,
               SHA_ROW7);
        check("p07r01 [520,575) = whole row 7 (55 B), check over selected bytes",
              resolve_ok(reg, ref, &r) && str_eq(r.selected_sha256, SHA_ROW7) &&
                  r.selected_len == 55 &&
                  memcmp(r.selected, "7\tdocB\tp07r01\t", 14) == 0 &&
                  str_eq(r.content_sha256, SHA_TEXT) && r.page == 7 &&
                  r.has_line_offset && r.line_offset == 520 &&
                  r.has_selector_range && r.selected_start == 520 &&
                  r.selected_end == 575);
        holo_objref_result_clear(&r);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 534, 573,
               SHA_TEXT);
        check("p07r01 [534,573) = text column, 39 B, digest 4e15...",
              resolve_ok(reg, ref, &r) && str_eq(r.selected_sha256, SHA_TEXT) &&
                  r.selected_len == 39 &&
                  memcmp(r.selected, "本卷所载地方治理与疆域沿革", 39) == 0 &&
                  r.page == 7 && str_eq(r.doc, "docB"));
        holo_objref_result_clear(&r);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 573, 575,
               SHA_CRLF);
        check("p07r01 [573,575) = CRLF, legal UTF-8, 2 B",
              resolve_ok(reg, ref, &r) && str_eq(r.selected_sha256, SHA_CRLF) &&
                  r.selected_len == 2 && memcmp(r.selected, "\r\n", 2) == 0 &&
                  r.page == 7 && r.has_line_offset && r.line_offset == 520);
        holo_objref_result_clear(&r);

        /* text-file: same logical space, mapped from the containing object */
        r_utf8(ref, sizeof(ref), "pages-unit-docs", V_SNAP3, "text-file", 561,
               567, SHA_JIANGYU);
        check("text-file [561,567) maps to page 7/docB/p07r01/line 520",
              resolve_ok(reg, ref, &r) &&
                  str_eq(r.content_sha256, SHA_PAGES3) &&
                  str_eq(r.selected_sha256, SHA_JIANGYU) &&
                  r.selected_len == 6 && r.page == 7 && str_eq(r.doc, "docB") &&
                  str_eq(r.region, "p07r01") && r.line_offset == 520 &&
                  r.has_logical_span && r.span_start == 0 &&
                  r.span_end == 771 && str_eq(r.logical_space, "pages"));
        holo_objref_result_clear(&r);
        r_utf8(ref, sizeof(ref), "pages-unit-docs", V_SNAP3, "text-file", 520,
               575, SHA_ROW7);
        check("text-file [520,575) = row 7, mapped to page 7",
              resolve_ok(reg, ref, &r) && str_eq(r.selected_sha256, SHA_ROW7) &&
                  r.page == 7 && r.line_offset == 520 &&
                  r.selected_len == 55);
        holo_objref_result_clear(&r);
        r_utf8(ref, sizeof(ref), "pages-unit-docs", V_SNAP3, "text-file", 0, 1,
               NULL);
        check_reject("text-file range whose start has no registered mapped row "
                     "-> SNAPSHOT_CORRUPT (never OK without a mapping)",
                     reg, ref, HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT);
        {
            /* Cross-row range: A01 §5.2 maps a text range by the unique row
             * containing `start` (match_offset would be null); the range may
             * extend into the next row.  start 573 is inside p07r01's CRLF
             * [520,575); bytes [573,580) = "\r\n7\tdoc" (CRLF + the page-7
             * prefix of the next row p07r02) are valid UTF-8. */
            char want[65];
            holo_sha256_hex("\r\n7\tdoc", 7, want);
            r_utf8(ref, sizeof(ref), "pages-unit-docs", V_SNAP3, "text-file",
                   573, 580, want);
            check("cross-row text-file [573,580) maps by its start row "
                  "(page 7/docB/p07r01/line 520)",
                  resolve_ok(reg, ref, &r) && r.selected_len == 7 &&
                      memcmp(r.selected, "\r\n7\tdoc", 7) == 0 &&
                      str_eq(r.selected_sha256, want) &&
                      str_eq(r.content_sha256, SHA_PAGES3) &&
                      r.has_mapping && r.page == 7 &&
                      str_eq(r.doc, "docB") &&
                      str_eq(r.region, "p07r01") &&
                      r.has_line_offset && r.line_offset == 520 &&
                      r.has_selector_range && r.selected_start == 573 &&
                      r.selected_end == 580);
            holo_objref_result_clear(&r);
        }
        check("text-file full read matches pages.tsv digest 771 B",
              resolve_ok(reg, REF_TEXTFILE_FULL, &r) &&
                  r.selected_len == 771 && str_eq(r.content_sha256, SHA_PAGES3) &&
                  str_eq(r.selected_sha256, SHA_PAGES3) &&
                  r.has_mapping == 0 && r.has_logical_span &&
                  r.span_start == 0 && r.span_end == 771);
        holo_objref_result_clear(&r);

        /* p03r02 / p04r02: own spans and mappings */
        check("p03r02 [281,287) = 疆域 at page 3 / line 240",
              resolve_ok(reg, REF_P03_HIT, &r) &&
                  str_eq(r.content_sha256, SHA_TEXT) &&
                  str_eq(r.selected_sha256, SHA_JIANGYU) && r.page == 3 &&
                  str_eq(r.doc, "docA") && str_eq(r.region, "p03r02") &&
                  r.line_offset == 240 && r.has_logical_span &&
                  r.span_start == 240 && r.span_end == 295);
        holo_objref_result_clear(&r);
        check("p04r02 [355,361) = 堤堰 at page 4 / line 341 (single facet "
              "default)",
              resolve_ok(reg, REF_P04R02_HIT, &r) &&
                  str_eq(r.facet, "ocr-text") &&
                  str_eq(r.content_sha256, SHA_P04R02) &&
                  str_eq(r.selected_sha256, SHA_TIDI) && r.selected_len == 6 &&
                  memcmp(r.selected, "堤堰", 6) == 0 && r.page == 4 &&
                  str_eq(r.doc, "docA") && str_eq(r.region, "p04r02") &&
                  r.line_offset == 341 && r.has_logical_span &&
                  r.span_start == 341 && r.span_end == 387);
        holo_objref_result_clear(&r);

        /* note: self logical space, no page mapping */
        {
            char sel[160];
            sel_utf8(sel, sizeof(sel), 0, 5);
            build_ref(ref, sizeof(ref), "repo-album", "note-01", V_SNAP1,
                      "note", sel, SHA_NOTE_HEAD);
        }
        check("note [0,5) = '# 合' over its self space",
              resolve_ok(reg, ref, &r) && str_eq(r.content_sha256, SHA_NOTE) &&
                  str_eq(r.selected_sha256, SHA_NOTE_HEAD) &&
                  r.selected_len == 5 &&
                  memcmp(r.selected, "# 合", 5) == 0 &&
                  str_eq(r.logical_space, "self:note-01/note") &&
                  r.has_logical_span && r.span_start == 0 &&
                  r.span_end == 378 && r.has_mapping == 0 &&
                  str_eq(r.facet, "note"));
        holo_objref_result_clear(&r);
        build_ref(ref, sizeof(ref), "repo-album", "note-01", V_SNAP1, "note",
                  NULL, NULL);
        check("note full content is the G01 note (378 B), no mapping",
              resolve_ok(reg, ref, &r) && r.selected_len == 378 &&
                  memcmp(r.selected, note_text, 378) == 0 &&
                  str_eq(r.content_sha256, SHA_NOTE) && r.has_mapping == 0 &&
                  r.has_logical_space && str_eq(r.logical_space, "self:note-01/note"));
        holo_objref_result_clear(&r);
    }
    {
        /* boundary, span, bounds and UTF-8 negatives (K1 §5.3) */
        char ref[1024];
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 562, 567,
               NULL);
        check_reject("p07r01 [562,567) start off a UTF-8 boundary -> "
                     "BYTE_RANGE_NOT_ON_CHAR_BOUNDARY",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_NOT_ON_CHAR_BOUNDARY);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 561, 566,
               NULL);
        check_reject("p07r01 [561,566) end off a UTF-8 boundary -> "
                     "BYTE_RANGE_NOT_ON_CHAR_BOUNDARY",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_NOT_ON_CHAR_BOUNDARY);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 561, 568,
               NULL);
        check_reject("p07r01 [561,568) end off a UTF-8 boundary -> "
                     "BYTE_RANGE_NOT_ON_CHAR_BOUNDARY",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_NOT_ON_CHAR_BOUNDARY);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 520, 520,
               NULL);
        check_reject("empty range [520,520) -> BYTE_RANGE_INVALID", reg, ref,
                     HOLO_OBJREF_ERR_BYTE_RANGE_INVALID);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 567, 561,
               NULL);
        check_reject("reversed range [567,561) -> BYTE_RANGE_INVALID", reg, ref,
                     HOLO_OBJREF_ERR_BYTE_RANGE_INVALID);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 780, 790,
               NULL);
        check_reject("range [780,790) beyond pages.tsv -> "
                     "BYTE_RANGE_OUT_OF_BOUNDS",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_OUT_OF_BOUNDS);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 561, 780,
               NULL);
        check_reject("range [561,780) beyond pages.tsv -> "
                     "BYTE_RANGE_OUT_OF_BOUNDS (bounds before span)",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_OUT_OF_BOUNDS);
        r_utf8(ref, sizeof(ref), "p03r02", V_SNAP3, "ocr-text", 561, 567,
               NULL);
        check_reject("p03r02 [561,567) outside its span [240,295) -> "
                     "BYTE_RANGE_OUTSIDE_OBJECT",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_OUTSIDE_OBJECT);
        r_utf8(ref, sizeof(ref), "p04r02", V_SNAP3, "ocr-text", 561, 567,
               NULL);
        check_reject("p04r02 [561,567) outside its span [341,387) -> "
                     "BYTE_RANGE_OUTSIDE_OBJECT",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_OUTSIDE_OBJECT);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 0, 6, NULL);
        check_reject("p07r01 [0,6) before its span -> "
                     "BYTE_RANGE_OUTSIDE_OBJECT",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_OUTSIDE_OBJECT);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 519, 567,
               NULL);
        check_reject("p07r01 [519,567) one byte before its span -> "
                     "BYTE_RANGE_OUTSIDE_OBJECT",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_OUTSIDE_OBJECT);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 561, 576,
               NULL);
        check_reject("p07r01 [561,576) one byte after its span -> "
                     "BYTE_RANGE_OUTSIDE_OBJECT",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_OUTSIDE_OBJECT);
        r_utf8(ref, sizeof(ref), "pages-unit-docs", V_SNAP3, "text-file", 562,
               567, NULL);
        check_reject("text-file [562,567) off a char boundary -> "
                     "BYTE_RANGE_NOT_ON_CHAR_BOUNDARY",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_NOT_ON_CHAR_BOUNDARY);
        r_utf8(ref, sizeof(ref), "pages-unit-docs", V_SNAP3, "text-file", 561,
               780, NULL);
        check_reject("text-file [561,780) beyond pages.tsv -> "
                     "BYTE_RANGE_OUT_OF_BOUNDS",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_OUT_OF_BOUNDS);
        r_utf8(ref, sizeof(ref), "pages-unit-docs", V_SNAP3, "text-file", 780,
               790, NULL);
        check_reject("text-file [780,790) beyond pages.tsv -> "
                     "BYTE_RANGE_OUT_OF_BOUNDS",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_OUT_OF_BOUNDS);
    }
    {
        /* invalid UTF-8 content / selection (N44/N45) */
        char ref[1024];
        build_ref(ref, sizeof(ref), "repo-src", "bad-utf8", V_SNAP3, "note",
                  NULL, NULL);
        check_reject("whole bad-utf8 note -> INVALID_UTF8", reg, ref,
                     HOLO_OBJREF_ERR_INVALID_UTF8);
        r_utf8(ref, sizeof(ref), "bad-utf8", V_SNAP3, "note", 0, 2, NULL);
        check_reject("bad-utf8 [0,2) (boundaries are valid, bytes are not) -> "
                     "INVALID_UTF8",
                     reg, ref, HOLO_OBJREF_ERR_INVALID_UTF8);
        r_utf8(ref, sizeof(ref), "bad-utf8", V_SNAP3, "note", 0, 1, NULL);
        check_reject("bad-utf8 [0,1) -> INVALID_UTF8", reg, ref,
                     HOLO_OBJREF_ERR_INVALID_UTF8);
        r_utf8(ref, sizeof(ref), "bad-utf8", V_SNAP3, "note", 1, 2, NULL);
        check_reject("bad-utf8 [1,2) -> INVALID_UTF8", reg, ref,
                     HOLO_OBJREF_ERR_INVALID_UTF8);
        r_utf8(ref, sizeof(ref), "bad-utf8", V_SNAP3, "note", 0, 3, NULL);
        check_reject("bad-utf8 [0,3) beyond its 2-byte space -> "
                     "BYTE_RANGE_OUT_OF_BOUNDS",
                     reg, ref, HOLO_OBJREF_ERR_BYTE_RANGE_OUT_OF_BOUNDS);
    }
    /* ===================================================================== */
    /* 8. Image facets: availability states, rect-px crop, precision         */
    /*    (image bytes are synthetic RGB888 stand-ins; see file header)       */
    /* ===================================================================== */
    {
        char ref[1024];
        char sel[192];
        HoloObjRefResult r;

        r_image(ref, sizeof(ref), "p07r01", V_SNAP3, "region-image", NULL,
                NULL);
        check("region-image p07r01@snap-0003 is available and equals its crop "
              "blob",
              resolve_ok(reg, ref, &r) && str_eq(r.content_sha256, SHA_CROP) &&
                  str_eq(r.selected_sha256, SHA_CROP) && r.selected_len == 12 &&
                  memcmp(r.selected, page_crop, 12) == 0 &&
                  r.image_width == 2 && r.image_height == 2 &&
                  str_eq(r.precision, "block") && r.page == 7 &&
                  str_eq(r.doc, "docB") && str_eq(r.region, "p07r01") &&
                  r.has_logical_space == 0 && r.has_rect == 0);
        holo_objref_result_clear(&r);
        r_image(ref, sizeof(ref), "p07r01", V_SNAP2, "region-image", NULL,
                NULL);
        check("region-image p07r01@snap-0002 available (same crop digest)",
              resolve_ok(reg, ref, &r) && str_eq(r.content_sha256, SHA_CROP) &&
                  str_eq(r.selected_sha256, SHA_CROP));
        holo_objref_result_clear(&r);
        r_image(ref, sizeof(ref), "p07r01", V_SNAP1, "region-image", NULL,
                NULL);
        check_reject("text-only snap-0001: region-image -> "
                     "IMAGE_TEXT_ONLY_VARIANT",
                     reg, ref, HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT);
        r_image(ref, sizeof(ref), "p04r01", V_SNAP3, "region-image", NULL,
                NULL);
        check_reject("page-preserving snap-0003: p04r01 region-image -> "
                     "IMAGE_MISSING_PAGE_IMAGE",
                     reg, ref, HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE);
        r_image(ref, sizeof(ref), "p04r01", V_SNAP1, "region-image", NULL,
                NULL);
        check_reject("text-only snap-0001: p04r01 region-image -> "
                     "IMAGE_TEXT_ONLY_VARIANT (not missing-page-image)",
                     reg, ref, HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT);
        r_image(ref, sizeof(ref), "page-0004", V_SNAP3, "page-image", NULL,
                NULL);
        check_reject("page-0004 image -> IMAGE_MISSING_PAGE_IMAGE", reg, ref,
                     HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE);
        r_image(ref, sizeof(ref), "page-0004", V_SNAP1, "page-image", NULL,
                NULL);
        check_reject("page-0004 @ text-only snap-0001 -> "
                     "IMAGE_TEXT_ONLY_VARIANT",
                     reg, ref, HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT);
        r_image(ref, sizeof(ref), "page-0007", V_SNAP1, "page-image", NULL,
                NULL);
        check_reject("page-0007 @ text-only snap-0001 -> "
                     "IMAGE_TEXT_ONLY_VARIANT",
                     reg, ref, HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT);
        sel_rect(sel, sizeof(sel), 0, 0, 2, 2, "block");
        r_image(ref, sizeof(ref), "page-0007", V_SNAP1, "page-image", sel,
                NULL);
        check_reject("page-0007 rect-px @ text-only snap-0001: availability "
                     "checked before selector bounds -> IMAGE_TEXT_ONLY_VARIANT",
                     reg, ref, HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT);

        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", NULL,
                NULL);
        check("page-0007 full RGB888: 48 B, 4x4, page 7, block precision",
              resolve_ok(reg, ref, &r) && str_eq(r.content_sha256, SHA_IMG) &&
                  str_eq(r.selected_sha256, SHA_IMG) && r.selected_len == 48 &&
                  memcmp(r.selected, page_img, 48) == 0 &&
                  r.image_width == 4 && r.image_height == 4 && r.page == 7 &&
                  str_eq(r.precision, "block") && r.has_rect == 0);
        holo_objref_result_clear(&r);
        r_image(ref, sizeof(ref), "page-0007", V_SNAP2, "page-image", NULL,
                NULL);
        check("page-0007 @ snap-0002 has the same RGB digest",
              resolve_ok(reg, ref, &r) && str_eq(r.content_sha256, SHA_IMG));
        holo_objref_result_clear(&r);

        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", sel,
                NULL);
        check("rect-px [0,0,2,2] block: content IMG, selected crop 12 B",
              resolve_ok(reg, ref, &r) && str_eq(r.content_sha256, SHA_IMG) &&
                  str_eq(r.selected_sha256, SHA_CROP) && r.selected_len == 12 &&
                  memcmp(r.selected, page_crop, 12) == 0 && r.has_rect == 1 &&
                  r.rect_x == 0 && r.rect_y == 0 && r.rect_w == 2 &&
                  r.rect_h == 2 && str_eq(r.precision, "block") &&
                  r.image_width == 4 && r.image_height == 4 && r.page == 7 &&
                  r.has_selector_range == 0);
        holo_objref_result_clear(&r);
        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", sel,
                SHA_CROP);
        check("rect-px with matching crop check is accepted",
              resolve_ok(reg, ref, &r) && str_eq(r.selected_sha256, SHA_CROP));
        holo_objref_result_clear(&r);
        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", sel,
                SHA_IMG);
        check_reject("rect-px check pins the crop, not the page RGB -> "
                     "DIGEST_MISMATCH",
                     reg, ref, HOLO_OBJREF_ERR_DIGEST_MISMATCH);
        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", NULL,
                SHA_CROP);
        check_reject("full-page check with a crop digest -> DIGEST_MISMATCH",
                     reg, ref, HOLO_OBJREF_ERR_DIGEST_MISMATCH);

        sel_rect(sel, sizeof(sel), 4, 0, 1, 1, "block");
        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", sel,
                NULL);
        check_reject("rect x=4 on a 4x4 page -> RECT_OUT_OF_BOUNDS", reg, ref,
                     HOLO_OBJREF_ERR_RECT_OUT_OF_BOUNDS);
        sel_rect(sel, sizeof(sel), 0, 4, 1, 1, "block");
        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", sel,
                NULL);
        check_reject("rect y=4 on a 4x4 page -> RECT_OUT_OF_BOUNDS", reg, ref,
                     HOLO_OBJREF_ERR_RECT_OUT_OF_BOUNDS);
        sel_rect(sel, sizeof(sel), 2, 2, 3, 1, "block");
        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", sel,
                NULL);
        check_reject("rect x+w=5 on a 4x4 page -> RECT_OUT_OF_BOUNDS", reg, ref,
                     HOLO_OBJREF_ERR_RECT_OUT_OF_BOUNDS);
        sel_rect(sel, sizeof(sel), 0, 0, 2, 2, "char");
        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", sel,
                NULL);
        check_reject("block-only page: precision char -> "
                     "PRECISION_NOT_AVAILABLE",
                     reg, ref, HOLO_OBJREF_ERR_PRECISION_NOT_AVAILABLE);
        sel_rect(sel, sizeof(sel), 0, 0, 2, 2, "line");
        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", sel,
                NULL);
        check_reject("block-only page: precision line -> "
                     "PRECISION_NOT_AVAILABLE",
                     reg, ref, HOLO_OBJREF_ERR_PRECISION_NOT_AVAILABLE);
        sel_rect(sel, sizeof(sel), 0, 0, 2, 2, "word");
        r_image(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", sel,
                NULL);
        check_reject("block-only page: precision word -> "
                     "PRECISION_NOT_AVAILABLE",
                     reg, ref, HOLO_OBJREF_ERR_PRECISION_NOT_AVAILABLE);

        sel_rect(sel, sizeof(sel), 0, 0, 1, 1, "block");
        r_image(ref, sizeof(ref), "p07r01", V_SNAP3, "region-image", sel,
                NULL);
        check_reject("rect-px on region-image -> SELECTOR_NOT_ALLOWED_FOR_FACET",
                     reg, ref, HOLO_OBJREF_ERR_SELECTOR_NOT_ALLOWED_FOR_FACET);
        r_utf8(ref, sizeof(ref), "page-0007", V_SNAP3, "page-image", 0, 1,
               NULL);
        check_reject("utf8-bytes on page-image -> "
                     "SELECTOR_NOT_ALLOWED_FOR_FACET",
                     reg, ref, HOLO_OBJREF_ERR_SELECTOR_NOT_ALLOWED_FOR_FACET);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "region-image", 0, 1,
               NULL);
        check_reject("utf8-bytes on region-image -> "
                     "SELECTOR_NOT_ALLOWED_FOR_FACET",
                     reg, ref, HOLO_OBJREF_ERR_SELECTOR_NOT_ALLOWED_FOR_FACET);
    }

    /* ===================================================================== */
    /* 9. Structural validation and identity guards (K1 §2.2, §3.2 step 1)   */
    /* ===================================================================== */
    {
        static const struct {
            const char *name;
            const char *ref;
            HoloObjRefError want;
        } table[] = {
            /* format / required fields */
            {"format holo.object-ref.v2 -> UNKNOWN_REF_VERSION",
             "{\"format\":\"holo.object-ref.v2\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_UNKNOWN_REF_VERSION},
            {"missing format -> REF_FORMAT_INVALID",
             "{\"repo\":\"repo-src\",\"object\":\"p07r01\",\"version\":"
             "{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_REF_FORMAT_INVALID},
            {"non-string format -> REF_FORMAT_INVALID",
             "{\"format\":5,\"repo\":\"repo-src\",\"object\":\"p07r01\","
             "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_REF_FORMAT_INVALID},
            {"missing repo -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"object\":\"p07r01\","
             "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},
            {"missing object -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},
            {"missing version -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\"}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},

            /* repository / object identity forms */
            {"repo local path -> PATH_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":"
             "\"X:\\\\Example\\\\Workspace\\\\sample\",\"object\":\"p07r01\","
             "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_PATH_NOT_IDENTITY},
            {"repo URL -> URL_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":"
             "\"https://example.invalid/repo-src\",\"object\":\"p07r01\","
             "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_URL_NOT_IDENTITY},
            {"repo chunk/part name -> VOLUME_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":"
             "\"unit-docs.part-0000.chunk\",\"object\":\"p07r01\","
             "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_VOLUME_NOT_IDENTITY},
            {"repo pattern violation -> REPO_ID_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"Repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_REPO_ID_INVALID},
            {"object chunk name -> VOLUME_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"unit-docs.gen-0003.chunk\",\"version\":"
             "{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_VOLUME_NOT_IDENTITY},
            {"object holoset name -> VOLUME_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"holoset-0001.holoset\",\"version\":"
             "{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_VOLUME_NOT_IDENTITY},
            {"object part name -> PART_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"part-0000\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_PART_NOT_IDENTITY},
            {"object local path -> PATH_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"payload/pages.tsv\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_PATH_NOT_IDENTITY},
            {"object cursor -> CURSOR_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"cursor-7\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY},
            {"object URL -> URL_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"https://example.invalid/obj\",\"version\":"
             "{\"kind\":\"snapshot\",\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_URL_NOT_IDENTITY},
            {"object pattern violation -> OBJECT_ID_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"-p07\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"}}",
             HOLO_OBJREF_ERR_OBJECT_ID_INVALID},

            /* version kind / forbidden forms */
            {"version.kind volume -> VOLUME_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"volume\","
             "\"name\":\"unit-docs.part-0003.chunk\"}}",
             HOLO_OBJREF_ERR_VOLUME_NOT_IDENTITY},
            {"version.kind part -> PART_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"part\","
             "\"part\":\"part-0000\"}}",
             HOLO_OBJREF_ERR_PART_NOT_IDENTITY},
            {"version.kind path -> PATH_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"path\","
             "\"path\":\"payload/pages.tsv\"}}",
             HOLO_OBJREF_ERR_PATH_NOT_IDENTITY},
            {"version.kind url -> URL_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"url\","
             "\"url\":\"https://example.invalid/obj\"}}",
             HOLO_OBJREF_ERR_URL_NOT_IDENTITY},
            {"version.kind cursor -> CURSOR_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"cursor\","
             "\"cursor\":7}}",
             HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY},
            {"version.kind current -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"current\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"version.kind latest -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"latest\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"version.kind unknown -> VERSION_KIND_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"blob\"}}",
             HOLO_OBJREF_ERR_VERSION_KIND_FORBIDDEN},

            /* version shapes and values */
            {"version missing kind -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{}}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},
            {"version.kind non-string -> REF_TYPE_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":7}}",
             HOLO_OBJREF_ERR_REF_TYPE_INVALID},
            {"version non-object -> REF_TYPE_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":\"snap-0003\"}",
             HOLO_OBJREF_ERR_REF_TYPE_INVALID},
            {"snapshot version extra field -> REF_FIELD_UNKNOWN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\",\"x\":1}}",
             HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN},
            {"generation missing unit -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
             "\"generation\":\"gen-0003\"}}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},
            {"generation missing generation -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
             "\"unit\":\"unit-docs\"}}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},
            {"generation CURRENT -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
             "\"unit\":\"unit-docs\",\"generation\":\"CURRENT\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"generation latest -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
             "\"unit\":\"unit-docs\",\"generation\":\"latest\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"generation * -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
             "\"unit\":\"unit-docs\",\"generation\":\"*\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"generation gen-12 (too short) -> GENERATION_ID_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
             "\"unit\":\"unit-docs\",\"generation\":\"gen-12\"}}",
             HOLO_OBJREF_ERR_GENERATION_ID_INVALID},
            {"unit pattern violation -> UNIT_UNKNOWN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
             "\"unit\":\"Unit-Docs\",\"generation\":\"gen-0003\"}}",
             HOLO_OBJREF_ERR_UNIT_UNKNOWN},
            {"snapshot id CURRENT -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"CURRENT\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"snapshot id FALLBACK -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"FALLBACK\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"snapshot id latest -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"latest\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"snapshot id * -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"*\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"snapshot id Current (mixed case) -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"Current\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"snapshot id cursor-7 -> CURSOR_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"cursor-7\"}}",
             HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY},
            {"snapshot id URL -> URL_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"https://example.invalid/snap\"}}",
             HOLO_OBJREF_ERR_URL_NOT_IDENTITY},
            {"snapshot id a/b -> PATH_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"a/b\"}}",
             HOLO_OBJREF_ERR_PATH_NOT_IDENTITY},
            {"snapshot id with a space -> SNAPSHOT_ID_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"bad id\"}}",
             HOLO_OBJREF_ERR_SNAPSHOT_ID_INVALID},

            /* identity beats unknown fields (N92 + variants) */
            {"unknown top-level field -> REF_FIELD_UNKNOWN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"path\":\"payload/pages.tsv\"}",
             HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN},
            {"path repo + unknown field -> PATH_NOT_IDENTITY (identity first)",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"F:/bad/repo\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"path\":\"payload/pages.tsv\"}",
             HOLO_OBJREF_ERR_PATH_NOT_IDENTITY},
            {"volume kind + unknown field -> VOLUME_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"volume\","
             "\"path\":\"x\"},\"path\":\"payload/pages.tsv\"}",
             HOLO_OBJREF_ERR_VOLUME_NOT_IDENTITY},
            {"snapshot CURRENT + unknown field -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"CURRENT\"},\"path\":\"x\"}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},

            /* facet */
            {"facet role unsupported -> FACET_ROLE_UNSUPPORTED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"char-boxes\"}}",
             HOLO_OBJREF_ERR_FACET_ROLE_UNSUPPORTED},
            {"facet media mismatch -> FACET_MEDIA_MISMATCH",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\","
             "\"media\":\"image/rgb888\"}}",
             HOLO_OBJREF_ERR_FACET_MEDIA_MISMATCH},
            {"facet missing role -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{}}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},
            {"facet unknown field -> REF_FIELD_UNKNOWN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\","
             "\"x\":1}}",
             HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN},
            {"facet non-object -> REF_TYPE_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":\"ocr-text\"}",
             HOLO_OBJREF_ERR_REF_TYPE_INVALID},

            /* selector kind and shape */
            {"selector kind line -> SELECTOR_KIND_UNSUPPORTED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"selector\":{\"kind\":\"line\","
             "\"line\":520}}",
             HOLO_OBJREF_ERR_SELECTOR_KIND_UNSUPPORTED},
            {"selector kind cursor -> CURSOR_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"selector\":{\"kind\":\"cursor\","
             "\"cursor\":\"cursor-7\"}}",
             HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY},
            {"selector kind path -> PATH_NOT_IDENTITY",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"selector\":{\"kind\":\"path\","
             "\"path\":\"payload/pages.tsv\"}}",
             HOLO_OBJREF_ERR_PATH_NOT_IDENTITY},
            {"selector kind current -> MUTABLE_CURRENT_FORBIDDEN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"selector\":{\"kind\":\"current\"}}",
             HOLO_OBJREF_ERR_MUTABLE_CURRENT_FORBIDDEN},
            {"selector missing kind -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"selector\":{}}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},
            {"selector undefined origin field -> REF_FIELD_UNKNOWN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\"},"
             "\"selector\":{\"kind\":\"utf8-bytes\",\"start\":561,\"end\":567,"
             "\"origin\":\"x\"}}",
             HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN},
            {"rect-px origin field -> REF_FIELD_UNKNOWN (N93)",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\"},"
             "\"selector\":{\"kind\":\"rect-px\",\"x\":0,\"y\":0,\"w\":1,"
             "\"h\":1,\"precision\":\"block\",\"origin\":\"bottom-left\"}}",
             HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN},
            {"utf8-bytes extra space field -> REF_FIELD_UNKNOWN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\"},"
             "\"selector\":{\"kind\":\"utf8-bytes\",\"start\":561,\"end\":567,"
             "\"space\":\"page-image\"}}",
             HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN},
            {"utf8-bytes start == end -> BYTE_RANGE_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\"},"
             "\"selector\":{\"kind\":\"utf8-bytes\",\"start\":561,\"end\":561}}",
             HOLO_OBJREF_ERR_BYTE_RANGE_INVALID},
            {"utf8-bytes negative start -> BYTE_RANGE_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\"},"
             "\"selector\":{\"kind\":\"utf8-bytes\",\"start\":-1,\"end\":5}}",
             HOLO_OBJREF_ERR_BYTE_RANGE_INVALID},
            {"utf8-bytes missing end -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\"},"
             "\"selector\":{\"kind\":\"utf8-bytes\",\"start\":0}}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},
            {"utf8-bytes start string -> REF_TYPE_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"ocr-text\"},"
             "\"selector\":{\"kind\":\"utf8-bytes\",\"start\":\"561\","
             "\"end\":567}}",
             HOLO_OBJREF_ERR_REF_TYPE_INVALID},
            {"rect-px missing precision -> PRECISION_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\"},"
             "\"selector\":{\"kind\":\"rect-px\",\"x\":0,\"y\":0,\"w\":1,"
             "\"h\":1}}",
             HOLO_OBJREF_ERR_PRECISION_REQUIRED},
            {"rect-px missing x -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\"},"
             "\"selector\":{\"kind\":\"rect-px\",\"y\":0,\"w\":1,\"h\":1,"
             "\"precision\":\"block\"}}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},
            {"rect-px x string -> RECT_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\"},"
             "\"selector\":{\"kind\":\"rect-px\",\"x\":\"0\",\"y\":0,\"w\":1,"
             "\"h\":1,\"precision\":\"block\"}}",
             HOLO_OBJREF_ERR_RECT_INVALID},
            {"rect-px w=0 -> RECT_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\"},"
             "\"selector\":{\"kind\":\"rect-px\",\"x\":0,\"y\":0,\"w\":0,"
             "\"h\":1,\"precision\":\"block\"}}",
             HOLO_OBJREF_ERR_RECT_INVALID},
            {"rect-px negative y -> RECT_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\"},"
             "\"selector\":{\"kind\":\"rect-px\",\"x\":0,\"y\":-1,\"w\":1,"
             "\"h\":1,\"precision\":\"block\"}}",
             HOLO_OBJREF_ERR_RECT_INVALID},
            {"rect-px unknown precision -> PRECISION_NOT_AVAILABLE",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\"},"
             "\"selector\":{\"kind\":\"rect-px\",\"x\":0,\"y\":0,\"w\":1,"
             "\"h\":1,\"precision\":\"pixel\"}}",
             HOLO_OBJREF_ERR_PRECISION_NOT_AVAILABLE},
            {"rect-px space y-up -> COORDINATE_SPACE_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\"},"
             "\"selector\":{\"kind\":\"rect-px\",\"x\":0,\"y\":0,\"w\":1,"
             "\"h\":1,\"precision\":\"block\",\"space\":\"y-up\"}}",
             HOLO_OBJREF_ERR_COORDINATE_SPACE_INVALID},
            {"rect-px non-string precision -> REF_TYPE_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\"},"
             "\"selector\":{\"kind\":\"rect-px\",\"x\":0,\"y\":0,\"w\":1,"
             "\"h\":1,\"precision\":5}}",
             HOLO_OBJREF_ERR_REF_TYPE_INVALID},
            {"rect-px non-string space -> COORDINATE_SPACE_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\"},"
             "\"selector\":{\"kind\":\"rect-px\",\"x\":0,\"y\":0,\"w\":1,"
             "\"h\":1,\"precision\":\"block\",\"space\":5}}",
             HOLO_OBJREF_ERR_COORDINATE_SPACE_INVALID},

            /* check */
            {"check sha malformed (abc) -> DIGEST_FORMAT_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"check\":{\"content_sha256\":\"abc\"}}",
             HOLO_OBJREF_ERR_DIGEST_FORMAT_INVALID},
            {"check sha uppercase -> DIGEST_FORMAT_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"check\":{\"content_sha256\":"
             "\"7BDFDE86F6411B561E6F7B0E2215D570436AA6CE36AE7DF74E8167616487CC4C\"}}",
             HOLO_OBJREF_ERR_DIGEST_FORMAT_INVALID},
            {"check missing content_sha256 -> REF_FIELD_REQUIRED",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"check\":{}}",
             HOLO_OBJREF_ERR_REF_FIELD_REQUIRED},
            {"check unknown field -> REF_FIELD_UNKNOWN",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"check\":{\"content_sha256\":\"" SHA_TEXT
             "\",\"x\":1}}",
             HOLO_OBJREF_ERR_REF_FIELD_UNKNOWN},
            {"check non-object -> REF_TYPE_INVALID",
             "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
             "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
             "\"id\":\"snap-0003\"},\"check\":\"abc\"}",
             HOLO_OBJREF_ERR_REF_TYPE_INVALID},

            /* non-object / malformed inputs */
            {"top-level array -> REF_TYPE_INVALID", "[]",
             HOLO_OBJREF_ERR_REF_TYPE_INVALID},
            {"malformed JSON -> REF_TYPE_INVALID (holo-json syntax mapping)",
             "{", HOLO_OBJREF_ERR_REF_TYPE_INVALID},
        };
        size_t i;
        for (i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
            check_reject(table[i].name, reg, table[i].ref, table[i].want);
        }
        {
            /* Explicit matching media and explicit space:"page-image" accepted. */
            char ref[1024];
            HoloObjRefResult r;
            snprintf(ref, sizeof(ref),
                     "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                     "\"object\":\"page-0007\",\"version\":{\"kind\":\"snapshot\","
                     "\"id\":\"snap-0003\"},\"facet\":{\"role\":\"page-image\","
                     "\"media\":\"image/rgb888\"},\"selector\":{\"kind\":"
                     "\"rect-px\",\"x\":0,\"y\":0,\"w\":2,\"h\":2,\"precision\":"
                     "\"block\",\"space\":\"page-image\"}}");
            check("matching facet.media and explicit space=page-image accepted",
                  resolve_ok(reg, ref, &r) &&
                      str_eq(r.selected_sha256, SHA_CROP));
            holo_objref_result_clear(&r);
        }
    }

    /* ===================================================================== */
    /* 9b. K1 maximum lengths and cursor identity guards (R1 F3/F5)          */
    /* ===================================================================== */
    {
        char ref[2400];
        char repo64[65], repo65[66];
        char obj128[129], obj129[130];
        char snap128[129], snap129[130];
        char unit64[65], unit65[66];
        char gen127[128], gen128[129];
        HoloObjRefFacetSpec facets[1];
        HoloObjRefRepoSpec rs;
        HoloObjRefStats st;

        memset(repo64, 'r', 64);
        repo64[64] = '\0';
        memset(repo65, 'r', 65);
        repo65[65] = '\0';
        memset(obj128, 'o', 128);
        obj128[128] = '\0';
        memset(obj129, 'o', 129);
        obj129[129] = '\0';
        memset(snap128, 's', 128);
        snap128[128] = '\0';
        memset(snap129, 's', 129);
        snap129[129] = '\0';
        memset(unit64, 'u', 64);
        unit64[64] = '\0';
        memset(unit65, 'u', 65);
        unit65[65] = '\0';
        memcpy(gen127, "gen-", 4);
        memset(gen127 + 4, '0', 123);
        gen127[127] = '\0';
        memcpy(gen128, "gen-", 4);
        memset(gen128 + 4, '0', 124);
        gen128[128] = '\0';

        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"%s\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"snap-0003\"}}",
                 repo64);
        check_reject("64-byte repo id passes the identity guard -> REPO_UNKNOWN",
                     reg, ref, HOLO_OBJREF_ERR_REPO_UNKNOWN);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"%s\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"snap-0003\"}}",
                 repo65);
        check_reject("65-byte repo id -> REPO_ID_INVALID", reg, ref,
                     HOLO_OBJREF_ERR_REPO_ID_INVALID);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"%s\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"snap-0003\"}}",
                 obj128);
        check_reject("128-byte object id passes the identity guard -> "
                     "OBJECT_NOT_FOUND",
                     reg, ref, HOLO_OBJREF_ERR_OBJECT_NOT_FOUND);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"%s\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"snap-0003\"}}",
                 obj129);
        check_reject("129-byte object id -> OBJECT_ID_INVALID", reg, ref,
                     HOLO_OBJREF_ERR_OBJECT_ID_INVALID);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"%s\"}}",
                 snap128);
        check_reject("128-byte snapshot id passes the identity guard -> "
                     "VERSION_NOT_FOUND",
                     reg, ref, HOLO_OBJREF_ERR_VERSION_NOT_FOUND);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"%s\"}}",
                 snap129);
        check_reject("129-byte snapshot id -> SNAPSHOT_ID_INVALID", reg, ref,
                     HOLO_OBJREF_ERR_SNAPSHOT_ID_INVALID);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
                 "\"unit\":\"unit-docs\",\"generation\":\"%s\"}}",
                 gen127);
        check_reject("127-byte generation (gen- + 123 digits) passes the "
                     "identity guard -> VERSION_NOT_FOUND",
                     reg, ref, HOLO_OBJREF_ERR_VERSION_NOT_FOUND);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
                 "\"unit\":\"unit-docs\",\"generation\":\"%s\"}}",
                 gen128);
        check_reject("128-byte generation -> GENERATION_ID_INVALID", reg, ref,
                     HOLO_OBJREF_ERR_GENERATION_ID_INVALID);

        /* Cursor forms: snapshot ids starting with "cursor" (ci) are cursors
         * (A01 _validate_version); objects only reject cursor/cursor[-_]digits;
         * repos have no cursor rule (pattern permits the word). */
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"cursorfoo\"}}");
        check_reject("snapshot id cursorfoo -> CURSOR_NOT_IDENTITY", reg, ref,
                     HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"CursorFoo\"}}");
        check_reject("snapshot id CursorFoo -> CURSOR_NOT_IDENTITY (ci prefix)",
                     reg, ref, HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"cursor\"}}");
        check_reject("snapshot id cursor -> CURSOR_NOT_IDENTITY", reg, ref,
                     HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"cursorfoo\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"snap-0003\"}}");
        check_reject("object id cursorfoo is a legal object id -> "
                     "OBJECT_NOT_FOUND (not cursor)",
                     reg, ref, HOLO_OBJREF_ERR_OBJECT_NOT_FOUND);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"cursorfoo\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"snapshot\","
                 "\"id\":\"snap-0003\"}}");
        check_reject("repo id cursorfoo is a legal repo id -> REPO_UNKNOWN",
                     reg, ref, HOLO_OBJREF_ERR_REPO_UNKNOWN);
        snprintf(ref, sizeof(ref),
                 "{\"format\":\"holo.object-ref.v1\",\"repo\":\"repo-src\","
                 "\"object\":\"p07r01\",\"version\":{\"kind\":\"generation\","
                 "\"unit\":\"unit-docs\",\"generation\":\"cursorfoo\"}}");
        check_reject("generation cursorfoo -> GENERATION_ID_INVALID", reg, ref,
                     HOLO_OBJREF_ERR_GENERATION_ID_INVALID);

        /* API boundaries: the same maximum lengths are accepted by the
         * registration entry points and +1 is rejected with the K2/K1 code. */
        memset(&rs, 0, sizeof(rs));
        rs.repo = repo65;
        rs.kind = "local";
        rs.status = "mounted";
        err = holo_objref_add_repo(reg, &rs, errbuf, sizeof(errbuf));
        check_err("API add_repo 65-byte id -> REPO_ID_INVALID", err,
                  HOLO_OBJREF_ERR_REPO_ID_INVALID, errbuf);
        err = add_snap(reg, "repo-src", snap129, "committed",
                       "page-preserving", "unit-docs", "gen-0003", NULL, NULL,
                       errbuf, sizeof(errbuf));
        check_err("API add_snapshot 129-byte id -> SNAPSHOT_ID_INVALID", err,
                  HOLO_OBJREF_ERR_SNAPSHOT_ID_INVALID, errbuf);
        err = add_snap(reg, "repo-src", "cursorfoo", "committed",
                       "page-preserving", "unit-docs", "gen-0003", NULL, NULL,
                       errbuf, sizeof(errbuf));
        check_err("API add_snapshot cursorfoo -> CURSOR_NOT_IDENTITY", err,
                  HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY, errbuf);
        err = holo_objref_mount(reg, "repo-src", "CursorFoo", errbuf,
                                sizeof(errbuf));
        check_err("API mount CursorFoo -> CURSOR_NOT_IDENTITY", err,
                  HOLO_OBJREF_ERR_CURSOR_NOT_IDENTITY, errbuf);
        facet_text(&facets[0], "note", (const unsigned char *)"x", 1, NULL,
                   NULL, 0, 0, 0, 0, 0, NULL, NULL, 0, 0);
        err = reg_obj(reg, "repo-src", obj129, "note", "unit-docs", "gen-0003",
                      "note", facets, 1, NULL, 0, errbuf, sizeof(errbuf));
        check_err("API register object 129-byte id -> OBJECT_ID_INVALID", err,
                  HOLO_OBJREF_ERR_OBJECT_ID_INVALID, errbuf);
        err = reg_obj(reg, "repo-src", "u65-obj", "note", unit65, "gen-0003",
                      "note", facets, 1, NULL, 0, errbuf, sizeof(errbuf));
        check_err("API register 65-byte unit -> UNIT_UNKNOWN", err,
                  HOLO_OBJREF_ERR_UNIT_UNKNOWN, errbuf);
        err = reg_obj(reg, "repo-src", "g128-obj", "note", "unit-docs", gen128,
                      "note", facets, 1, NULL, 0, errbuf, sizeof(errbuf));
        check_err("API register 128-byte generation -> GENERATION_ID_INVALID",
                  err, HOLO_OBJREF_ERR_GENERATION_ID_INVALID, errbuf);
        err = holo_objref_put_space(reg, "repo-src", unit65, "pages",
                                    "gen-0003", (const unsigned char *)"x", 1,
                                    errbuf, sizeof(errbuf));
        check_err("API put_space 65-byte unit -> UNIT_UNKNOWN", err,
                  HOLO_OBJREF_ERR_UNIT_UNKNOWN, errbuf);
        memset(&st, 0, sizeof(st));
        holo_objref_stats(reg, &st);
        check("boundary rejections change no counts",
              st.repos == 5 && st.snapshots == 10 && st.spaces == 3 &&
                  st.objects == 12 && st.blobs == 10);
    }

    /* ===================================================================== */
    /* 9c. Outcome mapping: 7 K1 unavailable codes vs rejected (R1 F7①)     */
    /* ===================================================================== */
    {
        static const HoloObjRefError unavail[] = {
            HOLO_OBJREF_ERR_REPO_NOT_MOUNTED,
            HOLO_OBJREF_ERR_EXTERNAL_REPO_OFFLINE,
            HOLO_OBJREF_ERR_VERSION_NOT_RETAINED,
            HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT,
            HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE,
            HOLO_OBJREF_ERR_REQUIRED_DEPENDENCY_MISSING,
            HOLO_OBJREF_ERR_PLUGIN_NOT_INSTALLED};
        char ref[1024];
        int e, all = 1, unavail_count = 0;
        size_t j;
        for (e = 1; e <= 64; e++) {
            int is_u = 0;
            HoloObjRefOutcome want;
            for (j = 0; j < sizeof(unavail) / sizeof(unavail[0]); j++) {
                if ((int)unavail[j] == e) {
                    is_u = 1;
                    break;
                }
            }
            if (is_u) {
                unavail_count++;
            }
            want = is_u ? HOLO_OBJREF_OUTCOME_UNAVAILABLE
                        : HOLO_OBJREF_OUTCOME_REJECTED;
            if (holo_objref_error_outcome((HoloObjRefError)e) != want) {
                all = 0;
            }
        }
        check("all 64 K1 codes map to their K1 §11.1 default outcome (7 "
              "unavailable, 57 rejected)",
              all && unavail_count == 7 &&
                  holo_objref_error_outcome(HOLO_OBJREF_OK) ==
                      HOLO_OBJREF_OUTCOME_OK);

        r_image(ref, sizeof(ref), "p07r01", V_SNAP1, "region-image", NULL,
                NULL);
        check_outcome("text-only image -> IMAGE_TEXT_ONLY_VARIANT, unavailable",
                      reg, ref, HOLO_OBJREF_ERR_IMAGE_TEXT_ONLY_VARIANT,
                      HOLO_OBJREF_OUTCOME_UNAVAILABLE);
        r_image(ref, sizeof(ref), "p04r01", V_SNAP3, "region-image", NULL,
                NULL);
        check_outcome("missing image -> IMAGE_MISSING_PAGE_IMAGE, unavailable",
                      reg, ref, HOLO_OBJREF_ERR_IMAGE_MISSING_PAGE_IMAGE,
                      HOLO_OBJREF_OUTCOME_UNAVAILABLE);
        build_ref(ref, sizeof(ref), "repo-off", "p07r01", V_SNAP1, "ocr-text",
                  NULL, NULL);
        check_outcome("unmounted local repo -> REPO_NOT_MOUNTED, unavailable",
                      reg, ref, HOLO_OBJREF_ERR_REPO_NOT_MOUNTED,
                      HOLO_OBJREF_OUTCOME_UNAVAILABLE);
        build_ref(ref, sizeof(ref), "repo-ext", "p07r01", V_SNAP1, "ocr-text",
                  NULL, NULL);
        check_outcome("offline external repo -> EXTERNAL_REPO_OFFLINE, "
                      "unavailable",
                      reg, ref, HOLO_OBJREF_ERR_EXTERNAL_REPO_OFFLINE,
                      HOLO_OBJREF_OUTCOME_UNAVAILABLE);
        build_ref(ref, sizeof(ref), "repo-src", "p07r01",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-reclaimed\"}",
                  "ocr-text", NULL, NULL);
        check_outcome("reclaimed snapshot -> VERSION_NOT_RETAINED, unavailable",
                      reg, ref, HOLO_OBJREF_ERR_VERSION_NOT_RETAINED,
                      HOLO_OBJREF_OUTCOME_UNAVAILABLE);
        r_utf8(ref, sizeof(ref), "p07r01", V_SNAP3, "ocr-text", 561, 567,
               SHA_JIANGTU);
        check_outcome("wrong digest -> DIGEST_MISMATCH, rejected", reg, ref,
                      HOLO_OBJREF_ERR_DIGEST_MISMATCH,
                      HOLO_OBJREF_OUTCOME_REJECTED);
        build_ref(ref, sizeof(ref), "repo-src", "nope", V_SNAP3, "ocr-text",
                  NULL, NULL);
        check_outcome("unknown object -> OBJECT_NOT_FOUND, rejected", reg, ref,
                      HOLO_OBJREF_ERR_OBJECT_NOT_FOUND,
                      HOLO_OBJREF_OUTCOME_REJECTED);
    }

    /* ===================================================================== */
    /* 10. Ownership: reads never write; result buffers are caller-owned;    */
    /*     idempotent registration leaves bytes unchanged                    */
    /* ===================================================================== */
    {
        char m1[65], c1[65], m2[65], c2[65];
        HoloObjRefResult r;
        HoloObjRefStats st;
        check("capture manifest/chunk before read-only work",
              file_sha(manifest_path, m1) == 0 && file_sha(chunk_path, c1) == 0);
        check("read-only: resolve facet hit",
              resolve_ok(reg, REF_P07_HIT, &r));
        holo_objref_result_clear(&r);
        check("read-only: resolve node hit",
              resolve_ok(reg, REF_NODE_HIT, &r));
        holo_objref_result_clear(&r);
        check("read-only: resolve text-file hit",
              resolve_ok(reg, REF_TEXTFILE_HIT, &r));
        holo_objref_result_clear(&r);
        {
            HoloObjRefHit hits[8];
            size_t total = 0;
            check("read-only: index query",
                  holo_objref_index_query(reg, NULL, hits, 8, &total) ==
                          HOLO_OBJREF_OK &&
                      total == 5);
        }
        memset(&st, 0, sizeof(st));
        check("read-only: stats",
              holo_objref_stats(reg, &st) == HOLO_OBJREF_OK &&
                  st.objects == 12 && st.index_entries == 7);
        check("read-only: annotation accessors",
              str_eq(holo_objref_annotation_value(reg, "repo-src",
                                                  "node-p07r01", 0),
                     "疆域可标注节点"));
        check("reads leave registry.json and blobs.chunk byte-identical",
              file_sha(manifest_path, m2) == 0 && file_sha(chunk_path, c2) == 0 &&
                  str_eq(m1, m2) && str_eq(c1, c2));

        /* Caller-owned buffer: mutating it cannot change the registry. */
        check("resolve p07r01 full into caller buffer",
              resolve_ok(reg, REF_P07_FULL, &r));
        check("returned buffer is writable and NUL-terminated",
              r.selected != NULL && r.selected_len == 39 &&
                  r.selected[39] == '\0' && r.selected[0] == 0xE6);
        r.selected[0] = 'X';
        r.selected[1] = 'Y';
        holo_objref_result_clear(&r);
        check("mutating a returned buffer does not change published content",
              resolve_ok(reg, REF_P07_FULL, &r) && r.selected[0] == 0xE6 &&
                  memcmp(r.selected, "本卷所载地方治理与疆域沿革", 39) == 0 &&
                  str_eq(r.content_sha256, SHA_TEXT));
        holo_objref_result_clear(&r);
        check("result buffers do not touch registry files",
              file_sha(manifest_path, m2) == 0 && str_eq(m1, m2));

        /* Idempotent re-registration and conflicts. */
        {
            HoloObjRefFacetSpec facets[2];
            facet_text(&facets[0], "ocr-text",
                       (const unsigned char *)pages3_text + 534, 39, "pages",
                       (const unsigned char *)pages3_text, 771, 1, 520, 575, 7,
                       "docB", "p07r01", 1, 520);
            facet_image(&facets[1], "region-image", page_crop, sizeof(page_crop),
                        2, 2, "block", 7, "docB", "p07r01");
            err = reg_obj(reg, "repo-src", "p07r01", "region", "unit-docs",
                          "gen-0003", "ocr-text", facets, 2, NULL, 0, errbuf,
                          sizeof(errbuf));
            check_ok("identical p07r01@gen-0003 re-registration is a no-op",
                     err, errbuf);
            check("identical re-registration leaves registry.json byte-identical",
                  file_sha(manifest_path, m2) == 0 && str_eq(m1, m2));

            /* Conflict: same object+facet+generation, different content. */
            facet_text(&facets[0], "ocr-text",
                       (const unsigned char *)pages2_text + 534, 39, "pages",
                       NULL, 0, 1, 520, 575, 7, "docB", "p07r01", 1, 520);
            err = reg_obj(reg, "repo-src", "p07r01", "region", "unit-docs",
                          "gen-0003", "ocr-text", facets, 1, NULL, 0, errbuf,
                          sizeof(errbuf));
            check_err("re-registering a published version with new content -> "
                      "REGISTRATION_CONFLICT",
                      err, HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, errbuf);

            /* Conflict: change default facet / kind / unit. */
            facet_text(&facets[0], "ocr-text",
                       (const unsigned char *)pages3_text + 534, 39, "pages",
                       NULL, 0, 1, 520, 575, 7, "docB", "p07r01", 1, 520);
            facet_image(&facets[1], "region-image", page_crop, sizeof(page_crop),
                        2, 2, "block", 7, "docB", "p07r01");
            err = reg_obj(reg, "repo-src", "p07r01", "region", "unit-docs",
                          "gen-0003", "region-image", facets, 2, NULL, 0,
                          errbuf, sizeof(errbuf));
            check_err("changing an object's published default facet -> "
                      "REGISTRATION_CONFLICT",
                      err, HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, errbuf);
            err = reg_obj(reg, "repo-src", "p07r01", "text-file", "unit-docs",
                          "gen-0003", "ocr-text", facets, 2, NULL, 0, errbuf,
                          sizeof(errbuf));
            check_err("changing an object's published kind -> "
                      "REGISTRATION_CONFLICT",
                      err, HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, errbuf);
            err = reg_obj(reg, "repo-src", "p07r01", "region", "unit-docs",
                          "gen-0003", "ocr-text", facets, 2, NULL, 0, errbuf,
                          sizeof(errbuf));
            check_ok("same registration after conflicts is still a no-op", err,
                     errbuf);
        }
        {
            HoloObjRefFacetSpec facets[1];
            const char *intro[2] = {"snap-0003", "snap-0004"};
            facet_text(&facets[0], "note", bad_bytes, sizeof(bad_bytes), NULL,
                       NULL, 0, 1, 0, 2, 0, NULL, NULL, 0, 0);
            err = reg_obj(reg, "repo-src", "bad-utf8", "note", "unit-docs",
                          "gen-0003", "note", facets, 1, intro, 2, errbuf,
                          sizeof(errbuf));
            check_ok("identical bad-utf8 re-registration is a no-op", err,
                     errbuf);
            check("re-registration of bad-utf8 leaves bytes unchanged",
                  file_sha(manifest_path, m2) == 0 && str_eq(m1, m2));
        }
        {
            /* Registration boundary: empty text content is not representable
             * (K1 spans are start < end), and explicit membership cannot be
             * bolted onto a base object whose membership is binding-derived. */
            HoloObjRefFacetSpec empty_facet[1];
            HoloObjRefStats before_st, after_st;
            facet_text(&empty_facet[0], "note", (const unsigned char *)"", 0,
                       NULL, NULL, 0, 0, 0, 0, 0, NULL, NULL, 0, 0);
            memset(&before_st, 0, sizeof(before_st));
            memset(&after_st, 0, sizeof(after_st));
            holo_objref_stats(reg, &before_st);
            err = reg_obj(reg, "repo-src", "empty-note", "note", "unit-docs",
                          "gen-0003", "note", empty_facet, 1, NULL, 0, errbuf,
                          sizeof(errbuf));
            check_err("empty text content is rejected -> INVALID_ARGUMENT", err,
                      HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
            err = holo_objref_add_introduced(reg, "repo-src", "p07r01",
                                             "snap-0003", errbuf,
                                             sizeof(errbuf));
            check_err("add_introduced on a binding-derived base object -> "
                      "INVALID_ARGUMENT",
                      err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
            err = holo_objref_add_introduced(reg, "repo-src", "bad-utf8",
                                             "snap-0003", errbuf,
                                             sizeof(errbuf));
            check_ok("add_introduced on an explicit-introduced base object is "
                     "idempotent",
                     err, errbuf);
            holo_objref_stats(reg, &after_st);
            check("rejected registrations change no counts",
                  before_st.objects == after_st.objects &&
                      before_st.bindings == after_st.bindings &&
                      before_st.blobs == after_st.blobs);
        }
        check("put_space identical is a no-op",
              holo_objref_put_space(reg, "repo-src", "unit-docs", "pages",
                                    "gen-0003",
                                    (const unsigned char *)pages3_text, 771,
                                    errbuf, sizeof(errbuf)) == HOLO_OBJREF_OK);
        check_err("put_space with different bytes -> REGISTRATION_CONFLICT",
                  holo_objref_put_space(reg, "repo-src", "unit-docs", "pages",
                                        "gen-0003",
                                        (const unsigned char *)pages2_text, 771,
                                        errbuf, sizeof(errbuf)),
                  HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, errbuf);
        check("add_repo identical is a no-op",
              add_repo(reg, "repo-src", "local", "mounted", "snap-0003",
                       "snap-0004", "snap-0003", errbuf,
                       sizeof(errbuf)) == HOLO_OBJREF_OK);
        check_err("add_repo with different settings -> REGISTRATION_CONFLICT",
                  add_repo(reg, "repo-src", "local", "unmounted", "snap-0003",
                           "snap-0004", "snap-0003", errbuf,
                           sizeof(errbuf)),
                  HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, errbuf);
        check("add_snapshot identical is a no-op",
              add_snap(reg, "repo-src", "snap-0003", "committed",
                       "page-preserving", "unit-docs", "gen-0003", "pages",
                       SHA_PAGES3, errbuf, sizeof(errbuf)) == HOLO_OBJREF_OK);
        check_err("add_snapshot with different retention -> "
                  "REGISTRATION_CONFLICT",
                  add_snap(reg, "repo-src", "snap-0003", "committed", "text-only",
                           "unit-docs", "gen-0003", "pages", SHA_PAGES3, errbuf,
                           sizeof(errbuf)),
                  HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, errbuf);
        check("idempotent calls leave manifest and chunk byte-identical",
              file_sha(manifest_path, m2) == 0 && file_sha(chunk_path, c2) == 0 &&
                  str_eq(m1, m2) && str_eq(c1, c2));
    }

    /* ===================================================================== */
    /* 10b. Empty-space, membership-conversion and annotation boundaries     */
    /*      (R1 F2/F4/F7②; all rejected attempts must leave state intact)    */
    /* ===================================================================== */
    {
        char ref[1024];
        char m0[65], m1[65];
        HoloObjRefStats s0, s1;
        HoloObjRefFacetSpec facets[2];
        HoloObjRefResult r;
        char key64[65], key65[66];
        size_t i;
        const char *intro1[1];

        memset(&s0, 0, sizeof(s0));
        holo_objref_stats(reg, &s0);
        check("10b: capture manifest/stats before boundary attempts",
              file_sha(manifest_path, m0) == 0);

        /* --- F2: a zero-byte shared space must never be committable --- */
        err = holo_objref_put_space(reg, "repo-src", "unit-docs", "pages",
                                    "gen-0003", (const unsigned char *)"x", 0,
                                    errbuf, sizeof(errbuf));
        check_err("F2 put_space(len=0) -> INVALID_ARGUMENT", err,
                  HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
        facet_text(&facets[0], "text-file", NULL, 0, "pages",
                   (const unsigned char *)"", 0, 0, 0, 0, 0, NULL, NULL, 0, 0);
        err = reg_obj(reg, "repo-src", "tf-empty-space", "text-file",
                      "unit-docs", "gen-0003", "text-file", facets, 1, NULL, 0,
                      errbuf, sizeof(errbuf));
        check_err("F2 text-file over zero-byte space_bytes -> INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
        facet_text(&facets[0], "text-file", NULL, 0, "no-such-space", NULL, 0,
                   0, 0, 0, 0, NULL, NULL, 0, 0);
        err = reg_obj(reg, "repo-src", "tf-no-space", "text-file", "unit-docs",
                      "gen-0003", "text-file", facets, 1, NULL, 0, errbuf,
                      sizeof(errbuf));
        check_err("F2 text-file over an unregistered space -> INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);

        /* --- F4a: a binding-derived base object cannot switch to an
         * explicit introduced list (would silently narrow membership) --- */
        facet_text(&facets[0], "ocr-text",
                   (const unsigned char *)pages3_text + 534, 39, "pages",
                   (const unsigned char *)pages3_text, 771, 1, 520, 575, 7,
                   "docB", "p07r01", 1, 520);
        facet_image(&facets[1], "region-image", page_crop, sizeof(page_crop), 2,
                    2, "block", 7, "docB", "p07r01");
        intro1[0] = "snap-0003";
        err = reg_obj(reg, "repo-src", "p07r01", "region", "unit-docs",
                      "gen-0003", "ocr-text", facets, 2, intro1, 1, errbuf,
                      sizeof(errbuf));
        check_err("F4 re-registering binding-derived p07r01 with explicit "
                  "introduced -> INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
        facet_text(&facets[0], "note", (const unsigned char *)note_text,
                   strlen(note_text), NULL, NULL, 0, 0, 0, 0, 0, NULL, NULL, 0,
                   0);
        intro1[0] = "snap-0001";
        err = reg_obj(reg, "repo-album", "note-01", "note", NULL, NULL, "note",
                      facets, 1, intro1, 1, errbuf, sizeof(errbuf));
        check_err("F4 unitless binding-derived note-01 cannot switch to "
                  "explicit introduced -> INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);

        /* --- F4b: explicit introduced must map the object's unit to a
         * generation where the object actually has a representation --- */
        facet_text(&facets[0], "note", (const unsigned char *)"x", 1, NULL,
                   NULL, 0, 0, 0, 0, 0, NULL, NULL, 0, 0);
        intro1[0] = "snap-0002";
        err = reg_obj(reg, "repo-src", "bad-intro-gen", "note", "unit-docs",
                      "gen-0003", "note", facets, 1, intro1, 1, errbuf,
                      sizeof(errbuf));
        check_err("F4 new object introduced in a snapshot of another "
                  "generation -> INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
        intro1[0] = "snap-0001";
        err = reg_obj(reg, "repo-other", "bad-intro-unit", "note", "unit-docs",
                      "gen-0003", "note", facets, 1, intro1, 1, errbuf,
                      sizeof(errbuf));
        check_err("F4 introduced snapshot that does not contain the object's "
                  "unit -> INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
        facet_text(&facets[0], "note", bad_bytes, 2, NULL, NULL, 0, 1, 0, 2,
                   0, NULL, NULL, 0, 0);
        intro1[0] = "snap-0002";
        err = reg_obj(reg, "repo-src", "bad-utf8", "note", "unit-docs",
                      "gen-0003", "note", facets, 1, intro1, 1, errbuf,
                      sizeof(errbuf));
        check_err("F4 extending an explicit introduced list with a snapshot of "
                  "another generation -> INVALID_ARGUMENT",
                  err, HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);

        check("F2/F4 rejected attempts leave counts unchanged",
              (memset(&s1, 0, sizeof(s1)), holo_objref_stats(reg, &s1),
               s1.objects == s0.objects && s1.bindings == s0.bindings &&
                   s1.blobs == s0.blobs && s1.spaces == s0.spaces &&
                   s1.snapshots == s0.snapshots && s1.repos == s0.repos &&
                   s1.index_entries == s0.index_entries &&
                   s1.annotations == s0.annotations));
        check("F2/F4 rejected attempts leave registry.json byte-identical",
              file_sha(manifest_path, m1) == 0 && str_eq(m0, m1));

        /* Existing references and membership are untouched. */
        check("F4 p07r01 still resolves @snap-0003 after rejected conversion",
              resolve_ok(reg, REF_P07_HIT, &r) &&
                  str_eq((const char *)r.selected, "疆域"));
        holo_objref_result_clear(&r);
        check("F4 p07r01 old version still resolves @snap-0002",
              resolve_ok(reg, REF_P07_OLD_HIT, &r) &&
                  str_eq(r.selected_sha256, SHA_JIANGTU));
        holo_objref_result_clear(&r);
        build_ref(ref, sizeof(ref), "repo-album", "note-01", V_SNAP1, "note",
                  NULL, NULL);
        check("F4 note-01 still resolves after rejected conversion",
              resolve_ok(reg, ref, &r) && str_eq(r.content_sha256, SHA_NOTE));
        holo_objref_result_clear(&r);
        r_utf8(ref, sizeof(ref), "bad-utf8", V_SNAP3, "note", 0, 1, NULL);
        check_reject("F4 bad-utf8 remains a member @snap-0003 (selector still "
                     "reaches INVALID_UTF8, not OBJECT_NOT_IN_VERSION)",
                     reg, ref, HOLO_OBJREF_ERR_INVALID_UTF8);
        r_utf8(ref, sizeof(ref), "bad-utf8", V_SNAP4, "note", 0, 1, NULL);
        check_reject("F4 bad-utf8 remains a member @snap-0004",
                     reg, ref, HOLO_OBJREF_ERR_INVALID_UTF8);

        /* --- F7②: annotations are allowed on any registered object (K1 has
         * no node-only restriction); they never change bytes or digests. --- */
        check("base object p07r01 accepts an annotation",
              holo_objref_annotation_set(reg, "repo-src", "p07r01",
                                         "base-note", "基础对象标注", errbuf,
                                         sizeof(errbuf)) == HOLO_OBJREF_OK &&
                  holo_objref_annotation_count(reg, "repo-src", "p07r01") == 1);
        check("base-object annotation leaves content/digest untouched",
              resolve_ok(reg, REF_P07_FULL, &r) &&
                  str_eq(r.content_sha256, SHA_TEXT) &&
                  str_eq(r.selected_sha256, SHA_TEXT));
        holo_objref_result_clear(&r);
        check("removing the base-object annotation restores count 0",
              holo_objref_annotation_set(reg, "repo-src", "p07r01",
                                         "base-note", NULL, errbuf,
                                         sizeof(errbuf)) == HOLO_OBJREF_OK &&
                  holo_objref_annotation_count(reg, "repo-src", "p07r01") == 0);
        memset(key64, 'k', 64);
        key64[64] = '\0';
        memset(key65, 'k', 65);
        key65[65] = '\0';
        err = holo_objref_annotation_set(reg, "repo-src", "p07r01", key65, "v",
                                         errbuf, sizeof(errbuf));
        check_err("65-byte annotation key -> INVALID_ARGUMENT", err,
                  HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
        err = holo_objref_annotation_set(reg, "repo-src", "p07r01", key64, "v",
                                         errbuf, sizeof(errbuf));
        check_ok("64-byte annotation key accepted", err, errbuf);
        check("64-byte annotation key stored intact",
              holo_objref_annotation_count(reg, "repo-src", "p07r01") == 1 &&
                  str_eq(holo_objref_annotation_key(reg, "repo-src", "p07r01",
                                                    0),
                         key64));
        check("removing the 64-byte annotation restores count 0",
              holo_objref_annotation_set(reg, "repo-src", "p07r01", key64,
                                         NULL, errbuf, sizeof(errbuf)) ==
                      HOLO_OBJREF_OK &&
                  holo_objref_annotation_count(reg, "repo-src", "p07r01") == 0);
        {
            char keys[8][4];
            for (i = 0; i < 8; i++) {
                snprintf(keys[i], sizeof(keys[i]), "a%zu", i);
                check_ok("8 annotation cap: add key", 
                         holo_objref_annotation_set(reg, "repo-src", "p03r02",
                                                    keys[i], "v", errbuf,
                                                    sizeof(errbuf)),
                         errbuf);
            }
            check("p03r02 holds 8 annotations",
                  holo_objref_annotation_count(reg, "repo-src", "p03r02") == 8);
            err = holo_objref_annotation_set(reg, "repo-src", "p03r02", "a8",
                                             "v", errbuf, sizeof(errbuf));
            check_err("9th annotation on one object -> INVALID_ARGUMENT", err,
                      HOLO_OBJREF_ERR_INVALID_ARGUMENT, errbuf);
            for (i = 0; i < 8; i++) {
                check_ok("8 annotation cap: remove key",
                         holo_objref_annotation_set(reg, "repo-src", "p03r02",
                                                    keys[i], NULL, errbuf,
                                                    sizeof(errbuf)),
                         errbuf);
            }
            check("p03r02 holds no annotations after cleanup",
                  holo_objref_annotation_count(reg, "repo-src", "p03r02") == 0);
        }
        check("F2/F4/F7 annotation cleanup restores the original manifest",
              file_sha(manifest_path, m1) == 0 && str_eq(m0, m1));
        memset(&s1, 0, sizeof(s1));
        holo_objref_stats(reg, &s1);
        check("F2/F4/F7 cleanup restores the original stats",
              s1.objects == s0.objects && s1.bindings == s0.bindings &&
                  s1.blobs == s0.blobs && s1.spaces == s0.spaces &&
                  s1.snapshots == s0.snapshots && s1.repos == s0.repos &&
                  s1.index_entries == s0.index_entries &&
                  s1.annotations == s0.annotations);
    }

    /* ===================================================================== */
    /* 11. Reopen persistence (create never resets an existing registry)     */
    /* ===================================================================== */
    {
        char m1[65], c1[65], m2[65], c2[65];
        HoloObjRefResult r;
        HoloObjRefStats st;
        HoloObjRefHit hits[8];
        HoloObjRefBlobInfo bi;
        size_t total = 0;
        check("capture manifest/chunk before close",
              file_sha(manifest_path, m1) == 0 && file_sha(chunk_path, c1) == 0);
        holo_objref_close(reg);
        reg = NULL;
        check("open with create=1 on an existing registry succeeds",
              holo_objref_open(regdir, 1, &reg, errbuf, sizeof(errbuf)) ==
                      HOLO_OBJREF_OK &&
                  reg != NULL);
        if (reg == NULL) {
            printf("FAIL reopen create=1 (%s)\n", errbuf);
            failures++;
        } else {
            memset(&st, 0, sizeof(st));
            check("create=1 on existing registry does not reset it",
                  holo_objref_stats(reg, &st) == HOLO_OBJREF_OK &&
                      st.objects == 12 && st.bindings == 20 && st.blobs == 10);
            holo_objref_close(reg);
            reg = NULL;
        }
        err = holo_objref_open(regdir, 0, &reg, errbuf, sizeof(errbuf));
        check("reopen registry without create", err == HOLO_OBJREF_OK &&
                                                     reg != NULL);
        if (reg != NULL) {
            memset(&st, 0, sizeof(st));
            check("reopened stats: 5 repos, 10 snapshots, 3 spaces, 12 objects, "
                  "20 bindings, 10 blobs, 1 provenance, 7 index, 1 annotation",
                  holo_objref_stats(reg, &st) == HOLO_OBJREF_OK &&
                      st.repos == 5 && st.snapshots == 10 && st.spaces == 3 &&
                      st.objects == 12 && st.bindings == 20 && st.blobs == 10 &&
                      st.provenance == 1 && st.index_entries == 7 &&
                      st.annotations == 1);
            check("reopened: facet and node entries still agree",
                  resolve_ok(reg, REF_P07_HIT, &r) &&
                      str_eq(r.content_sha256, SHA_TEXT) &&
                      str_eq(r.selected_sha256, SHA_JIANGYU) &&
                      str_eq((const char *)r.selected, "疆域"));
            holo_objref_result_clear(&r);
            check("reopened: node promotion and annotation persist",
                  resolve_ok(reg, REF_NODE_HIT, &r) && r.promoted == 1 &&
                      str_eq(r.promoted_object, "p07r01") &&
                      str_eq(holo_objref_annotation_value(reg, "repo-src",
                                                          "node-p07r01", 0),
                             "疆域可标注节点") &&
                      holo_objref_annotation_count(reg, "repo-src",
                                                   "node-p07r01") == 1);
            holo_objref_result_clear(&r);
            check("reopened: logical hit dedup survives",
                  holo_objref_index_query(reg, "疆域", hits, 8, &total) ==
                          HOLO_OBJREF_OK &&
                      total == 3 && str_eq(hits[0].entry_id, "idx-0003") &&
                      str_eq(hits[1].entry_id, "idx-0008") &&
                      hits[1].alias_count == 1 &&
                      str_eq(hits[2].entry_id, "idx-0001"));
            check("reopened: one Blob reused (TEXT stored once, 5 bindings)",
                  holo_objref_blob_info(reg, SHA_TEXT, &bi) == HOLO_OBJREF_OK &&
                      bi.stored_copies == 1 && bi.binding_count == 5 &&
                      bi.object_count == 5 && bi.bytes == 39);
            check("reopened: old-version snapshot still resolves 疆土",
                  resolve_ok(reg, REF_P07_OLD_HIT, &r) &&
                      str_eq(r.selected_sha256, SHA_JIANGTU));
            holo_objref_result_clear(&r);
            check("open + reads do not modify registry files",
                  file_sha(manifest_path, m2) == 0 && file_sha(chunk_path, c2) == 0 &&
                      str_eq(m1, m2) && str_eq(c1, c2));
            holo_objref_close(reg);
            reg = NULL;
        }
    }

    /* ===================================================================== */
    /* 12. Atomicity / corruption / unknown-version tests (separate dirs)     */
    /* ===================================================================== */
    run_atomicity_tests(root);

    holo_remove_tree_all(root);
    printf("object_refs tests: %s (%d passed, %d failed)\n",
           failures == 0 ? "ok" : "FAILED", passes, failures);
    return failures == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------------- */
/* Atomicity, failure injection and corrupt/unknown-version registry tests.  */
/* Each scenario uses its own registry directory under the temp root.        */
/* ------------------------------------------------------------------------- */
static HoloObjRefError small_add_object(HoloObjRefRegistry *reg,
                                        const char *object, const char *text,
                                        char *ebuf, size_t elen) {
    HoloObjRefFacetSpec facets[1];
    facet_text(&facets[0], "note", (const unsigned char *)text, strlen(text),
               NULL, NULL, 0, 0, 0, 0, 0, NULL, NULL, 0, 0);
    return reg_obj(reg, "repo-a", object, "note", "unit-a", "gen-0001", "note",
                   facets, 1, NULL, 0, ebuf, elen);
}

static HoloObjRefError small_setup(const char *dir, HoloObjRefRegistry **out,
                                   char *ebuf, size_t elen) {
    HoloObjRefRegistry *reg = NULL;
    HoloObjRefError err;
    *out = NULL;
    err = holo_objref_open(dir, 1, &reg, ebuf, elen);
    if (err != HOLO_OBJREF_OK) {
        return err;
    }
    err = add_repo(reg, "repo-a", "local", "mounted", "snap-0001", "snap-0001",
                   NULL, ebuf, elen);
    if (err == HOLO_OBJREF_OK) {
        err = add_snap(reg, "repo-a", "snap-0001", "committed",
                       "page-preserving", "unit-a", "gen-0001", NULL, NULL,
                       ebuf, elen);
    }
    if (err == HOLO_OBJREF_OK) {
        err = small_add_object(reg, "obj-1", "alpha", ebuf, elen);
    }
    if (err != HOLO_OBJREF_OK) {
        holo_objref_close(reg);
        return err;
    }
    *out = reg;
    return HOLO_OBJREF_OK;
}

static HoloObjRefRegistry *fresh_small_handle(const char *root,
                                              const char *name, char *dir,
                                              size_t dcap, char *manifest,
                                              size_t mcap, char *chunk,
                                              size_t ccap, char *ebuf,
                                              size_t elen) {
    HoloObjRefRegistry *reg = NULL;
    HoloObjRefError err;
    snprintf(dir, dcap, "%s/%s", root, name);
    snprintf(manifest, mcap, "%s/registry.json", dir);
    snprintf(chunk, ccap, "%s/blobs.chunk", dir);
    err = small_setup(dir, &reg, ebuf, elen);
    if (err != HOLO_OBJREF_OK) {
        printf("DETAIL small registry %s: %s (%s)\n", name,
               holo_objref_error_name(err), ebuf);
        return NULL;
    }
    return reg;
}

static void run_atomicity_tests(const char *root) {
    char dir[900], manifest[960], chunk[960];
    char tmp_chunk[980], tmp_manifest[980];
    char errbuf[512];
    char m_old[65], m_new[65], c_old[65], c_new[65];
    char ref[1024];
    HoloObjRefRegistry *reg;
    HoloObjRefResult r;
    HoloObjRefStats st;
    HoloObjRefError err;

    /* ===================================================================== */
    /* A. Failure injection on a live registry                               */
    /* ===================================================================== */
    snprintf(dir, sizeof(dir), "%s/atomic", root);
    snprintf(manifest, sizeof(manifest), "%s/registry.json", dir);
    snprintf(chunk, sizeof(chunk), "%s/blobs.chunk", dir);
    snprintf(tmp_chunk, sizeof(tmp_chunk), "%s/blobs.chunk.tmp", dir);
    snprintf(tmp_manifest, sizeof(tmp_manifest), "%s/registry.json.tmp", dir);
    errbuf[0] = '\0';
    reg = fresh_small_handle(root, "atomic", dir, sizeof(dir), manifest,
                             sizeof(manifest), chunk, sizeof(chunk), errbuf,
                             sizeof(errbuf));
    check("atomic: registry with repo-a/snap-0001/obj-1 created",
          reg != NULL);
    if (reg != NULL) {
        memset(&st, 0, sizeof(st));
        holo_objref_stats(reg, &st);
        check("atomic: baseline has 1 object and 1 blob",
              st.objects == 1 && st.bindings == 1 && st.blobs == 1);

        /* ---- A1: blobs.chunk.tmp is blocked (directory) ---- */
        check("atomic A1: plant blocking directory at blobs.chunk.tmp",
              make_dir(tmp_chunk) == 0);
        check("atomic A1: capture old manifest/chunk digests",
              file_sha(manifest, m_old) == 0 && file_sha(chunk, c_old) == 0);
        err = small_add_object(reg, "obj-2", "beta", errbuf, sizeof(errbuf));
        check_err("atomic A1: failed chunk write -> ATOMIC_WRITE_FAILED", err,
                  HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED, errbuf);
        check("atomic A1: registry.json byte-identical after failed chunk write",
              file_sha(manifest, m_new) == 0 && str_eq(m_old, m_new));
        check("atomic A1: blobs.chunk byte-identical after failed chunk write",
              file_sha(chunk, c_new) == 0 && str_eq(c_old, c_new));
        memset(&st, 0, sizeof(st));
        holo_objref_stats(reg, &st);
        check("atomic A1: failed registration leaves no object/binding/blob",
              st.objects == 1 && st.bindings == 1 && st.blobs == 1);
        build_ref(ref, sizeof(ref), "repo-a", "obj-2",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0001\"}",
                  "note", NULL, NULL);
        check_reject("atomic A1: failed object is not resolvable", reg, ref,
                     HOLO_OBJREF_ERR_OBJECT_NOT_FOUND);
        build_ref(ref, sizeof(ref), "repo-a", "obj-1",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0001\"}",
                  "note", NULL, NULL);
        check("atomic A1: existing object still resolves (old state complete)",
              resolve_ok(reg, ref, &r) && r.selected_len == 5 &&
                  memcmp(r.selected, "alpha", 5) == 0);
        holo_objref_result_clear(&r);
        check("atomic A1: remove blocking directory",
              holo_remove_tree_all(tmp_chunk) == 0 && !path_exists(tmp_chunk));
        err = small_add_object(reg, "obj-2", "beta", errbuf, sizeof(errbuf));
        check_ok("atomic A1: retry after removing the blocker commits", err,
                 errbuf);
        memset(&st, 0, sizeof(st));
        holo_objref_stats(reg, &st);
        check("atomic A1: retry adds exactly one object and one blob",
              st.objects == 2 && st.bindings == 2 && st.blobs == 2);
        build_ref(ref, sizeof(ref), "repo-a", "obj-2",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0001\"}",
                  "note", NULL, NULL);
        check("atomic A1: retried object resolves",
              resolve_ok(reg, ref, &r) && r.selected_len == 4 &&
                  memcmp(r.selected, "beta", 4) == 0);
        holo_objref_result_clear(&r);
        check("atomic A1: no temp file left after successful retry",
              !path_exists(tmp_chunk) && !path_exists(tmp_manifest));

        /* ---- A2: registry.json.tmp is blocked; chunk write succeeds first ---- */
        check("atomic A2: plant blocking directory at registry.json.tmp",
              make_dir(tmp_manifest) == 0);
        check("atomic A2: capture old manifest/chunk digests",
              file_sha(manifest, m_old) == 0 && file_sha(chunk, c_old) == 0);
        err = small_add_object(reg, "obj-3", "gamma", errbuf, sizeof(errbuf));
        check_err("atomic A2: failed manifest replace -> ATOMIC_WRITE_FAILED",
                  err, HOLO_OBJREF_ERR_ATOMIC_WRITE_FAILED, errbuf);
        check("atomic A2: registry.json byte-identical after failed manifest write",
              file_sha(manifest, m_new) == 0 && str_eq(m_old, m_new));
        check("atomic A2: chunk was rewritten before the manifest failure "
              "(only an unreferenced orphan blob may remain)",
              file_sha(chunk, c_new) == 0 && !str_eq(c_old, c_new));
        memset(&st, 0, sizeof(st));
        holo_objref_stats(reg, &st);
        check("atomic A2: in-memory state rolled back (2 objects, 2 blobs)",
              st.objects == 2 && st.bindings == 2 && st.blobs == 2);
        build_ref(ref, sizeof(ref), "repo-a", "obj-3",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0001\"}",
                  "note", NULL, NULL);
        check_reject("atomic A2: failed object is not resolvable", reg, ref,
                     HOLO_OBJREF_ERR_OBJECT_NOT_FOUND);
        build_ref(ref, sizeof(ref), "repo-a", "obj-2",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0001\"}",
                  "note", NULL, NULL);
        check("atomic A2: previously committed obj-2 still resolves",
              resolve_ok(reg, ref, &r) && r.selected_len == 4 &&
                  memcmp(r.selected, "beta", 4) == 0);
        holo_objref_result_clear(&r);
        holo_objref_close(reg);
        reg = NULL;
        check("atomic A2: remove blocking directory",
              holo_remove_tree_all(tmp_manifest) == 0 &&
                  !path_exists(tmp_manifest));
        err = holo_objref_open(dir, 0, &reg, errbuf, sizeof(errbuf));
        check("atomic A2: reopening after the failed manifest write succeeds "
              "(orphan blob is ignored, no half record)",
              err == HOLO_OBJREF_OK && reg != NULL);
        if (reg != NULL) {
            memset(&st, 0, sizeof(st));
            holo_objref_stats(reg, &st);
            check("atomic A2: reopened state has 2 objects, 2 blobs, 3 index-free",
                  st.objects == 2 && st.bindings == 2 && st.blobs == 2);
            build_ref(ref, sizeof(ref), "repo-a", "obj-3",
                      "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0001\"}",
                      "note", NULL, NULL);
            check_reject("atomic A2: failed object is absent after reopen", reg,
                         ref, HOLO_OBJREF_ERR_OBJECT_NOT_FOUND);
            err = small_add_object(reg, "obj-3", "gamma", errbuf,
                                   sizeof(errbuf));
            check_ok("atomic A2: retry after reopen commits obj-3", err,
                     errbuf);
            memset(&st, 0, sizeof(st));
            holo_objref_stats(reg, &st);
            check("atomic A2: retry yields 3 objects and 3 blobs",
                  st.objects == 3 && st.bindings == 3 && st.blobs == 3);
            check("atomic A2: retried object resolves",
                  resolve_ok(reg, ref, &r) && r.selected_len == 5 &&
                      memcmp(r.selected, "gamma", 5) == 0);
            holo_objref_result_clear(&r);
            check("atomic A2: no temp files left after retry",
                  !path_exists(tmp_chunk) && !path_exists(tmp_manifest));
            holo_objref_close(reg);
            reg = NULL;
        }
    }

    /* ===================================================================== */
    /* B. Corrupt content chunks (SNAPSHOT_CORRUPT on read; reopen rejects)   */
    /* ===================================================================== */
    {
        HoloObjRefRegistry *h = fresh_small_handle(
            root, "corrupt-chunk", dir, sizeof(dir), manifest, sizeof(manifest),
            chunk, sizeof(chunk), errbuf, sizeof(errbuf));
        check("corrupt-chunk: registry setup", h != NULL);
        check("corrupt-chunk: overwrite blobs.chunk with garbage",
              h != NULL && write_whole(chunk, "garbage", 7) == 0);
        build_ref(ref, sizeof(ref), "repo-a", "obj-1",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0001\"}",
                  "note", NULL, NULL);
        check_reject("corrupt chunk: open handle read -> SNAPSHOT_CORRUPT", h,
                     ref, HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT);
        holo_objref_close(h);
        h = NULL;
        err = holo_objref_open(dir, 0, &h, errbuf, sizeof(errbuf));
        check("corrupt chunk: reopen -> REGISTRY_CORRUPT (never silent reset)",
              err == HOLO_OBJREF_ERR_REGISTRY_CORRUPT && h == NULL);
        h = NULL;
        err = holo_objref_open(dir, 1, &h, errbuf, sizeof(errbuf));
        check("corrupt chunk: create=1 never resets a corrupt registry",
              err == HOLO_OBJREF_ERR_REGISTRY_CORRUPT && h == NULL);
    }
    {
        HoloObjRefRegistry *h = fresh_small_handle(
            root, "missing-chunk", dir, sizeof(dir), manifest, sizeof(manifest),
            chunk, sizeof(chunk), errbuf, sizeof(errbuf));
        check("missing-chunk: registry setup", h != NULL);
        check("missing-chunk: delete blobs.chunk",
              h != NULL && holo_remove(chunk) == 0 && !path_exists(chunk));
        build_ref(ref, sizeof(ref), "repo-a", "obj-1",
                  "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0001\"}",
                  "note", NULL, NULL);
        check_reject("missing chunk: open handle read -> SNAPSHOT_CORRUPT", h,
                     ref, HOLO_OBJREF_ERR_SNAPSHOT_CORRUPT);
        holo_objref_close(h);
        h = NULL;
        err = holo_objref_open(dir, 0, &h, errbuf, sizeof(errbuf));
        check("missing chunk: reopen -> REGISTRY_CORRUPT",
              err == HOLO_OBJREF_ERR_REGISTRY_CORRUPT && h == NULL);
    }

    /* ===================================================================== */
    /* C. Corrupt / unknown-version manifests and markers                    */
    /* ===================================================================== */
    {
        static const char *const v2_empty =
            "{\"format\":\"holo.object-registry.v2\",\"repos\":[],"
            "\"snapshots\":[],\"spaces\":[],\"objects\":[],\"bindings\":[],"
            "\"provenance\":[],\"index\":[],\"blobs\":[]}\n";
        static const char *const shape_only =
            "{\"format\":\"holo.object-registry.v1\"}\n";
        HoloObjRefRegistry *h = fresh_small_handle(
            root, "bad-manifest-json", dir, sizeof(dir), manifest,
            sizeof(manifest), chunk, sizeof(chunk), errbuf, sizeof(errbuf));
        check("bad-manifest-json: registry setup", h != NULL);
        if (h != NULL) {
            holo_objref_close(h);
            h = NULL;
        }
        check("bad-manifest-json: overwrite registry.json with non-JSON",
              write_whole(manifest, "not json", 8) == 0);
        err = holo_objref_open(dir, 0, &h, errbuf, sizeof(errbuf));
        check("bad manifest JSON -> REGISTRY_CORRUPT (actual detail names JSON)",
              err == HOLO_OBJREF_ERR_REGISTRY_CORRUPT && h == NULL &&
                  strstr(errbuf, "not valid JSON") != NULL);
        h = NULL;

        h = fresh_small_handle(root, "bad-manifest-shape", dir, sizeof(dir),
                               manifest, sizeof(manifest), chunk,
                               sizeof(chunk), errbuf, sizeof(errbuf));
        check("bad-manifest-shape: registry setup", h != NULL);
        if (h != NULL) {
            holo_objref_close(h);
            h = NULL;
        }
        check("bad-manifest-shape: write valid JSON missing arrays",
              write_whole(manifest, shape_only, strlen(shape_only)) == 0);
        err = holo_objref_open(dir, 0, &h, errbuf, sizeof(errbuf));
        check("manifest missing required arrays -> REGISTRY_CORRUPT",
              err == HOLO_OBJREF_ERR_REGISTRY_CORRUPT && h == NULL);
        h = NULL;

        h = fresh_small_handle(root, "unknown-manifest-format", dir,
                               sizeof(dir), manifest, sizeof(manifest), chunk,
                               sizeof(chunk), errbuf, sizeof(errbuf));
        check("unknown-manifest-format: registry setup", h != NULL);
        if (h != NULL) {
            holo_objref_close(h);
            h = NULL;
        }
        check("unknown-manifest-format: write manifest format v2",
              write_whole(manifest, v2_empty, strlen(v2_empty)) == 0);
        err = holo_objref_open(dir, 0, &h, errbuf, sizeof(errbuf));
        check("manifest format holo.object-registry.v2 -> "
              "REGISTRY_FORMAT_UNKNOWN",
              err == HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN && h == NULL);
        h = NULL;
        err = holo_objref_open(dir, 1, &h, errbuf, sizeof(errbuf));
        check("create=1 never rewrites an unknown manifest format",
              err == HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN && h == NULL);
    }
    {
        char fmt_path[960];
        HoloObjRefRegistry *h;
        snprintf(fmt_path, sizeof(fmt_path), "%s/FORMAT", dir);
        /* unknown FORMAT marker */
        h = fresh_small_handle(root, "unknown-marker", dir, sizeof(dir),
                               manifest, sizeof(manifest), chunk,
                               sizeof(chunk), errbuf, sizeof(errbuf));
        check("unknown-marker: registry setup", h != NULL);
        if (h != NULL) {
            holo_objref_close(h);
            h = NULL;
        }
        snprintf(fmt_path, sizeof(fmt_path), "%s/FORMAT", dir);
        check("unknown-marker: write FORMAT HOLOOBJREG2",
              write_whole(fmt_path, "HOLOOBJREG2\n", 12) == 0);
        err = holo_objref_open(dir, 0, &h, errbuf, sizeof(errbuf));
        check("unknown FORMAT marker -> REGISTRY_FORMAT_UNKNOWN",
              err == HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN && h == NULL);
        h = NULL;
        err = holo_objref_open(dir, 1, &h, errbuf, sizeof(errbuf));
        check("create=1 never overwrites an unknown FORMAT marker",
              err == HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN && h == NULL);
        {
            char *data = NULL;
            size_t len = 0;
            check("unknown FORMAT file left untouched",
                  read_whole(fmt_path, &data, &len) == 0 && len == 12 &&
                      memcmp(data, "HOLOOBJREG2\n", 12) == 0);
            free(data);
        }

        /* missing FORMAT marker */
        h = fresh_small_handle(root, "missing-marker", dir, sizeof(dir),
                               manifest, sizeof(manifest), chunk,
                               sizeof(chunk), errbuf, sizeof(errbuf));
        check("missing-marker: registry setup", h != NULL);
        if (h != NULL) {
            holo_objref_close(h);
            h = NULL;
        }
        snprintf(fmt_path, sizeof(fmt_path), "%s/FORMAT", dir);
        check("missing-marker: delete FORMAT", holo_remove(fmt_path) == 0);
        err = holo_objref_open(dir, 0, &h, errbuf, sizeof(errbuf));
        check("manifest without FORMAT marker -> REGISTRY_FORMAT_UNKNOWN",
              err == HOLO_OBJREF_ERR_REGISTRY_FORMAT_UNKNOWN && h == NULL);

        /* FORMAT without manifest */
        h = fresh_small_handle(root, "missing-manifest", dir, sizeof(dir),
                               manifest, sizeof(manifest), chunk,
                               sizeof(chunk), errbuf, sizeof(errbuf));
        check("missing-manifest: registry setup", h != NULL);
        if (h != NULL) {
            holo_objref_close(h);
            h = NULL;
        }
        check("missing-manifest: delete registry.json",
              holo_remove(manifest) == 0);
        err = holo_objref_open(dir, 0, &h, errbuf, sizeof(errbuf));
        check("FORMAT present but manifest missing -> REGISTRY_CORRUPT",
              err == HOLO_OBJREF_ERR_REGISTRY_CORRUPT && h == NULL);
        h = NULL;
        err = holo_objref_open(dir, 1, &h, errbuf, sizeof(errbuf));
        check("create=1 does not paper over a missing manifest",
              err == HOLO_OBJREF_ERR_REGISTRY_CORRUPT && h == NULL);
    }

    /* ===================================================================== */
    /* D. Empty directory semantics                                          */
    /* ===================================================================== */
    {
        HoloObjRefRegistry *h = NULL;
        char empty_dir[900];
        char empty_manifest[960];
        char fmt_path[960];
        snprintf(empty_dir, sizeof(empty_dir), "%s/empty", root);
        snprintf(empty_manifest, sizeof(empty_manifest), "%s/registry.json",
                 empty_dir);
        check("empty-dir: create the directory",
              make_dir(empty_dir) == 0);
        err = holo_objref_open(empty_dir, 0, &h, errbuf, sizeof(errbuf));
        check("empty dir, create=0 -> NOT_FOUND", err == HOLO_OBJREF_ERR_NOT_FOUND &&
                                                      h == NULL);
        err = holo_objref_open(empty_dir, 1, &h, errbuf, sizeof(errbuf));
        check("empty dir, create=1 initialises an empty v1 registry",
              err == HOLO_OBJREF_OK && h != NULL);
        if (h != NULL) {
            memset(&st, 0, sizeof(st));
            check("fresh registry stats are all zero",
                  holo_objref_stats(h, &st) == HOLO_OBJREF_OK && st.repos == 0 &&
                      st.snapshots == 0 && st.objects == 0 &&
                      st.blobs == 0 && st.index_entries == 0);
            holo_objref_close(h);
            h = NULL;
        }
        snprintf(fmt_path, sizeof(fmt_path), "%s/FORMAT", empty_dir);
        check("fresh registry has FORMAT and registry.json",
              path_exists(fmt_path) && path_exists(empty_manifest));
        err = holo_objref_open(empty_dir, 0, &h, errbuf, sizeof(errbuf));
        check("fresh registry reopens without create",
              err == HOLO_OBJREF_OK && h != NULL);
        holo_objref_close(h);
    }

    /* ===================================================================== */
    /* E. K1 maximum-length identities round-trip (R1 F1/F3): a 64-byte unit, */
    /*    64-byte repo, 128-byte object/snapshot and 127-byte generation are  */
    /*    registered, committed, reopened and resolved; 64-byte entry_id and  */
    /*    annotation key are accepted, +1 rejected.                           */
    /* ===================================================================== */
    {
        char mdir[900], ref[2400], ebuf[512];
        char repo64[65], snap128[129], unit64[65], obj128[129], gen127[128];
        char entry64[65], key64[65], entry65[66], key65[66];
        HoloObjRefRegistry *h = NULL;
        HoloObjRefRepoSpec rs;
        HoloObjRefSnapshotSpec ss;
        HoloObjRefUnitSpec us;
        HoloObjRefObjectSpec os;
        HoloObjRefFacetSpec facets[1];
        HoloObjRefIndexSpec ix;
        HoloObjRefStats st;
        HoloObjRefResult r;
        HoloObjRefHit hits[4];
        size_t total = 0;

        memset(repo64, 'r', 64);
        repo64[64] = '\0';
        memset(snap128, 's', 128);
        snap128[128] = '\0';
        memset(unit64, 'u', 64);
        unit64[64] = '\0';
        memset(obj128, 'o', 128);
        obj128[128] = '\0';
        memcpy(gen127, "gen-", 4);
        memset(gen127 + 4, '0', 123);
        gen127[127] = '\0';
        memset(entry64, 'e', 64);
        entry64[64] = '\0';
        memset(key64, 'k', 64);
        key64[64] = '\0';
        memset(entry65, 'e', 65);
        entry65[65] = '\0';
        memset(key65, 'k', 65);
        key65[65] = '\0';

        snprintf(mdir, sizeof(mdir), "%s/maxlen", root);
        errbuf[0] = '\0';
        check("maxlen: create fresh registry",
              holo_objref_open(mdir, 1, &h, ebuf, sizeof(ebuf)) ==
                      HOLO_OBJREF_OK &&
                  h != NULL);

        memset(&rs, 0, sizeof(rs));
        rs.repo = repo64;
        rs.kind = "local";
        rs.status = "mounted";
        rs.mounted = snap128;
        rs.current = snap128;
        rs.fallback = snap128;
        check("maxlen: 64-byte repo id accepted (with 128-byte snapshot "
              "pointers)",
              holo_objref_add_repo(h, &rs, ebuf, sizeof(ebuf)) ==
                  HOLO_OBJREF_OK);

        memset(&us, 0, sizeof(us));
        us.unit = unit64;
        us.generation = gen127;
        memset(&ss, 0, sizeof(ss));
        ss.repo = repo64;
        ss.id = snap128;
        ss.status = "committed";
        ss.retention = "page-preserving";
        ss.units = &us;
        ss.unit_count = 1;
        check("maxlen: 128-byte snapshot id + 64-byte unit + 127-byte "
              "generation accepted",
              holo_objref_add_snapshot(h, &ss, ebuf, sizeof(ebuf)) ==
                  HOLO_OBJREF_OK);

        facet_text(&facets[0], "note", (const unsigned char *)"alpha", 5, NULL,
                   NULL, 0, 0, 0, 0, 0, NULL, NULL, 0, 0);
        memset(&os, 0, sizeof(os));
        os.repo = repo64;
        os.object = obj128;
        os.kind = "note";
        os.unit = unit64;
        os.generation = gen127;
        os.default_facet = "note";
        os.facets = facets;
        os.facet_count = 1;
        check("maxlen: 128-byte object id on the 64-byte unit registered",
              holo_objref_register_object(h, &os, ebuf, sizeof(ebuf)) ==
                  HOLO_OBJREF_OK);
        holo_objref_close(h);
        h = NULL;

        err = holo_objref_open(mdir, 0, &h, ebuf, sizeof(ebuf));
        check("maxlen: registry with 64-byte unit/128-byte snapshot/128-byte "
              "object/127-byte generation reopens (F1)",
              err == HOLO_OBJREF_OK && h != NULL);
        if (h != NULL) {
            memset(&st, 0, sizeof(st));
            check("maxlen: reopened stats 1 repo/1 snapshot/1 object/1 "
                  "binding/1 blob",
                  holo_objref_stats(h, &st) == HOLO_OBJREF_OK && st.repos == 1 &&
                      st.snapshots == 1 && st.objects == 1 && st.bindings == 1 &&
                      st.blobs == 1 && st.spaces == 0);
            snprintf(ref, sizeof(ref),
                     "{\"format\":\"holo.object-ref.v1\",\"repo\":\"%s\","
                     "\"object\":\"%s\",\"version\":{\"kind\":\"snapshot\","
                     "\"id\":\"%s\"}}",
                     repo64, obj128, snap128);
            check("maxlen: snapshot pin with maximum-length ids resolves",
                  resolve_ok(h, ref, &r) && r.selected_len == 5 &&
                      memcmp(r.selected, "alpha", 5) == 0 &&
                      str_eq(r.resolved_snapshot, snap128));
            holo_objref_result_clear(&r);
            snprintf(ref, sizeof(ref),
                     "{\"format\":\"holo.object-ref.v1\",\"repo\":\"%s\","
                     "\"object\":\"%s\",\"version\":{\"kind\":\"generation\","
                     "\"unit\":\"%s\",\"generation\":\"%s\"}}",
                     repo64, obj128, unit64, gen127);
            check("maxlen: generation pin with 64-byte unit + 127-byte "
                  "generation resolves through the mounted snapshot",
                  resolve_ok(h, ref, &r) && r.selected_len == 5 &&
                      memcmp(r.selected, "alpha", 5) == 0 &&
                      str_eq(r.resolved_generation, gen127));
            holo_objref_result_clear(&r);

            /* entry_id / annotation key: 64 accepted, 65 rejected. */
            memset(&ix, 0, sizeof(ix));
            ix.entry_id = entry64;
            ix.route = "facet";
            snprintf(ref, sizeof(ref),
                     "{\"format\":\"holo.object-ref.v1\",\"repo\":\"%s\","
                     "\"object\":\"%s\",\"version\":{\"kind\":\"snapshot\","
                     "\"id\":\"%s\"}}",
                     repo64, obj128, snap128);
            ix.ref_json = ref;
            ix.needle = "alpha";
            err = holo_objref_index_add(h, &ix, ebuf, sizeof(ebuf));
            check_ok("maxlen: 64-byte index entry_id accepted (F3)", err, ebuf);
            ix.entry_id = entry65;
            err = holo_objref_index_add(h, &ix, ebuf, sizeof(ebuf));
            check_err("maxlen: 65-byte index entry_id -> INVALID_ARGUMENT", err,
                      HOLO_OBJREF_ERR_INVALID_ARGUMENT, ebuf);
            total = 0;
            memset(hits, 0, sizeof(hits));
            check("maxlen: index query returns the 64-byte entry_id",
                  holo_objref_index_query(h, "alpha", hits, 4, &total) ==
                          HOLO_OBJREF_OK &&
                      total == 1 && str_eq(hits[0].entry_id, entry64) &&
                      str_eq(hits[0].object, obj128));
            err = holo_objref_annotation_set(h, repo64, obj128, key64, "v",
                                             ebuf, sizeof(ebuf));
            check_ok("maxlen: 64-byte annotation key accepted (F3)", err, ebuf);
            err = holo_objref_annotation_set(h, repo64, obj128, key65, "v",
                                             ebuf, sizeof(ebuf));
            check_err("maxlen: 65-byte annotation key -> INVALID_ARGUMENT", err,
                      HOLO_OBJREF_ERR_INVALID_ARGUMENT, ebuf);
            check("maxlen: 64-byte annotation key stored intact",
                  holo_objref_annotation_count(h, repo64, obj128) == 1 &&
                      str_eq(holo_objref_annotation_key(h, repo64, obj128, 0),
                             key64));
            holo_objref_close(h);
            h = NULL;
            err = holo_objref_open(mdir, 0, &h, ebuf, sizeof(ebuf));
            check("maxlen: reopen after index+annotation",
                  err == HOLO_OBJREF_OK && h != NULL);
            if (h != NULL) {
                memset(&st, 0, sizeof(st));
                total = 0;
                memset(hits, 0, sizeof(hits));
                check("maxlen: reopened index + annotation persist (7 K1 "
                      "boundary fields round-trip)",
                      holo_objref_stats(h, &st) == HOLO_OBJREF_OK &&
                          st.index_entries == 1 && st.annotations == 1 &&
                          holo_objref_index_query(h, "alpha", hits, 4,
                                                  &total) == HOLO_OBJREF_OK &&
                          total == 1 && str_eq(hits[0].entry_id, entry64) &&
                          holo_objref_annotation_count(h, repo64, obj128) == 1);
                holo_objref_close(h);
                h = NULL;
            }
        }
    }

    /* ===================================================================== */
    /* F. Tampered manifests: ghost/dangling index or provenance entries are */
    /*    REGISTRY_CORRUPT on open (R1 F6); a valid index still opens/queries */
    /* ===================================================================== */
    {
        char tdir[900], tman[960], tch[960], ref[1024], ebuf[512], label[192];
        char asha[65], tampered[160], tname[64];
        HoloObjRefRegistry *h = NULL;
        HoloObjRefHit hits[4];
        size_t total = 0;
        const char *snapver =
            "\"version\":{\"kind\":\"snapshot\",\"id\":\"snap-0001\"}";

        /* Valid index: open + query, proof the checks accept genuine entries. */
        snprintf(tdir, sizeof(tdir), "%s/index-valid", root);
        snprintf(tman, sizeof(tman), "%s/registry.json", tdir);
        h = fresh_small_handle(root, "index-valid", tdir, sizeof(tdir), tman,
                               sizeof(tman), tch, sizeof(tch), ebuf,
                               sizeof(ebuf));
        check("tamper(index-valid): setup", h != NULL);
        if (h != NULL) {
            build_ref(ref, sizeof(ref), "repo-a", "obj-1", snapver, "note",
                      NULL, NULL);
            err = add_index(h, "ix-1", "facet", ref, "alpha", ebuf,
                            sizeof(ebuf));
            check_ok("tamper(index-valid): add real index entry", err, ebuf);
            holo_objref_close(h);
            h = NULL;
            err = holo_objref_open(tdir, 0, &h, ebuf, sizeof(ebuf));
            check("tamper(index-valid): valid index reopens",
                  err == HOLO_OBJREF_OK && h != NULL);
            if (h != NULL) {
                total = 0;
                memset(hits, 0, sizeof(hits));
                check("tamper(index-valid): query returns the validated hit",
                      holo_objref_index_query(h, "alpha", hits, 4, &total) ==
                              HOLO_OBJREF_OK &&
                          total == 1 && str_eq(hits[0].entry_id, "ix-1") &&
                          str_eq(hits[0].object, "obj-1"));
                holo_objref_close(h);
                h = NULL;
            }
        }

        /* Index target tampering: ghost object, out-of-span range, wrong
         * logical space key.  Each must be rejected as REGISTRY_CORRUPT. */
        {
            static const struct {
                const char *name;
                const char *from;
                const char *to;
            } cases[] = {
                {"ghost object",
                 "\"entry_id\":\"ix-1\",\"route\":\"facet\",\"repo\":\"repo-a\","
                 "\"object\":\"obj-1\"",
                 "\"entry_id\":\"ix-1\",\"route\":\"facet\",\"repo\":\"repo-a\","
                 "\"object\":\"ghost\""},
                {"range outside target span", "\"start\":0,\"end\":5",
                 "\"start\":0,\"end\":9"},
                {"wrong space_key", "\"space_key\":\"self:obj-1/note\"",
                 "\"space_key\":\"self:obj-1/nope\""}};
            size_t c;
            for (c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
                snprintf(tdir, sizeof(tdir), "%s/index-tamper-%zu", root, c);
                snprintf(tname, sizeof(tname), "index-tamper-%zu", c);
                snprintf(tman, sizeof(tman), "%s/registry.json", tdir);
                h = fresh_small_handle(root, tname, tdir,
                                       sizeof(tdir), tman, sizeof(tman), tch,
                                       sizeof(tch), ebuf, sizeof(ebuf));
                if (h == NULL) {
                    check("tamper(index): setup", 0);
                    continue;
                }
                build_ref(ref, sizeof(ref), "repo-a", "obj-1", snapver, "note",
                          NULL, NULL);
                err = add_index(h, "ix-1", "facet", ref, "alpha", ebuf,
                                sizeof(ebuf));
                if (err != HOLO_OBJREF_OK) {
                    check("tamper(index): add entry", 0);
                    holo_objref_close(h);
                    h = NULL;
                    continue;
                }
                holo_objref_close(h);
                h = NULL;
                if (replace_once_in_file(tman, cases[c].from, cases[c].to) !=
                    0) {
                    printf("DETAIL tamper(index-%s): pattern not found (%s)\n",
                           cases[c].name, cases[c].from);
                    check("tamper(index): pattern present", 0);
                    continue;
                }
                err = holo_objref_open(tdir, 0, &h, ebuf, sizeof(ebuf));
                snprintf(label, sizeof(label),
                         "tamper(index): ghost/dangling entry (%s) -> "
                         "REGISTRY_CORRUPT",
                         cases[c].name);
                check(label, err == HOLO_OBJREF_ERR_REGISTRY_CORRUPT &&
                                 h == NULL && strstr(ebuf, "index") != NULL);
                h = NULL;
            }
        }

        /* Provenance target tampering: ghost target object and a pin that
         * disagrees with the source content digest. */
        {
            static const struct {
                const char *name;
                int digest_case;
            } pcases[] = {{"ghost target", 0}, {"digest pin mismatch", 1}};
            size_t c;
            holo_sha256_hex("alpha", 5, asha);
            for (c = 0; c < sizeof(pcases) / sizeof(pcases[0]); c++) {
                snprintf(tdir, sizeof(tdir), "%s/prov-tamper-%zu", root, c);
                snprintf(tname, sizeof(tname), "prov-tamper-%zu", c);
                snprintf(tman, sizeof(tman), "%s/registry.json", tdir);
                h = fresh_small_handle(root, tname, tdir,
                                       sizeof(tdir), tman, sizeof(tman), tch,
                                       sizeof(tch), ebuf, sizeof(ebuf));
                if (h == NULL) {
                    check("tamper(prov): setup", 0);
                    continue;
                }
                err = promote(h, "repo-a", "obj-1", "note", "snap-0001",
                              "node-1", "note", NULL, 0, ebuf, sizeof(ebuf));
                if (err != HOLO_OBJREF_OK) {
                    check("tamper(prov): promote", 0);
                    holo_objref_close(h);
                    h = NULL;
                    continue;
                }
                holo_objref_close(h);
                h = NULL;
                if (pcases[c].digest_case) {
                    snprintf(tampered, sizeof(tampered),
                             "\"to_content_sha256\":\"%s\"", asha);
                    if (replace_once_in_file(
                            tman, tampered,
                            "\"to_content_sha256\":\"000000000000000000000000"
                            "0000000000000000000000000000000000000000\"") !=
                        0) {
                        printf("DETAIL tamper(prov): digest pattern not found\n");
                        check("tamper(prov): digest pattern present", 0);
                        continue;
                    }
                } else if (replace_once_in_file(tman, "\"to_object\":\"obj-1\"",
                                                "\"to_object\":\"ghost\"") !=
                           0) {
                    printf("DETAIL tamper(prov): target pattern not found\n");
                    check("tamper(prov): target pattern present", 0);
                    continue;
                }
                err = holo_objref_open(tdir, 0, &h, ebuf, sizeof(ebuf));
                snprintf(label, sizeof(label),
                         "tamper(prov): tampered provenance (%s) -> "
                         "REGISTRY_CORRUPT",
                         pcases[c].name);
                check(label, err == HOLO_OBJREF_ERR_REGISTRY_CORRUPT &&
                                 h == NULL &&
                                 strstr(ebuf, "provenance") != NULL);
                h = NULL;
            }
        }

        /* Provenance metadata (K1 §7.1): absent fields may be filled by a
         * later identical promotion; conflicting values are rejected; the
         * content pin is computed once from the source binding and survives
         * reopen. */
        {
            char pm0[65], pm1[65], pm2[65];
            HoloObjRefProvenanceEdge pe;
            snprintf(tdir, sizeof(tdir), "%s/prov-meta", root);
            snprintf(tman, sizeof(tman), "%s/registry.json", tdir);
            h = fresh_small_handle(root, "prov-meta", tdir, sizeof(tdir), tman,
                                   sizeof(tman), tch, sizeof(tch), ebuf,
                                   sizeof(ebuf));
            check("prov-meta: setup", h != NULL);
            if (h != NULL) {
                err = promote(h, "repo-a", "obj-1", "note", "snap-0001",
                              "node-1", "note", NULL, 0, ebuf, sizeof(ebuf));
                check_ok("prov-meta: promote without metadata", err, ebuf);
                check("prov-meta: capture manifest after metadata-less promote",
                      file_sha(tman, pm0) == 0);
                err = promote_meta(h, "repo-a", "obj-1", "note", "snap-0001",
                                   "node-1", "note", NULL, 0, "op-1",
                                   "2026-12-17T16:00:00+08:00", "a02-exec",
                                   ebuf, sizeof(ebuf));
                check_ok("prov-meta: later promotion fills absent K1 §7.1 "
                         "metadata",
                         err, ebuf);
                check("prov-meta: filling metadata rewrites only the manifest",
                      file_sha(tman, pm1) == 0 && !str_eq(pm0, pm1));
                err = promote_meta(h, "repo-a", "obj-1", "note", "snap-0001",
                                   "node-1", "note", NULL, 0, "op-1",
                                   "2026-12-17T16:00:00+08:00", "a02-exec",
                                   ebuf, sizeof(ebuf));
                check_ok("prov-meta: identical metadata re-promotion is a "
                         "no-op",
                         err, ebuf);
                check("prov-meta: identical metadata re-promotion leaves the "
                      "manifest byte-identical",
                      file_sha(tman, pm2) == 0 && str_eq(pm1, pm2));
                err = promote_meta(h, "repo-a", "obj-1", "note", "snap-0001",
                                   "node-1", "note", NULL, 0, "op-2",
                                   "2026-12-17T16:00:00+08:00", "a02-exec",
                                   ebuf, sizeof(ebuf));
                check_err("prov-meta: conflicting operation_ref -> "
                          "REGISTRATION_CONFLICT",
                          err, HOLO_OBJREF_ERR_REGISTRATION_CONFLICT, ebuf);
                check("prov-meta: conflict leaves manifest byte-identical",
                      file_sha(tman, pm2) == 0 && str_eq(pm1, pm2));
                memset(&pe, 0, sizeof(pe));
                holo_sha256_hex("alpha", 5, asha);
                check("prov-meta: edge pins source digest and records "
                      "metadata",
                      holo_objref_provenance_get(h, 0, &pe) == HOLO_OBJREF_OK &&
                          str_eq(pe.to_content_sha256, asha) &&
                          str_eq(pe.operation_ref, "op-1") &&
                          str_eq(pe.recorded_at,
                                 "2026-12-17T16:00:00+08:00") &&
                          str_eq(pe.recorded_by, "a02-exec"));
                holo_objref_close(h);
                h = NULL;
                err = holo_objref_open(tdir, 0, &h, ebuf, sizeof(ebuf));
                check("prov-meta: registry reopens", err == HOLO_OBJREF_OK &&
                                                         h != NULL);
                if (h != NULL) {
                    memset(&pe, 0, sizeof(pe));
                    check("prov-meta: metadata + pin persist across reopen",
                          holo_objref_provenance_get(h, 0, &pe) ==
                                  HOLO_OBJREF_OK &&
                              str_eq(pe.to_content_sha256, asha) &&
                              str_eq(pe.operation_ref, "op-1") &&
                              str_eq(pe.recorded_at,
                                     "2026-12-17T16:00:00+08:00") &&
                              str_eq(pe.recorded_by, "a02-exec"));
                    holo_objref_close(h);
                    h = NULL;
                }
            }
        }
    }
}
